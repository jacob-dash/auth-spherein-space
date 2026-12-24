// Access taken away on one instance reaches the others by a second way, besides PostgreSQL's notices (src/store-pg.js):
// a small map in Redis, "access", that every instance reads each second. It matters when PostgreSQL is away, or only one
// instance's way to it is: the instance that is cut off cannot hear, and the other one cannot know that.
//
//   "<kind> <key>" -> { o: instance, at, f: null (removed) | { hosts?, scopes?, expiresAt?, reachAt }, done }
//
//   - Every removal, and every change of what a member or an API key may reach, goes in at once. `done`: PostgreSQL has
//     it too. It is taken out `keepMs` after that.
//   - The others apply it to their memory. It can only take away: `f` never adds a site or a scope someone does not have
//     (State.setForeign), so a wrong or old entry cannot let anyone in.
//     A change of reach says when it was decided (reachAt): an old one never undoes a newer decision, however late it
//     is read, replayed or adopted.
//   - An entry not done after `adoptMs` lost its instance (it died, or cannot reach the database): any instance whose own
//     database works makes it its own and writes it, so a restart during an outage forgets no sign-out.
//
// The keys are hashes of tokens and record ids, as in the database. With Redis away as well, instances cannot reach
// each other: the one that was asked applies it, tells the visitor it is not confirmed, and writes it when it can.
//
// Other things may be able to write to that Redis (whatever else holds its password), so an entry carries a seal made
// with a key only the gateway instances have, over the record it is about and everything it says. One without a valid
// seal is ignored: writing to Redis signs nobody out.
import crypto from 'node:crypto';

const MAP = 'access';

// `privateKey`: the Ed25519 signing key (a KeyObject), the same on every instance; the seal's key is made from it.
export function sealer(privateKey) {
  const key = crypto.createHmac('sha256', privateKey.export({ type: 'pkcs8', format: 'der' })).update('sphere-auth access share v1').digest();
  const mac = (id, body) => crypto.createHmac('sha256', key).update(JSON.stringify([id, body])).digest();
  return {
    write(id, e) { const body = JSON.stringify(e); return JSON.stringify({ ...e, s: mac(id, body).toString('base64url') }); },
    // The entry, or null when it is not one a gateway instance wrote for this record.
    read(id, text) {
      try {
        const { s, ...e } = JSON.parse(text), given = Buffer.from(String(s), 'base64url'), want = mac(id, JSON.stringify(e));
        return given.length === want.length && crypto.timingSafeEqual(given, want) ? e : null;
      } catch { return null; }
    },
  };
}

const saidAt = (text) => { try { return Number(JSON.parse(text).at); } catch { return NaN; } };
// Whether our entry stands over another instance's of the same record.
function stands(own, e) {
  if ((own.fields === null) !== (e.f === null)) return own.fields === null;
  const a = Number(own.fields?.reachAt) || 0, b = Number(e.f?.reachAt) || 0;
  return a !== b ? a > b : own.at > e.at;
}

export function createAccessShare({ state, shared, privateKey, log = () => {}, everyMs = 1000, keepMs = 60e3, adoptMs = 15e3, instance }) {
  const seal = sealer(privateKey);
  const mine = new Map();   // id -> { fields, at, done, until, dirty }
  let running = null, again = false, lastLog = 0;

  async function publish() {
    for (const [id, { fields }] of state.takeTaken()) mine.set(id, { fields, at: Date.now(), done: false, until: Infinity, dirty: true });
    for (const [id, e] of mine) {
      if (!e.done && !state.waiting(id)) { e.done = true; e.until = Date.now() + keepMs; e.dirty = true; }
      if (!e.dirty) continue;
      await shared.mapSet(MAP, id, seal.write(id, { o: instance, at: e.at, f: e.fields, done: e.done }));
      e.dirty = false;
    }
  }

  async function read() {
    const now = Date.now(), pending = new Map(), done = [], lost = [], all = await shared.mapAll(MAP) || {};
    // Ours, but not there: Redis was restarted and came back empty. Said again while it still matters.
    for (const [id, e] of mine) if (!Object.hasOwn(all, id)) { if (now > e.until) mine.delete(id); else { e.dirty = true; again = true; } }
    for (const [id, text] of Object.entries(all)) {
      const e = seal.read(id, text), i = id.indexOf(' ');
      // Not an instance's: written over if it hides ours. It may be one with another signing key (while the key is being
      // replaced), so it is taken out only when no instance would still need it.
      if (!e || i <= 0) {
        if (mine.has(id)) { mine.get(id).dirty = true; again = true; } else if (!(now - saidAt(text) < 3600e3)) await shared.mapDel(MAP, id);
        continue;
      }
      if (e.o === instance) {
        if (!mine.has(id) || now > mine.get(id).until) { mine.delete(id); await shared.mapDel(MAP, id); }
        continue;
      }
      // Another instance changed the same record: a removal stands over a change of reach, else the later decision.
      const own = mine.get(id);
      if (own && stands(own, e)) { own.dirty = true; continue; }
      mine.delete(id);
      const entry = { kind: id.slice(0, i), key: id.slice(i + 1), fields: e.f };
      if (!e.done) { pending.set(id, entry); if (!(now - e.at < adoptMs)) lost.push([id, entry]); continue; }
      done.push(entry);
      if (!(now - e.at < 10 * keepMs)) await shared.mapDel(MAP, id);   // its instance is gone and never took it out
    }
    state.setForeign(pending, done);
    if (state.staleMs() || state.backend.queue?.().failing) return;
    state.retryFailed?.();
    // Adopted, it is this instance's own: the next round says so in the map, so nobody adopts it twice.
    for (const [id, e] of lost) {
      if (state.adopt(e)) { again = true; log(`writing an access change another instance could not (${e.kind})`); } else await shared.mapDel(MAP, id);
    }
  }

  // One round at a time; asked during one, another follows (what is new may have come after it looked).
  function round() {
    if (running) { again = true; return running; }
    return (running = (async () => {
      do {
        again = false;
        try { await publish(); await read(); } catch (e) {
          for (const x of mine.values()) x.dirty = true;   // Redis may come back empty: say it all again
          if (Date.now() - lastLog > 30e3) { lastLog = Date.now(); log(`access changes not shared through redis (${e.message})`); }
        }
      } while (again);
      running = null;
    })());
  }
  state.onTaken = () => { round(); };
  const timer = setInterval(() => { round(); }, everyMs);
  timer.unref();
  return {
    round,
    // Before this instance stops: whatever is still waiting is in the map.
    async stop() { clearInterval(timer); await round(); },
  };
}
