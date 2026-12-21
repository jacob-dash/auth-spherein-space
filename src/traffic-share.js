// /v1/traffic across instances. Each gateway instance counts only the requests it served (its
// own request log, src/api.js), so with two pods behind the balancer each answered with about
// half the traffic. Now every instance writes its 5-minute buckets to the shared store
// (src/shared.js: Valkey in the cluster) and adds the others' when it answers.
//
//   traffic:pods                 the instances that wrote in the last day (list)
//   traffic:h:<hour>:<instance>  that instance's buckets for one hour (12 slots), kept a day
//   traffic:recent:<instance>    its last failed and slow request rows
//
// An instance writes the hours that changed every `everyMs` (only the current one, normally),
// and reads another's hour again only while it can still change (the current and last hour);
// older ones are kept here once read. The name of an instance is its host name plus its data
// folder: whose request log it is, which stays the same across a restart (a pod keeps both).
// A buckets array is stored sparse: [id, index, value, index, value, ...].
const HOUR = 3600e3, DAY = 86400e3;
const MAX_PEERS = 16;

export function createTrafficShare({ shared, instance, slots, recent, width, slotMs, everyMs = 60e3, ready = () => true, log = () => {} }) {
  const perHour = HOUR / slotMs;
  const hourOf = (slot) => Math.floor(slot / perHour);
  const dirty = new Set();   // hours of ours that changed since they were written
  let recentDirty = false;
  const peers = new Map();   // instance -> { hours: Map(hour -> { at, slots: Map(slot -> Map(id -> Float64Array)) }), recent }
  let pulledAt = 0, pulling = null, lastOk = true;

  function encodeHour(hour) {
    const out = [];
    for (let slot = hour * perHour; slot < (hour + 1) * perHour; slot++) {
      const m = slots.get(slot);
      if (!m) continue;
      const ids = [];
      for (const [id, a] of m) {
        const row = [id];
        for (let i = 0; i < width; i++) if (a[i]) row.push(i, Math.round(a[i] * 10) / 10);
        ids.push(row);
      }
      out.push([slot, ids]);
    }
    return out;
  }
  function decodeHour(v) {
    const m = new Map();
    for (const [slot, ids] of Array.isArray(v) ? v : []) {
      const per = new Map();
      for (const row of ids) {
        const a = new Float64Array(width);
        for (let j = 1; j + 1 < row.length; j += 2) if (row[j] >= 0 && row[j] < width) a[row[j]] = Number(row[j + 1]) || 0;
        per.set(String(row[0]), a);
      }
      m.set(Number(slot), per);
    }
    return m;
  }

  async function push(now = Date.now()) {
    if (!ready()) return;
    const ttl = DAY + 2 * HOUR, oldest = hourOf(Math.floor((now - DAY) / slotMs));
    for (const hour of [...dirty]) {
      dirty.delete(hour);
      if (hour < oldest) continue;
      try { await shared.set(`traffic:h:${hour}:${instance}`, encodeHour(hour), ttl); } catch (e) { dirty.add(hour); throw e; }
    }
    if (recentDirty) {
      recentDirty = false;
      const from = now - DAY;
      await shared.set(`traffic:recent:${instance}`, { errors: recent.errors.filter((r) => r.at >= from), slow: recent.slow.filter((r) => r.at >= from) }, DAY);
    }
    const listed = await shared.get('traffic:pods');
    const names = new Set(Array.isArray(listed) ? listed.map(String) : []);
    names.add(instance);
    await shared.set('traffic:pods', [...names].slice(-MAX_PEERS), ttl);
  }

  // The others' buckets, read again at most every `maxAgeMs`. False when the store could not be read.
  async function pull(now = Date.now(), maxAgeMs = 30e3) {
    if (now - pulledAt < maxAgeMs) return lastOk;
    if (pulling) return pulling;
    pulling = (async () => {
      try {
        const listed = await shared.get('traffic:pods');
        const names = (Array.isArray(listed) ? listed.map(String) : []).filter((n) => n !== instance).slice(0, MAX_PEERS);
        const current = hourOf(Math.floor(now / slotMs)), oldest = hourOf(Math.floor((now - DAY) / slotMs));
        for (const n of [...peers.keys()]) if (!names.includes(n)) peers.delete(n);
        await Promise.all(names.map(async (name) => {
          let p = peers.get(name);
          if (!p) peers.set(name, (p = { hours: new Map(), recent: { errors: [], slow: [] } }));
          for (const h of [...p.hours.keys()]) if (h < oldest) p.hours.delete(h);
          const want = [];
          for (let h = oldest; h <= current; h++) if (!p.hours.has(h) || h >= current - 1) want.push(h);
          await Promise.all(want.map(async (h) => {
            const v = await shared.get(`traffic:h:${h}:${name}`);
            if (v) p.hours.set(h, decodeHour(v));
            else if (h >= current - 1) p.hours.delete(h);
          }));
          const r = await shared.get(`traffic:recent:${name}`);
          p.recent = { errors: Array.isArray(r?.errors) ? r.errors : [], slow: Array.isArray(r?.slow) ? r.slow : [] };
        }));
        lastOk = true;
      } catch (e) {
        if (lastOk) log(`api: traffic of other instances unavailable (${e.message})`);
        lastOk = false;
      }
      pulledAt = Date.now();
      pulling = null;
      return lastOk;
    })();
    return pulling;
  }

  // Every other instance's slot maps (Map(slot -> Map(id -> Float64Array))), as last read.
  function others() {
    const out = [];
    for (const p of peers.values()) for (const m of p.hours.values()) out.push(m);
    return out;
  }
  function othersRecent(which) { return [...peers.values()].flatMap((p) => p.recent[which]); }

  const timer = setInterval(() => push().catch((e) => log(`api: could not share traffic (${e.message})`)), everyMs);
  timer.unref?.();
  return {
    changed(slot) { dirty.add(hourOf(slot)); },
    recentChanged() { recentDirty = true; },
    push, pull, others, othersRecent,
    peerCount: () => peers.size,
    stop() { clearInterval(timer); },
  };
}
