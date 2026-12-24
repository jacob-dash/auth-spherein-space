// The order the gateway's database writes go out in (src/store-pg.js), kept bounded.
//
// Writes run one at a time, in the order they were made, each retried by `attempt` until it lands
// (see store-pg.js). During an outage they pile up in memory; three rules keep that bounded without
// losing a change that matters (Review 09):
//
// - Merged: a put or update of a record that already has the same kind of write waiting (not yet
//   started) joins that write instead of queueing another: a put carries the whole record, so the newer
//   value replaces the older; an update carries only the fields it changes, so the two are put together.
//   Both callers hear when it lands. A write of another kind to the same record (a delete, an insert)
//   ends the merging, so order per record holds.
// - Dropped while degraded (the head write is failing, or more than `soft` are waiting): writes marked
//   `low` (last-seen and usage counters: State.touch*) that have nothing to merge into, and sign-in log
//   writes beyond `signins` waiting. A dropped write answers as if it had landed: memory has the value,
//   the next touch writes it again, and the database only misses a timestamp or a log line.
// - Refused at `max` waiting: a new write fails at once ("write queue full") instead of growing memory
//   without end. State logs it and durable() reports false, so a sign-in is not promised. Merges and
//   drops come first, so only an outage long and busy enough to fill it with real changes gets here.
//   A delete is never refused: it takes access away, and there are never more of them than records.
//
// Security-relevant writes (credentials, sessions created or removed, users, members, invites, API keys
// made or revoked, the insert/take one-time operations) are never dropped and never marked low.

export const LIMITS = { max: 2000, soft: 200, signins: 100 };

export function writeQueue({ attempt = (run) => run(), limits = {}, log = () => {} } = {}) {
  const lim = { ...LIMITS, ...limits };
  const q = [];                 // waiting, oldest first
  const open = new Map();       // `${op} ${kind} ${key}` -> the waiting entry a newer write merges into
  const lastOp = new Map();     // `${kind} ${key}` -> the op of its newest waiting write
  const stats = { merged: 0, dropped: 0, refused: 0 };
  let running = null, failing = false, signins = 0, lastLog = 0;

  const degraded = () => failing || q.length > lim.soft;
  const note = () => {
    if (Date.now() - lastLog < 30e3) return;
    lastLog = Date.now();
    log(`postgres write queue: ${q.length} waiting, ${stats.merged} merged, ${stats.dropped} low-value dropped, ${stats.refused} refused`);
  };

  function forget(e) {
    if (open.get(e.id) === e) open.delete(e.id);
    if (e.rec && lastOp.get(e.rec) === e) lastOp.delete(e.rec);   // it was the record's newest write
    if (e.kind === 'signins') signins--;
  }

  async function drain() {
    // Starts on the next tick: `running ||= drain()` must have stored this promise before the loop can
    // end and clear it (a write that fails at once would otherwise leave `running` set for ever).
    await null;
    while (q.length) {
      const e = q.shift();
      forget(e);
      try {
        const r = await attempt(() => e.run(e.value), (isFailing) => { failing = isFailing; });
        failing = false;
        for (const w of e.waiters) w.resolve(r);
      } catch (err) {
        for (const w of e.waiters) w.reject(err);
      }
    }
    running = null;
  }

  // run(value) does the write. op/kind/key/value/low describe it; a write with no key (a reload) is
  // only ordered.
  function push(run, { op = null, kind = null, key = null, value, low = false } = {}) {
    const rec = kind != null && key != null ? `${kind} ${key}` : null;
    const id = rec && (op === 'put' || op === 'update') ? `${op} ${rec}` : null;
    const into = id && lastOp.get(rec)?.op === op ? open.get(id) : null;
    if (into) {
      // An older decision of who may do what (reachAt, State.#save), sent again, goes under the newer one, not over it.
      const old = op === 'update' && Number(value.reachAt) < Number(into.value.reachAt);
      into.value = op !== 'update' ? value : old ? { ...value, ...into.value } : { ...into.value, ...value };
      stats.merged++;
      return new Promise((resolve, reject) => into.waiters.push({ resolve, reject }));
    }
    if (degraded() && (low || (kind === 'signins' && signins >= lim.signins))) {
      stats.dropped++; note();
      return Promise.resolve(op === 'update' ? true : undefined);
    }
    if (q.length >= lim.max && op !== 'del') {
      stats.refused++; note();
      return Promise.reject(Object.assign(new Error('database write queue full'), { code: 'QUEUE_FULL' }));
    }
    return new Promise((resolve, reject) => {
      const e = { run, op, kind, key, rec, id, value, waiters: [{ resolve, reject }] };
      q.push(e);
      if (id) open.set(id, e); else if (rec) for (const o of ['put', 'update']) open.delete(`${o} ${rec}`);
      if (rec) lastOp.set(rec, e);
      if (kind === 'signins') signins++;
      if (q.length > lim.soft) note();
      running ||= drain();
    });
  }

  return {
    push,
    // Resolves once nothing is waiting or running.
    idle: async () => { while (running) await running; },
    stats: () => ({ waiting: q.length + (running ? 1 : 0), failing, ...stats }),
  };
}
