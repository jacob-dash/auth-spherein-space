// The gateway's records in PostgreSQL, for a server that runs more than one gateway instance
// (SPHERE_AUTH_DATABASE_URL; src/store.js picks this backend when it is set).
//
// Every instance still answers lookups from its own memory. A change is written through
// to one table, one row per record, and announced with NOTIFY in the same statement; the
// other instances hear it, read that row and update their memory. An instance that lost its
// LISTEN connection reads the whole table again when it is back, and every ten minutes anyway.
//
// A write that cannot reach the database is retried, in order, until it lands; the caller's
// promise stays open meanwhile (State.durable() is how a sign-in waits for it). The queue they wait
// in is bounded (src/write-queue.js): repeated writes of one record merge, low-value ones are dropped
// while the database is failing, and a full queue refuses new writes instead of growing memory.
//
// Needs the `pg` package (an optional dependency: `npm install` brings it).
//
// What is read here is laid under what this instance still has on its way (State's marks), and a read that overlapped
// one of our own writes landing is done again: an older reading never replaces a newer record in memory.
import crypto from 'node:crypto';
import { writeQueue } from './write-queue.js';

const CHANNEL = 'sphere_state';
const RESYNC_MS = 10 * 60e3;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Worth another try: the connection, not the statement, was the problem. An error with no
// code is usually the driver's own ("Connection terminated unexpectedly", a pool timeout), so
// it counts too. A bug does not: a TypeError, RangeError and the like would fail the same
// way on every try, and retrying one for ever blocks every write queued behind it.
function transient(e) {
  if (e instanceof TypeError || e instanceof RangeError || e instanceof ReferenceError || e instanceof SyntaxError) return false;
  const code = String(e?.code || '');
  // 57014: cancelled by statement_timeout, 55P03: lock_timeout (both set below and on the role): the
  // statement was stopped, not refused, so it is tried again like a lost connection.
  return !code || /^(08|53|57P|58)/.test(code) || /^E[A-Z]+$/.test(code) || ['40001', '40P01', '57014', '55P03'].includes(code);
}

export async function openPostgres(url, { log = () => {}, onChange = () => {}, onReload = () => {} } = {}) {
  const { default: pg } = await import('pg');
  const origin = crypto.randomBytes(8).toString('hex');
  let closed = false;
  // A statement stuck behind a lock fails after a few seconds and is retried, instead of holding the one
  // write at the head of the queue (and with it every sign-in) for ever. Also set on the role
  // (sphere-server k8s platform/pg-role-settings.sql); here so it holds on any server.
  const pool = new pg.Pool({ connectionString: url, max: 4, idleTimeoutMillis: 30e3, connectionTimeoutMillis: 5000,
    statement_timeout: 10e3, lock_timeout: 5e3, application_name: 'sphere-auth' });
  pool.on('error', (e) => log(`postgres: ${e.message}`));

  let lastLog = 0;

  // Two instances starting together must not both create the table. The lock belongs to the
  // transaction, so it is let go whatever happens (a session lock left held by a failed start
  // would stay with the pooled connection and keep the other instance waiting).
  // A database that is away at start (a PostgreSQL restart, the cluster coming up) is waited for, with
  // backoff, instead of exiting: an exit only turns the outage into CrashLoopBackOff, whose own backoff
  // then keeps the gateway down for minutes after the database is back. Only a real error (not the
  // connection's) still fails the start.
  for (let n = 0; ; n++) {
    let c = null, broken = null;
    try {
      c = await pool.connect();
      await c.query('BEGIN');
      // Waiting for another instance that is creating the table is expected: longer than lock_timeout.
      await c.query("SET LOCAL lock_timeout = '60s'");
      await c.query('SELECT pg_advisory_xact_lock(770031)');
      await c.query(`CREATE TABLE IF NOT EXISTS sphere_state (
        kind text NOT NULL, key text NOT NULL, value jsonb NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (kind, key))`);
      await c.query('COMMIT');
      break;
    } catch (e) {
      broken = e;
      if (c) await c.query('ROLLBACK').catch(() => {});
      if (!transient(e)) { await pool.end().catch(() => {}); throw e; }
      if (Date.now() - lastLog > 30e3) { lastLog = Date.now(); log(`postgres: waiting for the database at start (${e.message})`); }
    } finally { c?.release(broken || undefined); }   // a connection that failed here is not reused
    await sleep(Math.min(5000, 250 * 2 ** Math.min(n, 5)));
  }

  async function attempt(run, failing = () => {}) {
    for (let n = 0; ; n++) {
      try { return await run(); } catch (e) {
        if (closed || !transient(e)) throw e;
        failing(true);
        if (Date.now() - lastLog > 30e3) { lastLog = Date.now(); log(`postgres write waiting to retry: ${e.message}`); }
        await sleep(Math.min(5000, 200 * 2 ** Math.min(n, 5)));
      }
    }
  }
  // One at a time, in the order they were made (merged, dropped and bounded as src/write-queue.js says).
  const wq = writeQueue({ attempt, log });
  const queued = (run, meta) => wq.push(run, meta);

  // NOTIFY payloads stop at 8000 bytes; a key too long to announce asks for a full reload instead.
  const note = (kind, key) => {
    const s = JSON.stringify({ o: origin, k: kind, key });
    return s.length < 7000 ? s : JSON.stringify({ o: origin, reload: true });
  };
  const PUT = `WITH w AS (INSERT INTO sphere_state (kind, key, value) VALUES ($1, $2, $3::jsonb)
    ON CONFLICT (kind, key) DO UPDATE SET value = EXCLUDED.value, updated_at = now())
    SELECT pg_notify($4, $5)`;
  const DEL = 'WITH w AS (DELETE FROM sphere_state WHERE kind = $1 AND key = $2) SELECT pg_notify($3, $4)';
  // Only a record that is still there: a "last seen" must not bring back one another instance removed. And only the
  // fields that changed: this instance's copy of the rest may be older than what another one wrote meanwhile (a scope
  // or an app taken away), and writing it back would undo that.
  // What someone may reach carries the time it was decided (`reachAt`, State.#save): a change that waited in a queue
  // while another instance decided again leaves the newer decision alone.
  const UPD = `WITH w AS (UPDATE sphere_state SET value = value || CASE
      WHEN $3::jsonb ? 'reachAt' AND COALESCE((value->>'reachAt')::numeric, 0) > ($3::jsonb->>'reachAt')::numeric
      THEN $3::jsonb - ARRAY['hosts', 'scopes', 'expiresAt', 'reachAt'] ELSE $3::jsonb END, updated_at = now() WHERE kind = $1 AND key = $2 RETURNING 1)
    SELECT (SELECT count(*) FROM w)::int AS n, CASE WHEN EXISTS (SELECT 1 FROM w) THEN pg_notify($4, $5) END`;

  // Only if no such record exists / only if it is still there: true for the one instance that did it.
  const INS = `WITH w AS (INSERT INTO sphere_state (kind, key, value) VALUES ($1, $2, $3::jsonb)
    ON CONFLICT (kind, key) DO NOTHING RETURNING 1)
    SELECT (SELECT count(*) FROM w)::int AS n, CASE WHEN EXISTS (SELECT 1 FROM w) THEN pg_notify($4, $5) END`;
  const TAKE = `WITH w AS (DELETE FROM sphere_state WHERE kind = $1 AND key = $2 RETURNING 1)
    SELECT (SELECT count(*) FROM w)::int AS n, CASE WHEN EXISTS (SELECT 1 FROM w) THEN pg_notify($3, $4) END`;

  // Every record of a kind whose field has this value (all sessions of a user), known here or not. One notice per record.
  // $6: only those made until then (null: all). It may run long after it was asked for.
  const DELW = `WITH w AS (DELETE FROM sphere_state WHERE kind = $1 AND value->>($2::text) = $3
      AND ($6::numeric IS NULL OR COALESCE((value->>'createdAt')::numeric, 0) <= $6::numeric) RETURNING key)
    SELECT key, pg_notify($4, json_build_object('o', $5::text, 'k', $1::text, 'key', key)::text) FROM w`;

  // Reads that are running, each with the records our own writes changed meanwhile.
  const reads = new Set();
  const landed = (kind, key) => { for (const r of reads) r.set(`${kind} ${key}`, [kind, key]); };
  // A write, noted for the reads running beside it once the database has it.
  const write = (sql, params, kind, key) => pool.query(sql, params).then((r) => { landed(kind, key); return r; });
  const one = async (kind, key) => (await pool.query('SELECT value FROM sphere_state WHERE kind = $1 AND key = $2', [kind, key])).rows[0]?.value ?? null;
  // One record as it is now: read again while a write of ours landed on it during the read.
  async function readOne(kind, key) {
    const seen = new Map(), id = `${kind} ${key}`;
    reads.add(seen);
    try {
      let v;
      do { seen.clear(); v = await one(kind, key); } while (seen.has(id));
      return v;
    } finally { reads.delete(seen); }
  }
  // The whole table, with the records our own writes changed during the read looked up again.
  async function load() {
    const seen = new Map();
    reads.add(seen);
    try {
      const rows = new Map((await pool.query('SELECT kind, key, value FROM sphere_state')).rows.map((r) => [`${r.kind} ${r.key}`, [r.kind, r.key, r.value]]));
      while (seen.size) {
        const [id, [kind, key]] = seen.entries().next().value;
        seen.delete(id);
        const v = await one(kind, key);
        if (v === null) rows.delete(id); else rows.set(id, [kind, key, v]);
      }
      return [...rows.values()];
    } finally { reads.delete(seen); }
  }
  // In line with the changes heard from the others, so an older reading of the table is never applied over a newer
  // change. Not in the write queue: one write stuck there must not keep this instance from hearing of a sign-out.
  let heard = Promise.resolve(), reloads = 0;
  const reload = () => {
    if (reloads > 1) return heard;   // one running, one waiting: the waiting one will see everything
    reloads++;
    heard = heard.then(() => attempt(load)).then(onReload).catch((e) => { if (!closed) log(`postgres reload failed: ${e.message}`); }).finally(() => { reloads--; });
    return heard;
  };

  // One record another instance changed.
  function refresh(kind, key) {
    heard = heard.then(async () => { onChange(kind, key, await readOne(kind, key)); })
      .catch((e) => { if (!closed) { log(`postgres change not read, reloading: ${e.message}`); reload(); } });
  }

  // ---------- hearing the other instances ----------
  let listener = null, listening, lostAt = Date.now();
  const firstListen = new Promise((resolve) => { listening = resolve; });
  async function listen() {
    for (let n = 0; !closed; n++) {
      const c = new pg.Client({ connectionString: url, application_name: 'sphere-auth-listen' });
      try {
        await c.connect();
        await c.query(`LISTEN ${CHANNEL}`);
        listener = c;
        listening();
        const lost = new Promise((resolve) => { c.once('error', resolve); c.once('end', resolve); });
        c.on('notification', (m) => {
          let msg;
          try { msg = JSON.parse(m.payload); } catch { return; }
          if (!msg || msg.o === origin) return;
          if (msg.reload || typeof msg.k !== 'string' || typeof msg.key !== 'string') { if (msg.reload) reload(); return; }
          refresh(msg.k, msg.key);
        });
        // Current again only once the table was read: until then this instance may still not know of a sign-out.
        if (n) { log('postgres: listening again, reloading'); await Promise.race([reload(), lost]); }
        lostAt = 0;
        n = 0;
        await lost;
        listener = null;
        lostAt = Date.now();
        if (!closed) log('postgres: lost the change feed, reconnecting');
      } catch (e) {
        if (!closed && Date.now() - lastLog > 30e3) { lastLog = Date.now(); log(`postgres listen: ${e.message}`); }
        // Deaf, though queries may well work: read the table now and then instead (about every 15 s).
        if (!closed && n && n % 3 === 0) reload();
      }
      try { await c.end(); } catch { /* already gone */ }
      if (!closed) await sleep(Math.min(5000, 250 * 2 ** Math.min(n, 5)));
    }
  }
  listen();
  // Listening before the first load, so no change falls between the two.
  await Promise.race([firstListen, sleep(5000)]);
  const resync = setInterval(() => { reload(); }, RESYNC_MS);
  resync.unref();

  // Whether the database answers, as last seen; a check runs in the background (at most every 5 s), so
  // /healthz never waits on it. /healthz tells "this instance alone stopped hearing the others" (the
  // database answers: take it out) from "the database is away" (every instance is equally deaf: stay up
  // and serve from memory). See src/readiness.js.
  let reach = { ok: true, at: 0 }, checking = null;
  const reachable = () => {
    if (!checking && !closed && Date.now() - reach.at > 5e3) {
      checking = pool.query('SELECT 1').then(() => true, () => false)
        .then((ok) => { reach = { ok, at: Date.now() }; }).finally(() => { checking = null; });
    }
    return reach.ok;
  };

  return {
    name: 'postgres',
    shared: true,
    // The first load (State.open) waits out a connection that drops right after start, like the writes.
    load: () => attempt(load),
    reachable,
    refresh,
    // For the errors table (sphere-errors.js) only: one statement, outside the write queue, never retried here.
    query: (sql, params) => pool.query(sql, params),
    // The value is read when the write runs: a newer write of the same record may have replaced it.
    put: (kind, key, value) => queued((v) => write(PUT, [kind, key, JSON.stringify(v), CHANNEL, note(kind, key)], kind, key),
      { op: 'put', kind, key, value }),
    del: (kind, key) => queued(() => write(DEL, [kind, key, CHANNEL, note(kind, key)], kind, key), { op: 'del', kind, key }),
    delWhere: (kind, field, value, until = null) => queued(async () => {
      const keys = (await pool.query(DELW, [kind, field, String(value), CHANNEL, origin, until])).rows.map((r) => r.key);
      for (const key of keys) landed(kind, key);
      return keys;
    }, { op: 'del' }),
    // `fields`: only what changed. low: a last-seen or usage counter (State.touch*), which may be dropped while the database is failing.
    update: (kind, key, fields, { low = false } = {}) => queued((v) => write(UPD, [kind, key, JSON.stringify(v), CHANNEL, note(kind, key)], kind, key),
      { op: 'update', kind, key, value: fields, low }).then((r) => (r === true ? true : r.rows[0].n > 0)),
    insert: (kind, key, value) => queued(() => write(INS, [kind, key, JSON.stringify(value), CHANNEL, note(kind, key)], kind, key),
      { op: 'insert', kind, key }).then((r) => r.rows[0].n > 0),
    take: (kind, key) => queued(() => write(TAKE, [kind, key, CHANNEL, note(kind, key)], kind, key), { op: 'take', kind, key }).then((r) => r.rows[0].n > 0),
    // waiting, failing, merged, dropped, refused (for /healthz and the logs).
    queue: () => wq.stats(),
    // How long this instance has not been hearing the others (0: it is).
    staleMs: () => (lostAt ? Date.now() - lostAt : 0),
    batch: (ops) => queued(async () => {
      const c = await pool.connect();
      try {
        await c.query('BEGIN');
        for (const [kind, key, value] of ops) {
          if (value == null) await c.query('DELETE FROM sphere_state WHERE kind = $1 AND key = $2', [kind, key]);
          else await c.query(`INSERT INTO sphere_state (kind, key, value) VALUES ($1, $2, $3::jsonb)
            ON CONFLICT (kind, key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, [kind, key, JSON.stringify(value)]);
        }
        await c.query('SELECT pg_notify($1, $2)', [CHANNEL, JSON.stringify({ o: origin, reload: true })]);
        await c.query('COMMIT');
      } catch (e) { await c.query('ROLLBACK').catch(() => {}); throw e; } finally { c.release(); }
    }),
    async close() {
      closed = true;
      clearInterval(resync);
      await wq.idle();
      try { await listener?.end(); } catch { /* already gone */ }
      await checking;
      await pool.end();
    },
  };
}
