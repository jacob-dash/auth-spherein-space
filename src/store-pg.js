// The gateway's records in PostgreSQL, for a server that runs more than one gateway instance
// (SPHERE_AUTH_DATABASE_URL; src/store.js picks this backend when it is set).
//
// Every instance still answers lookups from its own memory. A change is written through
// to one table, one row per record, and announced with NOTIFY in the same statement; the
// other instances hear it, read that row and update their memory. An instance that lost its
// LISTEN connection reads the whole table again when it is back, and every ten minutes anyway.
//
// A write that cannot reach the database is retried, in order, until it lands; the caller's
// promise stays open meanwhile (State.durable() is how a sign-in waits for it).
//
// Needs the `pg` package (an optional dependency: `npm install` brings it).
import crypto from 'node:crypto';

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
  return !code || /^(08|53|57P|58)/.test(code) || /^E[A-Z]+$/.test(code) || code === '40001' || code === '40P01';
}

export async function openPostgres(url, { log = () => {}, onChange = () => {}, onReload = () => {} } = {}) {
  const { default: pg } = await import('pg');
  const origin = crypto.randomBytes(8).toString('hex');
  let closed = false;
  const pool = new pg.Pool({ connectionString: url, max: 4, idleTimeoutMillis: 30e3, connectionTimeoutMillis: 5000,
    application_name: 'sphere-auth' });
  pool.on('error', (e) => log(`postgres: ${e.message}`));

  // Two instances starting together must not both create the table. The lock belongs to the
  // transaction, so it is let go whatever happens (a session lock left held by a failed start
  // would stay with the pooled connection and keep the other instance waiting).
  {
    const c = await pool.connect();
    let broken = null;
    try {
      await c.query('BEGIN');
      await c.query('SELECT pg_advisory_xact_lock(770031)');
      await c.query(`CREATE TABLE IF NOT EXISTS sphere_state (
        kind text NOT NULL, key text NOT NULL, value jsonb NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (kind, key))`);
      await c.query('COMMIT');
    } catch (e) {
      broken = e;
      await c.query('ROLLBACK').catch(() => {});
      throw e;
    } finally { c.release(broken || undefined); }   // a connection that failed here is not reused
  }

  let lastLog = 0;
  async function attempt(run) {
    for (let n = 0; ; n++) {
      try { return await run(); } catch (e) {
        if (closed || !transient(e)) throw e;
        if (Date.now() - lastLog > 30e3) { lastLog = Date.now(); log(`postgres write waiting to retry: ${e.message}`); }
        await sleep(Math.min(5000, 200 * 2 ** Math.min(n, 5)));
      }
    }
  }
  // One at a time, in the order they were made.
  let chain = Promise.resolve();
  const queued = (run) => { const p = chain.then(() => attempt(run)); chain = p.catch(() => {}); return p; };

  // NOTIFY payloads stop at 8000 bytes; a key too long to announce asks for a full reload instead.
  const note = (kind, key) => {
    const s = JSON.stringify({ o: origin, k: kind, key });
    return s.length < 7000 ? s : JSON.stringify({ o: origin, reload: true });
  };
  const PUT = `WITH w AS (INSERT INTO sphere_state (kind, key, value) VALUES ($1, $2, $3::jsonb)
    ON CONFLICT (kind, key) DO UPDATE SET value = EXCLUDED.value, updated_at = now())
    SELECT pg_notify($4, $5)`;
  const DEL = 'WITH w AS (DELETE FROM sphere_state WHERE kind = $1 AND key = $2) SELECT pg_notify($3, $4)';
  // Only a record that is still there: a "last seen" must not bring back one another instance removed.
  const UPD = `WITH w AS (UPDATE sphere_state SET value = $3::jsonb, updated_at = now() WHERE kind = $1 AND key = $2 RETURNING 1)
    SELECT (SELECT count(*) FROM w)::int AS n, CASE WHEN EXISTS (SELECT 1 FROM w) THEN pg_notify($4, $5) END`;

  // Only if no such record exists / only if it is still there: true for the one instance that did it.
  const INS = `WITH w AS (INSERT INTO sphere_state (kind, key, value) VALUES ($1, $2, $3::jsonb)
    ON CONFLICT (kind, key) DO NOTHING RETURNING 1)
    SELECT (SELECT count(*) FROM w)::int AS n, CASE WHEN EXISTS (SELECT 1 FROM w) THEN pg_notify($4, $5) END`;
  const TAKE = `WITH w AS (DELETE FROM sphere_state WHERE kind = $1 AND key = $2 RETURNING 1)
    SELECT (SELECT count(*) FROM w)::int AS n, CASE WHEN EXISTS (SELECT 1 FROM w) THEN pg_notify($3, $4) END`;

  const load = async () => (await pool.query('SELECT kind, key, value FROM sphere_state')).rows.map((r) => [r.kind, r.key, r.value]);
  // After every write made so far, so a reload never misses a change this instance still has queued.
  // And in line with the changes heard from the others, so an older reading of the table is
  // never applied over a newer change.
  let heard = Promise.resolve();
  const reload = () => { heard = heard.then(() => queued(load)).then(onReload).catch((e) => log(`postgres reload failed: ${e.message}`)); return heard; };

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
        lostAt = 0;
        listening();
        const lost = new Promise((resolve) => { c.once('error', resolve); c.once('end', resolve); });
        c.on('notification', (m) => {
          let msg;
          try { msg = JSON.parse(m.payload); } catch { return; }
          if (!msg || msg.o === origin) return;
          if (msg.reload || typeof msg.k !== 'string' || typeof msg.key !== 'string') { if (msg.reload) reload(); return; }
          heard = heard.then(async () => {
            const r = await pool.query('SELECT value FROM sphere_state WHERE kind = $1 AND key = $2', [msg.k, msg.key]);
            onChange(msg.k, msg.key, r.rows[0]?.value ?? null);
          }).catch((e) => { log(`postgres change not read, reloading: ${e.message}`); reload(); });
        });
        if (n) { log('postgres: listening again, reloading'); await reload(); }
        n = 0;
        await lost;
        listener = null;
        lostAt = Date.now();
        if (!closed) log('postgres: lost the change feed, reconnecting');
      } catch (e) {
        if (!closed && Date.now() - lastLog > 30e3) { lastLog = Date.now(); log(`postgres listen: ${e.message}`); }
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

  return {
    name: 'postgres',
    shared: true,
    load,
    put: (kind, key, value) => queued(() => pool.query(PUT, [kind, key, JSON.stringify(value), CHANNEL, note(kind, key)])),
    del: (kind, key) => queued(() => pool.query(DEL, [kind, key, CHANNEL, note(kind, key)])),
    update: (kind, key, value) => queued(() => pool.query(UPD, [kind, key, JSON.stringify(value), CHANNEL, note(kind, key)])).then((r) => r.rows[0].n > 0),
    insert: (kind, key, value) => queued(() => pool.query(INS, [kind, key, JSON.stringify(value), CHANNEL, note(kind, key)])).then((r) => r.rows[0].n > 0),
    take: (kind, key) => queued(() => pool.query(TAKE, [kind, key, CHANNEL, note(kind, key)])).then((r) => r.rows[0].n > 0),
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
      await chain;
      try { await listener?.end(); } catch { /* already gone */ }
      await pool.end();
    },
  };
}
