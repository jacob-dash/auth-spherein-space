// clients/sphere-errors.mjs, and the Python copy's own tests. With SPHERE_TEST_DATABASE_URL also against PostgreSQL.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createErrors, pgStore, sqliteStore, scrub, routeOf, traceOf, LIMITS } from '../clients/sphere-errors.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLIENTS = path.join(HERE, '..', 'clients');
const VECTORS = JSON.parse(fs.readFileSync(path.join(CLIENTS, 'errors-vectors.json'), 'utf8'));
const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));
const quick = { firstWaitMs: 1, retryMs: 2, retryMaxMs: 8 };
function memory() {
  const s = { rows: [], setups: 0, down: false };
  s.setup = async () => { if (s.down) throw new Error('away'); s.setups++; };
  s.write = async (rows) => { if (s.down) throw new Error('away'); s.rows.push(...rows); };
  s.prune = async () => {};
  return s;
}
const boom = (text = 'boom') => new TypeError(text);
const boom2 = (text = 'boom') => new TypeError(text);
const make = (o = {}) => createErrors({ app: 'app', root: HERE, limits: quick, ...o });

test('scrub, route and trace vectors', () => {
  for (const [text, want] of VECTORS.scrub) assert.equal(scrub(text), want, text);
  for (const [m, p, want] of VECTORS.route) assert.equal(routeOf(m, p), want);
  for (const [t, want] of VECTORS.trace) assert.equal(traceOf(t), want);
});

test('long and odd input is quick', () => {
  const cpuMs = () => { const c = process.cpuUsage(); return (c.user + c.system) / 1000; };   // not the clock: a busy PC makes that run on
  const t = cpuMs();
  for (const s of ["'".repeat(1e5), 'a='.repeat(5e4), '('.repeat(1e5), '\\'.repeat(1e5), '1a'.repeat(5e4), ':'.repeat(1e5), null, 5, {}]) assert.ok(scrub(s).length <= 200);
  const e = make({ store: memory() });
  const x = boom(); x.stack = `x\n    at ${'(a '.repeat(5000)}\n${'    at '.repeat(5000)}`;
  e.report(x);
  assert.ok(cpuMs() - t < 1000);
});

test('nothing private in a row, and messages can be off', () => {
  const e = make({ store: memory() });
  e.report(boom('user "Jane" at jane@example.test from 192.0.2.7 token=abc'), { method: 'GET', route: '/x?q=jane' });
  const text = JSON.stringify(e.rows());
  for (const p of ['Jane', 'jane', '192.0', 'abc', HERE.replaceAll('\\', '/'), '\\\\']) assert.ok(!text.includes(p), p);
  const off = make({ store: memory(), messages: false });
  off.report(boom('Smith was not found'));
  assert.deepEqual(off.rows().map((r) => r.message), ['']);
});

test('one row per problem, whatever the message', () => {
  const e = make({ store: memory() });
  e.report(boom('one')); e.report(boom('two')); e.report(boom2());
  assert.deepEqual(e.rows().map((r) => r.count).sort(), [1, 2]);
  assert.match(e.rows()[0].frames, /^errors\.test\.js:boom:\d+/);
});

test('moved lines are the same problem', () => {
  const e = make({ store: memory() });
  for (const line of [10, 99]) { const x = boom(); x.stack = `TypeError: x\n    at f (${pathToFileURL(path.join(HERE, 'a.js'))}:${line}:3)`; e.report(x); }
  assert.equal(e.rows().length, 1);
});

test('a slow database never holds the app, and a write gives up', async () => {
  const s = memory();
  s.write = () => new Promise(() => {});
  const e = make({ store: s, limits: { ...quick, writeMs: 30, retryMs: 1e5, retryMaxMs: 1e6 } });
  const t = Date.now();
  for (let i = 0; i < 20; i++) e.report(boom());
  assert.ok(Date.now() - t < 2000, 'the write never ends, so any waiting for it would be for ever');
  for (let i = 0; i < 100 && !e.stats().failing; i++) await tick(30);   // a busy machine may be slow to get there
  assert.equal(e.stats().failing, true);
  assert.equal(e.rows()[0].count, 20);
});

test('bounded and rate limited', () => {
  let now = 0;
  const e = make({ store: memory(), now: () => now });
  for (let i = 0; i < 200; i++) { now += 60_000; const x = boom(); x.name = `E${'abcdefghij'[i % 10]}${'abcdefghijklmnopqrst'[Math.floor(i / 10)]}`; e.report(x); }
  assert.equal(e.stats().waiting, LIMITS.waiting);
  assert.equal(e.stats().dropped, 200 - LIMITS.waiting);
  const r = make({ store: memory(), now: () => 5 });
  for (let i = 0; i < 500; i++) r.report(boom());
  assert.equal(r.rows()[0].count, LIMITS.perMinute);
  assert.equal(r.stats().dropped, 500 - LIMITS.perMinute);
});

test('silent while the database is down, then written once', async () => {
  const s = memory();
  s.down = true;
  const said = [];
  const saved = [console.error, console.log, console.warn];
  console.error = console.log = console.warn = (...a) => said.push(a);
  try {
    const e = make({ store: s });
    e.report(boom());
    await tick();
    assert.equal(e.stats().failing, true);
    e.report(boom());
    s.down = false;
    await tick(60);
    assert.equal(s.rows.reduce((n, r) => n + r.count, 0), 2);
    assert.equal(e.stats().waiting, 0);
  } finally { [console.error, console.log, console.warn] = saved; }
  assert.deepEqual(said, []);
});

test('flush during a write also covers what was reported since', async () => {
  const s = memory();
  const { setup } = s;
  s.setup = async () => { await tick(20); return setup?.(); };
  const e = make({ store: s, limits: { ...quick, firstWaitMs: 1e6 } }).start();
  await tick(5);   // start() is making the table
  e.report(boom());
  assert.deepEqual(await Promise.all([e.flush(), e.flush()]), [true, true]);
  assert.equal(s.rows.length, 1);
  assert.equal(e.stats().waiting, 0);
  const write = s.write;
  s.write = async (rows) => { await tick(20); return write(rows); };
  e.report(boom());
  const first = e.flush();
  e.report(boom());
  assert.equal(await e.flush(), true);
  await first;
  assert.equal(s.rows.reduce((n, r) => n + r.count, 0), 3);
  await e.close();
});

test('an error in the store is not reported again, sync throws included', async () => {
  const e = make({ store: { setup() { throw new RangeError('sync'); }, write() {}, prune() {} } });
  const seen = [];
  const on = (x) => seen.push(x);
  process.on('unhandledRejection', on);
  e.report(boom());
  await tick();
  process.off('unhandledRejection', on);
  assert.deepEqual(seen, []);
  assert.deepEqual(e.rows().map((r) => r.kind), ['TypeError']);
});

test('odd things thrown, and no store', () => {
  const e = make({ store: memory() });
  const bad = new Error('x'); Object.defineProperty(bad, 'message', { get() { throw new Error('no'); } });
  for (const x of [null, undefined, 'text', 5, {}, bad, Object.create(null), new Proxy({}, { get() { throw new Error('no'); } })]) e.report(x);
  const none = make();
  none.start().install().report(boom());
  assert.deepEqual(none.rows(), []);
});

test('a crash is spooled, still ends the process, and is written by the next start', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-errors-'));
  const spool = path.join(dir, 'spool');
  const mod = JSON.stringify(pathToFileURL(path.join(CLIENTS, 'sphere-errors.mjs')).href);
  for (const [how, kind] of [['throw new RangeError("x")', 'RangeError'], ['Promise.reject(new SyntaxError("x"))', 'SyntaxError']]) {
    const code = `import { createErrors } from ${mod};
      createErrors({ app: 'app', spool: ${JSON.stringify(spool)}, store: { setup: async () => {}, write: async () => {}, prune: async () => {} } }).install();
      setTimeout(() => { ${how}; }, 1); setInterval(() => {}, 1000);`;
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8', timeout: 10_000 });
    assert.equal(r.status, 1);
    assert.match(r.stderr, new RegExp(kind));
    const s = memory();
    const e = make({ store: s, spool }).start();
    await tick(50);
    assert.deepEqual(s.rows.map((x) => x.kind), [kind]);
    assert.equal(e.stats().written, 1);
    assert.ok(!fs.existsSync(spool));
  }
  fs.writeFileSync(spool, '{nope');
  make({ store: memory(), spool }).start();
  assert.ok(!fs.existsSync(spool));
  fs.rmSync(dir, { recursive: true });
});

async function lifecycle(store, one, resolve) {
  let now = Date.now();
  const e = make({ store, build: 'abcdef0123456789', now: () => now, limits: { ...quick, firstWaitMs: 1e6 } });
  for (let i = 0; i < 3; i++) e.report(boom(), { method: 'GET', route: '/a/:id', traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' });
  assert.equal(await e.flush(), true);
  let r = await one();
  assert.deepEqual([r.kind, r.message, r.route, Number(r.count), r.first_build, r.trace_id, r.resolved_ms, r.reopens],
    ['TypeError', 'boom', 'GET /a/:id', 3, 'abcdef012345', '4bf92f3577b34da6a3ce929d0e0e4736', null, 0]);
  await resolve(now + 1);
  now += 60_000;
  e.report(boom());
  assert.equal(await e.flush(), true);
  r = await one();
  assert.deepEqual([Number(r.count), r.resolved_ms, r.reopens, Number(r.reopened_ms), Boolean(r.trace_id)], [4, null, 1, now, true]);
  now += 91 * 86_400_000;
  assert.equal(await e.flush(), true);
  assert.equal(await one(), undefined);
  await e.close();
}

test('SQLite store', async () => {
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync(':memory:');
  await lifecycle(sqliteStore(db), async () => db.prepare('select * from sphere_errors').get(), async (ms) => { db.prepare('update sphere_errors set resolved_ms = ?').run(ms); });
  db.close();
});

test('PostgreSQL store', { skip: !process.env.SPHERE_TEST_DATABASE_URL }, async () => {
  const pg = (await import('pg')).default;
  const pool = new pg.Pool({ connectionString: process.env.SPHERE_TEST_DATABASE_URL });
  try {
    await pool.query('drop table if exists sphere_errors');
    await lifecycle(pgStore((q, p) => pool.query(q, p)), async () => (await pool.query('select * from sphere_errors')).rows[0],
      (ms) => pool.query('update sphere_errors set resolved_ms = $1', [ms]));
  } finally { await pool.end(); }
});

test('the three copies use the same SQL', () => {
  const flat = (s) => s.replace(/\s+/g, ' ');
  const js = flat(fs.readFileSync(path.join(CLIENTS, 'sphere-errors.mjs'), 'utf8').replaceAll('${e}', 'e').replaceAll('${greatest}', 'greatest'));
  const upsert = /insert into sphere_errors as e.*?order by r\.fingerprint/;
  const merge = /on conflict \(fingerprint\) do update set.*?else e\.resolved_ms end/;
  for (const f of ['sphere_errors.py', 'rust/sphere_errors.rs']) {
    const other = flat(fs.readFileSync(path.join(CLIENTS, f), 'utf8'));
    for (const re of [upsert, merge, /do \$\$ begin.*?end \$\$/, /fingerprint text primary key.*?reopens integer not null default 0/]) {
      assert.equal(re.exec(other)?.[0], re.exec(js)?.[0], `${f} ${re}`);
    }
  }
});

test('Python helper', (t) => {
  const python = [process.env.SPHERE_PYTHON, path.join(process.env.LOCALAPPDATA || '', 'Programs/Python/Python313/python.exe'), 'python3', 'python']
    .filter(Boolean).find((p) => spawnSync(p, ['-c', 'print(1)'], { encoding: 'utf8' }).stdout?.trim() === '1');
  if (!python) return t.skip('no Python');
  const r = spawnSync(python, [path.join(HERE, 'errors_test.py')], { encoding: 'utf8', timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr);
});
