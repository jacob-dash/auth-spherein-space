// The canonical sphere-kit helpers (Node here; the Python copy is exercised through a child interpreter when one is found).
import assert from 'node:assert/strict';
import childProcess, { spawnSync } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import * as kit from '../clients/sphere-kit.mjs';
import { writeJson, readJson, gzipOld, gzipFile, readLines, health, iso, buildInfo } from '../clients/sphere-kit.mjs';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-kit-'));
after(() => fs.rmSync(dir, { recursive: true, force: true }));

test('writeJson is atomic, compact and leaves no temp files', () => {
  const f = path.join(dir, 'a', 'x.json');
  writeJson(f, { a: 1, b: 'é' });
  writeJson(f, { a: 2 });
  assert.deepEqual(readJson(f), { a: 2 });
  assert.equal(fs.readFileSync(f, 'utf8'), '{"a":2}');
  assert.deepEqual(fs.readdirSync(path.dirname(f)), ['x.json']);
  writeJson(f, { a: 3 }, { pretty: true });
  assert.ok(fs.readFileSync(f, 'utf8').endsWith('}\n'));
  assert.equal(readJson(path.join(dir, 'missing.json'), 'fb'), 'fb');
});

test('writeAtomic gives up on a held target quickly instead of blocking the event loop for seconds', () => {
  const held = path.join(dir, 'held');
  fs.mkdirSync(path.join(held, 'x.json'), { recursive: true });
  fs.writeFileSync(path.join(held, 'x.json', 'inside'), '1'); // a folder in the way: every rename fails
  const t0 = Date.now();
  assert.throws(() => writeJson(path.join(held, 'x.json'), { a: 1 }));
  // 250 ms of waiting; the async way takes 5 s. Between the two: room for a slow disk on a busy machine.
  assert.ok(Date.now() - t0 < 3000, `sync retries blocked ${Date.now() - t0} ms`);
  assert.deepEqual(fs.readdirSync(held), ['x.json'], 'temp file removed');
});

test('writeAtomicAsync retries without blocking and succeeds once the target is free', async () => {
  const held = path.join(dir, 'held-async');
  const target = path.join(held, 'x.json');
  fs.mkdirSync(target, { recursive: true });
  fs.writeFileSync(path.join(target, 'inside'), '1');
  let ticks = 0;
  // The target is freed by the event loop itself, so the write can only succeed when that ran meanwhile.
  const timer = setInterval(() => { if (++ticks === 5) fs.rmSync(target, { recursive: true, force: true }); }, 5);
  try {
    await kit.writeJsonAsync(target, { a: 1 });
  } finally { clearInterval(timer); }
  assert.ok(ticks >= 5, `event loop ran while retrying (${ticks} ticks)`);
  assert.deepEqual(readJson(target), { a: 1 });
  assert.deepEqual(fs.readdirSync(held), ['x.json']);
});

test('readJson tells missing from corrupt and keeps a copy of a corrupt file', () => {
  const d = path.join(dir, 'corrupt');
  fs.mkdirSync(d);
  const f = path.join(d, 'state.json');
  assert.deepEqual(kit.readJsonState(f), { state: 'missing', value: undefined });
  fs.writeFileSync(f, '{"a":1');
  assert.equal(readJson(f, 'fb'), 'fb');
  const st = kit.readJsonState(f);
  assert.equal(st.state, 'corrupt');
  assert.ok(st.copy && st.copy.startsWith(f + '.bad-'), st.copy);
  assert.equal(fs.readFileSync(f, 'utf8'), '{"a":1', 'the original stays where it was (people edit some of these files)');
  const bad = fs.readdirSync(d).filter((n) => n.includes('.bad-'));
  assert.equal(bad.length, 1, 'the same corrupt version is copied once, however often it is read');
  assert.equal(fs.readFileSync(path.join(d, bad[0]), 'utf8'), '{"a":1');
  writeJson(f, { a: 2 });
  assert.deepEqual(kit.readJsonState(f), { state: 'ok', value: { a: 2 } });
  assert.equal(fs.readFileSync(path.join(d, bad[0]), 'utf8'), '{"a":1', 'the copy survives the app writing a fresh file');
});

test('appending to an existing .gz replaces it whole (temp + rename), never in place', async () => {
  const logs = path.join(dir, 'atomic-gz');
  fs.mkdirSync(logs);
  const day = path.join(logs, '2020-01-01.jsonl');
  const past = new Date('2020-01-02T00:00:00Z');
  const put = (t) => { fs.writeFileSync(day, t); fs.utimesSync(day, past, past); };
  put('{"n":1}\n');
  assert.equal(gzipOld(logs), 1);
  const ino1 = fs.statSync(day + '.gz').ino;
  put('{"n":2}\n');
  assert.equal(gzipOld(logs), 1);
  const ino2 = fs.statSync(day + '.gz').ino;
  assert.notEqual(ino2, ino1, 'gzipOld wrote a new file');
  put('{"n":3}\n');
  assert.equal(await gzipFile(day), true);
  assert.notEqual(fs.statSync(day + '.gz').ino, ino2, 'gzipFile wrote a new file');
  assert.deepEqual(readLines(day + '.gz'), ['{"n":1}', '{"n":2}', '{"n":3}']);
  assert.deepEqual(fs.readdirSync(logs), ['2020-01-01.jsonl.gz'], 'no temp files left');
});

test('gzipOld compresses finished logs only, readLines reads both', () => {
  const logs = path.join(dir, 'logs');
  fs.mkdirSync(logs);
  const old = path.join(logs, '2020-01-01.jsonl');
  const cur = path.join(logs, 'today.jsonl');
  fs.writeFileSync(old, '{"n":1}\n{"n":2}\n');
  fs.writeFileSync(cur, '{"n":3}\n');
  const past = new Date('2020-01-02T00:00:00Z');
  fs.utimesSync(old, past, past);
  assert.equal(gzipOld(logs), 1);
  assert.deepEqual(fs.readdirSync(logs).sort(), ['2020-01-01.jsonl.gz', 'today.jsonl']);
  assert.deepEqual(readLines(old + '.gz'), ['{"n":1}', '{"n":2}']);
  assert.deepEqual(readLines(cur), ['{"n":3}']);
  assert.ok(zlib.gunzipSync(fs.readFileSync(old + '.gz')).length > 0);
});

test('a plain file written after its .gz is appended, never over it', async () => {
  const logs = path.join(dir, 'merge');
  fs.mkdirSync(logs);
  const day = path.join(logs, '2020-01-01.jsonl');
  const past = new Date('2020-01-02T00:00:00Z');
  fs.writeFileSync(day, '{"n":1}\n');
  fs.utimesSync(day, past, past);
  assert.equal(gzipOld(logs, { utc: true }), 1);
  fs.writeFileSync(day, '{"n":2}\n');
  fs.utimesSync(day, past, past);
  assert.equal(gzipOld(logs), 1);
  fs.writeFileSync(day, '{"n":3}\n');
  fs.utimesSync(day, past, past);
  assert.equal(await gzipFile(day), true);
  assert.deepEqual(fs.readdirSync(logs), ['2020-01-01.jsonl.gz']);
  assert.deepEqual(readLines(day + '.gz'), ['{"n":1}', '{"n":2}', '{"n":3}']);
  const fresh = path.join(logs, 'now.jsonl');
  fs.writeFileSync(fresh, '{}\n');
  assert.equal(await gzipFile(fresh), false);
  assert.equal(await gzipFile(fresh, { force: true }), true);
});

test('buildInfo: git in a repo, none outside one, env first', (t) => {
  // buildInfo gives git one second, which a busy PC can exceed. That limit is not what this test is about.
  const real = childProcess.spawnSync;
  childProcess.spawnSync = (cmd, args, o) => real(cmd, args, { ...o, timeout: 60e3 });
  syncBuiltinESMExports();
  t.after(() => { childProcess.spawnSync = real; syncBuiltinESMExports(); });
  const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const b = buildInfo(repo);
  assert.deepEqual(Object.keys(b).sort(), ['built_at', 'commit', 'dirty', 'source']);
  assert.equal(b.source, 'git');
  assert.match(b.commit, /^[0-9a-f]{40}$/);
  assert.equal(typeof b.dirty, 'boolean');
  assert.equal(b.built_at, null);
  b.commit = 'changed';
  assert.notEqual(buildInfo(repo).commit, 'changed', 'cached copy is not shared');
  const empty = fs.mkdtempSync(path.join(dir, 'nogit-'));
  assert.deepEqual(buildInfo(empty), { commit: null, dirty: null, built_at: null, source: 'none' });
  assert.equal(buildInfo(path.join(dir, 'no-such-folder')).source, 'none');
  const kit = new URL('../clients/sphere-kit.mjs', import.meta.url).href;
  const run = (env) => {
    const r = spawnSync(process.execPath, ['--input-type=module', '-e',
      `import { buildInfo } from ${JSON.stringify(kit)}; console.log(JSON.stringify(buildInfo(${JSON.stringify(empty)})));`],
    { encoding: 'utf8', env: { ...process.env, ...env } });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  assert.deepEqual(run({ SPHERE_BUILD: '{"commit":"ABCDEF0123456789abcdef0123456789abcdef01","dirty":false,"built_at":"2026-12-12T10:00:00Z"}' }),
    { commit: 'abcdef0123456789abcdef0123456789abcdef01', dirty: false, built_at: '2026-12-12T10:00:00Z', source: 'env' });
  assert.deepEqual(run({ SPHERE_BUILD: '{"commit":"abc","dirty":"no"}' }), { commit: null, dirty: null, built_at: null, source: 'env' });
  assert.equal(run({ SPHERE_BUILD: 'not json' }).source, 'none');
});

test('health and iso shapes', () => {
  assert.deepEqual(health(true, { service: 'x' }), { ok: true, service: 'x' });
  assert.equal(iso(0), '1970-01-01T00:00:00.000Z');
});

const VECTORS = JSON.parse(fs.readFileSync(new URL('../clients/kit-vectors.json', import.meta.url), 'utf8')).request_line;
test('requestLine: the route, status, time and trace id, and nothing of the visitor', () => {
  for (const [method, route, status, ms, trace, line] of VECTORS) assert.equal(kit.requestLine(method, route, status, ms, trace), line);
  assert.equal(kit.requestLine(undefined, undefined, undefined, undefined, undefined), 'request - - - 0ms');
  for (const ms of [NaN, Infinity, -5, 'x']) assert.equal(kit.requestLine('GET', '/a', 200, ms), 'request GET /a 200 0ms');
});

// Goes in front of the Python scripts: git gets a minute in place of build_info's one second, which a busy PC can exceed.
const PATIENT = `
import subprocess
_run = subprocess.run
subprocess.run = lambda *a, **kw: _run(*a, **{**kw, 'timeout': 60})
`;
const PY = [process.env.SPHERE_PYTHON, path.join(process.env.LOCALAPPDATA || '', 'Programs/Python/Python313/python.exe')].filter(Boolean).find((p) => fs.existsSync(p));
test('sphere_kit.py matches', { skip: !PY && 'no Python 3.13 found' }, () => {
  const clients = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'clients');
  const script = `
import sys, os, json, sqlite3
sys.path.insert(0, sys.argv[1])
import sphere_kit as k
d = sys.argv[2]
f = os.path.join(d, 'p', 'x.json')
k.write_json(f, {"a": 1}); k.write_json(f, {"a": 2})
assert k.read_json(f) == {"a": 2}
assert open(f, encoding='utf-8').read() == '{"a":2}'
assert os.listdir(os.path.dirname(f)) == ['x.json']
assert k.iso(0) == '1970-01-01T00:00:00.000Z'
assert k.health(service='x') == {"ok": True, "service": "x"}
c = k.connect_sqlite(os.path.join(d, 'p', 'db.sqlite'))
assert c.execute('PRAGMA journal_mode').fetchone()[0] == 'wal'
assert k.migrate(c, ['CREATE TABLE t(a)', lambda c: c.execute('INSERT INTO t VALUES (1)')]) == 2
assert k.migrate(c, ['CREATE TABLE t(a)', lambda c: c.execute('INSERT INTO t VALUES (1)')]) == 2
assert c.execute('SELECT count(*) FROM t').fetchone()[0] == 1
c.close()
import gzip, time
g = os.path.join(d, 'pg'); os.makedirs(g)
day = os.path.join(g, '2020-01-01.jsonl')
for n in (1, 2):
    open(day, 'w').write('{"n":%d}\\n' % n); os.utime(day, (1577923200, 1577923200))
    assert k.gzip_old(g, utc=(n == 1)) == 1
assert os.listdir(g) == ['2020-01-01.jsonl.gz']
assert k.read_lines(day + '.gz') == ['{"n":1}', '{"n":2}']
ino = os.stat(day + '.gz').st_ino
open(day, 'w').write('{"n":3}\\n'); os.utime(day, (1577923200, 1577923200))
assert k.gzip_old(g) == 1
assert os.stat(day + '.gz').st_ino != ino, 'append replaced the .gz whole, not in place'
assert os.listdir(g) == ['2020-01-01.jsonl.gz'], os.listdir(g)
assert k.read_lines(day + '.gz') == ['{"n":1}', '{"n":2}', '{"n":3}']
cd = os.path.join(d, 'py-corrupt'); os.makedirs(cd)
cf = os.path.join(cd, 's.json')
assert k.read_json_state(cf) == ('missing', None, None)
open(cf, 'w').write('{"a":1')
assert k.read_json(cf, 'fb') == 'fb'
st, val, copy = k.read_json_state(cf)
assert st == 'corrupt' and val is None and copy.startswith(cf + '.bad-'), (st, copy)
assert open(cf).read() == '{"a":1'
assert len([n for n in os.listdir(cd) if '.bad-' in n]) == 1
k.write_json(cf, {"a": 2})
assert k.read_json_state(cf) == ('ok', {"a": 2}, None)
b = k.build_info(os.path.dirname(sys.argv[1]))
assert sorted(b) == ['built_at', 'commit', 'dirty', 'source'], b
assert b['source'] == 'git' and len(b['commit']) == 40 and isinstance(b['dirty'], bool) and b['built_at'] is None, b
b['commit'] = 'changed'
assert k.build_info(os.path.dirname(sys.argv[1]))['commit'] != 'changed'
e = os.path.join(d, 'py-nogit'); os.makedirs(e)
assert k.build_info(e) == {"commit": None, "dirty": None, "built_at": None, "source": "none"}
for *case, line in json.load(open(os.path.join(sys.argv[1], 'kit-vectors.json'), encoding='utf-8'))['request_line']:
    assert k.request_line(*case) == line, (case, k.request_line(*case))
assert k.request_line(None, None, None, None) == 'request - - - 0ms'
for ms in (float('nan'), float('inf'), -5, 'x'):
    assert k.request_line('GET', '/a', 200, ms) == 'request GET /a 200 0ms'
print('ok')
`;
  const r = spawnSync(PY, ['-I', '-c', PATIENT + script, clients, dir], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), 'ok');
});

test('sphere_kit.py build_info reads SPHERE_BUILD first', { skip: !PY && 'no Python 3.13 found' }, () => {
  const clients = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'clients');
  const script = PATIENT + 'import sys, json; sys.path.insert(0, sys.argv[1]); import sphere_kit as k; print(json.dumps(k.build_info(sys.argv[1])))';
  const run = (value) => {
    const r = spawnSync(PY, ['-I', '-c', script, clients], { encoding: 'utf8', env: { ...process.env, SPHERE_BUILD: value } });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  assert.deepEqual(run('{"commit":"ABCDEF0123456789abcdef0123456789abcdef01","dirty":true,"built_at":"2026-12-12T10:00:00Z"}'),
    { commit: 'abcdef0123456789abcdef0123456789abcdef01', dirty: true, built_at: '2026-12-12T10:00:00Z', source: 'env' });
  assert.deepEqual(run('{"dirty":1}'), { commit: null, dirty: null, built_at: null, source: 'env' });
  assert.equal(run('not json').source, 'git', 'bad JSON falls through to git');
});
