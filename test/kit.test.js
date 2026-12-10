// The canonical sphere-kit helpers (Node here; the Python copy is exercised through a child interpreter when one is found).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { writeJson, readJson, gzipOld, gzipFile, readLines, health, iso } from '../clients/sphere-kit.mjs';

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

test('health and iso shapes', () => {
  assert.deepEqual(health(true, { service: 'x' }), { ok: true, service: 'x' });
  assert.equal(iso(0), '1970-01-01T00:00:00.000Z');
});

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
print('ok')
`;
  const r = spawnSync(PY, ['-I', '-c', script, clients, dir], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), 'ok');
});
