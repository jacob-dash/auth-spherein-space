// Config reload (src/config.js and its use in src/server.js): the parts on their own, then a
// real src/server.js whose config file is rewritten under it the way the cluster's
// config-sync sidecar does (a temp file renamed over it).
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { buildConfig, describeDiff, diffConfig, watchConfig } from '../src/config.js';
import { writeAtomic } from '../src/sphere-kit.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const SQLITE_FLAG = process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--experimental-sqlite', '--disable-warning=ExperimentalWarning'] : [];
const AUTH = 'auth.test.local', ONE = 'one.test.local', TWO = 'two.test.local', FLIP = 'flip.test.local';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});
const base = (over = {}) => ({ domain: 'test.local', authHost: AUTH, port: 8700, sessionDays: 14, allowedGithubIds: [1],
  sites: [{ host: ONE, name: 'One', upstream: 'http://127.0.0.1:1', mode: 'sso' }], ...over });

// ---------- the parts ----------
test('buildConfig derives the site table', () => {
  const c = buildConfig(JSON.stringify(base({ sites: [
    { host: 'A.test.local', name: 'A', upstream: 'http://127.0.0.1:1', mode: 'enforce', open: ['/x'], login: ['/login'], guests: true, requireAmr: ['hwk'] }] })));
  const s = c.sites.get('a.test.local');
  assert.ok(s.open.has('/x') && s.open.has('/favicon.ico') && s.login.has('/login'));
  assert.equal(s.guests, false);   // requireAmr wins
  assert.equal(s.assertion, 'v2');
  assert.equal(c.notes.length, 1);
  assert.equal(c.deviceSessionDays, 7);
  assert.equal(c.origin, `https://${AUTH}`);
  assert.match(c.rev, /^[0-9a-f]{12}$/);
});

// A site entry that forgot its "mode" used to be served to anyone, with no wall at all.
test('a site without a "mode" is private (enforce), and the log says so', () => {
  const c = buildConfig(JSON.stringify(base({ sites: [{ host: ONE, name: 'One', upstream: 'http://127.0.0.1:1' }] })));
  assert.equal(c.sites.get(ONE).mode, 'enforce');
  assert.ok(c.notes.some((n) => n.includes(ONE) && n.includes('mode')), c.notes.join('; '));
});

test('buildConfig refuses what the gateway cannot run with', () => {
  const bad = [
    ['{"domain": ', /not valid JSON/],
    ['[]', /not a JSON object/],
    [JSON.stringify(base({ sites: [{ host: ONE, name: 'x', upstream: 'http://127.0.0.1:1', assertion: 'v1' }] })), /v1 is retired/],
    [JSON.stringify(base({ sites: [{ host: ONE, upstream: 'nope' }] })), /upstream/],
    [JSON.stringify(base({ sites: [{ host: ONE, upstream: 'http://a' }, { host: ONE, upstream: 'http://b' }] })), /twice/],
    [JSON.stringify(base({ sites: [{ host: ONE, upstream: 'http://a', mode: 'open' }] })), /mode/],
    [JSON.stringify(base({ apiHost: ONE })), /apiHost/],
    [JSON.stringify(base({ anubis: { url: 'http://x', hosts: ['nowhere.test.local'] } })), /anubis\.hosts/],
    [JSON.stringify(base({ allowedGithubIds: 1 })), /allowedGithubIds/],
    [JSON.stringify(base({ port: 'x' })), /port/],
    [JSON.stringify(base({ sites: [{ host: ONE, upstream: 'http://a', passHeaders: 'X-Sphere-Key' }] })), /passHeaders/],
    [JSON.stringify(base({ sites: [{ host: ONE, upstream: 'http://a', passHeaders: ['X-Forwarded-For'] }] })), /not an X-Sphere-\* header/],
    [JSON.stringify(base({ sites: [{ host: ONE, upstream: 'http://a', passHeaders: ['X-Sphere-Auth'] }] })), /gateway sets that header/],
    [JSON.stringify(base({ sites: [{ host: ONE, upstream: 'http://a', passHeaders: ['x-sphere-user'] }] })), /gateway sets that header/],
  ];
  for (const [text, re] of bad) assert.throws(() => buildConfig(text), re, text);
});

test('passHeaders names the X-Sphere-* headers a site keeps, lower-cased', () => {
  const c = buildConfig(JSON.stringify(base({ sites: [
    { host: ONE, name: 'One', upstream: 'http://127.0.0.1:1', mode: 'sso', passHeaders: ['X-Sphere-Key', ' x-sphere-fleet '] },
    { host: TWO, name: 'Two', upstream: 'http://127.0.0.1:1', mode: 'sso' }] })));
  assert.deepEqual([...c.sites.get(ONE).passHeaders].sort(), ['x-sphere-fleet', 'x-sphere-key']);
  assert.equal(c.sites.get(TWO).passHeaders.size, 0);
});

test('a JSON error never quotes the file (it is shown in /healthz)', () => {
  try { buildConfig('{"secret-ish": 12x}'); assert.fail('should throw'); } catch (e) {
    assert.match(e.message, /^not valid JSON/);
    assert.ok(!e.message.includes('secret-ish'), e.message);
  }
});

test('restart-only fields keep the running value', () => {
  const old = buildConfig(JSON.stringify(base()));
  const next = buildConfig(JSON.stringify(base({ port: 9999, domain: 'other.local', sessionDays: 3 })), { pinned: old.raw });
  assert.deepEqual(next.needsRestart.sort(), ['domain', 'port']);
  assert.equal(next.port, 8700);
  assert.equal(next.domain, 'test.local');
  assert.equal(next.sessionDays, 3);   // not restart-only: applied
  assert.deepEqual(diffConfig(old, next).other, ['sessionDays']);
});

test('diffConfig names sites by host', () => {
  const old = buildConfig(JSON.stringify(base({ sites: [{ host: ONE, upstream: 'http://a' }, { host: TWO, upstream: 'http://b' }] })));
  const next = buildConfig(JSON.stringify(base({ sites: [{ host: ONE, upstream: 'http://c' }, { host: FLIP, upstream: 'http://d' }] })));
  const d = diffConfig(old, next);
  assert.deepEqual(d, { added: [FLIP], removed: [TWO], changed: [ONE], other: [] });
  assert.equal(describeDiff(d), `added ${FLIP}; removed ${TWO}; changed ${ONE}`);
});

test('watchConfig sees a rename-over and settles before calling', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-cfgwatch-'));
  const f = path.join(dir, 'c.json');
  fs.writeFileSync(f, '{}');
  // The settling time is counted by hand, so a busy PC cannot stretch the gaps between the writes past it.
  const realTimeout = setTimeout, pause = (ms) => new Promise((r) => realTimeout(r, ms));
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const seen = [];
  const w = watchConfig(f, () => { seen.push(fs.readFileSync(f, 'utf8')); }, { pollMs: 100, debounceMs: 150 });
  // Lets the settling time pass again and again until the caller was told; only a write nobody sees reaches the limit.
  const settle = async (what, done) => {
    for (const end = performance.now() + 60e3; ;) {
      t.mock.timers.tick(150);
      if (done()) return;
      assert.ok(performance.now() < end, what);
      await pause(20);
    }
  };
  try {
    await pause(150);
    for (let i = 0; i < 4; i++) { writeAtomic(f, `{"n": ${i}}`); await pause(20); }
    await pause(500);
    t.mock.timers.tick(149);
    assert.equal(seen.length, 0, 'not before it settled');
    await settle('the burst is seen', () => seen.length);
    assert.deepEqual(seen, ['{"n": 3}'], 'one call for a burst of 4 writes');
    fs.writeFileSync(f, '{"n": 99}');
    await settle('a later write is seen', () => seen.at(-1) === '{"n": 99}');
  } finally { w.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---------- a running gateway ----------
let gw, gwPort, dir, cfgFile, output = '';
const ups = {};
// Two sites that answer with their name.
async function upstreamSaying(word) {
  const s = http.createServer((req, res) => res.end(word));
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  ups[word] = s;
  return `http://127.0.0.1:${s.address().port}`;
}
let U1, U2, config;
// As config-sync writes it: a temp file renamed over the real one. sphere-kit's writeAtomic
// retries the rename: on Windows it fails with EPERM while the gateway has the file open for its
// read or stat (a plain renameSync here failed one run in about 60 that way).
function writeConfig(text) {
  // On a busy machine it can be held for longer than writeAtomic waits (it blocks, so it waits little).
  for (let i = 0; ; i++) {
    try { return writeAtomic(cfgFile, text); } catch (e) { if (i >= 20 || !['EPERM', 'EBUSY', 'EACCES'].includes(e.code)) throw e; }
  }
}
const count = (re) => (output.match(re) || []).length;

before(async () => {
  U1 = await upstreamSaying('one');
  U2 = await upstreamSaying('two');
  gwPort = await freePort();
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-reload-test-'));
  fs.mkdirSync(path.join(dir, 'config'));
  cfgFile = path.join(dir, 'config', 'sphere.config.json');
  config = { domain: 'test.local', authHost: AUTH, port: gwPort, sessionDays: 14, allowedGithubIds: [1],
    sites: [{ host: ONE, name: 'One', upstream: U1, mode: 'sso' }, { host: FLIP, name: 'Flip', upstream: U1, mode: 'sso' }] };
  writeConfig(JSON.stringify(config));
  gw = spawn(process.execPath, [...SQLITE_FLAG, 'src/server.js'], { cwd: ROOT, env: { ...process.env, SPHERE_AUTH_CONFIG: cfgFile,
    SPHERE_AUTH_DATA: dir, SPHERE_AUTH_CONFIG_POLL_MS: '150', SPHERE_AUTH_CONFIG_DEBOUNCE_MS: '100' } });
  gw.stdout.on('data', (d) => { output += d; });
  gw.stderr.on('data', (d) => { output += d; });
  await new Promise((resolve, reject) => {
    const t = setInterval(() => { if (output.includes('sphere-auth on')) { clearInterval(t); resolve(); } }, 50);
    gw.on('exit', (c) => { clearInterval(t); reject(new Error(`gateway exited ${c}: ${output}`)); });
  });
});

after(async () => {
  if (gw && gw.exitCode === null) await new Promise((resolve) => { gw.once('exit', resolve); gw.kill(); });
  for (const s of Object.values(ups)) s.close();
  fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function request(host, p) {
  return new Promise((resolve, reject) => {
    const rq = http.request({ host: '127.0.0.1', port: gwPort, path: p, headers: { host } }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ status: r.statusCode, body: b }));
    });
    rq.on('error', reject);
    rq.end();
  });
}
const healthz = async () => JSON.parse((await request(AUTH, '/healthz')).body);
async function until(what, check, ms = 60e3) {
  const end = Date.now() + ms;
  for (;;) {
    if (await check()) return;
    if (Date.now() > end) assert.fail(`timed out waiting for ${what}\n${output}`);
    await sleep(50);
  }
}

test('healthz names the config and the build', async () => {
  const h = await healthz();
  assert.equal(h.ok, true);
  assert.match(h.config.rev, /^[0-9a-f]{12}$/);
  assert.ok(!Number.isNaN(Date.parse(h.config.loaded_at)));
  assert.equal(h.config.error, null);
  assert.ok(h.build && 'commit' in h.build && 'source' in h.build);
});

test('a valid edit applies: a new site is routed', async () => {
  assert.equal((await request(TWO, '/')).status, 404);
  const rev = (await healthz()).config.rev;
  config.sites.push({ host: TWO, name: 'Two', upstream: U2, mode: 'sso' });
  writeConfig(JSON.stringify(config));
  await until('the new site', async () => (await request(TWO, '/')).body === 'two');
  const h = await healthz();
  assert.notEqual(h.config.rev, rev);
  assert.equal(h.config.error, null);
  assert.match(output, new RegExp(`config: rev ${h.config.rev} loaded \\(added ${TWO.replace(/\./g, '\\.')}\\)`));
});

test('invalid JSON keeps the old config, shows the error once', async () => {
  const good = (await healthz()).config.rev;
  const before = count(/config: rev \w+ refused/g);
  writeConfig('{"domain": "test.local",');
  await until('the error in healthz', async () => (await healthz()).config.error !== null);
  const h = await healthz();
  assert.match(h.config.error, /not valid JSON/);
  assert.equal(h.config.rev, good);
  assert.equal((await request(TWO, '/')).body, 'two');   // still routed by the old config
  writeConfig('{"domain": "test.local",');   // the same bytes again
  await sleep(600);
  assert.equal(count(/config: rev \w+ refused/g), before + 1, 'logged once');
  assert.equal(count(/ALERT Config refused: rev \w+ was not loaded \(not valid JSON/g), 1, 'and alerted once');
});

test('an invalid entry keeps the old config', async () => {
  const good = (await healthz()).config.rev;
  writeConfig(JSON.stringify({ ...config, sites: [...config.sites, { host: 'v1.test.local', upstream: U1, assertion: 'v1' }] }));
  await until('the entry error', async () => /v1 is retired/.test((await healthz()).config.error || ''));
  assert.equal((await healthz()).config.rev, good);
  assert.equal((await request('v1.test.local', '/')).status, 404);
  assert.equal((await request(ONE, '/')).body, 'one');
});

test('a restart-only field is logged and keeps its value', async () => {
  writeConfig(JSON.stringify({ ...config, port: gwPort + 1, sessionDays: 10 }));
  await until('the reload', async () => (await healthz()).config.error === null);
  const h = await healthz();
  assert.deepEqual(h.config.needs_restart, ['port']);
  assert.match(output, /config: port changed: needs a restart/);
  assert.match(output, /ALERT Config needs a restart: port changed in rev \w+/);
  assert.match(output, /fields sessionDays/);
  assert.equal((await request(ONE, '/')).body, 'one');   // still on the old port
});

test('an unchanged rewrite does nothing', async () => {
  const loads = count(/config: rev \w+ loaded/g);
  const text = fs.readFileSync(cfgFile, 'utf8');
  writeConfig(text);
  fs.utimesSync(cfgFile, new Date(), new Date(Date.now() + 5000));
  await sleep(700);
  assert.equal(count(/config: rev \w+ loaded/g), loads);
});

test('requests see the whole old config or the whole new one', async () => {
  // v1: FLIP is an open site on upstream "one". v2: FLIP is walled and on upstream "two".
  // A mix would show as "two" answered without a sign-in.
  const v1 = { ...config, port: gwPort, sites: config.sites.map((s) => (s.host === FLIP ? { ...s, upstream: U1, mode: 'sso' } : s)) };
  const v2 = { ...config, port: gwPort, sites: config.sites.map((s) => (s.host === FLIP ? { ...s, upstream: U2, mode: 'enforce' } : s)) };
  writeConfig(JSON.stringify(v1));
  await until('v1', async () => (await request(FLIP, '/')).body === 'one');
  const seen = new Map();
  let stop = false;
  // Each answer is judged by itself (status and body), never by when it arrived relative to a
  // flip, so the test's own timing cannot make a correct answer look mixed. A failed request is
  // recorded, not thrown, and the hammer is always stopped before the test ends.
  const hammer = (async () => {
    while (!stop) {
      const rs = await Promise.all(Array.from({ length: 8 }, () => request(FLIP, '/').catch((e) => ({ status: `error ${e.code || e.message}` }))));
      for (const r of rs) { const k = `${r.status} ${r.status === 200 ? r.body : ''}`; seen.set(k, (seen.get(k) || 0) + 1); }
    }
  })();
  try {
    await until('an answer under v1', () => seen.get('200 one'));
    for (let i = 0; i < 6; i++) {
      writeConfig(JSON.stringify(i % 2 ? v1 : v2));
      await sleep(350);
    }
    writeConfig(JSON.stringify(v2));
    await until('v2', async () => (await request(FLIP, '/')).status === 401);
    await until('an answer under v2', () => seen.get('401 '));
  } finally {
    stop = true;
    await hammer;
  }
  assert.ok(!seen.has('200 two'), `mixed config served: ${JSON.stringify([...seen])}`);
  for (const k of seen.keys()) assert.ok(k === '200 one' || k === '401 ', k);
  assert.ok(seen.get('200 one') > 0 && seen.get('401 ') > 0, JSON.stringify([...seen]));
  assert.equal(gw.exitCode, null);
  assert.doesNotMatch(output, /error on |uncaught|reload failed/);
});
