// The canonical verifiers in clients/ against assertions minted by the gateway's own signV2,
// with a throwaway key pair written to a temp signing.pub (never the gateway's key).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { signV2 } from '../src/assertion.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-clients-'));
const pubFile = path.join(dir, 'signing.pub');
const pair = crypto.generateKeyPairSync('ed25519');
fs.writeFileSync(pubFile, pair.publicKey.export({ type: 'spki', format: 'pem' }));
process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = pubFile;
after(() => fs.rmSync(dir, { recursive: true, force: true }));

const { identity, isGuest } = await import('../clients/sphere-auth.mjs');
const HOST = 'site.example.com';
const NOW = 1000;
const owner = { sub: 42, login: 'octo', host: HOST, amr: ['hwk'] };
const guest = { sub: 42, login: 'guest', host: HOST, amr: ['guest', 'member'] };
const at = (now) => ({ expectHost: HOST, now });
// A v2 token over any payload, signed with `key`.
const raw = (p, key = pair.privateKey) => {
  const body = Buffer.from(JSON.stringify(p)).toString('base64url');
  return `v2.${body}.${crypto.sign(null, Buffer.from('v2.' + body), key).toString('base64url')}`;
};

test('js: valid assertion, pinned host', () => {
  const p = identity(signV2(pair.privateKey, owner, NOW), null, at(NOW + 30));
  assert.equal(p.sub, '42');
  assert.ok(identity(signV2(pair.privateKey, owner, NOW), null, { expectHost: 'Site.Example.com:443', now: NOW }));
  assert.ok(identity(signV2(pair.privateKey, owner, NOW), 'evil.example.com', { expectHost: ['a.example.com', HOST], now: NOW }));
});
test('js: no pinned host, nobody (the Host header never decides)', () => {
  const t = signV2(pair.privateKey, owner, NOW);
  assert.equal(identity(t, 'site.example.com', { now: NOW }), null);
  assert.equal(identity(t, 'site.example.com', { expectHost: '', now: NOW }), null);
  assert.equal(identity(t, 'site.example.com', { expectHost: [], now: NOW }), null);
  assert.equal(identity(t, 'site.example.com', { expectHost: [HOST, ''], now: NOW }), null);
});
test('js: wrong host', () => {
  const t = signV2(pair.privateKey, owner, NOW);
  assert.equal(identity(t, null, { expectHost: 'other.example.com', now: NOW }), null);
  assert.equal(identity(t, 'other.example.com', { now: NOW }), null);
  assert.equal(identity(t, null, { now: NOW }), null);
});
test('js: expired, issued ahead, too long-lived', () => {
  const t = signV2(pair.privateKey, owner, NOW);
  assert.equal(identity(t, null, at(NOW + 91)), null);
  assert.equal(identity(t, null, at(NOW - 31)), null);
  assert.equal(identity(raw({ ...owner, sub: '42', iat: NOW, exp: NOW + 3600 }), null, at(NOW)), null);
  assert.equal(identity(raw({ ...owner, sub: '42', iat: NOW - 200, exp: NOW + 10 }), null, at(NOW)), null);
  assert.equal(identity(raw({ ...owner, sub: '42', exp: NOW + 10 }), null, at(NOW)), null);
});
// The gateway (WSL clock) and a Windows site (host clock) can drift apart after sleep: a site whose
// clock runs up to 30 s ahead still takes a fresh assertion.
test('js: 30 s of clock slack on exp', () => {
  const t = signV2(pair.privateKey, owner, NOW); // exp NOW + 60
  assert.equal(identity(t, null, at(NOW + 61))?.sub, '42');
  assert.equal(identity(t, null, at(NOW + 90))?.sub, '42');
  assert.equal(identity(t, null, at(NOW + 90.5)), null);
});
test('js: bad signature, v1, malformed', () => {
  const other = crypto.generateKeyPairSync('ed25519');
  assert.equal(identity(signV2(other.privateKey, owner, NOW), null, at(NOW)), null);
  const t = signV2(pair.privateKey, owner, NOW);
  const [, , sig] = t.split('.');
  const forged = Buffer.from(JSON.stringify({ ...owner, sub: '1', iat: NOW, exp: NOW + 60 })).toString('base64url');
  assert.equal(identity(`v2.${forged}.${sig}`, null, at(NOW)), null);
  assert.equal(identity(t.replace(/^v2/, 'v1'), null, at(NOW)), null);
  assert.equal(identity(t + '.x', null, at(NOW)), null);
  assert.equal(identity('v2..', null, at(NOW)), null);
  assert.equal(identity(undefined, null, at(NOW)), null);
});
test('js: guests and amr', () => {
  const t = signV2(pair.privateKey, guest, NOW);
  assert.equal(identity(t, null, at(NOW)), null);
  const g = identity(t, null, { ...at(NOW), guests: true });
  assert.ok(g && isGuest(g));
  assert.equal(isGuest(identity(signV2(pair.privateKey, owner, NOW), null, at(NOW))), false);
  assert.equal(identity(raw({ sub: '42', host: HOST, iat: NOW, exp: NOW + 60 }), null, { ...at(NOW), guests: true }), null);
  assert.equal(identity(raw({ sub: '42', host: HOST, iat: NOW, exp: NOW + 60, amr: 'hwk' }), null, { ...at(NOW), guests: true }), null);
});
test('js: no key file, nobody', () => {
  process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = path.join(dir, 'missing.pub');
  try { assert.equal(identity(signV2(pair.privateKey, owner, NOW), null, at(NOW)), null); } finally { process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = pubFile; }
});

// The Python twin, run under the first interpreter found that has `cryptography`.
const pythons = [process.env.SPHERE_PYTHON, path.join(process.env.LOCALAPPDATA || '', 'Programs', 'Python', 'Python313', 'python.exe'), 'python3', 'python'].filter(Boolean);
const python = pythons.find((p) => spawnSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }).status === 0);
test('python: same rules as the js verifier', { skip: !python && 'no python with cryptography' }, () => {
  const cases = {
    valid: [signV2(pair.privateKey, owner, NOW), HOST, NOW + 30, false, true],
    wrongHost: [signV2(pair.privateKey, owner, NOW), 'other.example.com', NOW, false, false],
    expired: [signV2(pair.privateKey, owner, NOW), HOST, NOW + 91, false, false],
    clockSlack: [signV2(pair.privateKey, owner, NOW), HOST, NOW + 90, false, true],
    longLived: [raw({ ...owner, sub: '42', iat: NOW, exp: NOW + 3600 }), HOST, NOW, false, false],
    badSig: [signV2(crypto.generateKeyPairSync('ed25519').privateKey, owner, NOW), HOST, NOW, false, false],
    v1: [signV2(pair.privateKey, owner, NOW).replace(/^v2/, 'v1'), HOST, NOW, false, false],
    guestRefused: [signV2(pair.privateKey, guest, NOW), HOST, NOW, false, false],
    guestAllowed: [signV2(pair.privateKey, guest, NOW), HOST, NOW, true, true],
    noAmr: [raw({ sub: '42', host: HOST, iat: NOW, exp: NOW + 60 }), HOST, NOW, true, false],
    noPin: [signV2(pair.privateKey, owner, NOW), null, NOW, false, false],
    emptyPin: [signV2(pair.privateKey, owner, NOW), '', NOW, false, false],
  };
  const clients = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'clients');
  const script = `
import json, sys
sys.path.insert(0, sys.argv[1])
from sphere_auth import identity, is_guest
out = {}
for name, (tok, host, now, guests, _) in json.loads(sys.stdin.read()).items():
    p = identity(tok, "site.example.com", now=now, guests=guests, expect_host=host)
    out[name] = bool(p) and (is_guest(p) == guests or not guests)
print(json.dumps(out))`;
  const r = spawnSync(python, ['-I', '-c', script, clients], { input: JSON.stringify(cases), encoding: 'utf8', env: process.env });
  assert.equal(r.status, 0, r.stderr);
  const got = JSON.parse(r.stdout);
  for (const [name, c] of Object.entries(cases)) assert.equal(got[name], c[4], name);
});

// Replacing the gateway's key: signing.pub may list several keys, and a signature by any counts.
const second = crypto.generateKeyPairSync('ed25519');
const bundleFile = path.join(dir, 'bundle.pub');
const pemOf = (k) => k.export({ type: 'spki', format: 'pem' });
fs.writeFileSync(bundleFile, `${pemOf(pair.publicKey)}\n${pemOf(crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey)}${pemOf(second.publicKey)}`);

test('js: a key file may list several keys; any of them signs, nobody else does', async () => {
  const { keysFromPem } = await import('../clients/sphere-auth.mjs');
  assert.equal(keysFromPem(fs.readFileSync(bundleFile, 'utf8')).length, 2, 'the P-256 key is skipped');
  assert.equal(keysFromPem(Array.from({ length: 10 }, () => pemOf(crypto.generateKeyPairSync('ed25519').publicKey)).join('')).length, 8);
  process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = bundleFile;
  try {
    assert.equal(identity(signV2(pair.privateKey, owner, NOW), null, at(NOW))?.sub, '42');
    assert.equal(identity(signV2(second.privateKey, owner, NOW), null, at(NOW))?.sub, '42');
    assert.equal(identity(signV2(crypto.generateKeyPairSync('ed25519').privateKey, owner, NOW), null, at(NOW)), null);
  } finally { process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = pubFile; }
});

test('python: a key file may list several keys', { skip: !python && 'no python with cryptography' }, () => {
  const cases = { first: [signV2(pair.privateKey, owner, NOW), true], second: [signV2(second.privateKey, owner, NOW), true],
    stranger: [signV2(crypto.generateKeyPairSync('ed25519').privateKey, owner, NOW), false] };
  const clients = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'clients');
  const script = `
import json, sys
sys.path.insert(0, sys.argv[1])
from sphere_auth import identity
print(json.dumps({n: bool(identity(t, None, now=${NOW}, expect_host="${HOST}")) for n, (t, _) in json.loads(sys.stdin.read()).items()}))`;
  const r = spawnSync(python, ['-I', '-c', script, clients], { input: JSON.stringify(cases), encoding: 'utf8',
    env: { ...process.env, SPHERE_AUTH_PUBLIC_KEY_FILE: bundleFile } });
  assert.equal(r.status, 0, r.stderr);
  const got = JSON.parse(r.stdout);
  for (const [name, c] of Object.entries(cases)) assert.equal(got[name], c[1], name);
});

// A failed or empty read of signing.pub (EBUSY, a write caught half-way) must not sign everyone out
// until the file changes again: the last good keys stay in use and the file is read again after 5 s.
// Every write below gets the same fixed mtime, as a quick rewrite can on a coarse clock.
const goodPem = pemOf(pair.publicKey);
// Same length as goodPem, but the DER prefix is broken, so it holds no key.
const brokenPem = goodPem.replace('MCowBQYDK2VwAyEA', 'ACowBQYDK2VwAyEA');
// secondPem differs in size: with the mtime pinned, that is how the change shows.
const flakyCase = { goodPem, brokenPem, secondPem: `${pemOf(second.publicKey)}\n`,
  first: signV2(pair.privateKey, owner, NOW), second: signV2(second.privateKey, owner, NOW),
  // [what to write (null: leave the file), seconds to move the clock, token, expected]
  steps: [
    ['brokenPem', 0, 'first', false],  // nothing good yet
    ['goodPem', 1, 'first', false],    // same mtime and size: not read again before 5 s
    [null, 5, 'first', true],          // 6 s later it is
    ['', 0, 'first', true],            // emptied (half-written): the last good keys stay
    ['brokenPem', 10, 'first', true],  // still no key in it after the retry: still the last good keys
    ['secondPem', 0, 'second', true],  // a good read replaces them
    [null, 0, 'first', false],
  ] };
assert.equal(brokenPem.length, goodPem.length);
const putKeys = (file, text) => { fs.writeFileSync(file, text); fs.utimesSync(file, 1_700_000_000, 1_700_000_000); };

test('js: a failed or empty key read is not cached; the last good keys stay', (t) => {
  const file = path.join(dir, 'flaky.pub');
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = file;
  try {
    flakyCase.steps.forEach(([write, secs, tok, want], i) => {
      if (write !== null) putKeys(file, write ? flakyCase[write] : '');
      t.mock.timers.tick(secs * 1000);
      assert.equal(Boolean(identity(flakyCase[tok], null, at(NOW))), want, `step ${i}`);
    });
  } finally { process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = pubFile; }
});

test('python: a failed or empty key read is not cached; the last good keys stay', { skip: !python && 'no python with cryptography' }, () => {
  const file = path.join(dir, 'flaky-py.pub');
  const clients = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'clients');
  const script = `
import json, os, sys
sys.path.insert(0, sys.argv[1])
import sphere_auth
c = json.loads(sys.stdin.read())
clock = [1000.0]
sphere_auth._clock = lambda: clock[0]
f = os.environ["SPHERE_AUTH_PUBLIC_KEY_FILE"]
out = []
for write, secs, tok, _ in c["steps"]:
    if write is not None:
        with open(f, "wb") as h:
            h.write(c[write].encode() if write else b"")
        os.utime(f, (1700000000, 1700000000))
    clock[0] += secs
    out.append(bool(sphere_auth.identity(c[tok], None, now=${NOW}, expect_host="${HOST}")))
print(json.dumps(out))`;
  const r = spawnSync(python, ['-I', '-c', script, clients], { input: JSON.stringify(flakyCase), encoding: 'utf8',
    env: { ...process.env, SPHERE_AUTH_PUBLIC_KEY_FILE: file } });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), flakyCase.steps.map((s) => s[3]));
});

// The api.<domain> opt-in (amrAllows / amr_allows): an API assertion only on the routes a site lists,
// writes only with "write" in amr, everything else still a security key. The Rust copy runs the same
// table (clients/rust/sphere_auth.rs, sphere_auth_amr_allows_api_routes_only_where_listed).
const ROUTES = ['/api/stats', '/api/items', 'POST /api/items/*/skip', '  get   /api/x/*  ', 'nonsense', 'PO$T /api/y'];
const HWK = { amr: ['hwk'] }, API = { amr: ['api'] }, WRITE = { amr: ['api', 'write'] }, BOTH = { amr: ['hwk', 'api'] };
const AMR_CASES = [
  [HWK, 'GET', '/api/anything', [], true],
  [HWK, 'POST', '/api/anything', [], true],
  [{ amr: ['github'] }, 'GET', '/api/stats', ROUTES, false],
  [{ amr: 'hwk' }, 'GET', '/api/stats', ROUTES, false],
  [{}, 'GET', '/api/stats', ROUTES, false],
  [null, 'GET', '/api/stats', ROUTES, false],
  [API, 'GET', '/api/stats', [], false],
  [API, 'GET', '/api/stats', ROUTES, true],
  [API, 'head', '/api/stats', ROUTES, true],
  [API, 'GET', '/api/stats?x=1', ROUTES, true],
  [API, 'GET', '/api/stats/', ROUTES, false],
  [API, 'GET', '/api/stats/more', ROUTES, false],
  [API, 'GET', '/api/other', ROUTES, false],
  [API, 'POST', '/api/stats', ROUTES, false],
  [API, 'POST', '/api/items/abc/skip', ROUTES, false],
  [WRITE, 'POST', '/api/items/abc/skip', ROUTES, true],
  [WRITE, 'post', '/api/items/a_b-9/skip', ROUTES, true],
  [WRITE, 'POST', '/api/items/../skip', ROUTES, false],
  [WRITE, 'POST', '/api/items/%2e%2e/skip', ROUTES, false],
  [WRITE, 'POST', '/api/items/a%2fb/skip', ROUTES, false],
  [WRITE, 'POST', '/api/items//skip', ROUTES, false],
  [WRITE, 'POST', `/api/items/${'a'.repeat(129)}/skip`, ROUTES, false],
  [WRITE, 'GET', '/api/items/abc/skip', ROUTES, false],
  [WRITE, 'DELETE', '/api/items/abc/skip', ROUTES, false],
  [WRITE, 'GET', '/api/x/abc', ROUTES, true],
  [WRITE, 'POST', '/api/y', ROUTES, false],
  [BOTH, 'GET', '/api/anything', [], false],
  [BOTH, 'GET', '/api/stats', ROUTES, true],
  [API, 'GET', '/api/stats', '/api/stats', true],
];

test('js: amrAllows lets an API assertion reach only the routes a site lists', async () => {
  const { amrAllows, isApi } = await import('../clients/sphere-auth.mjs');
  for (const [p, method, pth, apiRoutes, want] of AMR_CASES) assert.equal(amrAllows(p, { method, path: pth, apiRoutes }), want, `${JSON.stringify(p)} ${method} ${pth}`);
  assert.equal(amrAllows(HWK), true, 'no options: the plain security-key check');
  assert.equal(amrAllows(API), false);
  assert.ok(isApi(API) && isApi(WRITE) && !isApi(HWK) && !isApi(null));
});

test('python: amr_allows answers the same table', { skip: !python && 'no python with cryptography' }, () => {
  const clients = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'clients');
  const script = `
import json, sys
sys.path.insert(0, sys.argv[1])
from sphere_auth import amr_allows, is_api
out = [amr_allows(p, m, pth, r) for p, m, pth, r, _ in json.loads(sys.stdin.read())]
out.append(is_api({"amr": ["api"]}) and not is_api({"amr": ["hwk"]}) and not is_api(None))
print(json.dumps(out))`;
  const r = spawnSync(python, ['-I', '-c', script, clients], { input: JSON.stringify(AMR_CASES), encoding: 'utf8', env: process.env });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), [...AMR_CASES.map((c) => c[4]), true]);
});

test('every vendored copy matches clients/ (skipped when the sites are not next to this repo)', () => {
  const repo = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  if (!fs.existsSync(path.join(repo, '..', 'NewsMap'))) return;
  const r = spawnSync(process.execPath, [path.join(repo, 'scripts', 'clients-sync.mjs'), '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test('clients:sync writes the copies, and leaves one with uncommitted changes alone', () => {
  const repo = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  const root = path.join(dir, 'sites');
  const { dest } = JSON.parse(fs.readFileSync(path.join(repo, 'clients', 'consumers.json'), 'utf8')).consumers.find((c) => c.file === 'sphere-kit.mjs');
  const file = path.join(root, dest);
  const sync = (mode) => spawnSync(process.execPath, [path.join(repo, 'scripts', 'clients-sync.mjs'), mode, '--only', dest], { encoding: 'utf8', env: { ...process.env, SPHERE_SITES_ROOT: root } });
  const git = (...args) => assert.equal(spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'core.hooksPath=/dev/null', ...args], { cwd: root }).status, 0);
  fs.mkdirSync(root);
  git('init', '-q');
  assert.equal(sync('--write').status, 0);
  git('add', '.'); git('commit', '-qm', 'a');
  assert.equal(sync('--check').status, 0);
  fs.appendFileSync(file, '// someone is working here\n');
  const r = sync('--write');
  assert.equal(r.status, 1);
  assert.match(r.stdout, /left alone/);
  assert.match(fs.readFileSync(file, 'utf8'), /someone is working here/);
  // The last sync's own copy, not committed there yet, is nobody's work: it may be replaced.
  const old = spawnSync('git', ['show', 'HEAD:clients/sphere-kit.mjs'], { cwd: repo, encoding: 'utf8' }).stdout;
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').split('\n')[0] + '\n' + old);
  assert.equal(sync('--write').status, 0, 'an earlier version of the canonical file');
  fs.appendFileSync(file, '// committed\n');
  git('add', '.'); git('commit', '-qm', 'b');
  assert.equal(sync('--write').status, 0, 'committed: a drifted copy is written again');
  assert.equal(sync('--check').status, 0);
});
