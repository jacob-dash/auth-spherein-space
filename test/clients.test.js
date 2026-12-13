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
  assert.equal(identity(t, null, at(NOW + 61)), null);
  assert.equal(identity(t, null, at(NOW - 31)), null);
  assert.equal(identity(raw({ ...owner, sub: '42', iat: NOW, exp: NOW + 3600 }), null, at(NOW)), null);
  assert.equal(identity(raw({ ...owner, sub: '42', iat: NOW - 200, exp: NOW + 10 }), null, at(NOW)), null);
  assert.equal(identity(raw({ ...owner, sub: '42', exp: NOW + 10 }), null, at(NOW)), null);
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
    expired: [signV2(pair.privateKey, owner, NOW), HOST, NOW + 61, false, false],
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

test('every vendored copy matches clients/ (skipped when the sites are not next to this repo)', () => {
  const repo = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  if (!fs.existsSync(path.join(repo, '..', 'NewsMap'))) return;
  const r = spawnSync(process.execPath, [path.join(repo, 'scripts', 'clients-sync.mjs'), '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
