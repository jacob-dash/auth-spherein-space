// Operations helpers: the check that instances run the same config (src/peers.js), the offline
// config check (scripts/config-check.mjs), the key rotation helper (scripts/rotate-key.mjs) and
// the end-to-end canary (scripts/canary.mjs, which starts its own throwaway gateway).
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createPeerCheck } from '../src/peers.js';
import { memoryShared } from '../src/shared.js';
import { buildConfig } from '../src/config.js';
import { checkConfig } from '../scripts/config-check.mjs';
import { bundle, keysIn, newKey } from '../scripts/rotate-key.mjs';
import { runCanary } from '../scripts/canary.mjs';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

// ---------- instances agreeing on the config ----------
function alerts() {
  const sent = [], seen = new Map();
  // Like security.alert: the same key at most once per ttl.
  const alert = async (key, ttl, text) => { if (seen.has(key)) return false; seen.set(key, ttl); sent.push(text); return true; };
  return { sent, alert };
}

test('instances on the same rev raise nothing', async () => {
  const shared = memoryShared(), { sent, alert } = alerts();
  const a = createPeerCheck({ shared, instance: 'gateway-0', current: () => ({ rev: 'aaa' }), alert });
  const b = createPeerCheck({ shared, instance: 'gateway-1', current: () => ({ rev: 'aaa' }), alert });
  for (let i = 0; i < 3; i++) { await a.check(); await b.check(); }
  const r = await a.check();
  assert.deepEqual(r.peers.map(([n]) => n).sort(), ['gateway-0', 'gateway-1']);
  assert.equal(r.split, false);
  assert.equal(sent.length, 0);
  await shared.close();
});

test('instances that disagree on two checks in a row raise one alert', async () => {
  const shared = memoryShared(), { sent, alert } = alerts();
  let revB = 'aaa';
  const a = createPeerCheck({ shared, instance: 'gateway-0', current: () => ({ rev: 'aaa' }), alert });
  const b = createPeerCheck({ shared, instance: 'gateway-1', current: () => ({ rev: revB, error: revB === 'bbb' ? null : 'x' }), alert });
  await a.check(); await b.check();
  revB = 'bbb';   // gateway-1 took a change gateway-0 did not
  await b.check();
  const first = await a.check();
  assert.deepEqual([first.split, first.alerted], [true, false], 'a reload may still be settling');
  const second = await a.check();
  assert.deepEqual([second.split, second.alerted], [true, true]);
  assert.equal(sent.length, 1);
  assert.match(sent[0], /gateway-0 on aaa/);
  assert.match(sent[0], /gateway-1 on bbb/);
  await a.check(); await b.check();
  assert.equal(sent.length, 1, 'once an hour for the same revs');
  // Agreement again resets it.
  revB = 'aaa';
  await b.check();
  assert.equal((await a.check()).split, false);
  await shared.close();
});

test('an instance that went away drops off the list', async () => {
  const shared = memoryShared(), { alert } = alerts();
  const a = createPeerCheck({ shared, instance: 'gateway-0', current: () => ({ rev: 'aaa' }), alert, everyMs: 1000 });
  const b = createPeerCheck({ shared, instance: 'gateway-1', current: () => ({ rev: 'bbb' }), alert, everyMs: 1000 });
  await b.check();
  assert.equal((await a.check()).peers.length, 2);
  await shared.del('cfg:rev:gateway-1');   // its entry ran out
  const r = await a.check();
  assert.deepEqual(r.peers.map(([n]) => n), ['gateway-0']);
  assert.equal(r.split, false);
  await shared.close();
});

// ---------- the offline config check ----------
const base = (extra = {}) => ({ domain: 'test.local', authHost: 'auth.test.local', port: 8700, sessionDays: 14, allowedGithubIds: [1],
  sites: [{ host: 'one.test.local', name: 'One', upstream: 'http://127.0.0.1:1', mode: 'sso' }], ...extra });

test('config check: a file the gateway would load', () => {
  const r = checkConfig(JSON.stringify(base()));
  assert.equal(r.ok, true);
  assert.match(r.rev, /^[0-9a-f]{12}$/);
  assert.equal(r.sites, 1);
  assert.equal(checkConfig(fs.readFileSync(path.join(ROOT, 'sphere.config.example.json'), 'utf8')).ok, true);
});

test('config check: what the gateway would refuse, with its reason', () => {
  assert.match(checkConfig('{"domain": ').error, /not valid JSON/);
  assert.match(checkConfig(JSON.stringify(base({ sites: [{ host: 'x.test.local', upstream: 'http://a', mode: 'open' }] }))).error, /"mode"/);
  assert.match(checkConfig(JSON.stringify(base({ anubis: { url: 'https://a' } }))).error, /anubis\.url/);
  assert.match(checkConfig(JSON.stringify(base({ security: { keyCheckMinutes: -1 } }))).error, /keyCheckMinutes/);
  assert.match(checkConfig(JSON.stringify(base({ games: [] }))).error, /"games"/);
  assert.equal(checkConfig(JSON.stringify(base({ security: { keyCheckMinutes: 0 } }))).ok, true);
});

test('config check against the running file: the change, and fields that wait for a restart', () => {
  const now = JSON.stringify(base());
  const next = base({ port: 8701, sessionDays: 7 });
  next.sites.push({ host: 'two.test.local', upstream: 'http://127.0.0.1:2' });
  const r = checkConfig(JSON.stringify(next), { against: now });
  assert.equal(r.ok, true);
  assert.deepEqual(r.needsRestart, ['port']);
  assert.match(r.diff.text, /added two\.test\.local/);
  assert.match(r.diff.text, /fields sessionDays/);
});

test('keyCheckMinutes defaults to 10 and may be turned off', () => {
  assert.equal(buildConfig(JSON.stringify(base())).security.keyCheckMinutes, 10);
  assert.equal(buildConfig(JSON.stringify(base({ security: { keyCheckMinutes: 0 } }))).security.keyCheckMinutes, 0);
  assert.throws(() => buildConfig(JSON.stringify(base({ security: { keyCheckMinutes: 1.5 } }))), /keyCheckMinutes/);
});

// ---------- the key rotation helper ----------
test('rotate-key: new keys, their ids, and a bundle of public keys only', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-rotate-'));
  try {
    const a = newKey(dir), b = newKey(dir);
    assert.notEqual(a.kid, b.kid);
    assert.throws(() => fs.writeFileSync(a.pem, 'x', { flag: 'wx' }), /EEXIST/);
    const pemKeys = keysIn(fs.readFileSync(a.pem, 'utf8'));
    assert.deepEqual(pemKeys.map((k) => [k.kid, k.kind]), [[a.kid, 'private']]);
    const text = bundle([fs.readFileSync(a.pem, 'utf8'), fs.readFileSync(a.pub, 'utf8'), fs.readFileSync(b.pub, 'utf8')]);
    assert.ok(!/PRIVATE/.test(text), 'never a private key');
    assert.deepEqual(keysIn(text).map((k) => k.kid), [a.kid, b.kid], 'each key once, in order');
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'pem' });
    assert.throws(() => bundle([ec]), /not Ed25519/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---------- the canary ----------
test('canary: a whole sign-in against a throwaway gateway passes every check', { timeout: 60e3 }, async () => {
  const r = await runCanary();
  assert.equal(r.ok, true, JSON.stringify(r.checks, null, 2));
  assert.deepEqual(r.checks.map((c) => c.name), ['healthz', 'wall', 'key sign-in', 'assertion', 'portal', 'key check', 'site down']);
});
