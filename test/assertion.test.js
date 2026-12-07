import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'node:test';
import { sign, signV2, verify, verifyV2 } from '../src/assertion.js';

const key = crypto.randomBytes(32);
const id = { sub: 1234567, login: 'octo', host: 'app.example.com', amr: ['hwk'] };

test('round trip', () => {
  const p = verify(key, sign(key, id), 'app.example.com');
  assert.equal(p.sub, '1234567');
  assert.deepEqual(p.amr, ['hwk']);
});
test('bound to its host', () => assert.equal(verify(key, sign(key, id), 'other.example.com'), null));
test('expires', () => {
  const t = sign(key, id, 1000);
  assert.ok(verify(key, t, id.host, 1050));
  assert.equal(verify(key, t, id.host, 1061), null);
});
test('wrong key or tampered', () => {
  const t = sign(key, id);
  assert.equal(verify(crypto.randomBytes(32), t, id.host), null);
  const [v, , mac] = t.split('.');
  const forged = Buffer.from(JSON.stringify({ ...id, sub: '1', exp: 9e9, iat: 0 })).toString('base64url');
  assert.equal(verify(key, `${v}.${forged}.${mac}`, id.host), null);
});

const pair = crypto.generateKeyPairSync('ed25519');
test('v2 round trip, host-bound, expiring', () => {
  const t = signV2(pair.privateKey, id, 1000);
  assert.match(t, /^v2\./);
  assert.equal(verifyV2(pair.publicKey, t, id.host, 1010).sub, '1234567');
  assert.equal(verifyV2(pair.publicKey, t, 'other.example.com', 1010), null);
  assert.equal(verifyV2(pair.publicKey, t, id.host, 1061), null);
});
test('v2 rejects another key, tampering, and v1 tokens', () => {
  const t = signV2(pair.privateKey, id);
  assert.equal(verifyV2(crypto.generateKeyPairSync('ed25519').publicKey, t, id.host), null);
  const [v, , sig] = t.split('.');
  const forged = Buffer.from(JSON.stringify({ ...id, sub: '1', exp: 9e9, iat: 0 })).toString('base64url');
  assert.equal(verifyV2(pair.publicKey, `${v}.${forged}.${sig}`, id.host), null);
  assert.equal(verifyV2(pair.publicKey, sign(key, id), id.host), null);
  assert.equal(verify(key, t, id.host), null);
});
