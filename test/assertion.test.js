import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'node:test';
import * as assertion from '../src/assertion.js';
import { signV2, verifyV2 } from '../src/assertion.js';

const id = { sub: 1234567, login: 'octo', host: 'app.example.com', amr: ['hwk'] };
const pair = crypto.generateKeyPairSync('ed25519');

test('v2 round trip, host-bound, expiring', () => {
  const t = signV2(pair.privateKey, id, 1000);
  assert.match(t, /^v2\./);
  const p = verifyV2(pair.publicKey, t, id.host, 1010);
  assert.equal(p.sub, '1234567');
  assert.deepEqual(p.amr, ['hwk']);
  assert.equal(verifyV2(pair.publicKey, t, 'other.example.com', 1010), null);
  assert.ok(verifyV2(pair.publicKey, t, id.host, 1060));
  assert.equal(verifyV2(pair.publicKey, t, id.host, 1061), null);
});

test('v2 rejects another key and tampering', () => {
  const t = signV2(pair.privateKey, id);
  assert.equal(verifyV2(crypto.generateKeyPairSync('ed25519').publicKey, t, id.host), null);
  const [v, , sig] = t.split('.');
  const forged = Buffer.from(JSON.stringify({ ...id, sub: '1', exp: 9e9, iat: 0 })).toString('base64url');
  assert.equal(verifyV2(pair.publicKey, `${v}.${forged}.${sig}`, id.host), null);
  for (const junk of [null, undefined, 42, '', 'v2', 'v2..', 'v2.e30.', `v2.${forged}.AAAA`]) assert.equal(verifyV2(pair.publicKey, junk, id.host), null);
});

test('v1 is gone: nothing mints or checks an HMAC assertion', () => {
  assert.deepEqual(Object.keys(assertion).sort(), ['HEADER', 'signV2', 'verifyV2']);
  // What a v1 token looked like, made here by hand with a key an attacker might have kept.
  const key = crypto.randomBytes(32);
  const now = Math.floor(Date.now() / 1000);
  const body = Buffer.from(JSON.stringify({ ...id, sub: '1234567', iat: now, exp: now + 60 })).toString('base64url');
  const mac = crypto.createHmac('sha256', key).update('v1.' + body).digest('base64url');
  assert.equal(verifyV2(pair.publicKey, `v1.${body}.${mac}`, id.host), null);
});
