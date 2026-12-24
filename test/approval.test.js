// src/approval.js: the seal on a device approval. The same through two running gateways and a
// real Redis is in test/scale.test.js ("an approval written into the shared store...").
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'node:test';
import { createApprovals } from '../src/approval.js';

const key = () => crypto.generateKeyPairSync('ed25519').privateKey;
const record = (over = {}) => ({ poll: 'a'.repeat(64), exp: 1900000000000, rd: '', ua: 'tv', ip: '203.0.113.9', from: '203.0.113.9',
  approved: { userId: '1', login: 'ann', by: 'Chrome on Windows' }, ...over });

test('an approval the gateway sealed is accepted, on any instance with the same signing key', () => {
  const k = key(), a = createApprovals(k), b = createApprovals(crypto.createPrivateKey(k.export({ type: 'pkcs8', format: 'pem' })));
  const d = record();
  d.seal = a.seal('ABCD2345', d);
  assert.equal(a.sealed('ABCD2345', d), true);
  assert.equal(b.sealed('ABCD2345', JSON.parse(JSON.stringify(d))), true, 'as read back from the store by the other instance');
});

test('an approval written by anything else is refused', () => {
  const a = createApprovals(key());
  assert.equal(a.sealed('ABCD2345', record()), false, 'no seal');
  assert.equal(a.sealed('ABCD2345', record({ seal: '' })), false);
  assert.equal(a.sealed('ABCD2345', record({ seal: 'x'.repeat(43) })), false);
  assert.equal(a.sealed('ABCD2345', record({ seal: 42 })), false);
  assert.equal(a.sealed('ABCD2345', { poll: 'a'.repeat(64), exp: 1, seal: 'x' }), false, 'not approved at all');
  assert.equal(a.sealed('ABCD2345', null), false);
  const d = record();
  d.seal = createApprovals(key()).seal('ABCD2345', d);
  assert.equal(a.sealed('ABCD2345', d), false, 'sealed with another key');
});

test('a real seal does not fit another code, device, account or end time', () => {
  const a = createApprovals(key());
  const d = record();
  d.seal = a.seal('ABCD2345', d);
  assert.equal(a.sealed('ZZZZ9999', d), false, 'another code');
  assert.equal(a.sealed('ABCD2345', { ...d, poll: 'b'.repeat(64) }), false, 'another device');
  assert.equal(a.sealed('ABCD2345', { ...d, approved: { ...d.approved, userId: '2' } }), false, 'another account');
  assert.equal(a.sealed('ABCD2345', { ...d, approved: { ...d.approved, login: 'bob' } }), false, 'another name');
  assert.equal(a.sealed('ABCD2345', { ...d, exp: d.exp + 60e3 }), false, 'kept alive longer');
  assert.equal(a.sealed('ABCD2345', { ...d, rd: 'https://x.test/' }), true, 'what the seal does not cover may differ');
});
