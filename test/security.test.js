// src/security.js on its own: the sign-in log, the lockout and the alerts, against a real
// store (a throwaway state.db) and the in-memory counters. The same things through a running
// gateway, with a real key sign-in, are in test/scale.test.js.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { buildConfig, SECURITY_DEFAULTS } from '../src/config.js';
import { createSecurity, plain } from '../src/security.js';
import { memoryShared } from '../src/shared.js';
import { SIGNINS_MAX, State } from '../src/store.js';

const dirs = [], open = [];
after(async () => {
  for (const x of open) await x.close();
  for (const d of dirs) fs.rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// A security module over a fresh store, with one owner ("1", ann) and one member of theirs.
async function setup(settings = {}, more = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-security-test-'));
  const outbox = path.join(dir, 'outbox');
  fs.mkdirSync(outbox);
  dirs.push(dir);
  const state = await State.open({ dataDir: dir }), limits = memoryShared();
  open.push(state, limits);
  state.user('1', 'ann');
  const member = state.newMember('1', 'Sam', ['a.test'], 0);
  const lines = [];
  const security = createSecurity({ state, limits, outbox, log: (m) => lines.push(m),
    settings: () => ({ ...SECURITY_DEFAULTS, slowMs: 0, ...settings }),
    who: (req) => ({ ip: req.ip, addr: req.ip, country: 'NL', ua: 'test agent', device: 'Chrome on Windows', rid: 'trace' }), ...more });
  // Only finished files: a message is written as .tmp and renamed, and a listing can catch it between the two.
  const sent = () => fs.readdirSync(outbox).filter((f) => f.endsWith('.json')).sort().map((f) => JSON.parse(fs.readFileSync(path.join(outbox, f), 'utf8')).text);
  return { security, state, limits, member, lines, sent, outbox, dir };
}
const owner = { method: 'key', user: 'ann', userId: '1', kind: 'users', id: '1' };

test('a failure is logged with who, from where and for which site, and three raise one alert', async () => {
  const { security, state, sent } = await setup();
  const fail = () => security.failure({ ip: '203.0.113.5' }, { method: 'github', reason: 'not_allowed', user: 'mallory', site: 'nova.test' });
  await fail(); await fail();
  assert.deepEqual(sent(), []);
  await fail();
  await fail();
  assert.equal(sent().length, 1, 'once, not on every failure after the third');
  assert.equal(sent()[0], '**Failed sign-ins**: 3 in 15 minutes from 203.0.113.5 (NL). Last: GitHub: that account is not allowed here (mallory, on the way to nova.test).');
  const [e] = state.signins();
  assert.deepEqual({ ...e, at: 0 }, { at: 0, outcome: 'failure', method: 'github', reason: 'not_allowed', user: 'mallory', ip: '203.0.113.5',
    country: 'NL', ua: 'test agent', device: 'Chrome on Windows', site: 'nova.test', rid: 'trace' });
  assert.equal(state.signins().length, 4);
});

test('the fifth failure locks the address out; lockouts within a day get longer', async () => {
  const { security, limits, state, sent } = await setup({ lockMinutes: [1, 5] });
  const req = { ip: '203.0.113.6' };
  const fail = () => security.failure(req, { method: 'key', reason: 'unknown_key' });
  for (let i = 0; i < 4; i++) { await fail(); assert.equal(await security.check(req), 0); }
  await fail();
  const first = await security.check(req);
  assert.ok(first > 55 && first <= 60, `locked for ${first} s`);
  assert.deepEqual(state.signins()[1].flags, ['locked_address']);
  assert.equal(state.signins()[0].outcome, 'blocked', 'trying while locked out is logged');
  await security.check(req);
  assert.equal(state.signins().filter((e) => e.outcome === 'blocked').length, 1, '...once a minute, not once per request');
  assert.equal(await security.check({ ip: '203.0.113.7' }), 0, 'another address is not held');
  assert.match(sent().at(-1), /^\*\*Sign-in locked\*\*: 203\.0\.113\.6 \(NL\) is locked out of signing in for 1 minute after 5 failed attempts\./);
  // the lock runs out, and they start again: the second lockout is the longer one
  await limits.reset('lock:a:203.0.113.6');
  for (let i = 0; i < 5; i++) await fail();
  const second = await security.check(req);
  assert.ok(second > 290 && second <= 300, `locked for ${second} s`);
});

test('failures against an account lock its GitHub and Discord sign-ins for every address, never the key alone; a sign-in that works clears the count, not the lock', async () => {
  const { security, sent } = await setup({ lockAfter: 3 });
  const wrong = (ip) => security.failure({ ip }, { method: 'github_key', reason: 'key_check_failed', user: 'ann', userId: '1', account: '1' });
  const viaGithub = { account: '1', method: 'github_key' };
  await wrong('198.51.100.1'); await wrong('198.51.100.2');
  await security.success({ ip: '198.51.100.9' }, owner);
  await wrong('198.51.100.3'); await wrong('198.51.100.4');
  assert.equal(await security.check({ ip: '198.51.100.9' }, viaGithub), 0, 'two since the good sign-in: not locked');
  await wrong('198.51.100.5');
  assert.ok(await security.check({ ip: '198.51.100.9' }, viaGithub) > 0, 'locked, even from the address that signed in');
  assert.ok(await security.check({ ip: '198.51.100.9' }, { account: '1', method: 'discord_key' }) > 0, 'Discord is the same first step');
  // Someone with the GitHub password and not the key caused this: the key itself is never held back by it.
  assert.equal(await security.check({ ip: '198.51.100.9' }, { account: '1', method: 'key' }), 0, 'the security key alone still signs in');
  assert.equal(await security.check({ ip: '198.51.100.5' }, { account: '1', method: 'key' }), 0, '...from any address that is not itself locked');
  assert.equal(await security.check({ ip: '198.51.100.9' }), 0, 'that address may still do things that are not about this account');
  assert.match(sent().at(-1), /^\*\*Sign-in locked\*\*: the account ann is locked out of signing in with GitHub or Discord for 15 minutes after 3 failed attempts \(last from 198\.51\.100\.5 \(NL\); the security key still signs in\)\./);
  await security.success({ ip: '198.51.100.9' }, owner);
  assert.ok(await security.check({ ip: '198.51.100.9' }, viaGithub) > 0, 'a lock is not lifted by a sign-in elsewhere');
  // A key-only failure with a known key id still counts against the account (and so alerts).
  const { security: s2, limits } = await setup({ lockAfter: 3 });
  for (const ip of ['198.51.100.21', '198.51.100.22', '198.51.100.23']) await s2.failure({ ip }, { method: 'key', reason: 'key_check_failed', user: 'ann', userId: '1', account: '1' });
  assert.ok(await limits.left('lock:u:1') > 0, 'the account is locked');
  assert.equal(await s2.check({ ip: '198.51.100.24' }, { account: '1', method: 'key' }), 0);
  assert.ok(await s2.check({ ip: '198.51.100.24' }, viaGithub) > 0);
});

test('wrong links slow down and alert but never lock, and hold back neither signing in nor the enrolment link', async (t) => {
  const { security, limits, state, sent, lines } = await setup({ slowMs: 10 });
  // The slow-down timer is unref'd (nothing in the gateway waits on it alone); here nothing else keeps the loop alive.
  const keep = setInterval(() => {}, 1000);
  t.after(() => clearInterval(keep));
  const ip = '203.0.113.70';
  // The wait it asks for, not the time it took: a busy PC adds to that.
  const waited = async (fn) => {
    const timers = t.mock.method(globalThis, 'setTimeout');
    try { await fn(); return timers.mock.calls.reduce((ms, c) => ms + c.arguments[1], 0); } finally { timers.mock.restore(); }
  };
  // Six dead guest links, invites and callbacks nothing started: the kind of junk a neighbour on
  // the same public address, or a bookmark of a link long turned off, produces.
  const junk = [{ method: 'guest_link', reason: 'bad_link' }, { method: 'invite', reason: 'bad_link' }, { method: 'github', reason: 'bad_state' }, { method: 'discord', reason: 'bad_state' }];
  for (let i = 0; i < 6; i++) await security.failure({ ip }, junk[i % junk.length]);
  assert.equal(await security.check({ ip }, { method: 'guest_link' }), 0, 'the next link opened is not refused');
  assert.ok(await waited(() => security.check({ ip }, { method: 'guest_link' })) >= 45, '...but waits its turn');
  assert.equal(await security.check({ ip }, { method: 'invite' }), 0);
  assert.ok(!lines.some((l) => l.startsWith('sign-in locked')), lines.join('\n'));
  assert.ok(!state.signins().some((e) => e.flags?.includes('locked_address')), 'no lock in the log either');
  assert.equal(sent().length, 1, 'one alert, at the third');
  assert.match(sent()[0], /^\*\*Failed sign-ins\*\*: 3 in 15 minutes from 203\.0\.113\.70 \(NL\)\./);
  // Signing in from that address, and the recovery link, are unaffected by any of it.
  for (const method of ['key', 'passkey', 'github', 'discord', 'github_key', 'device_code', 'enroll']) {
    assert.equal(await waited(() => security.check({ ip }, { method })), 0, `${method} is neither held nor slowed`);
  }
  // The other way round too: an address locked out of signing in can still open a guest link
  // someone made for it, and still use the enrolment link; wrong enrolment links slow only that path.
  for (let i = 0; i < 5; i++) await security.failure({ ip }, { method: 'key', reason: 'unknown_key' });
  assert.ok(await security.check({ ip }, { method: 'key' }) > 0, 'locked out of signing in');
  assert.equal(await security.check({ ip }, { method: 'enroll' }), 0);
  for (let i = 0; i < 6; i++) await security.failure({ ip }, { method: 'enroll', reason: 'bad_link' });
  assert.equal(await security.check({ ip }, { method: 'enroll' }), 0, 'wrong enrolment links never lock');
  assert.ok(await waited(() => security.check({ ip }, { method: 'enroll' })) >= 45, '...they slow down');
  assert.equal(await limits.left('lock:e:203.0.113.70'), 0);
  await limits.reset('lock:a:203.0.113.70');
  assert.equal(await security.check({ ip }, { method: 'guest_link' }), 0);
  clearInterval(keep);
});

test('a sign-in from an address new to the account is flagged and alerted; the first one ever is not', async () => {
  const { security, state, member, sent } = await setup();
  await security.success({ ip: '203.0.113.10' }, { ...owner, site: 'nova.test' });
  await security.success({ ip: '203.0.113.10' }, owner);
  assert.deepEqual(sent(), []);
  await security.success({ ip: '203.0.113.11' }, owner);
  assert.equal(sent().length, 1);
  assert.match(sent()[0], /^\*\*New address\*\*: ann signed in from 203\.0\.113\.11 \(NL\), where they have not signed in before \(Security key, Chrome on Windows\)/);
  assert.deepEqual(state.signins()[0].flags, ['new_address']);
  await security.success({ ip: '203.0.113.11' }, owner);
  assert.equal(sent().length, 1, 'known from then on');
  // a member has addresses of their own
  const sam = { method: 'passkey', user: 'Sam', userId: `m:${member.id}`, kind: 'members', id: member.id };
  await security.success({ ip: '203.0.113.11' }, sam);
  await security.success({ ip: '203.0.113.12' }, sam);
  assert.match(sent().at(-1), /^\*\*New address\*\*: Sam signed in from 203\.0\.113\.12/);
  // turned off in the config: still flagged in the log, no message
  const quiet = await setup({ alertNewAddress: false });
  await quiet.security.success({ ip: '203.0.113.10' }, owner);
  await quiet.security.success({ ip: '203.0.113.13' }, owner);
  assert.deepEqual(quiet.sent(), []);
  assert.deepEqual(quiet.state.signins()[0].flags, ['new_address']);
});

test('a first step that passes without the key following raises an alert; a finished sign-in does not', async () => {
  const { security, state, sent } = await setup({}, { pendingWaitMs: 1000 });
  await security.pending({ ip: '203.0.113.20' }, { method: 'github', user: 'ann', userId: '1' });
  await security.success({ ip: '203.0.113.20' }, { ...owner, method: 'github_key' });
  await sleep(1500);
  assert.deepEqual(sent(), [], 'the key followed');
  await security.pending({ ip: '203.0.113.21' }, { method: 'github', user: 'ann', userId: '1' });
  // The alert is written a little after the wait ends (a file, on a busy machine): give it time.
  for (let i = 0; i < 1500 && !sent().length; i++) await sleep(20);
  assert.equal(sent().length, 1);
  assert.match(sent()[0], /^\*\*Sign-in not finished\*\*: GitHub accepted ann from 203\.0\.113\.21 \(NL\), but no security key followed\./);
  assert.deepEqual(state.signins().map((e) => e.outcome), ['pending', 'success', 'pending']);
});

test('a flood of failures cannot fill the log; the owner signing in is always written', async () => {
  const { security, state, lines } = await setup({ lockAfter: 10000, alertAfter: 10000 });
  for (let i = 0; i < 45; i++) await security.failure({ ip: '203.0.113.30' }, { method: 'guest_link', reason: 'bad_link' });
  assert.equal(state.signins().length, 30, 'thirty in ten minutes from one address');
  assert.ok(lines.some((l) => /sign-in log: \d+ entries not written/.test(l)));
  await security.success({ ip: '203.0.113.30' }, owner);
  assert.equal(state.signins()[0].outcome, 'success');
  // and the store keeps the newest SIGNINS_MAX
  for (let i = 0; i < SIGNINS_MAX + 5; i++) state.addSignin({ at: 1000 + i, outcome: 'failure', method: 'key' });
  assert.equal(state.signins().length, SIGNINS_MAX);
  assert.equal(state.signins()[0].outcome, 'success', 'the newest stay');
});

test('each owner sees their own sign-ins, their members\' and the nameless ones; the log survives a reopen', async () => {
  const { security, state, member, dir } = await setup();
  state.user('2', 'bob');
  await security.success({ ip: '203.0.113.40' }, owner);
  await security.success({ ip: '203.0.113.41' }, { method: 'key', user: 'bob', userId: '2', kind: 'users', id: '2' });
  await security.success({ ip: '203.0.113.42' }, { method: 'passkey', user: 'Sam', userId: `m:${member.id}`, kind: 'members', id: member.id });
  await security.failure({ ip: '203.0.113.43' }, { method: 'key', reason: 'unknown_key' });
  assert.deepEqual(security.list('1').map((e) => e.user), [null, 'Sam', 'ann']);
  assert.deepEqual(security.list('2').map((e) => e.user), [null, 'bob']);
  assert.equal(security.failedSince('1'), 1);
  assert.deepEqual(Object.keys(security.list('1')[0]).sort(), ['at', 'country', 'device', 'flags', 'ip', 'method', 'outcome', 'reason', 'site', 'ua', 'user', 'what']);
  assert.deepEqual(security.list('1', { about: `m:${member.id}` }).map((e) => e.user), ['Sam']);
  await state.close();
  open.splice(open.indexOf(state), 1);
  const again = await State.open({ dataDir: dir });
  open.push(again);
  assert.equal(again.signins().length, 4);
  assert.equal(again.lastSignInFrom('users', '1', '203.0.113.40') > 0, true, 'and so do the known addresses');
});

test('names from outside cannot add markup or mentions to an alert', async () => {
  assert.equal(plain('<@1234> **x** `y` [a](http://b) @everyone'), '1234 x y a(httpb) everyone');
  assert.equal(plain('a'.repeat(200)).length, 64);
  const { security, sent } = await setup({ alertAfter: 1 });
  await security.failure({ ip: '203.0.113.50' }, { method: 'github', reason: 'not_allowed', user: '@everyone **look** <@99>' });
  assert.ok(sent()[0].includes('(everyone look 99)'), sent()[0]);
  assert.doesNotMatch(sent()[0].replace(/^\*\*Failed sign-ins\*\*/, ''), /[*@<>`]/);
});

test('the "security" settings are checked like the rest of the config', () => {
  const cfg = (security) => buildConfig(JSON.stringify({ domain: 'test.local', authHost: 'auth.test.local', port: 8700, sessionDays: 14,
    allowedGithubIds: [1], sites: [], ...(security === undefined ? {} : { security }) }));
  assert.deepEqual(cfg().security, SECURITY_DEFAULTS);
  assert.deepEqual(cfg({ lockAfter: 8 }).security, { ...SECURITY_DEFAULTS, lockAfter: 8 });
  for (const bad of [[], 'on', { lockAfter: 0 }, { lockAfter: '5' }, { lockMinutes: [] }, { lockMinutes: [15, -1] }, { slowMs: 60000 },
    { alertNewAddress: 'yes' }, { lockafter: 5 }]) {
    assert.throws(() => cfg(bad), /security/, JSON.stringify(bad));
  }
});

test('a page on another site cannot lock a visitor out: cross-site loads of images, frames and fetches are logged, never counted', async () => {
  const { security, state } = await setup();
  const at = (headers, method = 'GET') => ({ ip: '203.0.113.60', method, headers });
  const img = at({ 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'image' });
  const frame = at({ 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'iframe' });
  const fetched = at({ 'sec-fetch-site': 'same-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'empty' });
  for (const r of [img, frame, fetched, img, frame, fetched]) await security.failure(r, { method: 'key', reason: 'unknown_key' });
  assert.equal(await security.check(at({})), 0, 'six of them and the address is not held');
  assert.equal(state.signins().filter((e) => e.outcome === 'failure').length, 6, 'each is still in the log');
  assert.deepEqual(state.signins()[0].flags, ['cross_site']);
  // What the visitor does themselves counts as before: a link opened (from anywhere), the sign-in
  // page's own requests, and a client that sends no fetch metadata at all.
  const opened = at({ 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' });
  const own = at({ 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' });
  const script = at({});
  for (const r of [opened, own, script, opened, own]) await security.failure(r, { method: 'key', reason: 'unknown_key' });
  assert.ok(await security.check(at({})) > 0, 'five real attempts lock the address as before');
  assert.ok(!state.signins()[0].flags?.includes('cross_site'), 'a real attempt is not flagged');
});

// Only a page load (GET, HEAD) can be another site's doing. Every POST that reaches a sign-in check has
// already shown the portal's own Origin, so fetch metadata on one that says "cross-site" was written by
// the client itself: a script that adds two headers must not get unlimited, uncounted attempts.
test('fetch metadata on a POST excuses nothing: wrong keys sent with forged cross-site headers still count and lock', async () => {
  const { security, state } = await setup();
  const forged = { ip: '203.0.113.61', method: 'POST',
    headers: { origin: 'https://auth.test', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' } };
  for (let i = 0; i < 5; i++) await security.failure(forged, { method: 'key', reason: 'unknown_key' });
  assert.ok(await security.check(forged) > 0, 'the fifth locks the address, whatever the headers say');
  assert.ok(!state.signins().some((e) => e.flags?.includes('cross_site')), 'and none is logged as another site\'s doing');
  assert.ok(state.signins().some((e) => e.flags?.includes('locked_address')));
});
