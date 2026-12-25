// The record store (src/store.js) and the short-lived shared store (src/shared.js) on their own.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { State, VISITORS_MAX, legacyRows, openSqlite } from '../src/store.js';
import { failover, memoryShared, redisShared } from '../src/shared.js';

const dirs = [];
const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-store-test-')); dirs.push(d); return d; };
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

test('a guest link remembers a bounded number of visitors, without a write for each request', async () => {
  const st = await State.open({ dataDir: tmp() });
  const p = st.pass(st.newPass('1', ['a.test'], '', 3600e3));
  let writes = 0;
  const update = st.backend.update;
  st.backend.update = (...a) => { writes++; return update(...a); };
  for (let i = 0; i < 200; i++) st.touchPass(p, false, { ip: '203.0.113.1', country: 'NL', ua: `browser ${i}` });
  assert.equal(p.visitors.length, VISITORS_MAX);
  assert.equal(writes, VISITORS_MAX);
  p.visitors.forEach((v) => { v.at -= 61e3; });
  st.touchPass(p, true, { ip: '203.0.113.2', country: '', ua: 'later' });
  assert.equal(p.visitors.length, VISITORS_MAX);
  assert.ok(p.visitors.some((v) => v.ua === 'later'), 'a full list takes one more a minute');
  await st.close();
});

test('a guest link that ended is dead at once, but its record waits: another instance may have extended it', async () => {
  const st = await State.open({ dataDir: tmp() });
  const token = st.newPass('1', ['a.test'], '', 1000), p = st.pass(token), DAY = 86400e3;
  p.expiresAt = Date.now() - 60e3;
  st.prune();
  assert.equal(st.pass(token), null);
  assert.equal(st.extendPass('1', p.id, p.expiresAt, DAY, 90 * DAY), null, 'and cannot be extended');
  assert.equal(st.counts().passes, 1);
  p.expiresAt = Date.now() - DAY - 1000;
  st.prune();
  assert.equal(st.counts().passes, 0);
  await st.close();
});

test('every change is one row, and survives a restart', async () => {
  const dir = tmp();
  let st = await State.open({ dataDir: dir });
  st.user('1', 'owner');
  st.addCredential({ id: 'cred-1', publicKey: 'x', counter: 0, transports: [], userId: '1', login: 'owner', name: 'Key', createdAt: 1 });
  const keep = st.newSession('1', 'owner', ['hwk'], 14, 'ua'), gone = st.newSession('1', 'owner', ['github'], 14, 'ua');
  const pass = st.newPass('1', ['a.test'], 'label', 3600e3);
  const m = st.newMember('1', 'Sam', ['a.test'], 0);
  const invite = st.newInvite(m.id, 3600e3);
  const key = st.newApiKey('1', 'k', ['health'], 0);
  st.usedCredential(st.credential('cred-1'), 7);
  st.addAmr(gone, 'hwk');
  st.endSession(gone);
  assert.equal(await st.durable(), true);
  await st.close();

  st = await State.open({ dataDir: dir });
  assert.deepEqual(st.counts(), { credentials: 1, sessions: 1, users: 1, passes: 1, members: 1, invites: 1, apikeys: 1, enrolls: 0, signins: 0 });
  assert.equal(st.session(keep).login, 'owner');
  assert.equal(st.session(gone), null);
  assert.equal(st.credential('cred-1').counter, 7);
  assert.deepEqual(st.pass(pass).hosts, ['a.test']);
  assert.equal(st.invite(invite).member.name, 'Sam');
  assert.deepEqual(st.apiKey(key).scopes, ['health']);
  // removing someone takes their keys, sessions and invites with them
  st.addCredential({ id: 'cred-m', publicKey: 'x', counter: 0, transports: [], userId: `m:${m.id}`, login: 'Sam', name: 'Phone', createdAt: 1 });
  const ms = st.newSession(`m:${m.id}`, 'Sam', ['passkey', 'member'], 1, '');
  assert.equal(st.removeMember('1', m.id), true);
  await st.close();
  st = await State.open({ dataDir: dir });
  assert.equal(st.session(ms), null);
  assert.equal(st.credential('cred-m'), undefined);
  assert.equal(st.invite(invite), null);
  assert.deepEqual(st.counts(), { credentials: 1, sessions: 1, users: 1, passes: 1, members: 0, invites: 0, apikeys: 1, enrolls: 0, signins: 0 });
  await st.close();
});

test('an old state.json is imported once and set aside', async () => {
  const dir = tmp(), now = Date.now();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify({
    users: { 1: { login: 't', webauthnId: 'AAAA' } },
    credentials: [{ id: 'k1', publicKey: '', counter: 3, transports: [], userId: '1', login: 't', name: 'Key', createdAt: now }],
    sessions: { [sha('tok')]: { userId: '1', login: 't', amr: ['hwk'], createdAt: now, seenAt: now, expiresAt: now + 86400e3, ua: '' } },
    passes: { [sha('old-pass')]: { id: 'p1', host: 'a.test', label: '', userId: '1', createdAt: now, expiresAt: now + 3600e3, uses: 0, seenAt: null } },
  }));
  const logs = [];
  let st = await State.open({ dataDir: dir, log: (m) => logs.push(m) });
  assert.equal(st.session('tok').login, 't');
  assert.equal(st.credential('k1').counter, 3);
  assert.deepEqual(st.pass('old-pass').hosts, ['a.test'], 'a one-site guest link from before becomes a list');
  assert.equal(fs.existsSync(path.join(dir, 'state.json')), false);
  assert.equal(fs.existsSync(path.join(dir, 'state.before-sqlite.json')), true);
  assert.match(logs.join('\n'), /imported 4 records/);
  st.endSession('tok');
  await st.close();
  // A state.json that turns up later (a restored backup) must not bring ended sessions back.
  fs.copyFileSync(path.join(dir, 'state.before-sqlite.json'), path.join(dir, 'state.json'));
  st = await State.open({ dataDir: dir });
  assert.equal(st.session('tok'), null);
  await st.close();
});

test('record keys are data, never property names', async () => {
  const st = await State.open({ dataDir: tmp() });
  for (const id of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
    assert.equal(st.credential(id), undefined);
    st.addCredential({ id, publicKey: '', counter: 0, transports: [], userId: 'm:x', login: 'x', name: id, createdAt: 1 });
    assert.equal(st.credential(id).name, id);
    assert.equal(st.member(id), null);
  }
  assert.equal(({}).name, undefined);
  assert.equal(st.credentialsOf('m:x').length, 4);
  assert.equal(st.credential({ toString: () => 'constructor' }), undefined, 'only strings are looked up');
  await st.close();
});

test('legacyRows refuses what is not a state file', () => {
  const dir = tmp(), f = path.join(dir, 'x.json');
  assert.equal(legacyRows(f), null);
  fs.writeFileSync(f, 'not json');
  assert.equal(legacyRows(f), null);
  fs.writeFileSync(f, '[]');
  assert.deepEqual(legacyRows(f), []);
});

// A database on another machine: writes are confirmed later, and other instances' changes arrive.
function slowBackend(rows = []) {
  const table = new Map(rows.map(([k, key, v]) => [`${k} ${key}`, [k, key, v]]));
  let fail = false;
  const waiting = [];
  const write = (fn) => new Promise((resolve, reject) => waiting.push(() => { if (fail) reject(new Error('database is away')); else resolve(fn()); }));
  return {
    name: 'slow', table,
    load: async () => [...table.values()].map(([k, key, v]) => [k, key, structuredClone(v)]),
    put: (k, key, v) => write(() => table.set(`${k} ${key}`, [k, key, structuredClone(v)])),
    del: (k, key) => write(() => table.delete(`${k} ${key}`)),
    update: (k, key, v) => write(() => { if (!table.has(`${k} ${key}`)) return false; const [, , old] = table.get(`${k} ${key}`); table.set(`${k} ${key}`, [k, key, { ...old, ...structuredClone(v) }]); return true; }),
    batch: async () => {},
    close: async () => {},
    land() { for (const w of waiting.splice(0)) w(); },
    away(v) { fail = v; },
  };
}

test('a sign-in is not promised until the database has it', async () => {
  const b = slowBackend();
  const st = await State.open({ backend: b });
  const token = st.newSession('1', 'owner', ['hwk'], 1, '');
  assert.equal(st.session(token).login, 'owner', 'this instance sees it at once');
  assert.equal(await st.durable(40), false, 'but it is not confirmed yet');
  b.land();
  assert.equal(await st.durable(40), true);
  assert.equal(b.table.size, 1);
  // the database refuses: durable() says so
  b.away(true);
  st.newSession('1', 'owner', ['hwk'], 1, '');
  setTimeout(() => b.land(), 5);
  assert.equal(await st.durable(200), false);
  await st.close();
});

test('a reload or another instance\'s change never undoes a write still on its way', async () => {
  const b = slowBackend();
  const st = await State.open({ backend: b });
  const token = st.newSession('1', 'owner', ['hwk'], 1, '');
  const hash = sha(token);
  st.reloaded(await b.load());                       // the table does not have it yet
  assert.ok(st.session(token), 'kept through a reload');
  st.heard('sessions', hash, null);                  // a stale delete from elsewhere
  assert.ok(st.session(token), 'kept: ours lands later and wins');
  b.land();
  await st.durable();
  st.heard('sessions', hash, null);                  // now confirmed: another instance ended it
  assert.equal(st.session(token), null);
  // and ending one here survives a reload that still shows the row
  const t2 = st.newSession('1', 'owner', ['hwk'], 1, '');
  b.land(); await st.durable();
  const snapshot = await b.load();
  st.endSession(t2);
  st.reloaded(snapshot);
  assert.equal(st.session(t2), null, 'an ended session stays ended');
  b.land();
  await st.close();
});

test('another instance\'s records arrive whole', async () => {
  const st = await State.open({ backend: slowBackend() });
  const now = Date.now();
  st.heard('sessions', sha('remote'), { userId: '1', login: 'owner', amr: ['hwk'], createdAt: now, seenAt: now, expiresAt: now + 60e3, ua: '' });
  assert.equal(st.session('remote').login, 'owner');
  st.heard('nonsense', 'x', { a: 1 });
  st.heard('sessions', 5, { a: 1 });
  st.heard('sessions', sha('remote'), 'not an object');
  assert.equal(st.session('remote'), null, 'a record that is not an object removes it');
  await st.close();
});

// ---------- the shared store ----------
async function sharedContract(s) {
  await s.set('a', { n: 1 }, 5000);
  assert.deepEqual(await s.get('a'), { n: 1 });
  assert.deepEqual(await s.take('a'), { n: 1 });
  assert.equal(await s.take('a'), null, 'taken once');
  assert.equal(await s.get('a'), null);
  await s.set('gone', 'x', 60);
  await sleep(140);
  assert.equal(await s.get('gone'), null, 'values end with their time to live');
  await s.set('z', 1, 5000); await s.set('z', 2, 0);
  assert.equal(await s.get('z'), null, 'no time left: not kept');
  const key = `c${crypto.randomBytes(4).toString('hex')}`;
  assert.equal(await s.count(key), 0);
  assert.equal(await s.hit(key, 60e3), 1);
  assert.equal(await s.hit(key, 60e3), 2);
  assert.equal(await s.count(key), 2);
  assert.equal(await s.hit(`${key}-short`, 150), 1);
  await sleep(260);
  assert.equal(await s.count(`${key}-short`), 0, 'the window ends');
  assert.equal(await s.hit(`${key}-short`, 150), 1);
  // one value, many takers at once: exactly one gets it
  await s.set('prize', 'p', 5000);
  const got = await Promise.all(Array.from({ length: 20 }, () => s.take('prize')));
  assert.equal(got.filter(Boolean).length, 1);
}

test('the in-memory shared store keeps its contract', async () => {
  const s = memoryShared();
  await sharedContract(s);
  await s.close();
});

const REDIS = process.env.SPHERE_TEST_REDIS_URL;
test('the Redis shared store keeps the same contract', { skip: !REDIS && 'SPHERE_TEST_REDIS_URL not set' }, async () => {
  const s = await redisShared(REDIS, { prefix: `test-${crypto.randomBytes(4).toString('hex')}:` });
  try { await sharedContract(s); } finally { await s.close(); }
});

test('rate limits keep counting when the shared store is away', async () => {
  const logs = [];
  const broken = { remote: true, hit: async () => { throw new Error('down'); }, count: async () => { throw new Error('down'); } };
  const l = failover(broken, { log: (m) => logs.push(m) });
  assert.equal(await l.hit('k', 1000), 1);
  assert.equal(await l.hit('k', 1000), 2);
  assert.equal(await l.count('k'), 2);
  assert.equal(logs.length, 1, 'said once, not per request');
  await l.close();
});

const PG = process.env.SPHERE_TEST_DATABASE_URL;
test('PostgreSQL: two instances hold the same records', { skip: !PG && 'SPHERE_TEST_DATABASE_URL not set' }, async () => {
  const { openPostgres } = await import('../src/store-pg.js');
  const open = async () => {
    const st = new State(null);
    st.backend = await openPostgres(PG, { onChange: (k, key, v) => st.heard(k, key, v), onReload: (rows) => st.reloaded(rows) });
    st.reloaded(await st.backend.load());
    return st;
  };
  const a = await open(), b = await open();
  const until = async (fn, what) => { for (let i = 0; i < 1500; i++) { if (fn()) return; await sleep(20); } assert.fail(what); };
  try {
    const token = a.newSession('77', 'owner', ['hwk'], 1, '');
    assert.equal(await a.durable(), true);
    await until(() => b.session(token), 'b never heard of the session');
    b.endSession(token);
    await b.durable();
    await until(() => !a.session(token), 'a still honours a session b ended');
    // a third instance starting later reads what is there
    const kept = a.newSession('77', 'owner', ['hwk'], 1, '');
    await a.durable();
    const c = await open();
    assert.ok(c.session(kept));
    assert.equal(c.session(token), null);
    a.endSession(kept); await a.durable();
    await c.close();
  } finally { await a.close(); await b.close(); }
});

test('a key id that is already registered is never replaced', async () => {
  const st = await State.open({ dataDir: tmp() });
  const owner = { id: 'same-id', publicKey: 'owner-key', counter: 0, transports: [], userId: '1', login: 'owner', name: 'Key', createdAt: 1 };
  assert.equal(st.addCredential(owner), true);
  assert.equal(st.addCredential({ ...owner, publicKey: 'attacker-key', userId: 'm:evil' }), false);
  assert.equal(st.credential('same-id').publicKey, 'owner-key');
  assert.equal(st.credentialsOf('1').length, 1);
  assert.equal(st.addCredential({ ...owner, id: '' }), false);
  assert.equal(st.addCredential({ ...owner, id: 5 }), false);
  await st.close();
});

test('across instances one new credential id and one invite go to one request only', async () => {
  // Two instances on one table, with the database deciding (insert/take, as PostgreSQL does).
  const table = slowBackend();
  table.insert = (k, key, v) => Promise.resolve(table.table.has(`${k} ${key}`) ? false : (table.table.set(`${k} ${key}`, [k, key, v]), true));
  table.take = (k, key) => Promise.resolve(table.table.delete(`${k} ${key}`));
  const a = await State.open({ backend: table });
  const m = a.newMember('1', 'Sam', ['x.test'], 0);
  const invite = a.newInvite(m.id, 3600e3);
  table.land(); await a.durable();
  const b = await State.open({ backend: table });
  const hash = sha(invite);
  assert.ok(a.inviteByHash(hash) && b.inviteByHash(hash), 'both instances see the invite');
  const took = await Promise.all([a.takeInvite(hash), b.takeInvite(hash)]);
  assert.deepEqual(took.sort(), [false, true], 'only one of them uses it');
  const cred = { id: 'new-id', publicKey: 'k', counter: 0, transports: [], userId: `m:${m.id}`, login: 'Sam', name: 'Phone', createdAt: 1 };
  const added = await Promise.all([a.insertCredential(cred), b.insertCredential({ ...cred, publicKey: 'other' })]);
  assert.deepEqual(added.sort(), [false, true], 'only one of them adds the id');
  assert.equal(await a.insertCredential(cred), false, 'and never again');
  await a.close(); await b.close();
});

test('a "last seen" never brings back a session another instance ended', async () => {
  // Two instances on one table. B's write is slow; A ends the session meanwhile.
  const table = slowBackend();
  const a = await State.open({ backend: table });
  const token = a.newSession('1', 'owner', ['hwk'], 1, '');
  table.land(); await a.durable();
  const b = await State.open({ backend: table });
  const s = b.session(token);
  s.seenAt = 0;
  assert.ok(b.session(token), 'B writes a new "last seen" (still on its way)');
  a.endSession(token);                          // signed out on A
  b.heard('sessions', sha(token), null);        // B hears of it at once
  assert.equal(b.session(token), null, 'the removal wins over the pending change');
  table.land();                                 // B's update, then A's delete, in the order they were made
  await a.durable(); await b.durable();
  assert.equal(table.table.size, 0, 'and the row is not written back');
  b.reloaded(await table.load()); a.reloaded(await table.load());
  assert.equal(a.session(token), null);
  assert.equal(b.session(token), null);
  // The other order: the delete lands first, B never heard it, its update finds nothing.
  const t2 = a.newSession('1', 'owner', ['hwk'], 1, '');
  table.land(); await a.durable();
  b.reloaded(await table.load());
  a.endSession(t2); table.land(); await a.durable();
  b.session(t2).seenAt = 0;
  assert.ok(b.session(t2));
  table.land(); await b.durable();
  assert.equal(b.session(t2), null, 'an update that found the record gone drops it here too');
  assert.equal(table.table.size, 0);
  await a.close(); await b.close();
});

test('a removal the local database refuses is not pretended', async () => {
  const dir = tmp();
  let st = await State.open({ dataDir: dir });
  const token = st.newSession('1', 'owner', ['hwk'], 1, '');
  const real = st.backend.del;
  st.backend.del = () => { throw new Error('disk full'); };
  assert.throws(() => st.endSession(token), /disk full/);
  assert.ok(st.session(token), 'still signed in here, as it will be after a restart: the caller saw the error');
  st.backend.del = real;
  assert.equal(st.endSession(token), true);
  await st.close();
  st = await State.open({ dataDir: dir });
  assert.equal(st.session(token), null);
  await st.close();
});

test('rows of a kind the gateway does not know are ignored, not a crash', async () => {
  const st = await State.open({ backend: slowBackend() });
  st.reloaded([['constructor', 'x', { a: 1 }], ['__proto__', 'x', { a: 1 }], ['sessions', sha('ok'), { userId: '1', login: 'o', amr: [], createdAt: 1, seenAt: Date.now(), expiresAt: Date.now() + 1e5, ua: '' }]]);
  assert.ok(st.session('ok'));
  st.heard('toString', 'x', { a: 1 });
  await st.close();
});

test('PostgreSQL: a link made by scripts/enroll.mjs reaches every instance and is used by one', { skip: !PG && 'SPHERE_TEST_DATABASE_URL not set' }, async () => {
  const { spawnSync } = await import('node:child_process');
  const { openPostgres } = await import('../src/store-pg.js');
  const open = async () => {
    const st = new State(null);
    st.backend = await openPostgres(PG, { onChange: (k, key, v) => st.heard(k, key, v), onReload: (rows) => st.reloaded(rows) });
    st.reloaded(await st.backend.load());
    return st;
  };
  const a = await open(), b = await open();
  const until = async (fn, what) => { for (let i = 0; i < 1500; i++) { if (fn()) return; await sleep(20); } assert.fail(what); };
  try {
    const d = tmp(), cfg = path.join(d, 'config.json');
    fs.writeFileSync(cfg, JSON.stringify({ authHost: 'auth.test.local', allowedGithubIds: [77] }));
    const script = (...args) => spawnSync(process.execPath, [path.join(import.meta.dirname, '..', 'scripts', 'enroll.mjs'), ...args],
      { encoding: 'utf8', env: { ...process.env, SPHERE_AUTH_DATABASE_URL: PG, SPHERE_AUTH_CONFIG: cfg, SPHERE_AUTH_DATA: d } });
    const check = script('--check');
    assert.equal(check.status, 0, check.stderr);
    assert.match(check.stdout, /PostgreSQL/);
    assert.equal(a.counts().enrolls, 0, '--check makes nothing');
    const made = script('--login', 'owner');
    assert.equal(made.status, 0, made.stderr);
    const t = /https:\/\/auth\.test\.local\/enroll\?t=([A-Za-z0-9_-]{43})/.exec(made.stdout)?.[1];
    assert.ok(t, made.stdout);
    assert.equal(fs.existsSync(path.join(d, 'enroll.json')), false, 'no file when there is a database');
    const hash = sha(t);
    await until(() => a.enrollment(hash) && b.enrollment(hash), 'the instances never heard of the link');
    assert.deepEqual({ ...a.enrollment(hash), expiresAt: 0 }, { userId: '77', login: 'owner', expiresAt: 0 });
    const took = await Promise.all([a.takeEnrollment(hash), b.takeEnrollment(hash)]);
    assert.deepEqual(took.sort(), [false, true], 'exactly one instance uses it');
    await until(() => !a.enrollment(hash) && !b.enrollment(hash), 'still offered after use');
  } finally { await a.close(); await b.close(); }
});
