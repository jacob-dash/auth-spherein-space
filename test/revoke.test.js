// Taking access away ends what is already open, on both instances, and nothing written late brings it back.
// Also what happens while PostgreSQL or Redis is away: access still ends, and connections that are still allowed stay.
// Needs throwaway services: npm run test:full.
import assert from 'node:assert/strict';
import net from 'node:net';
import { after, before, test } from 'node:test';
import { State } from '../src/store.js';
import { AUTH, ENF, PASS, PG, REDIS, SESSION, SSO, TWO, post, request, sha, sleep, socket, stream, token, twoGateways, until } from './two.mjs';

const opts = { skip: !(PG && REDIS) && 'SPHERE_TEST_DATABASE_URL and SPHERE_TEST_REDIS_URL not set', timeout: 90e3 };
const API = 'api.test.local', WRITE = '/v1/translate', SCOPE = 'translate';
const now = Date.now(), DAY = 86400e3;
const T = Object.fromEntries(['stolen', 'other', 'keep', 'sam', 'guest', 'guest2', 'brief', 'pg1', 'pg2', 'redis1', 'both1', 'both2', 'crash1', 'config1', 'kim', 'late', 'every', 'flood', 'lone', 'lone2', 'slow'].map((k) => [k, token()]));
const session = (userId, amr = ['hwk'], more = {}) => ({ userId, login: 't', amr, createdAt: now, authAt: now, seenAt: now, expiresAt: now + DAY, ua: '', ...more });
const pass = (id, more = {}) => ({ id, hosts: [ENF, SSO], label: '', userId: '1', createdAt: now, expiresAt: now + DAY, uses: 0, seenAt: now, ...more });
const member = (id, hosts) => ({ id, name: id, hosts, owner: '1', webauthnId: 'AAAA', createdAt: now, expiresAt: null, seenAt: now });
const as = (t) => `${SESSION}=${t}`, guest = (t) => `${PASS}=${t}`;
const both = () => [w.A, w.B];

let w;
before(async () => {
  if (opts.skip) return;
  w = await twoGateways({ rows: {
    users: { 1: { login: 't', webauthnId: 'AAAAAAAAAAAAAAAAAAAAAA' }, 2: { login: 'u', webauthnId: 'BBBBBBBBBBBBBBBBBBBBBB' } }, credentials: [],
    sessions: Object.fromEntries([['stolen', '1'], ['other', '1'], ['keep', '2'], ['pg1', '1'], ['pg2', '1'], ['redis1', '1'], ['both1', '1'], ['both2', '1'], ['crash1', '1'], ['config1', '3'], ['flood', '2'], ['slow', '1']]
      .map(([k, u]) => [sha(T[k]), session(u)]).concat([[sha(T.sam), session('m:sam', ['passkey', 'member'])], [sha(T.kim), session('m:kim', ['passkey', 'member'])]])),
    passes: { [sha(T.guest)]: pass('g1'), [sha(T.guest2)]: pass('g2') },
    members: { sam: member('sam', [ENF, TWO]), kim: member('kim', [ENF, TWO]) },
  }, config: { apiHost: API, allowedGithubIds: [1, 2, 3] } });
});
after(() => w?.close());
const ended = (list, what, ms) => until(what, () => list.every((c) => c.closed), ms);
async function alive(list, what) { for (const c of list) { assert.equal(c.closed, false, what); if (c.echo) assert.equal(await c.echo('ping'), true, what); } }

test('signing one session out ends its open websockets and streams on both instances, and nobody else\'s', opts, async () => {
  const mine = [], others = [];
  for (const g of both()) {
    mine.push(await socket(g, ENF, as(T.stolen)), await socket(g, SSO, as(T.stolen)), await stream(g, ENF, as(T.stolen)));
    others.push(await socket(g, ENF, as(T.keep)), await socket(g, SSO), await socket(g, ENF, guest(T.guest)), await socket(g, ENF, as(T.other)), await stream(g, SSO));
  }
  assert.equal((await post(w.A, '/logout', {}, T.stolen)).status, 200);
  await ended(mine, 'the ended session\'s connections to close');
  await until('the site\'s ends to close too', () => w.up.open.size === others.length);
  await alive(others, 'a connection of someone else was cut');
  for (const c of others) c.end();
});

test('a request the site is still working on when the session ends gets the sign-in answer, not a dropped connection', opts, async () => {
  const ask = (g, host, more = {}) => request(g, host, '/slow', { ...more, headers: { cookie: as(T.slow), ...more.headers } }).catch((e) => ({ status: e.code }));
  const waiting = both().flatMap((g) => [ask(g, ENF), ask(g, SSO), ask(g, ENF, { headers: { accept: 'text/html' } }), ask(g, ENF, { method: 'POST', body: 'x' })]);
  const other = request(w.A, ENF, '/slow', { headers: { cookie: as(T.keep) } }).then((r) => r.status, () => 'cut');
  await until('the site to have them all', () => w.up.open.size === waiting.length + 1);
  assert.equal((await post(w.A, '/logout', {}, T.slow)).status, 200);
  const got = await Promise.all(waiting);
  assert.deepEqual(got.map((r) => r.status), [401, 401, 303, 401, 401, 401, 303, 401]);
  assert.match(got[2].headers.location, /\/login\?rd=/);
  await until('the site to be told that nobody waits for them', () => w.up.open.size === 1);
  for (const o of w.up.open) o.end('late');
  assert.equal(await other, 200, 'someone else\'s request was touched');
  for (const g of both()) assert.equal((await request(g, SSO, '/')).status, 200);
});

test('turning a guest link off, and taking one app from a member, end exactly those connections', opts, async () => {
  const off = [], enf = [], stay = [];
  for (const g of both()) {
    off.push(await socket(g, ENF, guest(T.guest)), await stream(g, SSO, guest(T.guest)));
    enf.push(await socket(g, ENF, as(T.sam)));
    stay.push(await socket(g, TWO, as(T.sam)), await socket(g, ENF, guest(T.guest2)));
  }
  assert.equal((await post(w.B, '/api/passes/end', { id: 'g1' }, T.other)).status, 200);
  await ended(off, 'the guest link\'s connections to close');
  assert.equal((await post(w.A, '/api/members/update', { id: 'sam', hosts: [TWO] }, T.other)).status, 200);
  await ended(enf, 'the member\'s connections to the removed app to close');
  await alive(stay, 'the member\'s other app, or another guest link, was cut');
  assert.equal((await post(w.A, '/api/members/remove', { id: 'sam' }, T.other)).status, 200);
  await ended(stay.filter((_, i) => i % 2 === 0), 'the removed member\'s connections to close');
  await alive(stay.filter((_, i) => i % 2 === 1), 'another guest link was cut');
  for (const c of stay) c.end();
});

test('an app taken from a member and given back works again on both instances, and stays', opts, async () => {
  const c = [];
  for (const [i, g] of [...both(), ...both()].entries()) {
    const old = await socket(g, ENF, as(T.kim));
    assert.equal((await post(both()[i % 2], '/api/members/update', { id: 'kim', hosts: [TWO] }, T.other)).status, 200);
    await ended([old], 'the member\'s connection to the removed app to close');
    // Given back by the other instance: the first one's removal is still in Redis then.
    assert.equal((await post(both()[(i + 1) % 2], '/api/members/update', { id: 'kim', hosts: [ENF, TWO] }, T.other)).status, 200);
    for (const h of both()) await until('the app to work again', async () => (await request(h, ENF, '/', { headers: { cookie: as(T.kim) } })).status === 200, 5000);
    c.push(await socket(w.A, ENF, as(T.kim)), await socket(w.B, ENF, as(T.kim)));
    await sleep(3000);
    await alive(c.splice(0), 'access given back was cut again');
  }
});

test('a session that runs out ends its connections', opts, async () => {
  await w.db.query('INSERT INTO sphere_state (kind, key, value) VALUES ($1, $2, $3)', ['sessions', sha(T.brief), session('1', ['hwk'], { expiresAt: Date.now() + 10e3 })]);
  await w.db.query("SELECT pg_notify('sphere_state', $1)", [JSON.stringify({ o: 'test', k: 'sessions', key: sha(T.brief) })]);
  await until('both to know the session', async () => (await request(w.A, ENF, '/', { headers: { cookie: as(T.brief) } })).status === 200
    && (await request(w.B, ENF, '/', { headers: { cookie: as(T.brief) } })).status === 200, 9000);
  const c = [await socket(w.A, ENF, as(T.brief)), await stream(w.B, ENF, as(T.brief))];
  await ended(c, 'the expired session\'s connections to close', 20e3);
});

test('a config change that takes access away ends those connections; one that does not, cuts nothing', opts, async () => {
  const c = [await socket(w.A, ENF, as(T.config1)), await socket(w.B, ENF, as(T.config1))], stay = [await socket(w.A, ENF, as(T.keep)), await socket(w.B, SSO)];
  const loads = (g) => g.output.split(' loaded (').length;
  for (const g of both()) { const n = loads(g); g.configure((x) => { x.sessionDays = 13; }); await until('the reload', () => loads(g) > n); }
  await sleep(300);
  await alive([...c, ...stay], 'a harmless config change cut a connection');
  for (const g of both()) g.configure((x) => { x.allowedGithubIds = [1, 2]; });
  await ended(c, 'the removed owner\'s connections to close');
  await alive(stay, 'someone else was cut');
  for (const s of stay) s.end();
});

test('PostgreSQL away for one instance: a sign-out on the other still ends its connections there, and nothing else', opts, async () => {
  const gone = await socket(w.B, ENF, as(T.pg1)), stay = [await socket(w.B, ENF, as(T.keep)), await socket(w.B, SSO)];
  await w.B.pg.cut();
  try {
    assert.equal((await post(w.A, '/logout', {}, T.pg1)).status, 200);
    await ended([gone], 'B to hear of the sign-out while its database is away', 8000);
    assert.equal((await request(w.B, ENF, '/', { headers: { cookie: as(T.pg1) } })).status, 401);
    await alive(stay, 'the outage cut a valid connection');
  } finally { await w.B.pg.up(); }
  await sleep(1500);
  await alive(stay, 'the recovery cut a valid connection');
  for (const s of stay) s.end();
});

test('PostgreSQL away for both: a sign-out is refused as not confirmed, holds on both at once, and lands later', opts, async () => {
  const gone = [await socket(w.A, ENF, as(T.both1)), await socket(w.B, ENF, as(T.both1))], stay = [await socket(w.A, ENF, as(T.keep)), await socket(w.B, ENF, as(T.keep))];
  await w.A.pg.cut(); await w.B.pg.cut();
  try {
    assert.equal((await post(w.A, '/logout', {}, T.both1)).status, 503, 'not promised');
    await ended(gone, 'both instances to end it anyway', 8000);
    assert.equal((await request(w.B, ENF, '/', { headers: { cookie: as(T.both1) } })).status, 401);
    await alive(stay, 'the outage cut a valid connection');
  } finally { await w.A.pg.up(); await w.B.pg.up(); }
  await until('the removal to land', async () => await w.row('sessions', sha(T.both1)) === null, 20e3);
  await sleep(1500);   // B reads the table again
  assert.equal((await request(w.B, ENF, '/', { headers: { cookie: as(T.both1) } })).status, 401, 'and it stays out');
  await alive(stay, 'the recovery cut a valid connection');
  for (const s of stay) s.end();
});

test('Redis away: a sign-out still reaches the other instance, and valid connections stay', opts, async () => {
  const gone = await socket(w.B, ENF, as(T.redis1)), stay = await socket(w.B, ENF, as(T.keep));
  await w.A.redis.cut(); await w.B.redis.cut();
  try {
    assert.equal((await post(w.A, '/logout', {}, T.redis1)).status, 200);
    await ended([gone], 'B to hear of the sign-out');
    await sleep(2500);
    await alive([stay], 'Redis being away cut a valid connection');
  } finally { await w.A.redis.up(); await w.B.redis.up(); stay.end(); }
});

test('an instance that dies with a sign-out still waiting: the other one writes it', opts, async () => {
  const gone = await socket(w.B, ENF, as(T.crash1));
  await w.A.pg.cut();
  try {
    assert.equal((await post(w.A, '/logout', {}, T.crash1)).status, 503);
    await ended([gone], 'B to end it', 8000);
    await w.A.kill();
  } finally { await w.A.pg.up(); }
  await until('B to finish the removal', async () => await w.row('sessions', sha(T.crash1)) === null, 20e3);
  await w.A.start();
  assert.equal((await request(w.A, ENF, '/', { headers: { cookie: as(T.crash1) } })).status, 401);
});

test('"sign out everywhere" also ends a session this instance has not heard of yet', opts, async () => {
  // Written by "another instance" without a word to these two.
  await w.db.query('INSERT INTO sphere_state (kind, key, value) VALUES ($1, $2, $3)', ['sessions', sha(T.lone), session('1')]);
  assert.equal((await post(w.A, '/logout-all', {}, T.other)).status, 200);
  assert.equal(await w.row('sessions', sha(T.lone)), null);
  assert.ok(await w.row('sessions', sha(T.keep)), 'another account\'s session stays');
});

test('signing out on an instance that has not heard of the session still ends it everywhere', opts, async () => {
  const known = async (g) => (await request(g, ENF, '/', { headers: { cookie: as(T.late) } })).status === 200;
  await w.B.pg.cut();
  try {
    await sleep(500);
    await w.db.query('INSERT INTO sphere_state (kind, key, value) VALUES ($1, $2, $3)', ['sessions', sha(T.late), session('1')]);
    await w.db.query("SELECT pg_notify('sphere_state', $1)", [JSON.stringify({ o: 'test', k: 'sessions', key: sha(T.late) })]);
    await until('A to know the session', () => known(w.A), 15e3);
    const c = await socket(w.A, ENF, as(T.late));
    assert.equal((await post(w.B, '/logout', {}, T.late)).status, 503, 'not promised: B cannot reach the database');
    await ended([c], 'the session\'s connection on A to close', 15e3);
    assert.equal(await known(w.A), false);
  } finally { await w.B.pg.up(); }
  await until('the session to be gone from the database', async () => !(await w.row('sessions', sha(T.late))), 15e3);
  assert.equal(await known(w.B), false);
});

test('an API call still running ends when its key is revoked or loses a scope the call needs', opts, async () => {
  // The body never finishes, so the call stays open for as long as it is allowed to (the body limit is 15 s).
  const call = (g, key) => new Promise((resolve) => {
    const c = net.connect(g.port, '127.0.0.1', () => { c.write(`POST ${WRITE} HTTP/1.1\r\nhost: ${API}\r\nauthorization: Bearer ${key}\r\ncontent-type: application/json\r\ncontent-length: 50\r\n\r\n{`); setTimeout(() => resolve(r), 400); });
    const r = { closed: false, end: () => c.destroy() };
    c.on('close', () => { r.closed = true; }); c.on('error', () => {}); c.on('data', (d) => { r.got = String(d).split('\r\n')[0]; });
  });
  const make = async (scopes) => {
    const r = JSON.parse((await post(w.A, '/api/apikeys/create', { name: 'k', scopes, days: 0 }, T.keep)).body);
    assert.ok(r.key, JSON.stringify(r));
    // Asked on the owner's page: trying the key itself before B has heard of it counts as a wrong key there.
    await until('B to know the key', async () => (await request(w.B, AUTH, '/api/me', { headers: { cookie: as(T.keep) } })).body.includes(`"hint":"${r.key.slice(-4)}"`), 12e3);
    const st = await request(w.B, API, '/v1/me', { headers: { authorization: `Bearer ${r.key}` } });
    assert.equal(st.status, 200, st.body);
    return { key: r.key, id: (await w.row('apikeys', sha(r.key))).id };
  };
  const one = await make([SCOPE, 'write', 'health']), two = await make([SCOPE, 'write', 'health']);
  const c1 = await call(w.B, one.key), c2 = await call(w.B, two.key), c3 = await call(w.A, two.key);
  assert.deepEqual([c1.got, c2.got, c3.got], [undefined, undefined, undefined], 'still running');
  assert.equal((await post(w.A, '/api/apikeys/revoke', { id: one.id }, T.keep)).status, 200);
  await ended([c1], 'the revoked key\'s call to end', 10e3);
  await alive([c2, c3], 'another key\'s call was cut');
  assert.equal((await post(w.A, '/api/apikeys/edit', { id: two.id, scopes: [SCOPE, 'write'] }, T.keep)).status, 200);
  await sleep(1500);
  await alive([c2, c3], 'the call does not need the scope that went');
  assert.equal((await post(w.A, '/api/apikeys/edit', { id: two.id, scopes: ['health'] }, T.keep)).status, 200);
  await ended([c2, c3], 'the narrowed key\'s calls to end', 10e3);
});

test('made-up sessions "signed out" in a flood are turned away, and real sign-outs still work', opts, async () => {
  const from = (tok) => request(w.A, AUTH, '/logout', { method: 'POST', body: '{}', headers: { origin: `https://${AUTH}`, 'content-type': 'application/json', cookie: as(tok), 'cf-connecting-ip': '203.0.113.99' } });
  const got = [];
  for (let i = 0; i < 45; i++) got.push((await from(token())).status);
  assert.equal(got[0], 200);
  assert.equal(got.at(-1), 429);
  assert.equal((await from(T.flood)).status, 200, 'a session that exists ends all the same');
  assert.equal((await request(w.A, ENF, '/', { headers: { cookie: as(T.flood) } })).status, 401);
});

test('"sign out everywhere" ends open connections on both instances', opts, async () => {
  await w.db.query('INSERT INTO sphere_state (kind, key, value) VALUES ($1, $2, $3)', ['sessions', sha(T.every), session('2')]);
  await w.db.query("SELECT pg_notify('sphere_state', $1)", [JSON.stringify({ o: 'test', k: 'sessions', key: sha(T.every) })]);
  for (const g of both()) await until('both to know the session', async () => (await request(g, ENF, '/', { headers: { cookie: as(T.every) } })).status === 200, 15e3);
  const c = [];
  for (const g of both()) c.push(await socket(g, ENF, as(T.every)), await stream(g, ENF, as(T.every)));
  assert.equal((await post(w.A, '/logout-all', {}, T.every)).status, 200);
  await ended(c, 'the connections to close', 15e3);
});

// ---------- the store alone: late writes ----------
async function states() {
  const { openPostgres } = await import('../src/store-pg.js');
  const { default: pg } = await import('pg');
  const holder = new pg.Client({ connectionString: PG });
  await holder.connect();
  const open = async () => {
    const st = new State(null);
    st.backend = await openPostgres(PG, { onChange: (k, key, v) => st.heard(k, key, v), onReload: (rows) => st.reloaded(rows) });
    st.reloaded(await st.backend.load());
    return st;
  };
  return { a: await open(), b: await open(), holder };
}

test('a late "last used" cannot bring back a scope or an app that was taken away meanwhile', opts, async () => {
  const { a, b, holder } = await states();
  try {
    const key = a.newApiKey('1', 'k', ['health', 'write'], 0), m = a.newMember('1', 'Sam', [ENF, TWO], 0);
    a.user('holder', 'x');
    await a.durable();
    await until('b to know them', () => b.apiKey(key) && b.member(m.id) && b.d.users.has('holder'));
    // B's writes wait behind one that is stuck, holding what it knew when they were made.
    await holder.query('BEGIN');
    await holder.query("SELECT 1 FROM sphere_state WHERE kind = 'users' AND key = 'holder' FOR UPDATE");
    b.user('holder', 'y');
    await sleep(100);
    b.touchApiKey(b.apiKey(key), '/v1/me');
    b.touchMember(b.member(m.id));
    const id = a.apiKey(key).id;
    a.editApiKey('1', id, { scopes: ['health'] });
    a.updateMember('1', m.id, { hosts: [TWO] });
    assert.equal(await a.durable(), true, 'reported as done');
    await until('b to hear of it', () => b.apiKey(key).scopes.length === 1 && b.member(m.id).hosts.length === 1);
    await holder.query('COMMIT');
    assert.equal(await b.durable(), true);
    const rows = Object.fromEntries((await a.backend.load()).map(([k, kk, v]) => [`${k} ${kk}`, v]));
    assert.deepEqual(rows[`apikeys ${sha(key)}`].scopes, ['health'], 'in the database');
    assert.deepEqual(rows[`members ${m.id}`].hosts, [TWO]);
    assert.ok(rows[`apikeys ${sha(key)}`].lastUsedAt, 'the use itself is recorded');
    await sleep(300);
    for (const st of [a, b]) { assert.deepEqual(st.apiKey(key).scopes, ['health']); assert.deepEqual(st.member(m.id).hosts, [TWO]); }
  } finally { await holder.end(); await a.close(); await b.close(); }
});

test('a removal that waited in a queue does not undo what was allowed after it', opts, async () => {
  const { a, b, holder } = await states();
  try {
    const m = a.newMember('1', 'Sam', [ENF, TWO], 0), key = a.newApiKey('1', 'k', ['health', 'write'], 0), old = a.newSession('9', 't', ['hwk'], 1, '');
    a.user('holder', 'x');
    await a.durable();
    await until('b to know them', () => b.member(m.id) && b.apiKey(key) && b.session(old) && b.d.users.has('holder'));
    await holder.query('BEGIN');
    await holder.query("SELECT 1 FROM sphere_state WHERE kind = 'users' AND key = 'holder' FOR UPDATE");
    a.user('holder', 'z');
    await sleep(100);
    a.endAllSessions('9');
    a.updateMember('1', m.id, { hosts: [TWO] });
    a.editApiKey('1', a.apiKey(key).id, { scopes: ['health'] });
    assert.equal(await a.durable(300), false, 'not confirmed');
    await sleep(20);
    // Later, on the other instance: a new sign-in, the app and the scope given back.
    const fresh = b.newSession('9', 't', ['hwk'], 1, '');
    b.updateMember('1', m.id, { hosts: [ENF, TWO] });
    b.editApiKey('1', b.apiKey(key).id, { scopes: ['health', 'write'] });
    assert.equal(await b.durable(), true);
    await holder.query('COMMIT');
    assert.equal(await a.durable(15e3), true);
    await sleep(500);
    const rows = Object.fromEntries((await a.backend.load()).map(([k, kk, v]) => [`${k} ${kk}`, v]));
    assert.ok(rows[`sessions ${sha(fresh)}`], 'the later sign-in stays');
    assert.ok(!rows[`sessions ${sha(old)}`], 'the earlier one is gone');
    assert.deepEqual(rows[`members ${m.id}`].hosts, [ENF, TWO]);
    assert.deepEqual(rows[`apikeys ${sha(key)}`].scopes, ['health', 'write']);
    await until('both to hear of the later sign-in', () => a.session(fresh) && b.session(fresh));   // slower on a full PC
    for (const st of [a, b]) {
      assert.ok(st.session(fresh)); assert.equal(st.session(old), null);
      assert.deepEqual(st.member(m.id).hosts, [ENF, TWO]); assert.deepEqual(st.apiKey(key).scopes, ['health', 'write']);
    }
    // The same through Redis: an old narrowing, replayed or adopted, changes nothing any more.
    const gone = { kind: 'members', key: m.id, fields: { hosts: [TWO], reachAt: Date.now() - 60e3 } };
    b.setForeign(new Map([[`members ${m.id}`, gone]]));
    assert.deepEqual(b.member(m.id).hosts, [ENF, TWO]);
    b.setForeign(new Map());
    b.adopt(gone);
    await b.durable();
    assert.deepEqual((await b.backend.load()).find(([, k]) => k === m.id)[2].hosts, [ENF, TWO]);
    // A newer one counts, and is written.
    b.adopt({ ...gone, fields: { hosts: [TWO], reachAt: Date.now() + 1000 } });
    await b.durable();
    assert.deepEqual((await b.backend.load()).find(([, k]) => k === m.id)[2].hosts, [TWO]);
  } finally { await holder.end(); await a.close(); await b.close(); }
});
