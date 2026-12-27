// Signing in for real (a software security key), a gateway restart, and two gateway instances
// behind one name sharing PostgreSQL and Redis. The two-instance tests run only when
// SPHERE_TEST_DATABASE_URL and SPHERE_TEST_REDIS_URL name throwaway servers.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const AUTH = 'auth.test.local', ENF = 'enf.test.local', ORIGIN = `https://${AUTH}`;
const SQLITE_FLAG = process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--experimental-sqlite', '--disable-warning=ExperimentalWarning'] : [];
const sha = (s) => crypto.createHash('sha256').update(s).digest();
const b64 = (b) => Buffer.from(b).toString('base64url');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

// A security key in software: an ES256 credential that signs WebAuthn assertions.
function securityKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const cose = Buffer.concat([Buffer.from('a5010203262001215820', 'hex'), Buffer.from(jwk.x, 'base64url'),
    Buffer.from('225820', 'hex'), Buffer.from(jwk.y, 'base64url')]);
  const id = b64(crypto.randomBytes(16));
  let counter = 0;
  return {
    id, publicKey: b64(cose),
    assert(challenge, { origin = ORIGIN, rpId = 'test.local' } = {}) {
      const n = Buffer.alloc(4); n.writeUInt32BE(++counter);
      const authData = Buffer.concat([sha(rpId), Buffer.from([0x05]), n]);   // user present + verified
      const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin, crossOrigin: false }));
      const signature = crypto.sign('sha256', Buffer.concat([authData, sha(clientData)]), privateKey);
      return { id, rawId: id, type: 'public-key', clientExtensionResults: {},
        response: { authenticatorData: b64(authData), clientDataJSON: b64(clientData), signature: b64(signature) } };
    },
  };
}

const upstreamSeen = [];
let upstream, up;
const dirs = [], gateways = [];
before(async () => {
  upstream = http.createServer((req, res) => { upstreamSeen.push(req.headers); res.end('site'); });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  up = `http://127.0.0.1:${upstream.address().port}`;
});
after(() => { for (const g of gateways) g.proc.kill(); upstream?.close(); for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });

const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-scale-test-')); dirs.push(d); return d; };
function seed(key) {
  const now = Date.now();
  return { users: { 1: { login: 't', webauthnId: 'AAAAAAAAAAAAAAAAAAAAAA' } },
    credentials: [{ id: key.id, publicKey: key.publicKey, counter: 0, transports: [], userId: '1', login: 't', name: 'Key', createdAt: now }] };
}
// `more`: extra top-level config (a test's own "security" settings). The waits after failed
// sign-ins are short here unless a test asks for them.
async function gateway(dir, env = {}, more = {}) {
  const port = await freePort();
  fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ domain: 'test.local', authHost: AUTH, port, sessionDays: 14, allowedGithubIds: [1],
    security: { slowMs: 10 }, sites: [{ host: ENF, name: 'Enf', upstream: up, mode: 'enforce', assertion: 'v2', guests: true }], ...more }));
  const g = { port, dir, output: '' };
  g.proc = spawn(process.execPath, [...SQLITE_FLAG, 'src/server.js'], { cwd: ROOT,
    env: { ...process.env, SPHERE_AUTH_CONFIG: path.join(dir, 'config.json'), SPHERE_AUTH_DATA: dir, SPHERE_AUTH_LOG_FLUSH_MS: '50', ...env } });
  g.proc.stdout.on('data', (d) => { g.output += d; });
  g.proc.stderr.on('data', (d) => { g.output += d; });
  await new Promise((resolve, reject) => {
    const t = setInterval(() => { if (g.output.includes('sphere-auth on')) { clearInterval(t); resolve(); } }, 30);
    g.proc.once('exit', (c) => { clearInterval(t); reject(new Error(`gateway exited ${c}: ${g.output}`)); });
  });
  gateways.push(g);
  return g;
}
const stop = (g) => new Promise((resolve) => { g.proc.removeAllListeners('exit'); g.proc.once('exit', resolve); g.proc.kill(); });

function request(g, host, p, { method = 'GET', headers = {}, body, ip } = {}) {
  return new Promise((resolve, reject) => {
    const rq = http.request({ host: '127.0.0.1', port: g.port, path: p, method,
      headers: { host, ...(ip ? { 'cf-connecting-ip': ip } : {}), ...headers } }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: b }));
    });
    rq.on('error', reject);
    rq.end(body);
  });
}
const post = (g, p, body, cookie, ip) => request(g, AUTH, p, { method: 'POST', body: JSON.stringify(body || {}), ip,
  headers: { origin: ORIGIN, 'content-type': 'application/json', ...(cookie ? { cookie } : {}) } });
const cookieOf = (r, name) => {
  const c = [].concat(r.headers['set-cookie'] || []).find((x) => x.startsWith(`${name}=`) && !/Max-Age=0/.test(x));
  return c ? decodeURIComponent(c.split(';')[0].slice(name.length + 1)) : null;
};
const FLOW = '__Host-sphere-flow', SESSION = '__Secure-sphere', DEVICE = '__Host-sphere-device';
const asOwner = (token) => ({ headers: { cookie: `${SESSION}=${token}` } });
const until = async (fn, what) => { for (let i = 0; i < 1500; i++) { if (await fn()) return; await sleep(20); } assert.fail(what); };

// The two halves of a key sign-in, each on the gateway instance given.
async function challenge(g, ip) {
  const r = await post(g, '/webauthn/login/options', {}, null, ip);
  assert.equal(r.status, 200, r.body);
  return { flow: cookieOf(r, FLOW), challenge: JSON.parse(r.body).challenge };
}
const answer = (g, flow, assertion, ip) => post(g, '/webauthn/login/verify', assertion, `${FLOW}=${flow}`, ip);
async function signIn(key, a, b = a) {
  const c = await challenge(a);
  const assertion = key.assert(c.challenge);
  const r = await answer(b, c.flow, assertion);
  assert.equal(r.status, 200, r.body);
  return { token: cookieOf(r, SESSION), flow: c.flow, assertion };
}

test('a security key signs in once per challenge; a replayed answer is refused', async () => {
  const key = securityKey(), dir = tmp();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify(seed(key)));
  const g = await gateway(dir);
  assert.equal((await request(g, ENF, '/x')).status, 401);
  const { token, flow, assertion } = await signIn(key, g);
  assert.ok(token);
  assert.equal((await request(g, ENF, '/x', asOwner(token))).status, 200);
  assert.ok(upstreamSeen.at(-1)['x-sphere-auth'], 'the site gets the assertion');
  // the same answer again, with the same flow cookie
  assert.equal((await answer(g, flow, assertion)).status, 400);
  // an answer to a challenge from another flow
  const c1 = await challenge(g), c2 = await challenge(g);
  assert.equal((await answer(g, c1.flow, key.assert(c2.challenge))).status, 400);
  // an answer made for another origin
  const c3 = await challenge(g);
  assert.equal((await answer(g, c3.flow, key.assert(c3.challenge, { origin: 'https://evil.test.local' }))).status, 400);
  // a key nobody registered
  const c4 = await challenge(g);
  assert.equal((await answer(g, c4.flow, securityKey().assert(c4.challenge))).status, 400);
  // two answers to one challenge at the same moment: one session at most
  const c5 = await challenge(g), a5 = key.assert(c5.challenge);
  const both = await Promise.all([answer(g, c5.flow, a5), answer(g, c5.flow, a5)]);
  assert.deepEqual(both.map((r) => r.status).sort(), [200, 400]);
  await stop(g);
});

test('sessions, keys and counters survive a gateway restart; state.json is set aside', async () => {
  const key = securityKey(), dir = tmp();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify(seed(key)));
  let g = await gateway(dir);
  const { token } = await signIn(key, g);
  const ended = (await signIn(key, g)).token;
  assert.equal((await post(g, '/logout', {}, `${SESSION}=${ended}`)).status, 200);
  await stop(g);
  assert.equal(fs.existsSync(path.join(dir, 'state.json')), false);
  assert.equal(fs.existsSync(path.join(dir, 'state.before-sqlite.json')), true);
  assert.equal(fs.existsSync(path.join(dir, 'state.db')), true);
  g = await gateway(dir);
  assert.match(g.output, /store: sqlite, shared: memory/);
  assert.equal((await request(g, ENF, '/x', asOwner(token))).status, 200, 'still signed in');
  assert.equal((await request(g, ENF, '/x', asOwner(ended))).status, 401, 'a signed-out session stays out');
  const me = JSON.parse((await request(g, AUTH, '/api/me', asOwner(token))).body);
  assert.equal(me.keys.length, 1);
  assert.ok(me.keys[0].lastUsedAt, 'the key remembers its last use');
  assert.equal((await signIn(key, g)).token.length, 43, 'the key still signs in (its counter was kept)');
  await stop(g);
});

test('a device code signs a TV in once, after a key session approves it', async () => {
  const key = securityKey(), dir = tmp();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify(seed(key)));
  const g = await gateway(dir);
  const { token } = await signIn(key, g);
  const tv = await request(g, AUTH, '/device/start', { ip: '203.0.113.9' });
  const code = JSON.parse(tv.body).code, device = `${DEVICE}=${cookieOf(tv, DEVICE)}`;
  const poll = (cookie = device) => request(g, AUTH, '/device/poll', { headers: { cookie }, ip: '203.0.113.9' });
  assert.deepEqual(JSON.parse((await poll()).body), { waiting: true });
  assert.equal((await poll(`${DEVICE}=${b64(crypto.randomBytes(24))}`)).status, 410, 'the code alone is not enough: it needs the device cookie');
  assert.equal((await post(g, '/api/device/check', { code }, `${SESSION}=${token}`)).status, 200);
  assert.equal((await post(g, '/api/device/approve', { code }, `${SESSION}=${token}`)).status, 200);
  assert.equal((await post(g, '/api/device/approve', { code }, `${SESSION}=${token}`)).status, 404, 'approved once');
  const two = await Promise.all([poll(), poll()]);
  assert.deepEqual(two.map((r) => r.status).sort(), [200, 410], 'collected once');
  const tvToken = cookieOf(two.find((r) => r.status === 200), SESSION);
  assert.equal((await request(g, ENF, '/x', asOwner(tvToken))).status, 200);
  assert.equal((await post(g, '/logout-all', {}, `${SESSION}=${tvToken}`)).status, 403, 'a device session cannot manage the account');
  await stop(g);
});

test('five wrong keys from one address and it is locked out for a quarter of an hour; wrong links never lock it', async () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify(seed(securityKey())));
  const g = await gateway(dir, {}, { security: { slowMs: 0 } });
  const bad = async (ip) => { const c = await challenge(g, ip); return answer(g, c.flow, securityKey().assert(c.challenge), ip); };
  for (let i = 0; i < 5; i++) assert.equal((await bad('203.0.113.50')).status, 400);
  const held = await bad('203.0.113.50');
  assert.equal(held.status, 429);
  const wait = Number(held.headers['retry-after']);
  assert.ok(wait > 14 * 60 && wait <= 15 * 60, `Retry-After ${held.headers['retry-after']}`);
  assert.match(held.body, /about 15 minutes/);
  assert.equal((await bad('203.0.113.51')).status, 400, 'another address is not held back');
  // A guest link someone made for that address still opens while it is locked out of signing in.
  const link = (ip) => request(g, AUTH, `/pass/${b64(crypto.randomBytes(32))}`, { ip });
  assert.equal((await link('203.0.113.50')).status, 410, 'a dead link answers as itself, not 429');
  // Dead links from an address, however many (a neighbour behind the same public address, an old
  // bookmark), never lock it out of anything: not links, not signing in, not the enrolment link.
  for (let i = 0; i < 8; i++) assert.equal((await link('203.0.113.52')).status, 410);
  const cb = await request(g, AUTH, '/auth/github/callback?state=x&code=y', { ip: '203.0.113.52' });
  assert.equal(cb.status, 400, `signing in is not held: ${cb.status}`);
  assert.equal((await request(g, AUTH, `/enroll?t=${b64(crypto.randomBytes(32))}`, { ip: '203.0.113.52' })).status, 400, 'the enrolment link is not held');
  assert.equal((await bad('203.0.113.52')).status, 400);
  await stop(g);
});

test('a page on another site cannot lock the address of whoever visits it out of signing in, or use up its device codes', async () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify(seed(securityKey())));
  const g = await gateway(dir);
  // Five junk guest links, loaded the way an <img> on another site would make the visitor's browser load them.
  const asImage = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'image' };
  for (let i = 0; i < 5; i++) assert.equal((await request(g, AUTH, `/pass/${b64(crypto.randomBytes(32))}`, { ip: '203.0.113.60', headers: asImage })).status, 410);
  // The visitor then signs in from that address: not held back.
  const cb = await request(g, AUTH, '/auth/github/callback?state=x&code=y', { ip: '203.0.113.60', headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' } });
  assert.equal(cb.status, 400, `not 429: ${cb.status} ${cb.headers['retry-after'] || ''}`);
  // And another site's page cannot ask for device codes in the visitor's name.
  const dc = await request(g, AUTH, '/device/start', { ip: '203.0.113.60', headers: asImage });
  assert.equal(dc.status, 403);
  assert.equal(dc.headers['set-cookie'], undefined);
  assert.equal((await request(g, AUTH, '/device/start', { ip: '203.0.113.60', headers: { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' } })).status, 200, 'the sign-in page itself may');
  assert.equal((await request(g, AUTH, '/device/start', { ip: '203.0.113.61' })).status, 200, 'a TV browser without fetch metadata may');
  await stop(g);
});

// The whole path a real sign-in takes: logged with who, where from and where to; a failed key
// check counts against the account; the owner's portal lists both.
test('sign-ins are logged, good and bad, and the portal shows them to the owner', async () => {
  const key = securityKey(), dir = tmp(), outbox = tmp();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify(seed(key)));
  let g = await gateway(dir, { SPHERE_AUTH_ALERT_OUTBOX: outbox });
  const ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140.0 Safari/537.36';
  const from = (ip) => ({ ip, headers: { origin: ORIGIN, 'content-type': 'application/json', 'user-agent': ua, 'cf-ipcountry': 'NL' } });
  const tryKey = async (ip, make) => {
    const o = await request(g, AUTH, '/webauthn/login/options', { method: 'POST', body: JSON.stringify({ rd: `https://${ENF}/page` }), ...from(ip) });
    const flow = cookieOf(o, FLOW), f = from(ip);
    f.headers.cookie = `${FLOW}=${flow}`;
    return request(g, AUTH, '/webauthn/login/verify', { method: 'POST', body: JSON.stringify(make(JSON.parse(o.body).challenge)), ...f });
  };
  // the first sign-in ever: its address is learned, nothing to compare it with
  const first = await tryKey('203.0.113.80', (c) => key.assert(c));
  assert.equal(first.status, 200, first.body);
  const token = cookieOf(first, SESSION);
  // a key check that does not pass (signed for another origin), from somewhere else
  assert.equal((await tryKey('203.0.113.81', (c) => key.assert(c, { origin: 'https://evil.test.local' }))).status, 400);
  // and a sign-in from a third address: new for this account
  assert.equal((await tryKey('203.0.113.82', (c) => key.assert(c))).status, 200);

  const me = JSON.parse((await request(g, AUTH, '/api/me', asOwner(token))).body);
  assert.equal(me.signinsFailed, 1);
  const [newest, failed, oldest] = me.signins;
  assert.deepEqual({ outcome: oldest.outcome, user: oldest.user, ip: oldest.ip, country: oldest.country, device: oldest.device, site: oldest.site, flags: oldest.flags },
    { outcome: 'success', user: 't', ip: '203.0.113.80', country: 'NL', device: 'Chrome on Windows', site: ENF, flags: [] });
  assert.equal(oldest.method, 'Security key');
  assert.deepEqual({ outcome: failed.outcome, user: failed.user, ip: failed.ip, reason: failed.reason },
    { outcome: 'failure', user: 't', ip: '203.0.113.81', reason: 'the key check did not pass' });
  assert.deepEqual(newest.flags, ['new_address']);
  assert.ok(Math.abs(newest.at - Date.now()) < 60e3, 'a timestamp');
  // nothing secret in what the portal is given
  assert.doesNotMatch(JSON.stringify(me.signins), new RegExp(`${key.id}|${token}`));

  // the new address reached the outbox as one message in Nova's format
  const files = fs.readdirSync(outbox).filter((f) => /^msg-\d+\.json$/.test(f));
  assert.equal(files.length, 1, fs.readdirSync(outbox).join(', '));
  const msg = JSON.parse(fs.readFileSync(path.join(outbox, files[0]), 'utf8'));
  assert.match(msg.text, /^\*\*New address\*\*: t signed in from 203\.0\.113\.82 \(NL\)/);
  assert.equal(msg.kind, 'security');

  // the log is in the store: still there after a restart, and readable from the command line
  await stop(g);
  g = await gateway(dir);
  assert.equal(JSON.parse((await request(g, AUTH, '/api/me', asOwner(token))).body).signins.length, 3);
  await stop(g);
  const cli = spawnSync(process.execPath, [...SQLITE_FLAG, 'scripts/signins.mjs', '--failed', '--json'],
    { cwd: ROOT, env: { ...process.env, SPHERE_AUTH_DATA: dir }, encoding: 'utf8' });
  assert.equal(cli.status, 0, cli.stderr);
  const line = JSON.parse(cli.stdout.trim());
  assert.deepEqual({ outcome: line.outcome, user: line.user, ip: line.ip, ua: line.ua, site: line.site, reason: line.reason },
    { outcome: 'failure', user: 't', ip: '203.0.113.81', ua, site: ENF, reason: 'key_check_failed' });
});

test('failed key checks lock the account, whatever address they come from; the key itself still signs in', async () => {
  const key = securityKey(), dir = tmp(), outbox = tmp();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify(seed(key)));
  const g = await gateway(dir, { SPHERE_AUTH_ALERT_OUTBOX: outbox }, { security: { slowMs: 0, lockAfter: 4, alertAfter: 2, lockMinutes: [0.02] } });
  const attempt = async (ip, good) => {
    const c = await challenge(g, ip);
    return answer(g, c.flow, key.assert(c.challenge, good ? {} : { origin: 'https://evil.test.local' }), ip);
  };
  // four failures, each from a different address: no address is anywhere near its own limit
  for (let i = 0; i < 4; i++) assert.equal((await attempt(`203.0.113.${100 + i}`, false)).status, 400);
  const texts = () => fs.readdirSync(outbox).filter((f) => f.endsWith('.json')).sort().map((f) => JSON.parse(fs.readFileSync(path.join(outbox, f), 'utf8')).text);
  assert.equal(texts().length, 2, texts().join('\n'));
  assert.match(texts()[0], /^\*\*Failed sign-ins\*\*: 2 in 15 minutes against the account t/);
  assert.match(texts()[1], /^\*\*Sign-in locked\*\*: the account t is locked out of signing in with GitHub or Discord for/);
  // The lock holds back sign-ins that start with GitHub or Discord (the path of someone with the
  // password and not the key; test/security.test.js). The key alone needs the key, and is not held.
  assert.equal((await attempt('203.0.113.120', true)).status, 200, 'the right key from a clean address signs in while the account is locked');
  await stop(g);
});

test('a key nobody registered counts against the address only, and tries slow down before the lockout', async () => {
  const key = securityKey(), dir = tmp();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify(seed(key)));
  const g = await gateway(dir, {}, { security: { slowMs: 4000, slowAfter: 2, lockAfter: 5 } });
  const stranger = async (ip) => { const c = await challenge(g, ip); return answer(g, c.flow, securityKey().assert(c.challenge), ip); };
  const timed = async (fn) => { const t0 = Date.now(); const r = await fn(); return [r.status, Date.now() - t0]; };
  const [, quick] = await timed(() => stranger('203.0.113.130'));
  await stranger('203.0.113.130');
  const [status, slow] = await timed(() => stranger('203.0.113.130'));   // third: waits four seconds first: far more than a busy machine adds
  assert.equal(status, 400);
  assert.ok(slow >= 3990 && quick < 3990, `third try took ${slow} ms, the first ${quick} ms`);
  // the owner, from their own address, is not slowed or locked by a stranger's failures
  const c = await challenge(g, '203.0.113.131');
  const [ok, took] = await timed(() => answer(g, c.flow, key.assert(c.challenge), '203.0.113.131'));
  assert.equal(ok, 200);
  assert.ok(took < 3990, `the owner waited ${took} ms`);
  await stop(g);
});

// ---------- two instances ----------
const PG = process.env.SPHERE_TEST_DATABASE_URL, REDIS = process.env.SPHERE_TEST_REDIS_URL;
const two = { skip: !(PG && REDIS) && 'SPHERE_TEST_DATABASE_URL and SPHERE_TEST_REDIS_URL not set' };
let A, B, key2, redisPrefix;
async function pair() {
  if (A) return;
  const { default: pg } = await import('pg');
  const c = new pg.Client({ connectionString: PG });
  await c.connect();
  await c.query('DROP TABLE IF EXISTS sphere_state');
  await c.end();
  key2 = securityKey();
  const shared = tmp(), keyFile = path.join(shared, 'signing.pem');
  fs.writeFileSync(keyFile, crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(shared, 'state.json'), JSON.stringify(seed(key2)));
  const env = { SPHERE_AUTH_DATABASE_URL: PG, SPHERE_AUTH_REDIS_URL: REDIS, SPHERE_AUTH_SIGNING_KEY_FILE: keyFile,
    SPHERE_AUTH_REDIS_PREFIX: (redisPrefix = `test-${crypto.randomBytes(4).toString('hex')}:`) };
  const imp = spawnSync(process.execPath, [...SQLITE_FLAG, 'scripts/state.mjs', 'import', path.join(shared, 'state.json')],
    { cwd: ROOT, env: { ...process.env, ...env, SPHERE_AUTH_DATA: shared }, encoding: 'utf8' });
  assert.equal(imp.status, 0, imp.stderr + imp.stdout);
  A = await gateway(tmp(), env);
  B = await gateway(tmp(), env);
  assert.match(A.output, /store: postgres, shared: redis/);
}

test('two instances: a sign-in started on one finishes on the other', two, async () => {
  await pair();
  const { token, flow, assertion } = await signIn(key2, A, B);
  assert.equal((await request(B, ENF, '/x', asOwner(token))).status, 200);
  await until(async () => (await request(A, ENF, '/x', asOwner(token))).status === 200, 'A never learned of a session B made');
  assert.equal((await answer(A, flow, assertion)).status, 400, 'the answer cannot be replayed on the other instance');
  const c = await challenge(A), a = key2.assert(c.challenge);
  const both = await Promise.all([answer(A, c.flow, a), answer(B, c.flow, a)]);
  assert.deepEqual(both.map((r) => r.status).sort(), [200, 400], 'one challenge, one session, whichever instance is asked');
});

test('two instances: signing out on one ends the session on the other', two, async () => {
  await pair();
  const { token } = await signIn(key2, A);
  await until(async () => (await request(B, ENF, '/x', asOwner(token))).status === 200, 'B never learned of the session');
  assert.equal((await post(A, '/logout', {}, `${SESSION}=${token}`)).status, 200);
  await until(async () => (await request(B, ENF, '/x', asOwner(token))).status === 401, 'B still honours a session A ended');
  // "sign out everywhere", asked of B, reaches A
  const s1 = (await signIn(key2, A)).token, s2 = (await signIn(key2, B)).token;
  await until(async () => (await request(B, AUTH, '/api/me', asOwner(s1))).status === 200, 'B never learned of s1');
  assert.equal((await post(B, '/logout-all', {}, `${SESSION}=${s1}`)).status, 200);
  await until(async () => (await request(A, ENF, '/x', asOwner(s2))).status === 401 && (await request(A, ENF, '/x', asOwner(s1))).status === 401, 'A still honours a session after sign out everywhere');
});

test('two instances: one signing key, so a site verifies either instance', two, async () => {
  await pair();
  assert.equal(fs.readFileSync(path.join(A.dir, 'signing.pub'), 'utf8'), fs.readFileSync(path.join(B.dir, 'signing.pub'), 'utf8'));
  const { token } = await signIn(key2, A);
  await until(async () => (await request(B, ENF, '/x', asOwner(token))).status === 200, 'B never learned of the session');
  const { verifyV2 } = await import('../src/assertion.js').catch(() => ({}));
  if (verifyV2) {
    const pub = crypto.createPublicKey(fs.readFileSync(path.join(A.dir, 'signing.pub')));
    assert.ok(verifyV2(pub, upstreamSeen.at(-1)['x-sphere-auth'], ENF), 'an assertion B signed verifies with the key A published');
  }
});

test('two instances: a device code started on one is approved and collected on the other', two, async () => {
  await pair();
  const { token } = await signIn(key2, B);
  const tv = await request(A, AUTH, '/device/start', { ip: '203.0.113.60' });
  const code = JSON.parse(tv.body).code, device = `${DEVICE}=${cookieOf(tv, DEVICE)}`;
  assert.equal((await post(B, '/api/device/approve', { code }, `${SESSION}=${token}`)).status, 200);
  const polls = await Promise.all([A, B].map((g) => request(g, AUTH, '/device/poll', { headers: { cookie: device }, ip: '203.0.113.60' })));
  assert.deepEqual(polls.map((r) => r.status).sort(), [200, 410], 'collected once across both');
});

// The shared store is not the gateway's alone (whatever else holds its password can write to it). An
// approval put there by anything but a gateway instance must not become a session (src/approval.js).
test('two instances: an approval written into the shared store by something else is refused', two, async () => {
  await pair();
  const { default: Redis } = await import('ioredis');
  const r = new Redis(REDIS, { keyPrefix: redisPrefix });
  try {
    const start = async (ip) => {
      const tv = await request(A, AUTH, '/device/start', { ip });
      return { key: `dev:${JSON.parse(tv.body).code.replace('-', '')}`, device: `${DEVICE}=${cookieOf(tv, DEVICE)}`, ip, code: JSON.parse(tv.body).code };
    };
    const poll = (g, d) => request(g, AUTH, '/device/poll', { headers: { cookie: d.device }, ip: d.ip });
    // Its own code, approved by writing to the store: no session.
    const forged = await start('203.0.113.62');
    const rec = JSON.parse(await r.get(forged.key));
    await r.set(forged.key, JSON.stringify({ ...rec, approved: { userId: '1', login: 't', by: 'nobody' } }), 'PX', 60000);
    const got = await poll(B, forged);
    assert.equal(got.status, 410, got.body);
    assert.equal(cookieOf(got, SESSION), null, 'no session for an approval no gateway made');
    await until(() => /refused a device approval/.test(A.output + B.output), 'the refusal is logged');
    // A real approval's seal copied onto another waiting code: no session either.
    const { token } = await signIn(key2, B);
    const real = await start('203.0.113.63'), other = await start('203.0.113.64');
    assert.equal((await post(B, '/api/device/approve', { code: real.code }, `${SESSION}=${token}`)).status, 200);
    const sealed = JSON.parse(await r.get(real.key)), waiting = JSON.parse(await r.get(other.key));
    assert.equal(typeof sealed.seal, 'string', 'an approval carries the gateway\'s seal');
    await r.set(other.key, JSON.stringify({ ...waiting, approved: sealed.approved, seal: sealed.seal, exp: sealed.exp }), 'PX', 60000);
    assert.equal((await poll(A, other)).status, 410, 'a seal does not fit another code');
    assert.equal((await poll(A, real)).status, 200, 'the approval the owner made still works');
  } finally { r.disconnect(); }
});

test('two instances: limits are counted once, not per instance', two, async () => {
  await pair();
  // wrong keys: 5 in all, whichever instance takes them, then locked out on both
  const bad = async (g) => { const ip = '203.0.113.70', c = await challenge(g, ip); return answer(g, c.flow, securityKey().assert(c.challenge), ip); };
  for (const g of [A, B, A, B, A]) assert.equal((await bad(g)).status, 400);
  assert.equal((await bad(A)).status, 429);
  assert.equal((await bad(B)).status, 429);
  // device codes: three waiting per address
  const start = (g) => request(g, AUTH, '/device/start', { ip: '203.0.113.71' });
  assert.deepEqual([(await start(A)).status, (await start(B)).status, (await start(A)).status, (await start(B)).status], [200, 200, 200, 429]);
  // traffic: 600 a minute for one signed-out address
  const hits = [];
  for (let i = 0; i < 31; i++) hits.push(...await Promise.all(Array.from({ length: 20 }, (_, j) => request(j % 2 ? A : B, AUTH, '/healthz', { ip: '203.0.113.72' }))));
  const ok = hits.filter((r) => r.status === 200).length, limited = hits.filter((r) => r.status === 429).length;
  assert.equal(ok + limited, 620);
  assert.ok(ok <= 600 && ok >= 560, `about 600 allowed across both instances, got ${ok}`);
});

test('two instances: sign-in answers 503, not a half-made session, when Redis is away', two, async () => {
  await pair();
  const dir = tmp();
  // The port stays ours and hangs up on everyone: a free port let go of may become another test file's link to the real Redis.
  const away = net.createServer((s) => s.destroy());
  await new Promise((resolve) => away.listen(0, '127.0.0.1', resolve));
  after(() => away.close());
  const env = { SPHERE_AUTH_DATABASE_URL: PG, SPHERE_AUTH_REDIS_URL: `redis://127.0.0.1:${away.address().port}/0` };
  const g = await gateway(dir, env);
  const r = await post(g, '/webauthn/login/options', {});
  assert.equal(r.status, 503, r.body);
  assert.equal(cookieOf(r, FLOW), null);
  // the sites still answer, and limits are still counted (by this instance alone)
  assert.equal((await request(g, ENF, '/x')).status, 401);
  assert.equal((await request(g, AUTH, '/healthz')).status, 200);
  await stop(g);
});

test('a session another device approved never manages the account, even when no key is registered', async () => {
  // No security key at all: GitHub alone may still sign in and set one up, a device session may not.
  const dir = tmp(), now = Date.now();
  // Session tokens are 43 base64url characters; the gateway reads no other shape.
  const DEV = 'device-token'.padEnd(43, 'D'), GH = 'github-token'.padEnd(43, 'G');
  const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
  const session = (amr) => ({ userId: '1', login: 't', amr, createdAt: now, seenAt: now, expiresAt: now + 86400e3, ua: '' });
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify({ users: { 1: { login: 't', webauthnId: 'AAAAAAAAAAAAAAAAAAAAAA' } }, credentials: [],
    sessions: { [hash(DEV)]: session(['device']), [hash(GH)]: session(['github']) } }));
  const g = await gateway(dir);
  const me = async (t) => JSON.parse((await request(g, AUTH, '/api/me', asOwner(t))).body);
  assert.equal((await me(DEV)).manage, false);
  assert.equal((await post(g, '/webauthn/register/options', {}, `${SESSION}=${DEV}`)).status, 403);
  assert.equal((await post(g, '/api/apikeys/create', { name: 'x', scopes: ['health'] }, `${SESSION}=${DEV}`)).status, 403);
  assert.equal((await post(g, '/logout-all', {}, `${SESSION}=${DEV}`)).status, 403);
  assert.equal((await me(GH)).manage, true);
  assert.equal((await post(g, '/webauthn/register/options', {}, `${SESSION}=${GH}`)).status, 200);
  await stop(g);
});
