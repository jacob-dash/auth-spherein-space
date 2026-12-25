// The portal's key check before sensitive changes, the extra public keys a gateway lists while its
// signing key is replaced, API key flags and alerts, and sign-in activity in the API: a real
// src/server.js on a free port, a software security key (scripts/canary.mjs), a seeded state.json.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { softKey } from '../scripts/canary.mjs';
import { keyId } from '../src/store.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const RP = 'kc.local', AUTH = `auth.${RP}`, API = `api.${RP}`, SITE = `site.${RP}`, ORIGIN = `https://${AUTH}`;
const SQLITE_FLAG = process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--experimental-sqlite', '--disable-warning=ExperimentalWarning'] : [];
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const TOKENS = { stale: 'stale-key-token'.padEnd(43, 'S'), other: 'other-stale-token'.padEnd(43, 'O') };
const IDLE_KEY = 'sph_' + 'i'.repeat(43), ENDING_KEY = 'sph_' + 'e'.repeat(43);
const DAY = 86400e3;

const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

let gw, port, dir, site, output = '';
const key = softKey();
const extra = crypto.generateKeyPairSync('ed25519').publicKey;

before(async () => {
  site = http.createServer((req, res) => res.end('ok'));
  await new Promise((r) => site.listen(0, '127.0.0.1', r));
  port = await freePort();
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-keycheck-'));
  const cfg = path.join(dir, 'config.json');
  fs.writeFileSync(cfg, JSON.stringify({ domain: 'kc.local', authHost: AUTH, apiHost: API, port, sessionDays: 14, allowedGithubIds: [1],
    security: { lockAfter: 200, slowMs: 0, keyCheckMinutes: 10 },
    sites: [{ host: SITE, name: 'Site', upstream: `http://127.0.0.1:${site.address().port}`, mode: 'enforce', guests: true }] }));
  const now = Date.now();
  const stale = { userId: '1', login: 't', amr: ['hwk'], createdAt: now - 2 * 3600e3, seenAt: now, expiresAt: now + DAY, ua: '' };
  const apiKey = (id, name, extraFields) => ({ id, name, scopes: ['health'], owner: '1', hint: id.slice(-4), uses: 0, lastUsedAt: null, ...extraFields });
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify({
    users: { 1: { login: 't', webauthnId: 'AAAAAAAAAAAAAAAAAAAAAA' } },
    credentials: [{ id: key.id, publicKey: key.cose, counter: 0, transports: ['usb'], userId: '1', login: 't', name: 'Key', createdAt: now }],
    sessions: { [sha(TOKENS.stale)]: stale, [sha(TOKENS.other)]: stale },
    apikeys: {
      [sha(IDLE_KEY)]: apiKey('idle0000', 'Old dashboard', { createdAt: now - 40 * DAY, expiresAt: null }),
      [sha(ENDING_KEY)]: apiKey('ending00', 'Nearly done', { createdAt: now - DAY, expiresAt: now + 2 * DAY, lastUsedAt: now - 3600e3 }),
    },
  }));
  const accept = path.join(dir, 'accept.pub');
  fs.writeFileSync(accept, extra.export({ type: 'spki', format: 'pem' }));
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('SPHERE_AUTH_')));
  gw = spawn(process.execPath, [...SQLITE_FLAG, 'src/server.js'], { cwd: ROOT, env: { ...env, SPHERE_AUTH_CONFIG: cfg, SPHERE_AUTH_DATA: dir,
    SPHERE_AUTH_ACCEPT_PUBLIC_KEYS_FILE: accept, SPHERE_AUTH_KEY_SWEEP_DELAY_MS: '200' } });
  gw.stdout.on('data', (d) => { output += d; });
  gw.stderr.on('data', (d) => { output += d; });
  await new Promise((resolve, reject) => {
    const t = setInterval(() => { if (output.includes('sphere-auth on')) { clearInterval(t); resolve(); } }, 50);
    gw.on('exit', (c) => { clearInterval(t); reject(new Error(`gateway exited ${c}: ${output}`)); });
  });
});

after(async () => {
  if (gw && gw.exitCode === null) await new Promise((resolve) => { gw.once('exit', resolve); gw.kill(); });
  site?.close();
  fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function request(host, p, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const rq = http.request({ host: '127.0.0.1', port, path: p, method,
      headers: { host, ...(data ? { 'content-type': 'application/json' } : {}), ...headers } }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => {
        let j = null; try { j = JSON.parse(b); } catch { /* not JSON */ }
        resolve({ status: r.statusCode, headers: r.headers, body: b, json: j });
      });
    });
    rq.on('error', reject);
    rq.end(data);
  });
}
const portal = (token, p, body = {}, cookie = '') => request(AUTH, p, { method: 'POST', body,
  headers: { origin: ORIGIN, cookie: `__Secure-sphere=${token}${cookie ? `; ${cookie}` : ''}` } });
const flowCookie = (r) => [].concat(r.headers['set-cookie'] || []).map((c) => c.split(';')[0]).find((c) => c.startsWith('__Host-sphere-flow=') && c.length > 20);
async function keyCheck(token, k = key) {
  const o = await portal(token, '/webauthn/check/options');
  assert.equal(o.status, 200, o.body);
  return portal(token, '/webauthn/check/verify', k.assert({ challenge: o.json.challenge, origin: ORIGIN, rpId: RP }), flowCookie(o));
}
const until = async (what, fn, ms = 5000) => {
  const end = Date.now() + ms;
  while (!(await fn())) { if (Date.now() > end) assert.fail(`timed out waiting for ${what}\n${output}`); await new Promise((r) => setTimeout(r, 50)); }
};

test('a session whose key was shown long ago must show it again before a sensitive change', async () => {
  const asks = [
    ['/api/apikeys/create', { name: 'x', scopes: ['health'], days: 30 }],
    ['/api/passes/create', { hosts: [SITE], hours: 1 }],
    ['/api/passes/extend', { id: 'nope', hours: 1 }],
    ['/api/members/create', { name: 'Sam', hosts: [SITE], days: 7 }],
    ['/api/keys/delete', { id: key.id }],
    ['/webauthn/register/options', {}],
    ['/api/device/approve', { code: 'ABCD-EFGH' }],
  ];
  for (const [p, body] of asks) {
    const r = await portal(TOKENS.stale, p, body);
    assert.equal(r.status, 403, `${p}: ${r.body}`);
    assert.equal(r.json?.keyCheck, true, p);
  }
  // Taking access away never waits for the key.
  assert.equal((await portal(TOKENS.stale, '/api/apikeys/revoke', { id: 'nope' })).status, 404);
  assert.equal((await portal(TOKENS.stale, '/api/sessions/end', { key: 'nope' })).status, 404);
  assert.equal((await portal(TOKENS.stale, '/api/members/remove', { id: 'nope' })).status, 404);
});

test('a key that is not the account\'s fails the check, and the failure is logged', async () => {
  const r = await keyCheck(TOKENS.other, softKey());
  assert.equal(r.status, 400);
  assert.equal((await portal(TOKENS.other, '/api/apikeys/create', { name: 'x', scopes: ['health'], days: 30 })).json?.keyCheck, true);
  const me = (await request(AUTH, '/api/me', { headers: { cookie: `__Secure-sphere=${TOKENS.other}` } })).json;
  assert.ok(me.signins.some((e) => e.method === 'Security key check' && e.outcome === 'failure'), JSON.stringify(me.signins));
});

let apiToken = null;
test('showing the key opens sensitive changes again, for that session only', async () => {
  const r = await keyCheck(TOKENS.stale);
  assert.equal(r.status, 200, r.body);
  const made = await portal(TOKENS.stale, '/api/apikeys/create', { name: 'Security feed', scopes: ['security', 'health'], days: 30 });
  assert.equal(made.status, 200, made.body);
  apiToken = made.json.key;
  assert.equal((await portal(TOKENS.other, '/api/apikeys/create', { name: 'y', scopes: ['health'], days: 30 })).json?.keyCheck, true);
  // The same challenge cannot be answered twice.
  const o = await portal(TOKENS.other, '/webauthn/check/options');
  const answer = key.assert({ challenge: o.json.challenge, origin: ORIGIN, rpId: RP });
  assert.equal((await portal(TOKENS.other, '/webauthn/check/verify', answer, flowCookie(o))).status, 200);
  assert.equal((await portal(TOKENS.other, '/webauthn/check/verify', answer, flowCookie(o))).status, 400);
});

test('sign-in activity in the API: counts and rows, never an address, a name or an id', async () => {
  assert.ok(apiToken, 'made by the test before');
  const auth = { authorization: `Bearer ${apiToken}` };
  const r = await request(API, '/v1/security/signins?since=1h', { headers: auth });
  assert.equal(r.status, 200, r.body);
  assert.ok(r.json.total >= 2 && r.json.failed >= 1 && r.json.succeeded >= 1, r.body);
  for (const e of r.json.signins) {
    assert.deepEqual(Object.keys(e).sort(), ['account', 'country', 'device', 'flags', 'method', 'outcome', 'reason', 'service', 'time']);
    assert.ok([null, 'owner', 'member'].includes(e.account));
  }
  assert.ok(!/127\.0\.0\.1|"t"|"1"/.test(r.body), 'no address, login or id');
  const failures = await request(API, '/v1/security/signins?outcome=failure', { headers: auth });
  assert.ok(failures.json.signins.length && failures.json.signins.every((e) => e.outcome === 'failure'));
  assert.equal((await request(API, '/v1/security/signins?since=1y', { headers: auth })).status, 400);
  assert.equal((await request(API, '/v1/security/signins?outcome=maybe', { headers: auth })).status, 400);
  const s = await request(API, '/v1/summary?only=security', { headers: auth });
  assert.equal(s.status, 200, s.body);
  assert.ok(s.json.security.failed_24h >= 1 && s.json.security.last_sign_in_at === null, s.body);
});

test('API keys nobody uses and keys about to end are flagged, and alerted once', async () => {
  const me = (await request(AUTH, '/api/me', { headers: { cookie: `__Secure-sphere=${TOKENS.stale}` } })).json;
  const by = Object.fromEntries(me.apikeys.map((k) => [k.name, k]));
  assert.deepEqual([by['Old dashboard'].idle, by['Old dashboard'].ending], [true, false]);
  assert.deepEqual([by['Nearly done'].idle, by['Nearly done'].ending], [false, true]);
  assert.deepEqual([by['Security feed'].idle, by['Security feed'].ending], [false, false]);
  await until('the alerts', () => /ALERT API key unused: Old dashboard/.test(output) && /ALERT API key ending: Nearly done/.test(output));
  assert.equal((output.match(/ALERT API key/g) || []).length, 2);
});

test('signing.pub lists the accepted keys after the signing key; healthz names them', async () => {
  const h = (await request(AUTH, '/healthz')).json;
  assert.match(h.signing_key.kid, /^[0-9a-f]{16}$/);
  assert.deepEqual(h.signing_key.accepted, [keyId(extra)]);
  const pems = fs.readFileSync(path.join(dir, 'signing.pub'), 'utf8').match(/-----BEGIN PUBLIC KEY-----[\s\S]*?-----END PUBLIC KEY-----/g);
  assert.deepEqual(pems.map((p) => keyId(crypto.createPublicKey(p))), [h.signing_key.kid, keyId(extra)]);
  assert.match(output, new RegExp(`signing with key ${h.signing_key.kid}; also accepted: ${keyId(extra)}`));
});
