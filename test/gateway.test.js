// End-to-end checks of the gateway's defences: a real src/server.js on a free port, a fake
// site behind it, and a seeded state.json with known session tokens.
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

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const AUTH = 'auth.test.local', ENF = 'enf.test.local', SSO = 'sso.test.local', PANEL = 'panel.test.local';
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const TOKENS = { device: 'device-token', key: 'key-token' };

const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

let gw, gwPort, upstream, dir, output = '';
const upstreamSeen = [];

before(async () => {
  upstream = http.createServer((req, res) => {
    upstreamSeen.push(req.url);
    if (req.url === '/body') { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => res.end('got ' + b)); return; }
    if (req.url === '/echo') return res.end(JSON.stringify(req.headers));
    if (req.url.startsWith('/static')) { res.setHeader('cache-control', 'public, max-age=31536000, immutable'); return res.end('asset'); }
    if (req.url === '/cookie') {
      res.setHeader('set-cookie', ['__Secure-sphere=planted; Domain=test.local; Path=/; Secure', 'keep=1; Path=/']);
      return res.end('ok');
    }
    res.end('site saw ' + req.url);
  });
  upstream.on('upgrade', (req, socket) => socket.end('HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n'));
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const up = `http://127.0.0.1:${upstream.address().port}`;

  gwPort = await freePort();
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-auth-test-'));
  const cfg = path.join(dir, 'config.json');
  fs.writeFileSync(cfg, JSON.stringify({ domain: 'test.local', authHost: AUTH, port: gwPort, sessionDays: 14, allowedGithubIds: [1],
    sites: [{ host: ENF, name: 'Enf', upstream: up, mode: 'enforce', open: ['/pub/icon.png', '/static/open.js'], guests: true },
      { host: SSO, name: 'Sso', upstream: up, mode: 'sso', guests: true },
      { host: PANEL, name: 'Panel', upstream: up, mode: 'enforce', assertion: 'v2' }] }));
  const now = Date.now(), session = (amr) => ({ userId: '1', login: 't', amr, createdAt: now, seenAt: now, expiresAt: now + 86400e3, ua: '' });
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify({
    users: { 1: { login: 't', webauthnId: 'AAAAAAAAAAAAAAAAAAAAAA' } },
    credentials: [{ id: 'only-key', publicKey: '', counter: 0, transports: [], userId: '1', login: 't', name: 'Key', createdAt: now }],
    sessions: { [sha(TOKENS.device)]: session(['device']), [sha(TOKENS.key)]: session(['hwk']) },
  }));

  gw = spawn(process.execPath, ['src/server.js'], { cwd: ROOT, env: { ...process.env, SPHERE_AUTH_CONFIG: cfg, SPHERE_AUTH_DATA: dir } });
  gw.stdout.on('data', (d) => { output += d; });
  gw.stderr.on('data', (d) => { output += d; });
  await new Promise((resolve, reject) => {
    const t = setInterval(() => { if (output.includes('sphere-auth on')) { clearInterval(t); resolve(); } }, 50);
    gw.on('exit', (c) => { clearInterval(t); reject(new Error(`gateway exited ${c}: ${output}`)); });
  });
});

after(() => { gw?.kill(); upstream?.close(); fs.rmSync(dir, { recursive: true, force: true }); });

function request(host, p, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const rq = http.request({ host: '127.0.0.1', port: gwPort, path: p, method, headers: { host, ...headers } }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: b }));
    });
    rq.on('error', reject);
    rq.end(body);
  });
}
// Bytes exactly as written (paths Node's client would refuse or tidy up); resolves the status line.
function raw(text) {
  return new Promise((resolve) => {
    let b = '';
    const s = net.connect(gwPort, '127.0.0.1', () => s.write(text));
    s.on('data', (d) => { b += d; });
    const done = () => resolve(b.split('\r\n')[0]);
    s.on('close', done); s.on('error', done);
    setTimeout(() => { s.destroy(); done(); }, 1500);
  });
}
const post = (p, body, token) => request(AUTH, p, { method: 'POST', body: JSON.stringify(body || {}),
  headers: { origin: `https://${AUTH}`, 'content-type': 'application/json', ...(token ? { cookie: `__Secure-sphere=${token}` } : {}) } });
const alive = async () => assert.equal((await request(AUTH, '/healthz')).status, 200, `gateway died: ${output}`);

test('a malformed cookie on a websocket upgrade does not take the gateway down', async () => {
  await raw(`GET /ws HTTP/1.1\r\nHost: ${SSO}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCookie: a=%\r\n\r\n`);
  await alive();
  assert.equal(gw.exitCode, null);
  // and a well-formed upgrade still goes through
  assert.match(await raw(`GET /ws HTTP/1.1\r\nHost: ${SSO}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`), / 101 /);
});

test('a malformed cookie on a plain request is ignored, not a 500', async () => {
  const r = await request(SSO, '/', { headers: { cookie: 'a=%; b=%E0%A4%A' } });
  assert.equal(r.status, 200);
});

test('the sign-in wall cannot be walked around with odd paths', async () => {
  for (const p of ['/secret/%2e%2e/pub/icon.png', '/secret/..%2fpub/icon.png', '/secret/../pub/icon.png', '//x/pub/icon.png',
    '/x\\..\\pub/icon.png', '/pub/./icon.png', '/pub/icon.png%00']) {
    const line = await raw(`GET ${p} HTTP/1.1\r\nHost: ${ENF}\r\nConnection: close\r\n\r\n`);
    assert.match(line, / 40[01] /, `${p} got through: ${line}`);
  }
  assert.equal((await request(ENF, '/pub/icon.png')).status, 200);
  assert.equal((await request(ENF, '/pub/icon.png?v=2')).status, 200);
  assert.equal((await request(ENF, '/secret')).status, 401);
  assert.equal((await request(ENF, '/secret', { headers: { cookie: `__Secure-sphere=${TOKENS.key}` } })).status, 200);
});

test('absolute-form request targets are refused', async () => {
  assert.match(await raw(`GET http://${ENF}/secret HTTP/1.1\r\nHost: ${SSO}\r\nConnection: close\r\n\r\n`), / 400 /);
  assert.match(await raw(`GET http://${ENF}/secret HTTP/1.1\r\nHost: ${ENF}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`), /^$|400/);
  await alive();
});

test('spoofed forwarding and identity headers never reach a site', async () => {
  const r = await request(SSO, '/echo', { headers: { 'x-forwarded-host': ENF, forwarded: `host=${ENF}`, x_sphere_user: 'admin',
    'x-sphere-user': 'admin', 'x-sphere-auth': 'forged', 'x-forwarded-for': '10.0.0.1', 'cf-connecting-ip': '203.0.113.9' } });
  const seen = JSON.parse(r.body);
  assert.equal(seen['x-forwarded-host'], SSO);
  assert.equal(seen['x-forwarded-for'], '203.0.113.9');
  for (const h of ['forwarded', 'x_sphere_user', 'x-sphere-user', 'x-sphere-auth']) assert.equal(seen[h], undefined, h);
});

test('a site cannot set the portal cookie, and gets HSTS', async () => {
  const r = await request(SSO, '/cookie');
  assert.deepEqual(r.headers['set-cookie'], ['keep=1; Path=/']);
  assert.match(r.headers['strict-transport-security'], /includeSubDomains/);
});

test('one address cannot fill the device-code table', async () => {
  const start = (ip) => request(AUTH, '/device/start', { headers: { 'cf-connecting-ip': ip } });
  for (let i = 0; i < 3; i++) assert.equal((await start('198.51.100.1')).status, 200);
  assert.equal((await start('198.51.100.1')).status, 429);
  assert.equal((await start('198.51.100.2')).status, 200);
});

test('a device-approved session cannot manage the account', async () => {
  assert.equal((await post('/api/sessions/end', { key: sha(TOKENS.key).slice(0, 16) }, TOKENS.device)).status, 403);
  assert.equal((await post('/logout-all', {}, TOKENS.device)).status, 403);
  assert.equal((await post('/api/keys/rename', { id: 'only-key', name: 'x' }, TOKENS.device)).status, 403);
  assert.equal((await post('/api/device/approve', { code: 'AAAABBBB' }, TOKENS.device)).status, 403);
  const me = JSON.parse((await request(AUTH, '/api/me', { headers: { cookie: `__Secure-sphere=${TOKENS.device}` } })).body);
  assert.equal(me.manage, false);
});

test('the last security key cannot be removed', async () => {
  const r = await post('/api/keys/delete', { id: 'only-key' }, TOKENS.key);
  assert.equal(r.status, 409);
});

test('a guest link opens one site only, until it is turned off', async () => {
  assert.equal((await post('/api/passes/create', { host: ENF, hours: 24 }, TOKENS.device)).status, 403);
  assert.equal((await post('/api/passes/create', { host: ENF, hours: 5 }, TOKENS.key)).status, 400);
  const made = await post('/api/passes/create', { host: ENF, label: 'Sam', hours: 24 }, TOKENS.key);
  assert.equal(made.status, 200);
  const url = new URL(JSON.parse(made.body).url);
  assert.equal(url.hostname, ENF);

  // Only on the site it was made for, and not with a token that was never handed out.
  assert.equal((await request(SSO, url.pathname)).status, 410);
  assert.equal((await request(ENF, '/.sphere/pass/' + 'x'.repeat(43))).status, 410);

  const opened = await request(ENF, url.pathname);
  assert.equal(opened.status, 303);
  assert.equal(opened.headers.location, `https://${ENF}/`);
  const set = opened.headers['set-cookie'].find((c) => c.startsWith('__Host-sphere-pass='));
  assert.ok(set && !/domain=/i.test(set), set);
  const cookie = set.split(';')[0];

  const seen = await request(ENF, '/echo', { headers: { cookie: `${cookie}; keep=1` } });
  assert.equal(seen.status, 200);
  const h = JSON.parse(seen.body);
  assert.equal(h['x-sphere-user'], 'guest');
  assert.match(h['x-sphere-auth'], /^v1\./);
  assert.equal(h.cookie, 'keep=1');   // the link's cookie stays with the gateway
  assert.equal((await request(ENF, '/secret', { headers: { cookie } })).status, 200);
  assert.match(await raw(`GET /ws HTTP/1.1\r\nHost: ${ENF}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCookie: ${cookie}\r\n\r\n`), / 101 /);
  // ...no portal session, and the cookie means nothing on another site
  assert.equal((await request(AUTH, '/api/me', { headers: { cookie } })).status, 401);
  assert.equal(JSON.parse((await request(SSO, '/echo', { headers: { cookie } })).body)['x-sphere-user'], undefined);

  const me = JSON.parse((await request(AUTH, '/api/me', { headers: { cookie: `__Secure-sphere=${TOKENS.key}` } })).body);
  const listed = me.passes.find((p) => p.label === 'Sam');
  assert.equal(listed.uses, 1);
  assert.equal(listed.host, ENF);
  assert.equal((await post('/api/passes/end', { id: listed.id }, TOKENS.device)).status, 403);
  assert.equal((await post('/api/passes/end', { id: listed.id }, TOKENS.key)).status, 200);
  assert.equal((await request(ENF, '/secret', { headers: { cookie } })).status, 401);
  assert.equal((await request(ENF, url.pathname)).status, 410);
});

test('guest links only for sites that allow them', async () => {
  assert.equal((await post('/api/passes/create', { host: PANEL, hours: 24 }, TOKENS.key)).status, 400);
  const me = JSON.parse((await request(AUTH, '/api/me', { headers: { cookie: `__Secure-sphere=${TOKENS.key}` } })).body);
  assert.equal(me.sites.find((s) => s.host === PANEL).share, false);
  assert.equal(me.sites.find((s) => s.host === ENF).share, true);
});

test('Cloudflare may not keep what is behind the wall', async () => {
  const signedIn = { cookie: `__Secure-sphere=${TOKENS.key}` };
  const walled = await request(ENF, '/static/app.js', { headers: signedIn });
  assert.equal(walled.status, 200);
  assert.equal(walled.headers['cdn-cache-control'], 'no-store');
  assert.equal(walled.headers['cloudflare-cdn-cache-control'], 'no-store');
  assert.match(walled.headers['cache-control'], /^private, max-age=31536000, immutable$/);
  // open paths, and an sso page for someone not signed in, may be cached as the site says
  const open = await request(ENF, '/static/open.js');
  assert.equal(open.headers['cdn-cache-control'], undefined);
  assert.match(open.headers['cache-control'], /public/);
  assert.equal((await request(SSO, '/static/x.js')).headers['cdn-cache-control'], undefined);
  assert.equal((await request(SSO, '/static/x.js', { headers: signedIn })).headers['cdn-cache-control'], 'no-store');
});

test('cross-site writes and websockets do not carry your identity', async () => {
  const cookie = `__Secure-sphere=${TOKENS.key}`;
  const echo = (headers) => request(SSO, '/echo', { method: 'POST', headers: { cookie, ...headers } }).then((r) => JSON.parse(r.body));
  assert.equal((await echo({ origin: `https://${SSO}` }))['x-sphere-user'], 't');
  assert.equal((await echo({}))['x-sphere-user'], 't');                        // no Origin: not a browser page
  assert.equal((await echo({ origin: `https://${ENF}` }))['x-sphere-user'], undefined);   // a sibling site
  assert.equal((await echo({ origin: 'null' }))['x-sphere-user'], undefined);
  assert.equal((await echo({ 'sec-fetch-site': 'same-site' }))['x-sphere-user'], undefined);
  assert.equal((await request(ENF, '/x', { method: 'POST', headers: { cookie, origin: 'https://evil.example' } })).status, 401);
  // a cross-site GET is a plain link: still signed in
  assert.equal((await request(ENF, '/x', { headers: { cookie, origin: `https://${SSO}` } })).status, 200);
  const ws = (extra) => raw(`GET /ws HTTP/1.1\r\nHost: ${ENF}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCookie: ${cookie}\r\n${extra}\r\n`);
  assert.match(await ws(`Origin: https://${ENF}\r\n`), / 101 /);
  assert.match(await ws(`Origin: https://${SSO}\r\n`), / 401 /);
  assert.match(await ws(''), / 101 /);
  // an open path needs neither cookie nor Origin (tunnel clients)
  assert.match(await raw(`GET /pub/icon.png HTTP/1.1\r\nHost: ${ENF}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`), / 101 /);
});

test('a planted cookie with the session name cannot hide the real one', async () => {
  const r = await request(AUTH, '/api/me', { headers: { cookie: `__Secure-sphere=planted; __Secure-sphere=${TOKENS.key}` } });
  assert.equal(r.status, 200);
});

test('v2 sites get an Ed25519 assertion that verifies with signing.pub only', async () => {
  const { verifyV2 } = await import('../src/assertion.js');
  const h = JSON.parse((await request(PANEL, '/echo', { headers: { cookie: `__Secure-sphere=${TOKENS.key}` } })).body);
  assert.match(h['x-sphere-auth'], /^v2\./);
  const pub = crypto.createPublicKey(fs.readFileSync(path.join(dir, 'signing.pub'), 'utf8'));
  assert.deepEqual(verifyV2(pub, h['x-sphere-auth'], PANEL).amr, ['hwk']);
  assert.ok(!fs.readdirSync(dir).some((f) => /signing\.key|private/i.test(f)));
});

test('the client verifier turns guests away unless asked', async () => {
  process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = path.join(dir, 'signing.pub');
  const { identity } = await import('../clients/sphere-auth.mjs');
  const { signV2 } = await import('../src/assertion.js');
  const fake = crypto.generateKeyPairSync('ed25519');
  const h = JSON.parse((await request(PANEL, '/echo', { headers: { cookie: `__Secure-sphere=${TOKENS.key}` } })).body);
  assert.equal(identity(h['x-sphere-auth'], PANEL).sub, '1');
  assert.equal(identity(signV2(fake.privateKey, { sub: 1, login: 't', host: PANEL, amr: ['hwk'] }), PANEL), null);
  // a guest token signed by a key the verifier trusts
  fs.writeFileSync(path.join(dir, 'other.pub'), fake.publicKey.export({ type: 'spki', format: 'pem' }));
  process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = path.join(dir, 'other.pub');
  const guest = signV2(fake.privateKey, { sub: 1, login: 'guest', host: PANEL, amr: ['guest'] });
  assert.equal(identity(guest, PANEL), null);
  assert.equal(identity(guest, PANEL, { guests: true }).login, 'guest');
  // A pinned hostname wins over the Host header: a token for another site is refused even
  // when the request claims that site's Host.
  const forEnf = signV2(fake.privateKey, { sub: 1, login: 't', host: ENF, amr: ['hwk'] });
  assert.equal(identity(forEnf, ENF).sub, '1');
  assert.equal(identity(forEnf, ENF, { expectHost: PANEL }), null);
  assert.equal(identity(forEnf, null, { expectHost: ENF.toUpperCase() }).sub, '1');
  assert.equal(identity(forEnf, PANEL, { expectHost: [PANEL, ENF] }).sub, '1');
  delete process.env.SPHERE_AUTH_PUBLIC_KEY_FILE;
});

test('IPv6 rate limits count the /64', async () => {
  const start = (ip) => request(AUTH, '/device/start', { headers: { 'cf-connecting-ip': ip } });
  for (let i = 1; i <= 3; i++) assert.equal((await start(`2001:db8:1:2::${i}`)).status, 200);
  assert.equal((await start('2001:db8:1:2:ffff:1:2:3')).status, 429);
  assert.equal((await start('2001:db8:1:3::1')).status, 200);
});

test('a GET, HEAD or OPTIONS with a body is refused, not smuggled to the site', async () => {
  // Everything the gateway answers on one connection, as status lines.
  const rawAll = (text) => new Promise((resolve) => {
    let b = '';
    const s = net.connect(gwPort, '127.0.0.1', () => s.write(text));
    s.on('data', (d) => { b += d; });
    const done = () => resolve(b.match(/HTTP\/1\.[01] \d{3}/g) || []);
    s.on('close', done); s.on('error', done);
    setTimeout(() => { s.destroy(); done(); }, 1500);
  });
  const inner = `GET /smuggled HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`;
  upstreamSeen.length = 0;
  for (const method of ['GET', 'HEAD', 'OPTIONS']) {
    const got = await rawAll(`${method} /pub/icon.png HTTP/1.1\r\nHost: ${ENF}\r\nContent-Length: ${inner.length}\r\n\r\n${inner}`);
    assert.deepEqual(got, ['HTTP/1.1 400'], `${method}: ${got}`);
  }
  const chunked = `${inner.length.toString(16)}\r\n${inner}\r\n0\r\n\r\n`;
  assert.deepEqual(await rawAll(`GET /x HTTP/1.1\r\nHost: ${SSO}\r\nTransfer-Encoding: chunked\r\n\r\n${chunked}`), ['HTTP/1.1 400']);
  assert.match(await raw(`GET /ws HTTP/1.1\r\nHost: ${SSO}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: ${inner.length}\r\n\r\n${inner}`), / 400 /);
  assert.deepEqual(upstreamSeen, [], 'nothing reached the site');
  // Content-Length: 0 is harmless, and bodies on writes still go through.
  assert.match(await raw(`GET /pub/icon.png HTTP/1.1\r\nHost: ${ENF}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`), / 200 /);
  assert.equal((await request(SSO, '/body', { method: 'POST', body: 'hello' })).body, 'got hello');
  assert.ok(!upstreamSeen.includes('/smuggled'));
  await alive();
});

test('a site cannot plant a guest-link cookie', async () => {
  const r = await request(SSO, '/cookie');
  assert.ok(!(r.headers['set-cookie'] || []).some((c) => /sphere-pass/i.test(c)));
});
