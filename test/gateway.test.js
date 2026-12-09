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
const AUTH = 'auth.test.local', ENF = 'enf.test.local', SSO = 'sso.test.local', PANEL = 'panel.test.local', DOWN = 'down.test.local';
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const TOKENS = { device: 'device-token', key: 'key-token', member: 'member-token', ended: 'ended-member-token' };
const API = 'api.test.local';
// node:sqlite needs a flag before Node 22.13.
const SQLITE_FLAG = process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--experimental-sqlite', '--disable-warning=ExperimentalWarning'] : [];

const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

let gw, gwPort, upstream, dir, output = '';
const upstreamSeen = [];
const hanging = [];

before(async () => {
  upstream = http.createServer((req, res) => {
    upstreamSeen.push(req.url);
    if (req.url === '/body') { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => res.end('got ' + b)); return; }
    if (req.url === '/echo') return res.end(JSON.stringify(req.headers));
    if (req.url === '/hang') { hanging.push(res); return; }   // never answers: holds a request open
    if (req.url === '/rid') { res.setHeader('x-request-id', 'chosen-by-the-site'); return res.end('ok'); }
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
  fs.writeFileSync(cfg, JSON.stringify({ domain: 'test.local', authHost: AUTH, apiHost: API, port: gwPort, sessionDays: 14, allowedGithubIds: [1],
    sites: [{ host: ENF, name: 'Enf', upstream: up, mode: 'enforce', open: ['/pub/icon.png', '/static/open.js'], guests: true },
      { host: SSO, name: 'Sso', upstream: up, mode: 'sso', guests: true },
      { host: PANEL, name: 'Panel', upstream: up, mode: 'enforce', assertion: 'v2' },
      { host: DOWN, name: 'Down', upstream: `http://127.0.0.1:${await freePort()}`, mode: 'public' }] }));
  const now = Date.now(), session = (amr) => ({ userId: '1', login: 't', amr, createdAt: now, seenAt: now, expiresAt: now + 86400e3, ua: '' });
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify({
    users: { 1: { login: 't', webauthnId: 'AAAAAAAAAAAAAAAAAAAAAA' } },
    credentials: [{ id: 'only-key', publicKey: '', counter: 0, transports: [], userId: '1', login: 't', name: 'Key', createdAt: now }],
    sessions: { [sha(TOKENS.device)]: session(['device']), [sha(TOKENS.key)]: session(['hwk']),
      [sha(TOKENS.member)]: { ...session(['passkey', 'member']), userId: 'm:sam1', login: 'Sam' },
      [sha(TOKENS.ended)]: { ...session(['passkey', 'member']), userId: 'm:old1', login: 'Old' } },
    members: {
      sam1: { id: 'sam1', name: 'Sam', hosts: [ENF], owner: '1', webauthnId: 'BBBBBBBBBBBBBBBBBBBBBB', createdAt: now, expiresAt: null, seenAt: null },
      old1: { id: 'old1', name: 'Old', hosts: [ENF], owner: '1', webauthnId: 'CCCCCCCCCCCCCCCCCCCCCC', createdAt: now - 9e6, expiresAt: now - 1000, seenAt: null },
    },
  }));

  gw = spawn(process.execPath, [...SQLITE_FLAG, 'src/server.js'], { cwd: ROOT, env: { ...process.env, SPHERE_AUTH_CONFIG: cfg, SPHERE_AUTH_DATA: dir, SPHERE_AUTH_LOG_FLUSH_MS: '50', SPHERE_AUTH_BODY_IDLE_MS: '400' } });
  gw.stdout.on('data', (d) => { output += d; });
  gw.stderr.on('data', (d) => { output += d; });
  await new Promise((resolve, reject) => {
    const t = setInterval(() => { if (output.includes('sphere-auth on')) { clearInterval(t); resolve(); } }, 50);
    gw.on('exit', (c) => { clearInterval(t); reject(new Error(`gateway exited ${c}: ${output}`)); });
  });
});

after(() => { for (const r of hanging) r.destroy(); gw?.kill(); upstream?.close(); fs.rmSync(dir, { recursive: true, force: true }); });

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
  assert.deepEqual(listed.hosts, [ENF]);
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

// ---------- request log and trace context ----------
const requestEvents = () => {
  const d = path.join(dir, 'requests');
  return fs.existsSync(d) ? fs.readdirSync(d).flatMap((f) => fs.readFileSync(path.join(d, f), 'utf8').trim().split('\n'))
    .filter(Boolean).map((l) => JSON.parse(l)) : [];
};
async function eventFor(traceId) {
  for (let i = 0; i < 60; i++) {
    const hit = requestEvents().find((e) => e.trace_id === traceId);
    if (hit) return hit;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`no request event for ${traceId}`);
}

test('every site request starts a new trace: a visitor cannot choose or continue one', async () => {
  const forged = '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01';
  const r = await request(SSO, '/echo', { headers: { traceparent: forged, tracestate: 'evil=1', baggage: 'user=admin',
    'x-request-id': 'forged-id', x_request_id: 'forged-too' } });
  const id = r.headers['x-request-id'];
  assert.match(id, /^[0-9a-f]{32}$/);
  assert.notEqual(id, '0af7651916cd43dd8448eb211c80319c');
  const seen = JSON.parse(r.body);
  assert.match(seen.traceparent, new RegExp(`^00-${id}-[0-9a-f]{16}-01$`));
  for (const h of ['tracestate', 'baggage', 'x-request-id', 'x_request_id']) assert.equal(seen[h], undefined, h);
  // Two requests never share a trace.
  assert.notEqual((await request(SSO, '/echo')).headers['x-request-id'], id);
});

test('the gateway request id wins over a site\'s own, and is on portal and error answers too', async () => {
  assert.match((await request(SSO, '/rid')).headers['x-request-id'], /^[0-9a-f]{32}$/);
  assert.match((await request(AUTH, '/healthz')).headers['x-request-id'], /^[0-9a-f]{32}$/);
  assert.match((await request(ENF, '/secret')).headers['x-request-id'], /^[0-9a-f]{32}$/);
  assert.match((await request('nowhere.test.local', '/')).headers['x-request-id'], /^[0-9a-f]{32}$/);
});

test('each request is logged once, without query strings, cookies or tokens', async () => {
  const token = 'AbCdEf0123456789ghIJklMNop';
  const r = await request(ENF, `/item/${token}/view?api_key=hunter2&q=1`, {
    headers: { cookie: `__Secure-sphere=${TOKENS.key}; other=cookie-value`, 'user-agent': 'Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36',
      'cf-connecting-ip': '203.0.113.9', 'cf-ipcountry': 'NL', 'cf-ray': '8f1e2d3c4b5a6978-AMS', authorization: 'Bearer leak-me' } });
  assert.equal(r.status, 200);
  const e = await eventFor(r.headers['x-request-id']);
  assert.equal(e['server.address'], ENF);
  assert.equal(e['http.request.method'], 'GET');
  assert.equal(e['url.path'], '/item/:token/view');
  assert.equal(e['http.response.status_code'], 200);
  assert.equal(e['sphere.outcome'], 'proxy');
  assert.equal(e['sphere.auth'], 'hwk');
  assert.equal(e['client.address'], '203.0.113.9');
  assert.equal(e['geo.country.iso_code'], 'NL');
  assert.equal(e['cloudflare.ray'], '8f1e2d3c4b5a6978-AMS');
  assert.equal(e['sphere.device'], 'Chrome on Windows');
  assert.ok(e['http.response.body.size'] > 0);
  assert.equal(typeof e['sphere.upstream_ms'], 'number');
  assert.match(e.span_id, /^[0-9a-f]{16}$/);
  // Slugs stay readable; only token-shaped segments are hidden.
  const slug = await request(SSO, '/read/a-perfectly-ordinary-chapter-title');
  assert.equal((await eventFor(slug.headers['x-request-id']))['url.path'], '/read/a-perfectly-ordinary-chapter-title');

  const all = fs.readdirSync(path.join(dir, 'requests')).map((f) => fs.readFileSync(path.join(dir, 'requests', f), 'utf8')).join('');
  for (const secret of ['hunter2', 'api_key', TOKENS.key, TOKENS.device, 'cookie-value', 'leak-me', token, 'Mozilla']) {
    assert.ok(!all.includes(secret), `request log holds ${secret}`);
  }
  assert.equal(requestEvents().filter((x) => x.trace_id === r.headers['x-request-id']).length, 1);
});

test('wall refusals, guest-link tokens and unknown hosts are logged safely', async () => {
  const wall = await request(ENF, '/secret');
  const w = await eventFor(wall.headers['x-request-id']);
  assert.equal(w['sphere.outcome'], 'wall');
  assert.equal(w['sphere.auth'], 'none');
  assert.equal(w['http.response.status_code'], 401);

  const pass = await request(ENF, '/.sphere/pass/' + 'q'.repeat(43));
  assert.equal((await eventFor(pass.headers['x-request-id']))['url.path'], '/.sphere/pass/:token');

  const odd = await request('attacker-chosen.example', '/');
  assert.equal((await eventFor(odd.headers['x-request-id']))['server.address'], 'unknown');
});

test('a site that is down is logged with the upstream error, and the error page carries the id', async () => {
  const r = await request(DOWN, '/');
  assert.equal(r.status, 502);
  const e = await eventFor(r.headers['x-request-id']);
  assert.equal(e['error.type'], 'ECONNREFUSED');
  assert.equal(e['http.response.status_code'], 502);
  assert.equal(e['sphere.outcome'], 'proxy');
});

test('websocket upgrades are logged when they end', async () => {
  await raw(`GET /ws HTTP/1.1\r\nHost: ${ENF}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`);
  await new Promise((r) => setTimeout(r, 300));
  const ws = requestEvents().filter((e) => e['sphere.websocket'] && e['server.address'] === ENF).at(-1);
  assert.equal(ws['sphere.outcome'], 'wall');
  assert.equal(ws['http.response.status_code'], 401);
});

// ---------- guest links for several apps, people (members), API keys ----------
const owner = { cookie: `__Secure-sphere=${TOKENS.key}` };
const asMember = { cookie: `__Secure-sphere=${TOKENS.member}` };
const claimsOf = (headers) => JSON.parse(Buffer.from(String(headers['x-sphere-auth']).split('.')[1], 'base64url').toString('utf8'));

test('a guest link for several apps opens on the portal and works on each of them only', async () => {
  const made = await post('/api/passes/create', { hosts: [ENF, SSO], label: 'Two', hours: 1 }, TOKENS.key);
  assert.equal(made.status, 200);
  const url = new URL(JSON.parse(made.body).url);
  assert.equal(url.hostname, AUTH);
  assert.match(url.pathname, /^\/pass\/[A-Za-z0-9_-]{43}$/);
  const landing = await request(AUTH, url.pathname);
  assert.equal(landing.status, 200);
  const token = url.pathname.split('/').pop();
  for (const h of [ENF, SSO]) assert.ok(landing.body.includes(`https://${h}/.sphere/pass/${token}`), `no link for ${h}`);
  assert.ok(!landing.body.includes(PANEL));
  // each app takes it; an app it does not name refuses it
  for (const h of [ENF, SSO]) assert.equal((await request(h, `/.sphere/pass/${token}`)).status, 303);
  assert.equal((await request(PANEL, `/.sphere/pass/${token}`)).status, 410);
  // a non-shareable app in the list refuses the whole link
  assert.equal((await post('/api/passes/create', { hosts: [ENF, PANEL], hours: 1 }, TOKENS.key)).status, 400);
  assert.equal((await request(AUTH, '/pass/not-a-real-token-at-all-not-a-real-token-xx')).status, 410);
});

test('a member gets their own apps as a guest, and nothing else', async () => {
  const r = await request(ENF, '/echo', { headers: asMember });
  assert.equal(r.status, 200);
  const h = JSON.parse(r.body);
  assert.equal(h['x-sphere-user'], 'guest');
  const c = claimsOf(h);
  assert.equal(c.sub, '1');
  assert.deepEqual(c.amr, ['guest', 'member']);
  // not on an app outside their set: a clear page for a browser, 401 otherwise, no identity on sso
  const page = await request(PANEL, '/', { headers: { ...asMember, accept: 'text/html' } });
  assert.equal(page.status, 403);
  assert.match(page.body, /include Panel/);
  assert.equal((await request(PANEL, '/', { headers: asMember })).status, 401);
  assert.equal(JSON.parse((await request(SSO, '/echo', { headers: asMember })).body)['x-sphere-auth'], undefined);
  // the portal: their page, never the account API
  const home = await request(AUTH, '/', { headers: asMember });
  assert.equal(home.status, 200);
  assert.match(home.body, /data-page="member"/);
  assert.ok(home.body.includes(ENF) && !home.body.includes(PANEL));
  assert.equal((await request(AUTH, '/api/me', { headers: asMember })).status, 401);
  assert.equal((await post('/api/members/create', { name: 'x', hosts: [ENF] }, TOKENS.member)).status, 401);
  assert.equal((await post('/api/apikeys/create', { name: 'x', scopes: ['health'] }, TOKENS.member)).status, 401);
  // an ended member is nobody
  assert.equal((await request(ENF, '/secret', { headers: { cookie: `__Secure-sphere=${TOKENS.ended}` } })).status, 401);
});

test('people are managed from a key session only, and removing someone ends their sign-in', async () => {
  assert.equal((await post('/api/members/create', { name: 'Kim', hosts: [ENF] }, TOKENS.device)).status, 403);
  assert.equal((await post('/api/members/create', { name: 'Kim', hosts: [PANEL] }, TOKENS.key)).status, 400);
  assert.equal((await post('/api/members/create', { name: '', hosts: [ENF] }, TOKENS.key)).status, 400);
  assert.equal((await post('/api/members/create', { name: 'Kim', hosts: [ENF], days: 3 }, TOKENS.key)).status, 400);
  const made = await post('/api/members/create', { name: 'Kim', hosts: [ENF, SSO], days: 30 }, TOKENS.key);
  assert.equal(made.status, 200);
  const { member, invite } = JSON.parse(made.body);
  assert.deepEqual(member.hosts, [ENF, SSO]);
  const inv = new URL(invite);
  assert.equal(inv.hostname, AUTH);
  const open = await request(AUTH, inv.pathname);
  assert.equal(open.status, 200);
  assert.match(open.body, /Welcome, Kim/);
  assert.match(String(open.headers['set-cookie']), /__Host-sphere-flow=/);
  // a new invite replaces the old one
  const again = JSON.parse((await post('/api/members/invite', { id: member.id }, TOKENS.key)).body).invite;
  assert.equal((await request(AUTH, inv.pathname)).status, 410);
  assert.equal((await request(AUTH, new URL(again).pathname)).status, 200);
  // edit, then list
  assert.equal((await post('/api/members/update', { id: member.id, hosts: [SSO] }, TOKENS.key)).status, 200);
  const me = JSON.parse((await request(AUTH, '/api/me', { headers: owner })).body);
  assert.deepEqual(me.members.find((m) => m.id === member.id).hosts, [SSO]);
  // removing Sam (seeded with a live session) ends it at once
  assert.equal((await request(ENF, '/secret', { headers: asMember })).status, 200);
  assert.equal((await post('/api/members/remove', { id: 'sam1' }, TOKENS.key)).status, 200);
  assert.equal((await request(ENF, '/secret', { headers: asMember })).status, 401);
});

const api = (p, headers = {}) => request(API, p, { headers });
const bearer = (k) => ({ authorization: `Bearer ${k}` });
async function newKey(scopes, days = 30) {
  const r = await post('/api/apikeys/create', { name: `t-${scopes.join('-')}`, scopes, days }, TOKENS.key);
  assert.equal(r.status, 200, r.body);
  return JSON.parse(r.body).key;
}

test('the API reference and spec answer without a key and name no site', async () => {
  const page = await api('/');
  assert.equal(page.status, 200);
  assert.match(page.headers['content-security-policy'], /script-src 'self'/);
  const spec = await api('/openapi.json');
  assert.equal(spec.status, 200);
  const doc = JSON.parse(spec.body);
  assert.ok(doc.paths['/v1/services'] && doc.paths['/v1/web/read']);
  for (const h of [ENF, SSO, PANEL, '127.0.0.1']) assert.ok(!spec.body.includes(h), `spec mentions ${h}`);
  assert.equal(page.headers['access-control-allow-origin'], '*');
  const health = await api('/healthz');
  assert.equal(health.status, 200);
  assert.deepEqual(JSON.parse(health.body), { ok: true });
});

test('every /v1 endpoint needs a valid key with the right scope', async () => {
  for (const p of ['/v1/me', '/v1/status', '/v1/services', '/v1/traffic', '/v1/web/dns?name=example.com']) {
    const r = await api(p);
    assert.equal(r.status, 401, p);
    assert.equal(JSON.parse(r.body).error.code, 'no_key');
  }
  assert.equal(JSON.parse((await api('/v1/me', bearer('sph_' + 'x'.repeat(43)))).body).error.code, 'bad_key');
  assert.equal((await post('/api/apikeys/create', { name: 'x', scopes: ['health'] }, TOKENS.device)).status, 403);
  assert.equal((await post('/api/apikeys/create', { name: 'x', scopes: ['admin'] }, TOKENS.key)).status, 400);
  const k = await newKey(['health']);
  assert.match(k, /^sph_[A-Za-z0-9_-]{43}$/);
  const me = await api('/v1/me', bearer(k));
  assert.equal(me.status, 200);
  assert.deepEqual(JSON.parse(me.body).key.scopes, ['health']);
  assert.ok(me.headers['ratelimit-remaining']);
  assert.equal((await api('/v1/me', { 'x-api-key': k })).status, 200);
  assert.equal((await api(`/v1/me?key=${k}`)).status, 401, 'a key in the URL must not work');
  assert.equal(JSON.parse((await api('/v1/traffic', bearer(k))).body).error.code, 'missing_scope');
  // the portal lists it by name and last four characters only
  const listed = JSON.parse((await request(AUTH, '/api/me', { headers: owner })).body).apikeys;
  assert.ok(listed.some((x) => x.hint === k.slice(-4)));
  assert.ok(!JSON.stringify(listed).includes(k));
  // revoked: gone at once
  const id = listed.find((x) => x.hint === k.slice(-4)).id;
  assert.equal((await post('/api/apikeys/revoke', { id }, TOKENS.key)).status, 200);
  assert.equal((await api('/v1/me', bearer(k))).status, 401);
});

test('health and traffic answers carry no upstream addresses, ports or paths', async () => {
  const k = await newKey(['health', 'traffic']);
  const svc = await api('/v1/services', bearer(k));
  assert.equal(svc.status, 200);
  const list = JSON.parse(svc.body).services;
  assert.deepEqual(list.map((s) => s.id).sort(), ['down', 'enf', 'panel', 'sso']);
  assert.equal(list.find((s) => s.id === 'down').status, 'down');
  assert.equal(list.find((s) => s.id === 'enf').access, 'private');
  assert.ok(!svc.body.includes('127.0.0.1') && !svc.body.includes('upstream'));
  const one = await api('/v1/services/enf', bearer(k));
  assert.equal(one.status, 200);
  assert.ok('history' in JSON.parse(one.body));
  assert.equal((await api('/v1/services/nope', bearer(k))).status, 404);
  const status = JSON.parse((await api('/v1/status', bearer(k))).body);
  assert.equal(status.status, 'degraded');
  const t = await api('/v1/traffic?since=1h', bearer(k));
  assert.equal(t.status, 200);
  const body = JSON.parse(t.body);
  assert.ok(body.totals.requests > 0);
  assert.ok(body.services.some((s) => s.id === 'enf'));
  for (const bad of ['/secret', '/echo', 'cookie', '127.0.0.1']) assert.ok(!t.body.includes(bad), `traffic mentions ${bad}`);
  assert.equal((await api('/v1/traffic?since=9d', bearer(k))).status, 400);
  assert.equal((await api('/v1/traffic?service=nope', bearer(k))).status, 404);
  const ov = JSON.parse((await api('/v1/overview', bearer(k))).body);
  assert.ok(ov.traffic_24h && ov.traffic_24h.requests > 0);
});

test('web tools refuse the PC itself, the LAN and odd URLs', async () => {
  const k = await newKey(['web']);
  const code = async (q) => JSON.parse((await api(`/v1/web/read?url=${encodeURIComponent(q)}`, bearer(k))).body).error?.code;
  assert.equal(await code(`http://127.0.0.1:${gwPort}/`), 'bad_url');
  for (const u of ['http://127.0.0.1/', 'http://localhost/', 'http://[::1]/', 'http://10.0.0.1/', 'http://192.168.1.1/',
    'http://169.254.169.254/latest/meta-data/', 'http://[::ffff:127.0.0.1]/', 'http://0.0.0.0/']) {
    assert.equal(await code(u), 'blocked_address', u);
  }
  for (const u of ['file:///c:/windows/win.ini', 'ftp://example.com/', 'http://user:pw@example.com/', 'http://example.com:22/', 'nonsense']) {
    assert.equal(await code(u), 'bad_url', u);
  }
  assert.equal(JSON.parse((await api('/v1/web/dns?name=localhost', bearer(k))).body).error.code, 'bad_name');
  assert.equal(JSON.parse((await api('/v1/web/dns?name=example.com&type=AXFR', bearer(k))).body).error.code, 'bad_type');
});

test('API keys are rate limited per key', async () => {
  const k = await newKey(['health']);
  let last;
  for (let i = 0; i < 121; i++) last = await api('/v1/me', bearer(k));
  assert.equal(last.status, 429);
  assert.ok(Number(last.headers['retry-after']) > 0);
});

// Last: it locks this address out of key checks for ten minutes.
test('wrong keys from one address are cut off', async () => {
  let last;
  for (let i = 0; i < 21; i++) last = await api('/v1/me', bearer('sph_' + String(i).padStart(43, 'y')));
  assert.equal(last.status, 429);
  assert.equal(JSON.parse(last.body).error.code, 'too_many_bad_keys');
  await alive();
});

test('one signed-out address gets 600 requests a minute; the owner and other addresses are not held back', async () => {
  // Starts at the top of a minute's first half, so the window cannot roll over mid-test.
  if (Date.now() % 60e3 > 30e3) await new Promise((r) => setTimeout(r, 60e3 - (Date.now() % 60e3) + 50));
  const from = (ip, extra = {}) => request(SSO, '/x', { headers: { 'cf-connecting-ip': ip, ...extra } });
  const statuses = [];
  for (let i = 0; i < 12; i++) statuses.push(...(await Promise.all(Array.from({ length: 50 }, () => from('198.51.100.7')))).map((r) => r.status));
  assert.ok(statuses.every((s) => s === 200), 'the first 600 pass');
  const over = await from('198.51.100.7');
  assert.equal(over.status, 429);
  assert.ok(Number(over.headers['retry-after']) > 0);
  assert.equal((await raw(`GET /x HTTP/1.1\r\nhost: ${SSO}\r\ncf-connecting-ip: 198.51.100.7\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n`)),
    'HTTP/1.1 429 Too Many Requests', 'websockets are counted too');
  assert.equal((await from('198.51.100.8')).status, 200, 'another address is not affected');
  assert.equal((await from('198.51.100.7', { cookie: `__Secure-sphere=${TOKENS.key}` })).status, 200, 'the owner is never counted');
  assert.equal((await request(SSO, '/x')).status, 200, 'nor requests made on this PC without the tunnel');
});

test('one signed-out address may hold 64 requests open at once', async () => {
  const ip = '198.51.100.20', before = hanging.length;
  const held = Array.from({ length: 64 }, () => {
    const rq = http.request({ host: '127.0.0.1', port: gwPort, path: '/hang', headers: { host: SSO, 'cf-connecting-ip': ip } });
    rq.on('error', () => {}); rq.end(); return rq;
  });
  while (hanging.length < before + 64) await new Promise((r) => setTimeout(r, 20));
  assert.equal((await request(SSO, '/x', { headers: { 'cf-connecting-ip': ip } })).status, 429);
  for (const rq of held) rq.destroy();
  await new Promise((r) => setTimeout(r, 200));
  assert.equal((await request(SSO, '/x', { headers: { 'cf-connecting-ip': ip } })).status, 200, 'slots come back when requests end');
});

test('an upload that stops arriving is cut off', async () => {
  const status = await new Promise((resolve) => {
    const rq = http.request({ host: '127.0.0.1', port: gwPort, path: '/body', method: 'POST',
      headers: { host: SSO, 'content-length': '1000' } }, (r) => { r.resume(); resolve(r.statusCode); });
    rq.on('error', () => resolve('error'));
    rq.write('only part of it');
  });
  assert.equal(status, 408);
  await alive();
});
