// The Anubis gate (src/anubis.js): a real src/server.js with a fake Anubis (subrequest mode)
// and a fake site behind it.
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
const AUTH = 'auth.test.local', PUB = 'pub.test.local', ENF = 'enf.test.local', DOWN = 'down.test.local';
const TOKEN = 'key-token'.padEnd(43, 'K');
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const SQLITE_FLAG = process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--experimental-sqlite', '--disable-warning=ExperimentalWarning'] : [];
const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

let gw, gwPort, upstream, anubis, dir, output = '';
const checks = [], pages = [], siteSeen = [];

before(async () => {
  upstream = http.createServer((req, res) => { siteSeen.push(`${req.headers.host}${req.url}`); res.end('site saw ' + req.url); });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  anubis = http.createServer((req, res) => {
    if (req.url === '/.within.website/x/cmd/anubis/api/check') {
      checks.push(req.headers);
      const ua = String(req.headers['user-agent'] || '');
      if (ua.includes('deny-me')) { res.writeHead(403); return res.end(); }
      if (ua.includes('broken')) { res.writeHead(500); return res.end(); }
      if (ua.includes('slow')) return;   // never answers
      if (String(req.headers.cookie || '').includes('sphere-anubis-auth=good')) return res.end('ok');
      res.writeHead(401); return res.end();
    }
    if (String(req.headers['user-agent'] || '').includes('page-gone')) return req.socket.destroy();   // the challenge page cannot be reached
    pages.push({ url: req.url, headers: req.headers });
    res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': 'sphere-anubis-auth=good; Path=/; Secure; HttpOnly' });
    res.end('challenge page');
  });
  await new Promise((r) => anubis.listen(0, '127.0.0.1', r));
  const up = `http://127.0.0.1:${upstream.address().port}`;

  gwPort = await freePort();
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-anubis-test-'));
  const cfg = path.join(dir, 'config.json');
  fs.writeFileSync(cfg, JSON.stringify({ domain: 'test.local', authHost: AUTH, port: gwPort, sessionDays: 14, allowedGithubIds: [1],
    anubis: { url: `http://127.0.0.1:${anubis.address().port}`, hosts: [PUB, AUTH, DOWN], exempt: { [AUTH]: ['/device/start'] } },
    sites: [{ host: PUB, name: 'Pub', upstream: up, mode: 'public', open: ['/icon.svg'] },
      { host: DOWN, name: 'Down', upstream: up, mode: 'public' },
      { host: ENF, name: 'Enf', upstream: up, mode: 'enforce' }] }));
  const now = Date.now();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify({
    users: { 1: { login: 't', webauthnId: 'AAAAAAAAAAAAAAAAAAAAAA' } }, credentials: [],
    sessions: { [sha(TOKEN)]: { userId: '1', login: 't', amr: ['hwk'], createdAt: now, seenAt: now, expiresAt: now + 86400e3, ua: '' } },
  }));
  gw = spawn(process.execPath, [...SQLITE_FLAG, 'src/server.js'], { cwd: ROOT, env: { ...process.env, SPHERE_AUTH_CONFIG: cfg, SPHERE_AUTH_DATA: dir } });
  gw.stdout.on('data', (d) => { output += d; });
  gw.stderr.on('data', (d) => { output += d; });
  await new Promise((resolve, reject) => {
    const t = setInterval(() => { if (output.includes('sphere-auth on')) { clearInterval(t); resolve(); } }, 50);
    gw.on('exit', (c) => { clearInterval(t); reject(new Error(`gateway exited ${c}: ${output}`)); });
  });
});

after(async () => {
  if (gw && gw.exitCode === null) await new Promise((resolve) => { gw.once('exit', resolve); gw.kill(); });
  upstream?.close(); anubis?.close();
  fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

// A visitor from the internet (through the tunnel), unless `local`.
function request(host, p, { method = 'GET', headers = {}, local = false } = {}) {
  return new Promise((resolve, reject) => {
    const h = { host, 'user-agent': 'Mozilla/5.0 test', ...(local ? {} : { 'cf-connecting-ip': '203.0.113.7' }), ...headers };
    const rq = http.request({ host: '127.0.0.1', port: gwPort, path: p, method, headers: h }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: b }));
    });
    rq.on('error', reject);
    rq.end();
  });
}

test('a stranger on a listed site is sent to the challenge, and the site never sees the request', async () => {
  const before = siteSeen.length;
  const r = await request(PUB, '/page?x=1');
  assert.equal(r.status, 307);
  assert.equal(r.headers.location, `/.within.website/?redir=${encodeURIComponent(`https://${PUB}/page?x=1`)}`);
  assert.match(r.headers['cache-control'], /no-store/);
  assert.equal(r.headers['cdn-cache-control'], 'no-store');
  assert.equal(siteSeen.length, before);
});

test('Anubis is told who and what is asking, and gets only its own cookies', async () => {
  const r = await request(PUB, '/page', { headers: { cookie: 'sphere-anubis-auth=good; other=1; __Host-sphere-pass=secret' } });
  assert.equal(r.status, 200);
  assert.equal(r.body, 'site saw /page');
  const h = checks.at(-1);
  assert.equal(h['x-real-ip'], '203.0.113.7');
  assert.equal(h['x-forwarded-uri'], '/page');
  assert.equal(h['x-forwarded-host'], PUB);
  assert.equal(h['x-forwarded-proto'], 'https');
  assert.equal(h.host, PUB);
  assert.equal(h.cookie, 'sphere-anubis-auth=good');
  assert.equal(h['cf-connecting-ip'], undefined);
});

test('signed-in visitors, this PC and open paths are never checked', async () => {
  const n = checks.length;
  assert.equal((await request(PUB, '/x', { headers: { cookie: `__Secure-sphere=${TOKEN}` } })).status, 200);
  assert.equal((await request(PUB, '/x', { local: true })).status, 200);
  for (const p of ['/healthz', '/robots.txt', '/favicon.ico', '/icon.svg']) assert.equal((await request(PUB, p)).status, 200, p);
  assert.equal((await request(AUTH, '/static/style.css')).status, 200);
  assert.equal((await request(AUTH, '/livez')).status, 200, 'the liveness probe is never checked');
  assert.notEqual((await request(AUTH, '/device/start')).status, 307);
  assert.equal(checks.length, n);
});

test('a forged session cookie does not skip the check', async () => {
  assert.equal((await request(PUB, '/x', { headers: { cookie: `__Secure-sphere=${'f'.repeat(43)}` } })).status, 307);
});

test('the portal sign-in page is checked too', async () => {
  const r = await request(AUTH, '/login');
  assert.equal(r.status, 307);
  assert.match(r.headers.location, /^\/\.within\.website\/\?redir=https%3A%2F%2Fauth\.test\.local%2Flogin$/);
});

test('hosts not listed are left alone (the sign-in wall still covers them)', async () => {
  const n = checks.length;
  const r = await request(ENF, '/', { headers: { accept: 'text/html' } });
  assert.equal(r.status, 303);
  assert.match(r.headers.location, /^https:\/\/auth\.test\.local\/login/);
  assert.equal(checks.length, n);
});

test('a POST without a pass gets 401, a denied visitor 403', async () => {
  const p = await request(PUB, '/api', { method: 'POST' });
  assert.equal(p.status, 401);
  assert.match(JSON.parse(p.body).error, /browser/);
  assert.equal((await request(PUB, '/', { headers: { 'user-agent': 'deny-me' } })).status, 403);
});

test('the challenge page is served by Anubis on the visitor\'s own host', async () => {
  const r = await request(PUB, '/.within.website/?redir=https%3A%2F%2Fpub.test.local%2F', { headers: { cookie: `x=1; __Secure-sphere=${TOKEN}` } });
  assert.equal(r.status, 200);
  assert.equal(r.body, 'challenge page');
  assert.match(String(r.headers['set-cookie']), /^sphere-anubis-auth=good/);
  assert.match(r.headers['cache-control'], /no-store/);
  const seen = pages.at(-1);
  assert.equal(seen.headers.host, PUB);
  assert.equal(seen.headers['x-real-ip'], '203.0.113.7');
  assert.equal(seen.headers.cookie, undefined);
});

test('a broken or silent Anubis lets visitors through', async () => {
  assert.equal((await request(PUB, '/', { headers: { 'user-agent': 'broken' } })).status, 200);
  const t0 = Date.now();
  assert.equal((await request(PUB, '/', { headers: { 'user-agent': 'slow' } })).status, 200);
  assert.ok(Date.now() - t0 < 6000);
  assert.match(output, /anubis: check answered 500; letting requests through/);
});

// With Anubis away the challenge page sends the visitor back to where they were going. That address comes
// from the link (?redir=), so it must stay a path on this host: "//other.example" is another site to a browser.
test('with Anubis away, the way back from the challenge page never leaves the host', async () => {
  const back = async (redir) => {
    const r = await request(PUB, '/.within.website/?redir=' + encodeURIComponent(redir), { headers: { 'user-agent': 'page-gone' } });
    assert.equal(r.status, 307, redir);
    return r.headers.location;
  };
  assert.equal(await back(`https://${PUB}/page?x=1`), '/page?x=1');
  for (const redir of [`https://${PUB}//evil.example/x`, `https://${PUB}/.//evil.example/x`, '/.//evil.example', `https://${PUB}/\\evil.example`,
    '//evil.example/x', 'https://evil.example/x', `https://${PUB}/%2e//evil.example`]) {
    const to = await back(redir);
    assert.match(to, /^\/(?![/\\])/, `${redir} -> ${to}`);
    assert.equal(new URL(to, `https://${PUB}/`).host, PUB, `${redir} -> ${to}`);
  }
});
