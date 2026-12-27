// The live attack view: the classifier (src/threats.js), keeping and merging the last day across
// instances (src/attacks.js), the request log's "sphere.threat" (never the query itself), and the
// portal's /attacks and /api/attacks on a real src/server.js with a seeded state.json.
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
import { classify, classifyUrl, createAttacks, isPrivate } from '../src/attacks.js';
import { memoryShared } from '../src/shared.js';
import * as telemetry from '../src/telemetry.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const SQLITE_FLAG = process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--experimental-sqlite', '--disable-warning=ExperimentalWarning'] : [];

// ---------- classifier ----------
test('known probe paths (from the 2026-12-20 request log) get a kind', () => {
  const cases = {
    '/.env': 'secrets', '/.env.production': 'secrets', '/.git/config': 'secrets', '/.git/HEAD': 'secrets', '/actuator/env': 'secrets',
    '/wp-content/debug.log': 'secrets', '/backup.sql': 'secrets', '/.aws/credentials': 'secrets',
    '/wp-content/plugins/litespeed-cache/readme.txt': 'wordpress', '/xmlrpc.php': 'wordpress', '/wp-login.php': 'wordpress',
    '/index.php': 'php', '/phpmyadmin/': 'admin', '/cgi-bin/luci': 'exploit', '/vendor/phpunit/src/Util/PHP/eval-stdin.php': 'exploit',
    '/static/..%2f..%2fetc/passwd': 'traversal', '/a/%252e%252e/%252e%252e/etc/passwd': 'traversal', '/x/../../win.ini': 'traversal',
    '/search?q=1%27%20OR%20%271%27%3D%271': 'injection', '/x?q=%253Cscript%253Ealert(1)': 'injection', '/?a=${jndi:ldap://x/a}': 'injection',
    '/p?id=1 union select password from users': 'injection',
  };
  for (const [url, kind] of Object.entries(cases)) assert.equal(classifyUrl(url), kind, url);
});

test('ordinary paths are left alone', () => {
  for (const url of ['/', '/robots.txt', '/favicon.ico', '/.well-known/security.txt', '/api/board', '/static/app.js', '/manga/some-long-title-here',
    '/api/v1/health', '/search?q=select a theme from the list', '/sitemap.xml', '/swagger.json', '/config.json', '/.sphere/login', '/env-and-more',
    '/docs/getting-started.md', '/a..b/c', '/watch?v=..',
    '/.within.website/x/cmd/anubis/api/honeypot/%3Cscript%3E/init']) {
    assert.equal(classifyUrl(url), undefined, url);
  }
});

// Milliseconds of processor time this process has used: a busy PC makes the clock run on, not this.
const cpuMs = () => { const c = process.cpuUsage(); return (c.user + c.system) / 1000; };

// classifyUrl runs on every signed-out request, on the one thread that serves every site: a URL
// must never be able to make it slow. "union" followed by /**/ comments once took twice as long
// for each comment added, so a URL of 200 characters could hold the thread for hours.
test('no URL makes the classifier slow', () => {
  const timed = (url) => { const t0 = cpuMs(); const kind = classifyUrl(url); return { kind, ms: cpuMs() - t0 }; };
  // Four times what a request line may hold, so time growing with the square of the length shows even here.
  const long = 64000;
  const urls = {
    'comments after union, in the query': '/?q=union' + '/**/'.repeat(26),
    'comments after union, in the path': '/union' + '/**/'.repeat(26),
    'the same, encoded': '/?q=union' + '%2f%2a%2a%2f'.repeat(26),
    'the same, encoded twice': '/?q=union' + '%252f%252a%252a%252f'.repeat(26),
    'a header-sized run of comments': '/?q=union' + '/**/'.repeat(long / 4),
    'unions inside a comment that never ends': '/?q=' + 'union/*'.repeat(long / 7),
    'MySQL comments that never end': '/?q=union' + '/*!1'.repeat(long / 4),
    'comments that never end': '/?q=union' + '/*'.repeat(long / 2),
    'a header-sized run of spaces after union': '/?q=union' + '+'.repeat(long),
    'spaces after a quote': "/?q='" + '+'.repeat(long),
    'digits after or': "/?q='or" + '1'.repeat(long),
    'spaces after a semicolon': '/?q=;' + '+'.repeat(long),
    'spaces after sleep': '/?q=sleep' + '+'.repeat(long),
    'dots and slashes': '/' + '../'.repeat(long / 3).replace(/\.\.\//g, '.a/'),
    'one very long word': '/' + 'a'.repeat(long),
  };
  for (const [what, url] of Object.entries(urls)) {
    const { kind, ms } = timed(url);
    assert.equal(kind, undefined, what);
    assert.ok(ms < 250, `${what}: ${Math.round(ms)} ms`);
  }
  // What the pattern is for still matches.
  for (const url of ['/?q=1 union/**/select 1', '/?q=1%20UNION%20/*x*/%20ALL%20SELECT%201', '/?q=union/**//**/select', '/?q=union/*a*b*/select', '/?q=union/***/select', '/?q=union/*/**/select', '/?q=/**/union/**/select/*', '/?q=1/*!50000union select*/', '/?q=1 union/*!50000select*/ 1', '/?q=/*!union*/ /*!select*/', "/?q=/*'or 1=1*/"]) {
    assert.equal(classifyUrl(url), 'injection', url);
  }
});

test('private addresses are never attackers; public ones are', () => {
  for (const a of ['10.42.0.17', '127.0.0.1', '::1', '192.168.1.4', '172.20.0.1', '100.64.3.2', 'fd00::1', '::ffff:10.0.0.1', '', 'garbage']) assert.ok(isPrivate(a), a);
  for (const a of ['203.0.113.7', '100.43.1.1', '2001:db8::1', '::ffff:198.51.100.2']) assert.ok(!isPrivate(a), a);
});

const ev = (over = {}) => ({ time: new Date().toISOString(), 'client.address': '203.0.113.7', 'geo.country.iso_code': 'NL', 'server.address': 'site.x',
  'http.request.method': 'GET', 'url.path': '/', 'http.response.status_code': 200, 'sphere.outcome': 'proxy', 'sphere.auth': 'none', trace_id: crypto.randomBytes(16).toString('hex'), ...over });

test('classify: blocks, probes, and what is never shown', () => {
  assert.equal(classify(ev()), null);
  assert.equal(classify(ev({ 'url.path': '/.env', 'http.response.status_code': 404 })), 'secrets');
  assert.equal(classify(ev({ 'sphere.outcome': 'wall', 'http.response.status_code': 401 })), 'wall');
  assert.equal(classify(ev({ 'sphere.outcome': 'rate_limited' })), 'rate_limited');
  assert.equal(classify(ev({ 'sphere.outcome': 'anubis_deny' })), 'bot_denied');
  // A probe that was also blocked shows as the probe when it is at least as bad; a plain refusal stays one.
  assert.equal(classify(ev({ 'sphere.outcome': 'anubis_challenge', 'url.path': '/.git/config' })), 'secrets');
  assert.equal(classify(ev({ 'sphere.outcome': 'refused', 'url.path': '/index.php' })), 'php');
  assert.equal(classify(ev({ 'sphere.outcome': 'refused', 'url.path': '/api/stats' })), 'refused');
  // The pattern telemetry saw in the query counts even though the logged path is clean.
  assert.equal(classify(ev({ 'sphere.threat': 'injection' })), 'injection');
  assert.equal(classify(ev({ 'sphere.threat': 'made-up' })), null);
  // Monitors inside the cluster, and the owner, are not attackers.
  assert.equal(classify(ev({ 'client.address': '10.42.0.9', 'sphere.outcome': 'wall' })), null);
  assert.equal(classify(ev({ 'sphere.auth': 'github+hwk', 'url.path': '/.env' })), null);
});

// ---------- keeping and merging ----------
test('two instances: each one\'s rows, counts and addresses add up through the shared store', async () => {
  const shared = memoryShared();
  const a = createAttacks({ shared, instance: 'a', backfill: false, everyMs: 1e9, pullMs: 0 });
  const b = createAttacks({ shared, instance: 'b', backfill: false, everyMs: 1e9, pullMs: 0 });
  try {
    a.add(ev({ 'url.path': '/.env' }));
    a.add(ev({ 'url.path': '/wp-login.php', 'client.address': '198.51.100.9', 'geo.country.iso_code': 'US' }));
    a.add(ev({ 'client.address': '10.42.0.1', 'sphere.outcome': 'wall' }));   // ignored
    b.add(ev({ 'sphere.outcome': 'wall', 'server.address': 'other.x' }));
    await a.push(); await b.push();
    const v = await b.view();
    assert.equal(v.instances, 2);
    assert.equal(v.events.length, 3);
    assert.equal(v.totals_24h.events, 3);
    assert.equal(v.totals_24h.serious, 2);
    assert.equal(v.totals_24h.addresses, 2);
    assert.equal(v.kinds.secrets.count_24h, 1);
    assert.equal(v.kinds.wall.count_24h, 1);
    const top = v.addresses.find((x) => x.ip === '203.0.113.7');
    assert.equal(top.count, 2);
    assert.deepEqual(new Set(top.kinds), new Set(['secrets', 'wall']));
    assert.equal(v.hours.length >= 24, true);
    // Only newer rows when the page asks with since.
    const newest = Math.max(...v.events.map((e) => e.at_ms));
    assert.equal((await b.view({ since: newest })).events.length, 0);
    // The API's form names no address.
    const hidden = await b.view({ hideAddresses: true });
    assert.ok(hidden.events.every((e) => e.ip === undefined) && hidden.addresses.every((x) => x.ip === undefined));
    // Extra rows (failed sign-ins) are counted too.
    const withSignin = await b.view({ extra: [{ at: Date.now(), kind: 'signin_failed', host: 'auth.x', ip: '192.0.2.4', country: 'DE' }] });
    assert.equal(withSignin.kinds.signin_failed.count_24h, 1);
    assert.equal(withSignin.totals_24h.addresses, 3);
  } finally { a.stop(); b.stop(); }
});

test('rows older than a day are not kept', () => {
  const a = createAttacks({ backfill: false });
  a.add(ev({ time: new Date(Date.now() - 25 * 3600e3).toISOString(), 'url.path': '/.env' }));
  return a.view().then((v) => assert.equal(v.events.length, 0));
});

test('the request log keeps the pattern\'s name, never the query', () => {
  const seen = [];
  telemetry.onEvent((e) => seen.push(e));
  const req = { method: 'GET', url: '/search?q=%27%20union%20select%20secret%20from%20t--', headers: {}, socket: { remoteAddress: '203.0.113.7' } };
  telemetry.begin(req);
  telemetry.finish(req, { host: 'site.x', status: 200 });
  const e = seen.at(-1);
  assert.equal(e['sphere.threat'], 'injection');
  assert.equal(e['url.path'], '/search');
  assert.ok(!JSON.stringify(e).includes('union'));
  // Signed in: not looked at.
  const req2 = { method: 'GET', url: '/.env', headers: {}, socket: { remoteAddress: '203.0.113.7' } };
  telemetry.begin(req2).auth = 'github+hwk';
  telemetry.finish(req2, { host: 'site.x', status: 404 });
  assert.equal(seen.at(-1)['sphere.threat'], undefined);
});

// ---------- the portal ----------
const RP = 'at.local', AUTH = `auth.${RP}`, SITE = `site.${RP}`, ORIGIN = `https://${AUTH}`;
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const TOKENS = { key: 'attacks-key-token'.padEnd(43, 'K'), device: 'attacks-device-token'.padEnd(43, 'D') };
const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});
let gw, port, dir, site, output = '';

before(async () => {
  site = http.createServer((req, res) => { res.statusCode = req.url.startsWith('/.') ? 404 : 200; res.end('ok'); });
  await new Promise((r) => site.listen(0, '127.0.0.1', r));
  port = await freePort();
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-attacks-'));
  const cfg = path.join(dir, 'config.json');
  fs.writeFileSync(cfg, JSON.stringify({ domain: RP, authHost: AUTH, port, sessionDays: 14, allowedGithubIds: [1],
    security: { lockAfter: 200, slowMs: 0 },
    sites: [{ host: SITE, name: 'Site', upstream: `http://127.0.0.1:${site.address().port}`, mode: 'sso' },
      { host: `private.${RP}`, name: 'Private', upstream: `http://127.0.0.1:${site.address().port}`, mode: 'enforce' }] }));
  const now = Date.now(), DAY = 86400e3;
  const sess = (amr) => ({ userId: '1', login: 't', amr, createdAt: now, authAt: now, seenAt: now, expiresAt: now + DAY, ua: '' });
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify({
    users: { 1: { login: 't', webauthnId: 'AAAAAAAAAAAAAAAAAAAAAA' } },
    credentials: [{ id: 'cred1', publicKey: 'AA', counter: 0, transports: ['usb'], userId: '1', login: 't', name: 'Key', createdAt: now }],
    sessions: { [sha(TOKENS.key)]: sess(['github', 'hwk']), [sha(TOKENS.device)]: sess(['device']) },
  }));
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('SPHERE_AUTH_')));
  gw = spawn(process.execPath, [...SQLITE_FLAG, 'src/server.js'], { cwd: ROOT, env: { ...env, SPHERE_AUTH_CONFIG: cfg, SPHERE_AUTH_DATA: dir } });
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

function request(host, p, headers = {}) {
  return new Promise((resolve, reject) => {
    const rq = http.request({ host: '127.0.0.1', port, path: p, headers: { host, ...headers } }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => {
        let j = null; try { j = JSON.parse(b); } catch { /* not JSON */ }
        resolve({ status: r.statusCode, headers: r.headers, body: b, json: j });
      });
    });
    rq.on('error', reject);
    rq.end();
  });
}
const as = (token) => ({ cookie: `__Secure-sphere=${token}` });
const visitor = { 'cf-connecting-ip': '203.0.113.50', 'cf-ipcountry': 'NL', accept: 'application/json' };

test('portal: /attacks needs a sign-in, /api/attacks a session that may manage the account', async () => {
  const page = await request(AUTH, '/attacks');
  assert.equal(page.status, 303);
  assert.match(page.headers.location, /^\/login\?rd=/);
  assert.equal((await request(AUTH, '/api/attacks')).status, 401);
  assert.equal((await request(AUTH, '/api/attacks', as(TOKENS.device))).status, 403);
  const weak = await request(AUTH, '/attacks', as(TOKENS.device));
  assert.equal(weak.status, 200);
  assert.ok(!weak.body.includes('/static/attacks.js'));
  const ok = await request(AUTH, '/attacks', as(TOKENS.key));
  assert.equal(ok.status, 200);
  assert.ok(ok.body.includes('/static/attacks.js'));
  assert.equal((await request(AUTH, '/static/attacks.js')).status, 200);
});

test('portal: probes and walls from outside show up live; inside traffic does not', async () => {
  await request(SITE, '/.env', visitor);
  await request(SITE, '/search?q=%27%20union%20select%201--', visitor);
  await request(`private.${RP}`, '/', visitor);
  await request(`private.${RP}`, '/inside');   // no CF header: the test's own 127.0.0.1
  let v;
  const end = Date.now() + 60e3;
  do {
    v = (await request(AUTH, '/api/attacks', as(TOKENS.key))).json;
    if (v?.events?.length >= 3) break;
    await new Promise((r) => setTimeout(r, 100));
  } while (Date.now() < end);
  const kinds = v.events.map((e) => e.kind).sort();
  assert.deepEqual(kinds, ['injection', 'secrets', 'wall'], output);
  const sec = v.events.find((e) => e.kind === 'secrets');
  assert.equal(sec.ip, '203.0.113.50');
  assert.equal(sec.country, 'NL');
  assert.equal(sec.host, SITE);
  assert.equal(sec.status, 404);
  assert.ok(!v.events.some((e) => e.path === '/inside'));
  assert.ok(!JSON.stringify(v).includes('union'));
  // The request log on disk has the pattern's name and not the query.
  const day = new Date().toISOString().slice(0, 10);
  const until = Date.now() + 60e3;
  let text = '';
  while (Date.now() < until && !text.includes('"sphere.threat":"injection"')) {
    try { text = fs.readFileSync(path.join(dir, 'requests', `${day}.jsonl`), 'utf8'); } catch { /* not yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(text.includes('"sphere.threat":"injection"'));
  assert.ok(!text.includes('union'));
});

// Node 26 hands such an upgrade over as a wrapper around the connection, which counts no bytes.
test('a websocket request whose body is still arriving is refused, and logged with its size', async () => {
  const answer = await new Promise((resolve, reject) => {
    let b = '';
    const c = net.connect(port, '127.0.0.1', () => c.write(`GET /half-body HTTP/1.1\r\nHost: ${SITE}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 50\r\n\r\nabc`));
    c.on('data', (d) => { b += d; }); c.on('error', reject); c.on('close', () => resolve(b));
  });
  assert.match(answer, /^HTTP\/1\.1 400 /);
  const file = path.join(dir, 'requests', `${new Date().toISOString().slice(0, 10)}.jsonl`);
  let line;
  for (const end = Date.now() + 60e3; !line && Date.now() < end; await new Promise((r) => setTimeout(r, 100))) {
    try { line = fs.readFileSync(file, 'utf8').split('\n').find((l) => l.includes('/half-body')); } catch { /* not yet */ }
  }
  assert.equal(JSON.parse(line)['http.response.body.size'], Buffer.byteLength(answer));
});
