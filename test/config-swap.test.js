// A config reload while a request is part way through: the request must finish under the config
// it was routed by. Deterministic: a fake Anubis holds the request's check open, the config is
// swapped, then the check is let through.
//
// v1: the site walls strangers (enforce), takes guest links, upstream "one".
// v2: the same site is open (sso), takes no guests, upstream "two".
// A visitor with a guest link gets "one" with an assertion under v1 and "two" without one under
// v2. Old site entry + new guests flag (the bug this guards against) gives a 401 instead.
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
import { writeAtomic } from '../src/sphere-kit.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const SQLITE_FLAG = process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--experimental-sqlite', '--disable-warning=ExperimentalWarning'] : [];
const AUTH = 'auth.test.local', SITE = 'site.test.local';
const PASS_TOKEN = 'guest-pass-token';
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

let gw, gwPort, dir, cfgFile, anubis, output = '';
const ups = [];
const held = [];   // Anubis checks waiting to be answered
let v1, v2;

async function upstreamSaying(word) {
  const s = http.createServer((req, res) => res.end(`${word} ${req.headers['x-sphere-auth'] ? 'asserted' : 'anonymous'}`));
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  ups.push(s);
  return `http://127.0.0.1:${s.address().port}`;
}

before(async () => {
  const U1 = await upstreamSaying('one'), U2 = await upstreamSaying('two');
  anubis = http.createServer((req, res) => { held.push(res); });
  await new Promise((r) => anubis.listen(0, '127.0.0.1', r));
  gwPort = await freePort();
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-swap-test-'));
  cfgFile = path.join(dir, 'config', 'sphere.config.json');
  const common = { domain: 'test.local', authHost: AUTH, port: gwPort, sessionDays: 14, allowedGithubIds: [1],
    anubis: { url: `http://127.0.0.1:${anubis.address().port}`, hosts: [SITE] } };
  v1 = { ...common, sites: [{ host: SITE, name: 'Site', upstream: U1, mode: 'enforce', guests: true }] };
  v2 = { ...common, sites: [{ host: SITE, name: 'Site', upstream: U2, mode: 'sso' }] };
  writeAtomic(cfgFile, JSON.stringify(v1));
  const now = Date.now();
  fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify({
    users: { 1: { login: 't', webauthnId: 'AAAAAAAAAAAAAAAAAAAAAA' } }, credentials: [],
    passes: { [sha(PASS_TOKEN)]: { id: 'p1', hosts: [SITE], label: 'x', userId: '1', createdAt: now, expiresAt: now + 86400e3, uses: 0, seenAt: null } },
  }));
  gw = spawn(process.execPath, [...SQLITE_FLAG, 'src/server.js'], { cwd: ROOT, env: { ...process.env, SPHERE_AUTH_CONFIG: cfgFile,
    SPHERE_AUTH_DATA: dir, SPHERE_AUTH_CONFIG_POLL_MS: '100', SPHERE_AUTH_CONFIG_DEBOUNCE_MS: '50' } });
  gw.stdout.on('data', (d) => { output += d; });
  gw.stderr.on('data', (d) => { output += d; });
  await new Promise((resolve, reject) => {
    const t = setInterval(() => { if (output.includes('sphere-auth on')) { clearInterval(t); resolve(); } }, 50);
    gw.on('exit', (c) => { clearInterval(t); reject(new Error(`gateway exited ${c}: ${output}`)); });
  });
});

after(async () => {
  for (const r of held) r.destroy();
  if (gw && gw.exitCode === null) await new Promise((resolve) => { gw.once('exit', resolve); gw.kill(); });
  for (const s of ups) s.close();
  anubis?.close();
  fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

// A visitor from the internet (so Anubis is asked) holding the guest link's cookie.
function visit() {
  return new Promise((resolve, reject) => {
    const rq = http.request({ host: '127.0.0.1', port: gwPort, path: '/', headers: { host: SITE,
      'cf-connecting-ip': '203.0.113.9', cookie: `__Host-sphere-pass=${PASS_TOKEN}` } }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve(`${r.statusCode} ${b}`));
    });
    rq.on('error', reject);
    rq.end();
  });
}
const rev = async () => new Promise((resolve) => {
  http.get({ host: '127.0.0.1', port: gwPort, path: '/healthz', headers: { host: AUTH } }, (r) => {
    let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve(JSON.parse(b).config.rev));
  });
});
async function waitFor(what, check) {
  for (let i = 0; i < 200; i++) { if (await check()) return; await sleep(25); }
  assert.fail(`timed out waiting for ${what}\n${output}`);
}

test('a request held across a reload finishes under the config it was routed by', async () => {
  // Under v1, nothing in flight: the guest gets the old site with an assertion.
  let p = visit();
  await waitFor('the check', () => held.length === 1);
  held.shift().end('ok');
  assert.equal(await p, '200 one asserted');

  // Routed under v1, then held while v2 is loaded.
  p = visit();
  await waitFor('the check', () => held.length === 1);
  const before = await rev();
  writeAtomic(cfgFile, JSON.stringify(v2));
  await waitFor('the reload', async () => (await rev()) !== before);
  held.shift().end('ok');
  assert.equal(await p, '200 one asserted', 'finished under v1 throughout');

  // A new request is routed by v2 (sso: Anubis is still asked, then passed).
  p = visit();
  await waitFor('the check', () => held.length === 1);
  held.shift().end('ok');
  assert.equal(await p, '200 two anonymous');
});
