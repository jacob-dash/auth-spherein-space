// Two gateway processes behind one name, on a throwaway PostgreSQL and Redis, each reaching them through its own relay
// that a test can cut and restore (the servers themselves are never stopped). Used by test/revoke.test.js.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
export const PG = process.env.SPHERE_TEST_DATABASE_URL, REDIS = process.env.SPHERE_TEST_REDIS_URL;
export const AUTH = 'auth.test.local', ENF = 'enf.test.local', TWO = 'two.test.local', SSO = 'sso.test.local', ORIGIN = `https://${AUTH}`;
export const SESSION = '__Secure-sphere', PASS = '__Host-sphere-pass';
const SQLITE_FLAG = process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--experimental-sqlite', '--disable-warning=ExperimentalWarning'] : [];
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
export const token = () => crypto.randomBytes(32).toString('base64url');
export async function until(what, fn, ms = 10e3) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return; await sleep(25); }
  assert.fail(`timed out waiting for ${what}`);
}
export const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

// A TCP relay to `url` that can be cut (every connection dropped, the port refusing) and restored.
export async function relay(url) {
  const target = new URL(url), port = await freePort(), sockets = new Set();
  let server = null;
  const r = {
    url: Object.assign(new URL(url), { host: `127.0.0.1:${port}` }).toString(),
    async up() {
      if (server) return;
      server = net.createServer((c) => {
        const s = net.connect(Number(target.port), target.hostname);
        sockets.add(c); sockets.add(s);
        const drop = () => { c.destroy(); s.destroy(); sockets.delete(c); sockets.delete(s); };
        for (const x of [c, s]) { x.on('error', drop); x.on('close', drop); }
        c.pipe(s); s.pipe(c);
      });
      await new Promise((ok) => server.listen(port, '127.0.0.1', ok));
    },
    async cut() {
      const s = server; server = null;
      for (const x of sockets) x.destroy();
      sockets.clear();
      if (s) await new Promise((ok) => s.close(ok));
    },
  };
  await r.up();
  return r;
}

// A site that keeps connections open: websockets (any path) an endless answer at /stream, and none at all at /slow.
export async function site() {
  const open = new Set();
  const server = http.createServer((req, res) => {
    if (req.url === '/slow') { open.add(res); res.on('close', () => open.delete(res)); return; }
    if (req.url !== '/stream') return res.end('site');
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.write('data: hello\n\n');
    open.add(res); res.on('close', () => open.delete(res));
  });
  server.on('upgrade', (req, sock) => {
    sock.write('HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n');
    open.add(sock);
    sock.on('data', (d) => sock.write(d));   // an echo, to see that a connection still carries data
    sock.on('error', () => {}); sock.on('end', () => sock.destroy()); sock.on('close', () => open.delete(sock));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${server.address().port}`, open, close() { for (const o of open) o.destroy(); server.close(); } };
}

export async function twoGateways({ rows, env = {}, config = {} }) {
  const dirs = [], procs = [], relays = [];
  const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-two-')); dirs.push(d); return d; };
  const { default: pg } = await import('pg');
  const db = new pg.Client({ connectionString: PG });
  await db.connect();
  await db.query('DROP TABLE IF EXISTS sphere_state');
  const up = await site(), shared = tmp(), keyFile = path.join(shared, 'signing.pem');
  fs.writeFileSync(keyFile, crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(shared, 'state.json'), JSON.stringify(rows));
  const imp = spawnSync(process.execPath, [...SQLITE_FLAG, 'scripts/state.mjs', 'import', path.join(shared, 'state.json')],
    { cwd: ROOT, env: { ...process.env, SPHERE_AUTH_DATABASE_URL: PG, SPHERE_AUTH_DATA: shared }, encoding: 'utf8' });
  assert.equal(imp.status, 0, imp.stderr + imp.stdout);
  const prefix = `test-${crypto.randomBytes(4).toString('hex')}:`;
  async function gateway() {
    const dir = tmp(), port = await freePort(), pgRelay = await relay(PG), redisRelay = await relay(REDIS);
    relays.push(pgRelay, redisRelay);
    const file = path.join(dir, 'config.json');
    const cfg = { domain: 'test.local', authHost: AUTH, port, sessionDays: 14, allowedGithubIds: [1], security: { slowMs: 0 },
      sites: [{ host: ENF, name: 'Enf', upstream: up.url, mode: 'enforce', guests: true }, { host: TWO, name: 'Two', upstream: up.url, mode: 'enforce', guests: true },
        { host: SSO, name: 'Sso', upstream: up.url, mode: 'sso', guests: true }], ...config };
    fs.writeFileSync(file, JSON.stringify(cfg));
    const g = { port, dir, output: '', pg: pgRelay, redis: redisRelay,
      configure(change) { change(cfg); fs.writeFileSync(file, JSON.stringify(cfg)); } };
    g.start = async () => {
      g.output = '';
      g.proc = spawn(process.execPath, [...SQLITE_FLAG, 'src/server.js'], { cwd: ROOT, env: { ...process.env, SPHERE_AUTH_CONFIG: file, SPHERE_AUTH_DATA: dir,
        SPHERE_AUTH_DATABASE_URL: pgRelay.url, SPHERE_AUTH_REDIS_URL: redisRelay.url, SPHERE_AUTH_SIGNING_KEY_FILE: keyFile, SPHERE_AUTH_REDIS_PREFIX: prefix,
        SPHERE_AUTH_CONFIG_POLL_MS: '200', SPHERE_AUTH_CONFIG_DEBOUNCE_MS: '50', SPHERE_AUTH_LOG_FLUSH_MS: '50', SPHERE_AUTH_DRAIN_WAIT_MS: '200', ...env } });
      procs.push(g.proc);
      g.proc.stdout.on('data', (d) => { g.output += d; });
      g.proc.stderr.on('data', (d) => { g.output += d; });
      await until(`a gateway to start: ${g.output}`, () => { assert.equal(g.proc.exitCode, null, g.output); return g.output.includes('sphere-auth on'); }, 120e3);   // starting is not what is tested, and a full PC is slow at it
    };
    // At once, as when a machine dies: nothing it still had queued is written.
    g.kill = () => new Promise((ok) => { g.proc.once('exit', ok); g.proc.kill('SIGKILL'); });
    await g.start();
    return g;
  }
  async function close() {
    for (const p of procs) if (p.exitCode === null && p.signalCode === null) await new Promise((ok) => { p.once('exit', ok); p.kill('SIGKILL'); });
    for (const r of relays) await r.cut();
    up.close();
    await db.end();
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
  let A, B;
  // A start that failed is cleaned up here: the caller has nothing to close yet, and the file would hang for minutes.
  try {
    A = await gateway(); B = await gateway();
    assert.match(A.output, /store: postgres, shared: redis/);
  } catch (e) { await close(); throw e; }
  return { A, B, up, db, close,
    row: async (kind, key) => (await db.query('SELECT value FROM sphere_state WHERE kind = $1 AND key = $2', [kind, key])).rows[0]?.value ?? null };
}

export function request(g, host, p, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const rq = http.request({ host: '127.0.0.1', port: g.port, path: p, method, headers: { host, ...headers } }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: b }));
    });
    rq.on('error', reject);
    rq.end(body);
  });
}
export const post = (g, p, body, tok) => request(g, AUTH, p, { method: 'POST', body: JSON.stringify(body || {}),
  headers: { origin: ORIGIN, 'content-type': 'application/json', cookie: `${SESSION}=${tok}` } });

// An open websocket through a gateway: { closed, echo(text) }.
export function socket(g, host, cookie = '') {
  return new Promise((resolve, reject) => {
    const c = net.connect(g.port, '127.0.0.1', () => c.write(`GET /ws HTTP/1.1\r\nhost: ${host}\r\nconnection: Upgrade\r\nupgrade: websocket\r\n${cookie ? `cookie: ${cookie}\r\n` : ''}\r\n`));
    const w = { closed: false, end: () => c.destroy(), echo: (text) => new Promise((ok) => {
      if (w.closed) return ok(false);
      const t = setTimeout(() => ok(false), 2000);
      c.once('data', (d) => { clearTimeout(t); ok(String(d) === text); });
      c.write(text);
    }) };
    c.once('data', (d) => (String(d).startsWith('HTTP/1.1 101') ? resolve(w) : reject(new Error(String(d).split('\r\n')[0]))));
    c.on('close', () => { w.closed = true; reject(new Error('closed')); });
    c.on('error', () => {});
  });
}
// The same for an answer that never ends (server-sent events).
export function stream(g, host, cookie = '') {
  return new Promise((resolve, reject) => {
    const rq = http.request({ host: '127.0.0.1', port: g.port, path: '/stream', headers: { host, ...(cookie ? { cookie } : {}) } }, (r) => {
      if (r.statusCode !== 200) return reject(new Error(`status ${r.statusCode}`));
      const w = { closed: false, end: () => rq.destroy() };
      r.on('data', () => resolve(w)); r.on('error', () => {}); r.on('close', () => { w.closed = true; });
    });
    rq.on('error', reject);
    rq.end();
  });
}
