// The gateway records its own unhandled errors (docs/errors.md) and keeps answering. The errors are made by a file
// loaded into the gateway process before it starts, so nothing in src/ exists only for this test.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PG = process.env.SPHERE_TEST_DATABASE_URL;
const FLAGS = process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--experimental-sqlite', '--disable-warning=ExperimentalWarning'] : [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});
const BREAK = `
import http from 'node:http';
const real = http.ServerResponse.prototype.writeHead;
let stray;
http.ServerResponse.prototype.writeHead = function (status, ...rest) {
  if (this.req.url.startsWith('/login') && status !== 500) {
    if (!stray) stray = setTimeout(() => { Promise.reject(new RangeError('stray, for jane@example.com')); }, 100);
    throw new TypeError('broken for jane@example.com');
  }
  return real.call(this, status, ...rest);
};
`;

async function run(env, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-errors-gw-'));
  const port = await freePort();
  fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ domain: 'test.local', authHost: 'auth.test.local', port, sessionDays: 14, allowedGithubIds: [1], sites: [] }));
  fs.writeFileSync(path.join(dir, 'break.mjs'), BREAK);
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('SPHERE_AUTH_')));
  const proc = spawn(process.execPath, [...FLAGS, '--import', pathToFileURL(path.join(dir, 'break.mjs')).href, 'src/server.js'], { cwd: ROOT,
    env: { ...clean, SPHERE_AUTH_CONFIG: path.join(dir, 'config.json'), SPHERE_AUTH_DATA: dir, ...env } });
  let output = '';
  proc.stdout.on('data', (d) => { output += d; });
  proc.stderr.on('data', (d) => { output += d; });
  const get = (p) => new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: p, headers: { host: 'auth.test.local' } }, (r) => { r.resume(); r.on('end', () => resolve(r)); }).on('error', reject);
  });
  try {
    for (let i = 0; i < 400 && !output.includes('sphere-auth on') && proc.exitCode === null; i++) await sleep(50);
    assert.match(output, /sphere-auth on/, output);
    await fn(get, () => output);
  } finally {
    if (proc.exitCode === null) { const gone = new Promise((r) => proc.once('exit', r)); proc.kill(); await gone; }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('a broken page and a stray rejection are recorded once each, without their text, and the gateway keeps serving', { skip: !PG && 'SPHERE_TEST_DATABASE_URL not set' }, async () => {
  const { default: pg } = await import('pg');
  const c = new pg.Client({ connectionString: PG });
  await c.connect();
  const rows = async () => (await c.query("SELECT * FROM sphere_errors WHERE app = 'auth' ORDER BY kind").catch(() => ({ rows: [] }))).rows;
  try {
    await c.query('DROP TABLE IF EXISTS sphere_errors');
    const keyFile = path.join(os.tmpdir(), `sphere-errors-${crypto.randomBytes(4).toString('hex')}.pem`);
    fs.writeFileSync(keyFile, crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    try {
      await run({ SPHERE_AUTH_DATABASE_URL: PG, SPHERE_AUTH_SIGNING_KEY_FILE: keyFile }, async (get) => {
        const broken = await get('/login?to=secretword');
        assert.equal(broken.statusCode, 500);
        assert.equal((await get('/login')).statusCode, 500);
        let found = [];
        for (let i = 0; i < 100 && found.length < 2; i++) { await sleep(150); found = await rows(); }
        assert.deepEqual(found.map((r) => [r.kind, Number(r.count), r.route]), [['RangeError', 1, ''], ['TypeError', 2, 'GET /portal']]);
        assert.match(found[1].trace_id, /^[0-9a-f]{32}$/);
        assert.doesNotMatch(JSON.stringify(found), /jane|example\.com|secretword/);
        assert.equal((await get('/healthz')).statusCode, 200);
      });
    } finally { fs.rmSync(keyFile, { force: true }); }
  } finally { await c.end(); }
});

test('without PostgreSQL nothing is recorded and everything else is the same', async () => {
  await run({}, async (get) => {
    assert.equal((await get('/login')).statusCode, 500);
    await sleep(600);
    assert.equal((await get('/healthz')).statusCode, 200);
  });
});
