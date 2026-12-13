// A whole sign-in, end to end, against a throwaway gateway: the checks unit tests cannot make.
//
//   npm run canary -- [--root <folder>] [--json]
//
// It starts src/server.js from <folder> (default: this checkout; give a worktree of the commit
// that is deployed to check that code) on a free loopback port, with its own temporary config and
// data folder, a fake site behind it, and a software security key (P-256, as a hardware key
// would make). Every SPHERE_AUTH_* setting of this shell is dropped first, so it can never reach
// the live database, Redis, signing key or alert outbox. Then it signs in the way a browser does
// and checks each step:
//
//   healthz        the gateway answers /healthz with its config rev and signing key id
//   wall           a signed-out visitor is sent to the sign-in page, and the site sees nothing
//   key sign-in    the WebAuthn sign-in with the key gives a session cookie
//   assertion      the site receives an X-Sphere-Auth that the verifier in clients/ accepts,
//                  for that site only, with the key's amr
//   portal         /api/me answers for the session
//   key check      the portal's key check (before sensitive changes) passes with the key
//   site down      a site that is not answering gets the "not answering" page
//
// Exit 0 when every check passed, 1 otherwise. Nothing is written outside a temp folder, which is
// removed at the end.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const DOMAIN = 'canary.test', AUTH = `auth.${DOMAIN}`, SITE = `site.${DOMAIN}`, DOWN = `down.${DOMAIN}`, ORIGIN = `https://${AUTH}`;
const SQLITE_FLAG = process.allowedNodeEnvironmentFlags.has('--experimental-sqlite') ? ['--experimental-sqlite', '--disable-warning=ExperimentalWarning'] : [];
const b64u = (b) => Buffer.from(b).toString('base64url');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();

const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

// ---------- a software security key ----------
// The COSE form of a P-256 public key (what a key hands over when it is registered):
// {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}, CBOR-encoded by hand.
function coseKey(publicKey) {
  const { x, y } = publicKey.export({ format: 'jwk' });
  const bstr = (b64) => Buffer.concat([Buffer.from([0x58, 0x20]), Buffer.from(b64, 'base64url')]);
  return Buffer.concat([Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]), bstr(x), Buffer.from([0x22]), bstr(y)]);
}
export function softKey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const id = b64u(crypto.randomBytes(16));
  let counter = 0;
  return {
    id, cose: b64u(coseKey(publicKey)),
    // The answer a key gives to a sign-in challenge (navigator.credentials.get), as the browser
    // library sends it to the gateway.
    assert({ challenge, origin = ORIGIN, rpId = DOMAIN }) {
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin, crossOrigin: false }));
      const count = Buffer.alloc(4); count.writeUInt32BE(++counter);
      const authenticatorData = Buffer.concat([sha256(rpId), Buffer.from([0x05]), count]);   // flags: user present + verified
      const signature = crypto.sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey);
      return { id, rawId: id, type: 'public-key', clientExtensionResults: {},
        response: { clientDataJSON: b64u(clientDataJSON), authenticatorData: b64u(authenticatorData), signature: b64u(signature) } };
    },
  };
}

// ---------- HTTP helpers ----------
function request(port, host, p, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const rq = http.request({ host: '127.0.0.1', port, path: p, method,
      headers: { host, ...(data ? { 'content-type': 'application/json', 'content-length': data.length } : {}), ...headers } }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: b }));
    });
    rq.setTimeout(15e3, () => rq.destroy(new Error(`${host}${p}: no answer in 15 s`)));
    rq.on('error', reject);
    rq.end(data);
  });
}
const cookieFrom = (res, name) => {
  for (const c of [].concat(res.headers['set-cookie'] || [])) {
    const [pair] = c.split(';');
    if (pair.startsWith(`${name}=`) && pair.length > name.length + 1) return pair;
  }
  return null;
};
const json = (r) => { try { return JSON.parse(r.body); } catch { return null; } };

// ---------- the run ----------
export async function runCanary({ root = ROOT, log = () => {} } = {}) {
  root = path.resolve(root);
  const checks = [];
  const check = async (name, fn) => {
    const t0 = Date.now();
    try {
      const detail = await fn();
      checks.push({ name, ok: true, ms: Date.now() - t0, detail: detail || null });
    } catch (e) {
      checks.push({ name, ok: false, ms: Date.now() - t0, detail: e.message });
    }
    log(`${checks.at(-1).ok ? 'ok  ' : 'FAIL'} ${name}${checks.at(-1).detail ? `: ${checks.at(-1).detail}` : ''}`);
    return checks.at(-1).ok;
  };

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-canary-'));
  const seen = [];   // what the fake site received
  const site = http.createServer((req, res) => { seen.push({ url: req.url, auth: req.headers['x-sphere-auth'] || null }); res.end('canary site'); });
  let gw = null, output = '';
  try {
    await new Promise((r) => site.listen(0, '127.0.0.1', r));
    const port = await freePort(), downPort = await freePort();
    const key = softKey(), now = Date.now();
    const cfg = path.join(dir, 'config.json');
    fs.writeFileSync(cfg, JSON.stringify({ domain: DOMAIN, authHost: AUTH, port, sessionDays: 1, allowedGithubIds: [1],
      security: { lockAfter: 50, slowMs: 0 },
      sites: [{ host: SITE, name: 'Canary', upstream: `http://127.0.0.1:${site.address().port}`, mode: 'enforce' },
        { host: DOWN, name: 'Down', upstream: `http://127.0.0.1:${downPort}`, mode: 'enforce' }] }));
    fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify({
      users: { 1: { login: 'canary', webauthnId: b64u(crypto.randomBytes(16)) } },
      credentials: [{ id: key.id, publicKey: key.cose, counter: 0, transports: ['usb'], userId: '1', login: 'canary', name: 'Canary key', createdAt: now }],
    }));
    // Nothing of this shell's gateway settings: no live database, Redis, key, outbox or proxies.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('SPHERE_AUTH_')));
    Object.assign(env, { SPHERE_AUTH_CONFIG: cfg, SPHERE_AUTH_DATA: dir });
    gw = spawn(process.execPath, [...SQLITE_FLAG, path.join(root, 'src', 'server.js')], { cwd: root, env });
    gw.stdout.on('data', (d) => { output += d; });
    gw.stderr.on('data', (d) => { output += d; });
    const started = await new Promise((resolve) => {
      const t = setInterval(() => { if (output.includes('sphere-auth on')) { clearInterval(t); resolve(true); } }, 50);
      gw.once('exit', () => { clearInterval(t); resolve(false); });
      setTimeout(() => { clearInterval(t); resolve(false); }, 20e3).unref();
    });
    if (!started) {
      checks.push({ name: 'start', ok: false, ms: 0, detail: `the gateway did not start: ${output.trim().split('\n').slice(-3).join(' / ')}` });
      return { ok: false, checks };
    }

    await check('healthz', async () => {
      const r = await request(port, AUTH, '/healthz'), b = json(r);
      if (r.status !== 200 || !b?.ok) throw new Error(`status ${r.status}`);
      if (!b.config?.rev || b.config.error) throw new Error(`config ${JSON.stringify(b.config)}`);
      return `rev ${b.config.rev}${b.signing_key?.kid ? `, key ${b.signing_key.kid}` : ''}`;
    });

    await check('wall', async () => {
      const before = seen.length;
      const r = await request(port, SITE, '/', { headers: { accept: 'text/html' } });
      if (r.status !== 303 || !String(r.headers.location || '').startsWith(`${ORIGIN}/login`)) throw new Error(`status ${r.status}, location ${r.headers.location}`);
      if (seen.length !== before) throw new Error('the site was reached without a sign-in');
    });

    let session = null;
    const signedIn = await check('key sign-in', async () => {
      const post = { origin: ORIGIN };
      const o = await request(port, AUTH, '/webauthn/login/options', { method: 'POST', headers: post, body: { rd: `https://${SITE}/` } });
      const flow = cookieFrom(o, '__Host-sphere-flow'), opts = json(o);
      if (o.status !== 200 || !flow || !opts?.challenge) throw new Error(`options: status ${o.status}`);
      const v = await request(port, AUTH, '/webauthn/login/verify', { method: 'POST', headers: { ...post, cookie: flow }, body: key.assert({ challenge: opts.challenge }) });
      session = cookieFrom(v, '__Secure-sphere');
      if (v.status !== 200 || !session) throw new Error(`verify: status ${v.status} ${v.body.slice(0, 200)}`);
      if (json(v)?.next !== `https://${SITE}/`) throw new Error(`goes on to ${json(v)?.next}`);
    });

    if (signedIn) {
      await check('assertion', async () => {
        const before = seen.length;
        const r = await request(port, SITE, '/hello', { headers: { cookie: session } });
        if (r.status !== 200 || seen.length !== before + 1) throw new Error(`status ${r.status}`);
        const token = seen.at(-1).auth;
        if (!token) throw new Error('the site got no X-Sphere-Auth');
        // The verifier every site vendors, from the same checkout, against the key file this gateway wrote.
        const { identity } = await import(pathToFileURL(path.join(root, 'clients', 'sphere-auth.mjs')).href);
        const was = process.env.SPHERE_AUTH_PUBLIC_KEY_FILE;
        process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = path.join(dir, 'signing.pub');
        try {
          const who = identity(token, null, { expectHost: SITE });
          if (!who || who.sub !== '1' || !who.amr.includes('hwk')) throw new Error(`not accepted: ${JSON.stringify(who)}`);
          if (identity(token, null, { expectHost: DOWN })) throw new Error('accepted for another site too');
          return `sub ${who.sub}, amr ${who.amr.join('+')}`;
        } finally {
          if (was === undefined) delete process.env.SPHERE_AUTH_PUBLIC_KEY_FILE; else process.env.SPHERE_AUTH_PUBLIC_KEY_FILE = was;
        }
      });

      await check('portal', async () => {
        const r = await request(port, AUTH, '/api/me', { headers: { cookie: session } });
        if (r.status !== 200 || json(r)?.login !== 'canary') throw new Error(`status ${r.status}`);
      });

      await check('key check', async () => {
        const post = { origin: ORIGIN, cookie: session };
        const o = await request(port, AUTH, '/webauthn/check/options', { method: 'POST', headers: post, body: {} });
        const flow = cookieFrom(o, '__Host-sphere-flow'), opts = json(o);
        if (o.status !== 200 || !flow || !opts?.challenge) throw new Error(`options: status ${o.status}`);
        const v = await request(port, AUTH, '/webauthn/check/verify', { method: 'POST', headers: { ...post, cookie: `${session}; ${flow}` }, body: key.assert({ challenge: opts.challenge }) });
        if (v.status !== 200) throw new Error(`verify: status ${v.status} ${v.body.slice(0, 200)}`);
      });

      await check('site down', async () => {
        const r = await request(port, DOWN, '/', { headers: { cookie: session, accept: 'text/html' } });
        if (r.status !== 502 || !/text\/html/.test(r.headers['content-type'] || '') || !r.body.includes('Down is not answering')) {
          throw new Error(`status ${r.status}, ${r.headers['content-type']}`);
        }
      });
    }
    return { ok: checks.every((c) => c.ok), checks };
  } finally {
    if (gw && gw.exitCode === null) await new Promise((resolve) => { gw.once('exit', resolve); gw.kill(); });
    site.close();
    // On Windows state.db stays locked until the gateway has exited (it has, above).
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

async function main(argv) {
  let root = ROOT, asJson = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--root') root = argv[++i];
    else if (argv[i] === '--json') asJson = true;
    else { console.error('usage: npm run canary -- [--root <folder>] [--json]'); return 2; }
  }
  if (!root || !fs.existsSync(path.join(root, 'src', 'server.js'))) { console.error(`no gateway in ${root}`); return 2; }
  const r = await runCanary({ root, log: asJson ? () => {} : (l) => console.log(l) });
  if (asJson) console.log(JSON.stringify(r, null, 2));
  else console.log(r.ok ? 'canary: every check passed' : 'canary: FAILED');
  return r.ok ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) main(process.argv.slice(2)).then((c) => { process.exitCode = c; });
