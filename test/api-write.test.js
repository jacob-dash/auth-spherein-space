// Write routes on api.<domain> (src/apps.js "Writes", src/api.js execute): the "write" scope on top
// of the app's own, the route's own hourly bucket, the body limit, POST only, never on /mcp, and
// the app called once with amr ["api", "write"]. A throwaway api built in-process against a fake
// app; the write route itself is a test route (the real ones arrive with each app's card).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { createApi, mcpTools, SCOPES } from '../src/api.js';
import { spec } from '../src/openapi.js';

const seen = [];   // what reached the fake app: { method, path, host, auth, type, body }
let app, appPort, server, port, dataDir;
const KEYS = {
  'sph_full': { id: 'k-full', name: 'full', owner: '1', scopes: ['translate', 'write', 'health'] },
  'sph_read': { id: 'k-read', name: 'read', owner: '1', scopes: ['translate'] },
  'sph_writeonly': { id: 'k-wo', name: 'wo', owner: '1', scopes: ['write'] },
  'sph_bucket': { id: 'k-bucket', name: 'bucket', owner: '1', scopes: ['translate', 'write'] },
};
const counters = new Map();
const limits = {
  hit: async (k) => { const n = (counters.get(k) || 0) + 1; counters.set(k, n); return n; },
  count: async (k) => counters.get(k) || 0,
};
const state = {
  apiKey: (t) => KEYS[t] || null,
  touchApiKey: (k, name) => { k.usage = k.usage || {}; k.usage[name] = (k.usage[name] || 0) + 1; k.uses = (k.uses || 0) + 1; },
};

before(async () => {
  app = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      seen.push({ method: req.method, path: req.url, host: req.headers.host, auth: req.headers['x-sphere-auth'], type: req.headers['content-type'], body });
      if (req.url === '/api/too-big') { res.writeHead(413); return res.end(); }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ bytes: body.length, upstream_secret: 'C:\\Users\\x' }));
    });
  });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  appPort = app.address().port;
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'api-write-'));
  const api = createApi({ host: 'api.test', authOrigin: 'https://auth.test', state, limits, log: () => {},
    sites: [{ host: 'translate.test', name: 'Translate', upstream: `http://127.0.0.1:${appPort}`, mode: 'enforce' }],
    allowed: { has: (id) => id === '1' }, addrKey: () => 'addr', probe: async () => ({ up: true, ms: 1 }), dataDir, onEvent: () => {}, root: dataDir,
    assertFor: (s, k, { write = false } = {}) => `v2.${write ? 'write' : 'read'}.${s.host}.${k.owner}`,
    appRoutes: ({ call, send }) => ({
      '/v1/translate/status': { scope: 'translate', run: (k) => call('translate', '/api/status', k) },
      'POST /v1/translate': { scope: 'translate', bucket: 'translate', maxBody: 1024, run: async (k, _u, _lim, body) => {
        const r = await send('translate', '/api/translate', k, body, { type: 'image/png' });
        return { bytes: r.bytes };
      } },
      'POST /v1/translate/too-big': { scope: 'translate', bucket: 'translate', run: (k, _u, _lim, body) => send('translate', '/api/too-big', k, body) },
    }) });
  server = http.createServer((req, res) => api.handle(req, res, new URL(req.url, 'https://api.test'), {}).catch((e) => { res.writeHead(500); res.end(String(e.message)); }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(() => { server?.close(); app?.close(); if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true }); });

function req(p, { method = 'GET', key = 'sph_full', body = null, type = 'image/png' } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === null ? null : Buffer.isBuffer(body) ? body : Buffer.from(body);
    const r = http.request({ host: '127.0.0.1', port, path: p, method,
      headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), ...(data ? { 'content-type': type, 'content-length': data.length } : {}) } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null; try { json = JSON.parse(text); } catch { /* empty */ }
        resolve({ status: res.statusCode, headers: res.headers, json });
      });
    });
    r.on('error', reject);
    r.end(data || undefined);
  });
}
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4]);

test('a write key reaches the app once, as a POST marked amr write, with the body as sent', async () => {
  seen.length = 0;
  const r = await req('/v1/translate', { method: 'POST', body: PNG });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.deepEqual(r.json, { bytes: PNG.length }, 'only what the route keeps');
  assert.equal(r.headers.etag, undefined, 'a write answer has no ETag');
  assert.equal(seen.length, 1);
  assert.equal(seen[0].method, 'POST');
  assert.equal(seen[0].path, '/api/translate');
  assert.equal(seen[0].host, 'translate.test');
  assert.equal(seen[0].type, 'image/png');
  assert.equal(seen[0].auth, 'v2.write.translate.test.1');
  assert.deepEqual(seen[0].body, PNG);
  assert.equal(KEYS.sph_full.usage['POST /v1/translate'], 1, 'counted under its own name');
  // A read through the same connector is still amr ["api"] only.
  await req('/v1/translate/status');
  assert.equal(seen.at(-1).method, 'GET');
  assert.equal(seen.at(-1).auth, 'v2.read.translate.test.1');
});

test('a write needs the write scope and the app scope; refused before the body is read or the app called', async () => {
  seen.length = 0;
  const noWrite = await req('/v1/translate', { method: 'POST', key: 'sph_read', body: PNG });
  assert.equal(noWrite.status, 403);
  assert.equal(noWrite.json.error.code, 'not_write_key');
  assert.match(noWrite.json.error.message, /"write" scope as well as "translate"/);
  const noApp = await req('/v1/translate', { method: 'POST', key: 'sph_writeonly', body: PNG });
  assert.equal(noApp.status, 403);
  assert.equal(noApp.json.error.code, 'missing_scope');
  assert.equal((await req('/v1/translate', { method: 'POST', key: null, body: PNG })).status, 401);
  assert.equal((await req('/v1/translate', { method: 'POST', key: 'sph_nope', body: PNG })).status, 401);
  assert.equal(seen.length, 0, 'the app never saw any of them');
});

test('the body limit: past maxBody (or the 64 KB default) is a 413 and never reaches the app', async () => {
  seen.length = 0;
  const big = await req('/v1/translate', { method: 'POST', body: Buffer.alloc(1025) });
  assert.equal(big.status, 413);
  assert.equal(big.json.error.code, 'too_large');
  assert.match(big.json.error.message, /1 KB/);
  const dflt = await req('/v1/translate/too-big', { method: 'POST', body: Buffer.alloc(64 * 1024 + 1) });
  assert.equal(dflt.status, 413);
  assert.equal(seen.length, 0);
  // The app's own 413 is passed on as one, without its text.
  const app413 = await req('/v1/translate/too-big', { method: 'POST', body: '{}', type: 'application/json' });
  assert.equal(app413.status, 413);
  assert.equal(app413.json.error.code, 'too_large');
});

test('methods: a write path takes only POST, a read path never takes POST', async () => {
  const get = await req('/v1/translate');
  assert.equal(get.status, 405);
  assert.equal(get.headers.allow, 'POST, OPTIONS');
  const post = await req('/v1/translate/status', { method: 'POST', body: '{}', type: 'application/json' });
  assert.equal(post.status, 405);
  assert.equal(post.headers.allow, 'GET, HEAD, OPTIONS');
  assert.equal((await req('/v1/me', { method: 'POST', body: '{}' })).status, 405);
  assert.equal((await req('/v1/nothing', { method: 'POST', body: '{}' })).status, 404);
  assert.equal((await req('/v1/translate', { method: 'PUT', body: PNG })).status, 405);
  assert.equal((await req('/v1/translate', { method: 'DELETE' })).status, 405);
});

test("a write counts in its app's hourly bucket, with a message that says so", async () => {
  const k = 'sph_bucket';
  for (let i = 0; i < 30; i++) assert.equal((await req('/v1/translate', { method: 'POST', key: k, body: PNG })).status, 200, `write ${i + 1}`);
  const over = await req('/v1/translate', { method: 'POST', key: k, body: PNG });
  assert.equal(over.status, 429);
  assert.match(over.json.error.message, /^Translations are limited to 30 an hour per key\./);
  assert.ok(Number(over.headers['retry-after']) > 0);
  const me = await req('/v1/me', { key: 'sph_full' });
  assert.deepEqual(me.json.rate_limit.per_hour, { stays: 12, translate: 30, captcha: 20, subdomains: 20 });
});

test('MCP never offers a write: not from the real spec, not from a POST, not from an x-write GET', async () => {
  const doc = { paths: {
    '/v1/a': { get: { operationId: 'getA', summary: 'A', 'x-scope': 'translate' } },
    '/v1/b': { post: { operationId: 'doB', summary: 'B', 'x-scope': 'translate', 'x-write': true } },
    '/v1/c': { get: { operationId: 'getC', summary: 'C', 'x-write': true } },
  } };
  assert.deepEqual(mcpTools(doc).map((t) => t.def.name), ['getA']);
  const real = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 120, web: 30, stays: 12, translate: 30, captcha: 20, subdomains: 20 }, dnsTypes: [], games: {}, boards: [] });
  const names = new Set(mcpTools(real).map((t) => t.def.name));
  for (const [p, item] of Object.entries(real.paths)) {
    for (const [method, op] of Object.entries(item)) {
      if (method !== 'get' || op['x-write']) assert.ok(!names.has(op.operationId), `${method} ${p} must not be a tool`);
    }
  }
  // Over /mcp itself, with a key that may write: no tool reaches the write route.
  const rpc = (body) => new Promise((resolve, reject) => {
    const data = Buffer.from(JSON.stringify(body));
    const r = http.request({ host: '127.0.0.1', port, path: '/mcp', method: 'POST',
      headers: { authorization: 'Bearer sph_full', 'content-type': 'application/json', 'content-length': data.length } }, (res) => {
      const chunks = []; res.on('data', (c) => chunks.push(c)); res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))));
    });
    r.on('error', reject); r.end(data);
  });
  const list = await rpc({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  assert.ok(list.result.tools.every((t) => t.annotations.readOnlyHint === true));
  // The translate status read is a tool; the translate write never is.
  assert.ok(!list.result.tools.some((t) => t.name === 'translateImage'));
  assert.ok(list.result.tools.some((t) => t.name === 'getTranslateStatus'));
  seen.length = 0;
  const call = await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'translateImage', arguments: {} } });
  assert.equal(call.error.code, -32602);
  assert.equal(seen.length, 0);
});

test('the write scope is offered in the portal list and described; it is not an app scope', async () => {
  const { APP_SCOPES } = await import('../src/apps.js');
  assert.ok(SCOPES.write && /never offered on MCP/i.test(SCOPES.write));
  assert.equal(APP_SCOPES.write, undefined);
  const doc = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 120, web: 30, stays: 12, translate: 30, captcha: 20, subdomains: 20 }, dnsTypes: [], games: {}, boards: [] });
  assert.match(doc.info.description, /\*\*Writes\.\*\*/);
  assert.match(doc.info.description, /30 translations an hour, 20 captcha skips an hour and 20 subdomain scans an hour/);
});
