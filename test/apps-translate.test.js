// /v1/translate (board card "API: translate"): translate.<domain>, asked as the key's owner. One read
// (amr ["api"]): GET /v1/translate/status, the app's /api/status. One write the owner allowed: POST
// /v1/translate, an image in (12 MB, the page's cap), text blocks and their translation out (amr
// ["api", "write"], the "write" scope, 30 an hour, never on /mcp). The gateway sends the image on as it
// came, typed by its own first bytes; nothing else of the caller's reaches the app but target and model.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { createApi, mcpTools, SCOPES } from '../src/api.js';
import { APP_SCOPES, createApps } from '../src/apps.js';
import { spec } from '../src/openapi.js';
import { fits } from './fits.mjs';

const seen = [];   // { method, path, host, auth, type, body }
let down = false, busy = false;
const STATUS = { up: true, busy: false, backend: 'local', model: 'qwen3-vl', fallback_model: 'haiku', translations_today: 4,
  failures_today: 1, average_seconds: 6.25, started: 1766300000, secret: 'C:\\secret' };
const RESULT = { source: 'Japanese', text: 'Station', original: '駅', target: 'English', model: 'local', fallback: false,
  cost_usd: null, size: [300, 200], ms: 5321, debug: 'C:\\secret\\path',
  blocks: [{ box: [0.1233, 0.385, 0.68, 0.57], original: '駅', translation: 'Station', note: 'SECRETNOTE' }, { box: null, original: '', translation: 'Exit' }] };
// The smallest real headers of each kind; the rest of the body does not matter to the gateway.
const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from('rest of a png')]);
const JPEG = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.from('rest of a jpeg')]);
const WEBP = Buffer.concat([Buffer.from('RIFF'), Buffer.from([1, 2, 3, 4]), Buffer.from('WEBPVP8 rest')]);
const GIF = Buffer.from('GIF89a rest of a gif');

let app, apps, server, port, dataDir;
const K = { id: 'k1', owner: '42' };
const assertFor = (s, k, { write = false } = {}) => `v2.${write ? 'write' : 'read'}.${s.host}.${k.owner}`;
const sites = () => [{ host: 'translate.test', name: 'Translate', upstream: `http://127.0.0.1:${app.address().port}`, mode: 'enforce' }];

const KEYS = {
  sph_full: { id: 'k-full', name: 'full', owner: '42', scopes: ['translate', 'write'] },
  sph_read: { id: 'k-read', name: 'read', owner: '42', scopes: ['translate'] },
  sph_bucket: { id: 'k-bucket', name: 'bucket', owner: '42', scopes: ['translate', 'write'] },
};
const counters = new Map();
const limits = { hit: async (k) => { const n = (counters.get(k) || 0) + 1; counters.set(k, n); return n; }, count: async (k) => counters.get(k) || 0 };

before(async () => {
  app = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seen.push({ method: req.method, path: req.url, host: req.headers.host, auth: req.headers['x-sphere-auth'], type: req.headers['content-type'], body: Buffer.concat(chunks) });
      if (down) { req.socket.destroy(); return; }
      const send = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
      if (req.method === 'GET' && req.url === '/api/status') return send(200, STATUS);
      if (req.method === 'POST' && req.url.startsWith('/api/translate')) {
        if (busy) return send(429, { error: 'Another translation is running.' });
        if (/target=Klingon/.test(req.url)) return send(400, { error: 'Unknown target language. C:\\secret' });
        return send(200, RESULT);
      }
      send(500, { error: 'C:\\secret\\path' });
    });
  });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  apps = createApps({ sites: sites(), fresh: 0, assertFor });
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'api-translate-'));
  const api = createApi({ host: 'api.test', authOrigin: 'https://auth.test', limits, log: () => {}, sites: sites(),
    state: { apiKey: (t) => KEYS[t] || null, touchApiKey: (k, name) => { k.usage = k.usage || {}; k.usage[name] = (k.usage[name] || 0) + 1; } },
    allowed: { has: (id) => id === '42' }, addrKey: () => 'addr', probe: async () => ({ up: true, ms: 1 }), dataDir, root: dataDir, onEvent: () => {}, assertFor });
  server = http.createServer((req, res) => api.handle(req, res, new URL(req.url, 'https://api.test'), {}).catch((e) => { res.writeHead(500); res.end(String(e.message)); }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(() => { server?.close(); app?.close(); if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true }); });

function req(p, { method = null, key = 'sph_full', body = null, type = 'image/png' } = {}) {
  method = method || (body === null ? 'GET' : 'POST');
  return new Promise((resolve, reject) => {
    const data = body === null ? null : Buffer.from(body);
    const r = http.request({ host: '127.0.0.1', port, path: p, method,
      headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), ...(data ? { 'content-type': type, 'content-length': data.length } : {}) } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => { let json = null; try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* empty */ } const out = { status: res.statusCode, headers: res.headers, json }; if (method === 'GET' && res.statusCode === 200) fits(p, json).then(() => resolve(out), reject); else resolve(out); });
    });
    r.on('error', reject);
    r.end(data || undefined);
  });
}

const NEVER = /SECRET|C:\\|debug|"note"|"secret"/;

test('translate scope: the status read and the translate write, each under "translate"', () => {
  assert.match(APP_SCOPES.translate, /needs a write key/);
  const s = apps.route('/v1/translate/status');
  assert.deepEqual([s.scope, s.method], ['translate', 'GET']);
  assert.equal(apps.route('/v1/translate/status', 'POST'), null);
  const w = apps.route('/v1/translate', 'POST');
  assert.deepEqual([w.scope, w.method, w.bucket, w.name, w.maxBody], ['translate', 'POST', 'translate', 'POST /v1/translate', 12 * 1048576]);
  assert.equal(apps.route('/v1/translate'), null, 'translate is never a GET');
  for (const p of ['/v1/translate/x', '/v1/translate/status/x', '/v1/translations']) {
    assert.equal(apps.route(p), null, `GET ${p}`);
    assert.equal(apps.route(p, 'POST'), null, `POST ${p}`);
  }
});

test('status: up, busy, backend, model, today\'s count and average, nothing else', async () => {
  const r = await req('/v1/translate/status', { key: 'sph_read' });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  const { time, ...rest } = r.json;
  assert.ok(Date.parse(time));
  assert.deepEqual(rest, { up: true, busy: false, backend: 'local', model: 'qwen3-vl', fallback_model: 'haiku', translations_today: 4,
    failures_today: 1, average_seconds: 6.25, started_at: new Date(1766300000e3).toISOString() });
  assert.doesNotMatch(JSON.stringify(r.json), NEVER);
  const call = seen.findLast((s) => s.path === '/api/status');
  assert.deepEqual([call.method, call.host, call.auth], ['GET', 'translate.test', 'v2.read.translate.test.42']);
});

test('the app down is an error for status, not old data', async () => {
  down = true;
  try {
    // apps (fresh 0) directly: the API server joins calls within 5 s, and test 2 just asked
    await assert.rejects(apps.route('/v1/translate/status').run(K, new URL('https://api.test/v1/translate/status')),
      (e) => ['app_down', 'app_error'].includes(e.code));
  } finally { down = false; }
});

test('translate: one POST to the app with the image as sent, typed by its bytes, as amr write', async () => {
  seen.length = 0;
  const r = await req('/v1/translate?target=German&model=local', { body: PNG, type: 'application/octet-stream' });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.headers.etag, undefined);
  assert.deepEqual(r.json, { source_language: 'Japanese', target: 'English', model: 'local', fallback: false, text: 'Station', original: '駅',
    blocks: [{ box: [0.1233, 0.385, 0.68, 0.57], original: '駅', translation: 'Station' }, { box: null, original: null, translation: 'Exit' }],
    width: 300, height: 200, took_ms: 5321, cost_usd: null });
  assert.doesNotMatch(JSON.stringify(r.json), NEVER);
  assert.equal(seen.length, 1);
  const s = seen[0];
  assert.deepEqual([s.method, s.path, s.host, s.auth, s.type], ['POST', '/api/translate?target=German&model=local', 'translate.test', 'v2.write.translate.test.42', 'image/png']);
  assert.ok(s.body.equals(PNG), 'the image bytes, unchanged');
  assert.equal(KEYS.sph_full.usage['POST /v1/translate'], 1);
  // No target or model: the app's defaults (English, its backend setting).
  await req('/v1/translate', { body: JPEG });
  assert.deepEqual([seen.at(-1).path, seen.at(-1).type], ['/api/translate?target=English', 'image/jpeg']);
  await req('/v1/translate', { body: WEBP });
  assert.equal(seen.at(-1).type, 'image/webp');
  await req('/v1/translate', { body: GIF });
  assert.equal(seen.at(-1).type, 'image/gif');
});

test('translate refuses what is not an image, a bad target or model, before the app sees it', async () => {
  seen.length = 0;
  for (const body of ['hello', '%PDF-1.7 not an image', '']) {
    const r = await req('/v1/translate', { body, type: 'image/png' });
    assert.equal(r.status, 415, body);
    assert.equal(r.json.error.code, 'not_an_image');
  }
  assert.equal((await req('/v1/translate?model=opus', { body: PNG })).status, 400);
  assert.equal((await req('/v1/translate?target=' + encodeURIComponent('English&model=x'), { body: PNG })).status, 400);
  assert.equal((await req('/v1/translate?target=' + 'x'.repeat(41), { body: PNG })).status, 400);
  assert.equal(seen.length, 0, 'the app never saw any of them');
  // A target the app does not know: its 400, without its text.
  const r = await req('/v1/translate?target=Klingon', { body: PNG });
  assert.equal(r.status, 400);
  assert.doesNotMatch(JSON.stringify(r.json), NEVER);
});

test('translate while the app is busy is a 503 to try again; over 12 MB is a 413 the app never sees', async () => {
  busy = true;
  try {
    const r = await req('/v1/translate', { body: PNG });
    assert.equal(r.status, 503);
    assert.equal(r.json.error.code, 'app_busy');
  } finally { busy = false; }
  seen.length = 0;
  const big = await req('/v1/translate', { body: Buffer.concat([PNG, Buffer.alloc(12 * 1048576)]) });
  assert.equal(big.status, 413);
  assert.equal(seen.length, 0);
});

test('translate needs the write scope; a GET to it is a 405; status needs only translate', async () => {
  seen.length = 0;
  const noWrite = await req('/v1/translate', { method: 'POST', key: 'sph_read', body: PNG });
  assert.equal(noWrite.status, 403);
  assert.equal(noWrite.json.error.code, 'not_write_key');
  assert.equal(seen.length, 0);
  const get = await req('/v1/translate', { key: 'sph_read' });
  assert.equal(get.status, 405);
  assert.equal(get.headers.allow, 'POST, OPTIONS');
  assert.equal((await req('/v1/translate/status', { method: 'POST', body: PNG })).status, 405);
});

test('translations count in the translate bucket: 30 an hour per key', async () => {
  for (let i = 0; i < 30; i++) assert.equal((await req('/v1/translate', { key: 'sph_bucket', body: PNG })).status, 200, `translation ${i + 1}`);
  const over = await req('/v1/translate', { key: 'sph_bucket', body: PNG });
  assert.equal(over.status, 429);
  assert.match(over.json.error.message, /^Translations are limited to 30 an hour per key\./);
});

test('OpenAPI: the status GET and the translate POST marked x-write with image bodies; MCP offers the status only', () => {
  const doc = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 120, web: 30, stays: 12, translate: 30, captcha: 20 }, dnsTypes: [], games: {}, boards: [] });
  assert.equal(doc.paths['/v1/translate/status'].get['x-scope'], 'translate');
  const t = doc.paths['/v1/translate'];
  assert.ok(t.post && !t.get);
  assert.equal(t.post['x-write'], true);
  assert.match(t.post.description, /30 an hour/);
  assert.match(t.post.description, /12 MB/);
  assert.deepEqual(Object.keys(t.post.requestBody.content).sort(), ['image/gif', 'image/jpeg', 'image/png', 'image/webp']);
  assert.deepEqual(t.post.parameters.map((p) => p.name).sort(), ['model', 'target']);
  for (const n of ['TranslateStatus', 'Translation']) assert.ok(doc.components.schemas[n], n);
  const tools = mcpTools(doc).map((x) => x.def.name);
  assert.ok(tools.includes('getTranslateStatus'));
  assert.ok(!tools.includes(t.post.operationId));
});

test('every app path asked is on its allowlist (translate server.py API_ROUTES)', () => {
  for (const s of seen) {
    const ok = (s.method === 'GET' && s.path === '/api/status') || (s.method === 'POST' && /^\/api\/translate(\?|$)/.test(s.path));
    assert.ok(ok, `${s.method} ${s.path}`);
    assert.match(s.auth, s.method === 'POST' ? /^v2\.write\./ : /^v2\.read\./);
  }
});
