// /v1/captcha/* (board card "API: captcha desk"): the desk inside Nova (captcha.<domain>), asked as
// the key's owner. Two reads (amr ["api"]): per-site figures and the open queue, counts and ids only,
// never a check's page address, job, what it was doing, or a picture. One write the owner allowed:
// POST /v1/captcha/items/{id}/skip (amr ["api", "write"], the "write" scope, 20 an hour, never on
// /mcp). The solve itself stays in the page: it needs the live view.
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

const seen = [];   // { method, path, host, auth, body }
let down = false;
const now = Date.now();
const isoAgo = (s) => new Date(now - s * 1000).toISOString();
const ITEMS = {
  time: new Date(now).toISOString(),
  open: [
    { id: 11, site: 'shop.test', kind: 'Cloudflare Turnstile', state: 'waiting', added_at: isoAgo(300), expires_at: isoAgo(-1500),
      url: 'https://shop.test/SECRETPATH?token=x', job: 'SECRETJOB', doing: 'SECRETDOING', note: 'SECRETNOTE' },
    { id: 12, site: 'shop.test', kind: 'human check', state: 'checking', added_at: isoAgo(120), expires_at: isoAgo(-1680) },
    { id: 13, site: 'other.test', kind: 'reCAPTCHA', state: 'waiting', added_at: isoAgo(60), expires_at: isoAgo(-1740) },
  ],
  recent: [{ id: 9, site: 'old.test', url: 'https://old.test/SECRETPATH', job: 'SECRETJOB' }],
};
const STATS = {
  days: 30,
  sites: [
    { site: 'shop.test', checks: 10, solved: 6, gave_up: 2, blocked: 1, waiting: 1, median_minutes: 1.5, median_seconds: 92, last_at: isoAgo(60) },
    { site: 'other.test', checks: 2, solved: 0, gave_up: 1, blocked: 0, waiting: 1, median_minutes: null, median_seconds: null, last_at: isoAgo(3600) },
  ],
  today: { since: isoAgo(3 * 3600), checks: 5, solved: 3, gave_up: 1, blocked: 0, waiting: 1 },
};
const SKIP = { 11: { state: 'cancelled', skipped: true }, 9: { state: 'expired', skipped: false } };

let app, apps, server, port, dataDir;
const K = { id: 'k1', owner: '42' };
const assertFor = (s, k, { write = false } = {}) => `v2.${write ? 'write' : 'read'}.${s.host}.${k.owner}`;
const sites = () => [{ host: 'captcha.test', name: 'Captcha desk', upstream: `http://127.0.0.1:${app.address().port}`, mode: 'enforce' }];
const run = (p) => { const u = new URL(`https://api.test${p}`); const r = apps.route(u.pathname); assert.ok(r, `no route ${u.pathname}`); return fits(u.pathname, r.run(K, u)); };

const KEYS = {
  sph_full: { id: 'k-full', name: 'full', owner: '42', scopes: ['captcha', 'write'] },
  sph_read: { id: 'k-read', name: 'read', owner: '42', scopes: ['captcha'] },
  sph_bucket: { id: 'k-bucket', name: 'bucket', owner: '42', scopes: ['captcha', 'write'] },
};
const counters = new Map();
const limits = { hit: async (k) => { const n = (counters.get(k) || 0) + 1; counters.set(k, n); return n; }, count: async (k) => counters.get(k) || 0 };

before(async () => {
  app = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seen.push({ method: req.method, path: req.url, host: req.headers.host, auth: req.headers['x-sphere-auth'], body: Buffer.concat(chunks).toString('utf8') });
      if (down) { req.socket.destroy(); return; }
      const send = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
      if (req.method === 'GET' && req.url === '/api/items') return send(200, ITEMS);
      if (req.method === 'GET' && req.url === '/api/stats') return send(200, STATS);
      const m = /^\/api\/items\/(\d+)\/skip$/.exec(req.url);
      if (req.method === 'POST' && m) return SKIP[m[1]] ? send(200, SKIP[m[1]]) : send(404, { error: 'That check is not in the queue. C:\\secret' });
      send(500, { error: 'C:\\secret\\path' });
    });
  });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  apps = createApps({ sites: sites(), fresh: 0, assertFor });
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'api-captcha-'));
  const api = createApi({ host: 'api.test', authOrigin: 'https://auth.test', limits, log: () => {}, sites: sites(),
    state: { apiKey: (t) => KEYS[t] || null, touchApiKey: (k, name) => { k.usage = k.usage || {}; k.usage[name] = (k.usage[name] || 0) + 1; } },
    allowed: { has: (id) => id === '42' }, addrKey: () => 'addr', probe: async () => ({ up: true, ms: 1 }), dataDir, root: dataDir, onEvent: () => {}, assertFor });
  server = http.createServer((req, res) => api.handle(req, res, new URL(req.url, 'https://api.test'), {}).catch((e) => { res.writeHead(500); res.end(String(e.message)); }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(() => { server?.close(); app?.close(); if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true }); });

function req(p, { method = 'GET', key = 'sph_full', body = null } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === null ? null : Buffer.from(body);
    const r = http.request({ host: '127.0.0.1', port, path: p, method,
      headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), ...(data ? { 'content-type': 'application/json', 'content-length': data.length } : {}) } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => { let json = null; try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* empty */ } resolve({ status: res.statusCode, headers: res.headers, json }); });
    });
    r.on('error', reject);
    r.end(data || undefined);
  });
}

const NEVER = /SECRET|C:\\|https?:\/\/|token=|"url"|"job"|"doing"|"note"/;

test('captcha scope: two reads and one write, each under "captcha"', () => {
  assert.match(APP_SCOPES.captcha, /counts only/);
  for (const p of ['/v1/captcha/stats', '/v1/captcha/queue']) {
    assert.equal(apps.route(p).scope, 'captcha', p);
    assert.equal(apps.route(p).method, 'GET', p);
    assert.equal(apps.route(p, 'POST'), null, `${p} takes no POST`);
  }
  const w = apps.route('/v1/captcha/items/11/skip', 'POST');
  assert.equal(w.scope, 'captcha');
  assert.equal(w.method, 'POST');
  assert.equal(w.bucket, 'captcha');
  assert.equal(w.name, 'POST /v1/captcha/items/{id}/skip');
  assert.equal(apps.route('/v1/captcha/items/11/skip'), null, 'skip is never a GET');
  for (const p of ['/v1/captcha', '/v1/captcha/items', '/v1/captcha/items/11', '/v1/captcha/items/11/done', '/v1/captcha/items/11/live',
    '/v1/captcha/items/abc/skip', '/v1/captcha/items/1234567890/skip', '/v1/captcha/items/../skip']) {
    assert.equal(apps.route(p), null, `GET ${p}`);
    assert.equal(apps.route(p, 'POST'), null, `POST ${p}`);
  }
});

test('stats: per-site counts, solved and failed, median solve time in seconds, and today', async () => {
  const r = await run('/v1/captcha/stats');
  assert.equal(r.days, 30);
  assert.deepEqual(r.sites[0], { site: 'shop.test', checks: 10, solved: 6, failed: 2, blocked: 1, waiting: 1, median_solve_seconds: 92, last_check_at: STATS.sites[0].last_at });
  assert.equal(r.sites[1].median_solve_seconds, null);
  assert.deepEqual(r.totals, { checks: 12, solved: 6, failed: 3, blocked: 1, waiting: 2 });
  assert.deepEqual(r.today, { since: STATS.today.since, checks: 5, solved: 3, failed: 1, blocked: 0, waiting: 1 });
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  const call = seen.findLast((s) => s.path === '/api/stats');
  assert.deepEqual([call.method, call.host, call.auth], ['GET', 'captcha.test', 'v2.read.captcha.test.42']);
});

test('queue: open count, oldest wait, per site; items by id and kind, never their page, job or picture', async () => {
  const r = await run('/v1/captcha/queue');
  assert.equal(r.open, 3);
  assert.ok(r.oldest_waiting_seconds >= 299 && r.oldest_waiting_seconds < 320, String(r.oldest_waiting_seconds));
  assert.deepEqual(r.sites.map((s) => [s.site, s.open]), [['shop.test', 2], ['other.test', 1]]);
  assert.ok(r.sites[0].oldest_waiting_seconds >= 299);
  assert.deepEqual(r.items.map((i) => i.id), [11, 12, 13]);
  for (const i of r.items) assert.deepEqual(Object.keys(i).sort(), ['expires_at', 'id', 'kind', 'site', 'state', 'waiting_seconds']);
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  assert.equal('recent' in r, false);
});

test('queue: an empty desk is zero open and no oldest wait', async () => {
  const save = ITEMS.open;
  ITEMS.open = [];
  try {
    const r = await run('/v1/captcha/queue');
    assert.deepEqual([r.open, r.oldest_waiting_seconds, r.sites.length, r.items.length], [0, null, 0, 0]);
  } finally { ITEMS.open = save; }
});

test('summary section: open checks, the oldest wait and today\'s solved count', async () => {
  const s = apps.sections.captcha;
  assert.equal(s.scope, 'captcha');
  const r = await s.run(K);
  assert.equal(r.open, 3);
  assert.equal(r.solved_today, 3);
  assert.ok(r.oldest_waiting_seconds >= 299);
  assert.deepEqual(Object.keys(r).sort(), ['oldest_waiting_seconds', 'open', 'solved_today']);
});

test('the desk down is a 503, not old data', async () => {
  down = true;
  try {
    await assert.rejects(run('/v1/captcha/queue'), (e) => ['app_down', 'app_error'].includes(e.code));
  } finally { down = false; }
});

test('skip through the API: one POST to the desk, marked amr write, with no body of the caller\'s', async () => {
  seen.length = 0;
  const r = await req('/v1/captcha/items/11/skip', { method: 'POST', body: '{"note":"SECRETBODY"}' });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.deepEqual(r.json, { id: 11, skipped: true, state: 'cancelled' });
  assert.equal(r.headers.etag, undefined);
  assert.equal(seen.length, 1);
  assert.deepEqual([seen[0].method, seen[0].path, seen[0].host, seen[0].auth], ['POST', '/api/items/11/skip', 'captcha.test', 'v2.write.captcha.test.42']);
  assert.doesNotMatch(seen[0].body, /SECRETBODY/, 'nothing the caller sent goes on');
  assert.equal(KEYS.sph_full.usage['POST /v1/captcha/items/{id}/skip'], 1);
  // An empty body is fine too.
  assert.equal((await req('/v1/captcha/items/11/skip', { method: 'POST' })).status, 200);
  // A check that already ended: not skipped, its state said.
  const ended = await req('/v1/captcha/items/9/skip', { method: 'POST', body: '{}' });
  assert.deepEqual(ended.json, { id: 9, skipped: false, state: 'expired' });
  const missing = await req('/v1/captcha/items/77/skip', { method: 'POST', body: '{}' });
  assert.equal(missing.status, 404);
  assert.doesNotMatch(JSON.stringify(missing.json), NEVER);
});

test('skip needs the write scope; a GET to it is a 405; reads need only captcha', async () => {
  seen.length = 0;
  const noWrite = await req('/v1/captcha/items/11/skip', { method: 'POST', key: 'sph_read', body: '{}' });
  assert.equal(noWrite.status, 403);
  assert.equal(noWrite.json.error.code, 'not_write_key');
  assert.equal(seen.length, 0, 'the desk never saw it');
  const get = await req('/v1/captcha/items/11/skip', { key: 'sph_read' });
  assert.equal(get.status, 405);
  assert.equal(get.headers.allow, 'POST, OPTIONS');
  assert.equal((await req('/v1/captcha/queue', { key: 'sph_read' })).status, 200);
  assert.equal((await req('/v1/captcha/queue', { method: 'POST', body: '{}' })).status, 405);
  assert.equal((await req('/v1/captcha/items/abc/skip', { method: 'POST', body: '{}' })).status, 404);
});

test('skips count in the captcha bucket: 20 an hour per key', async () => {
  for (let i = 0; i < 20; i++) assert.equal((await req('/v1/captcha/items/11/skip', { method: 'POST', key: 'sph_bucket', body: '{}' })).status, 200, `skip ${i + 1}`);
  const over = await req('/v1/captcha/items/11/skip', { method: 'POST', key: 'sph_bucket', body: '{}' });
  assert.equal(over.status, 429);
  assert.match(over.json.error.message, /^Captcha skips are limited to 20 an hour per key\./);
});

test('OpenAPI: two GETs and the skip POST marked x-write; MCP offers the reads only', () => {
  const doc = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 120, web: 30, stays: 12, translate: 30, captcha: 20 }, dnsTypes: [], games: {}, boards: [] });
  assert.equal(doc.paths['/v1/captcha/stats'].get['x-scope'], 'captcha');
  assert.equal(doc.paths['/v1/captcha/queue'].get['x-scope'], 'captcha');
  const skip = doc.paths['/v1/captcha/items/{id}/skip'];
  assert.ok(skip.post && !skip.get);
  assert.equal(skip.post['x-write'], true);
  assert.match(skip.post.description, /20 an hour/);
  for (const n of ['CaptchaStats', 'CaptchaQueue', 'CaptchaSkip']) assert.ok(doc.components.schemas[n], n);
  const tools = mcpTools(doc).map((t) => t.def.name);
  assert.ok(tools.includes('getCaptchaStats') && tools.includes('getCaptchaQueue'));
  assert.ok(!tools.includes(skip.post.operationId));
});

test('every desk path asked is on its allowlist (waifu app/captcha.py API_ROUTES)', () => {
  for (const s of seen) {
    const ok = (s.method === 'GET' && ['/api/stats', '/api/items'].includes(s.path)) || (s.method === 'POST' && /^\/api\/items\/\d+\/skip$/.test(s.path));
    assert.ok(ok, `${s.method} ${s.path}`);
    if (s.method === 'POST') assert.match(s.auth, /^v2\.write\./);
    else assert.match(s.auth, /^v2\.read\./);
  }
});
