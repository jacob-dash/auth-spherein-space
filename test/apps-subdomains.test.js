// /v1/subdomains: the Subdomain Finder, asked as the key's owner. Reads (amr ["api"]): the list and one scan. One
// write (amr ["api", "write"], the "write" scope, 20 an hour, never on /mcp): start a scan of a public domain.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { createApi, mcpTools, SCOPES } from '../src/api.js';
import { createApps } from '../src/apps.js';
import { spec } from '../src/openapi.js';
import { fits } from './fits.mjs';

const seen = [];
const HEAD = { id: 7, domain: 'example.com', status: 'done', url: 'https://subdomainfinder.test/2026-12-25T02-31-07Z/example.com', path: '/x', started_at: '2026-12-25T02:31:07.000Z',
  finished_at: '2026-12-25T02:32:07.000Z', private: false, wordlist: false, via: 'api', error: null, secret: 'SECRET' };
const row = (name, more = {}) => ({ name, state: 'up', ips: ['104.16.1.1'], cloudflare: true, sources: ['crtsh'], ...more });
const FULL = { ...HEAD, stats: { found: 3, up: 2, unique_ips: 1, cloudflare_on: 2, cloudflare_off: 0, wildcard_names: 0, wildcard_dns: [], wildcard_certificates: ['example.com'], top_ips: [] },
  sources: [{ id: 'crtsh', label: 'crt.sh', state: 'ok', names: 3, only: 1, ms: 5 }, { id: 'wayback', label: 'Wayback Machine', state: 'failed', names: 0, only: 0, note: 'did not answer in time', ms: 5 }],
  notes: ['A note'], results: [row('a.example.com'), row('b.example.com', { state: 'none', ips: [], cloudflare: null }), row('c.example.com', { cname: 'a.example.com', wildcard: true })] };
const KEYS = { sph_full: { id: 'k1', name: 'full', owner: '42', scopes: ['subdomains', 'write'] }, sph_read: { id: 'k2', name: 'read', owner: '42', scopes: ['subdomains'] }, sph_other: { id: 'k3', name: 'other', owner: '42', scopes: ['jobs', 'write'] },
  sph_bucket: { id: 'k4', name: 'bucket', owner: '42', scopes: ['subdomains', 'write'] } };
const counters = new Map();
const limits = { hit: async (k) => { const n = (counters.get(k) || 0) + 1; counters.set(k, n); return n; }, count: async (k) => counters.get(k) || 0 };
let app, apps, server, port, dataDir;

before(async () => {
  app = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString();
      seen.push({ method: req.method, path: req.url, auth: req.headers['x-sphere-auth'], body });
      const send = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'POST' && req.url === '/api/scans') return /localhost/.test(body) ? send(400, { error: { code: 'bad_domain', message: 'x' } }) : send(202, { ...HEAD, status: 'waiting', finished_at: null, reused: false });
      if (req.url.startsWith('/api/scans?')) return send(200, { total: 1, scans: [{ ...HEAD, found: 3, up: 2 }] });
      if (req.url === '/api/jobs/7') return send(200, FULL);
      if (req.url === '/api/jobs/8') return send(200, { ...HEAD, id: 8, status: 'running', finished_at: null, stats: null, sources: null, notes: null, results: null, progress: { step: 'dns', sources: [], names: 9, looked_up: 2, to_look_up: 9 } });
      send(404, {});
    });
  });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const sites = [{ host: 'subdomainfinder.test', name: 'Subdomain Finder', upstream: `http://127.0.0.1:${app.address().port}`, mode: 'enforce' }];
  const assertFor = (s, k, { write = false } = {}) => `${write ? 'write' : 'read'}.${s.host}.${k.owner}`;
  apps = createApps({ sites, fresh: 0, assertFor });
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'api-subdomains-'));
  const api = createApi({ host: 'api.test', authOrigin: 'https://auth.test', limits, log: () => {}, sites, state: { apiKey: (t) => KEYS[t] || null, touchApiKey: () => {} },
    allowed: { has: (id) => id === '42' }, addrKey: () => 'addr', probe: async () => ({ up: true, ms: 1 }), dataDir, root: dataDir, onEvent: () => {}, assertFor });
  server = http.createServer((req, res) => api.handle(req, res, new URL(req.url, 'https://api.test'), {}).catch((e) => { res.writeHead(500); res.end(String(e.message)); }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(() => { server?.close(); app?.close(); if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true }); });

async function req(p, { key = 'sph_full', body } = {}) {
  const r = await fetch(`http://127.0.0.1:${port}${p}`, { method: body === undefined ? 'GET' : 'POST', headers: { authorization: `Bearer ${key}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) }, body });
  const json = await r.json();
  if (body === undefined && r.status === 200) await fits(p, json);
  return { status: r.status, json };
}

test('a scan is started with a write key, as amr write, with checked fields only', async () => {
  seen.length = 0;
  const r = await req('/v1/subdomains/scans', { body: JSON.stringify({ domain: ' example.com ', wordlist: true, extra: 'x' }) });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.deepEqual(r.json, { id: 7, domain: 'example.com', status: 'waiting', url: HEAD.url, started_at: HEAD.started_at, finished_at: null, error: null, reused: false });
  assert.deepEqual(seen.map((s) => [s.method, s.path, s.auth, JSON.parse(s.body)]), [['POST', '/api/scans', 'write.subdomainfinder.test.42', { domain: 'example.com', fresh: false }]]);
  seen.length = 0;
  for (const body of ['', '[]', '5', '{', '{}', '{"domain":5}', '{"domain":""}', '{"domain":"example.com","private":"yes"}']) assert.equal((await req('/v1/subdomains/scans', { body })).status, 400, body);
  assert.equal((await req('/v1/subdomains/scans', { key: 'sph_read', body: '{"domain":"example.com"}' })).json.error.code, 'not_write_key');
  assert.equal((await req('/v1/subdomains/scans', { key: 'sph_other', body: '{"domain":"example.com"}' })).status, 403);
  assert.equal(seen.length, 0, 'none of these reached the app');
  const bad = await req('/v1/subdomains/scans', { body: '{"domain":"localhost"}' });
  assert.equal(bad.status, 400);
  assert.match(bad.json.error.message, /registrable/);
});

test('one scan: names, sources with their state, paging, and progress while it runs', async () => {
  const r = (await req('/v1/subdomains/scans/7', { key: 'sph_read' })).json;
  assert.deepEqual([r.status, r.total, r.counts.found, r.counts.resolving, r.wildcard_certificates], ['done', 3, 3, 2, ['example.com']]);
  assert.deepEqual(r.sources[1], { id: 'wayback', name: 'Wayback Machine', state: 'failed', names: 0, note: 'did not answer in time' });
  assert.deepEqual(r.subdomains[2], { name: 'c.example.com', state: 'up', ips: ['104.16.1.1'], cloudflare: true, alias_of: 'a.example.com', wildcard: true, sources: ['crtsh'] });
  assert.doesNotMatch(JSON.stringify(r), /SECRET/);
  const up = (await req('/v1/subdomains/scans/7?resolving=true&limit=1&offset=1')).json;
  assert.deepEqual([up.total, up.subdomains.map((x) => x.name)], [2, ['c.example.com']]);
  const run = (await req('/v1/subdomains/scans/8')).json;
  assert.deepEqual([run.status, run.progress, run.counts, run.subdomains], ['running', { step: 'dns', names: 9, looked_up: 2, to_look_up: 9 }, null, []]);
  assert.equal((await req('/v1/subdomains/scans/9')).status, 404);
  for (const p of ['/v1/subdomains/scans/x', '/v1/subdomains/scans/7/x', '/v1/subdomains/scans/-1', '/v1/subdomains']) assert.equal(apps.route(p), null, p);
  assert.equal(apps.route('/v1/subdomains/scans/7', 'POST'), null);
});

test('the list, and the write stays off MCP', async () => {
  const r = (await req('/v1/subdomains/scans?q=exa&limit=5')).json;
  assert.deepEqual([r.total, r.items[0].found, r.items[0].resolving, r.items[0].url], [1, 3, 2, HEAD.url]);
  assert.equal(seen.at(-1).path, '/api/scans?q=exa&limit=5&offset=0');
  assert.equal((await req('/v1/subdomains/scans?limit=101')).status, 400);
  const doc = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 1, web: 1, stays: 1, translate: 1, captcha: 1, subdomains: 20 }, dnsTypes: [], games: {}, boards: [] });
  const names = mcpTools(doc).map((t) => t.def.name);
  assert.ok(names.includes('getSubdomainScan') && names.includes('listSubdomainScans') && !names.includes('startSubdomainScan'));
});

test('20 scans an hour per key', async () => {
  for (let i = 0; i < 20; i++) assert.equal((await req('/v1/subdomains/scans', { key: 'sph_bucket', body: '{"domain":"example.com"}' })).status, 200);
  assert.equal((await req('/v1/subdomains/scans', { key: 'sph_bucket', body: '{"domain":"example.com"}' })).status, 429);
});

test('a scan of many MB is not kept: every read asks the app', async () => {
  const kept = createApps({ sites: [{ host: 'subdomainfinder.test', name: 'Subdomain Finder', upstream: `http://127.0.0.1:${app.address().port}`, mode: 'enforce' }], fresh: 60e3, assertFor: () => 'x' });
  const ask = (p) => kept.route(p).run({ owner: '42' }, new URL(p, 'https://api.test'), {});
  seen.length = 0;
  await ask('/v1/subdomains/scans/7'); await ask('/v1/subdomains/scans/7');
  await ask('/v1/subdomains/scans'); await ask('/v1/subdomains/scans');
  assert.deepEqual(seen.map((s) => s.path.split('?')[0]), ['/api/jobs/7', '/api/jobs/7', '/api/scans']);
});
