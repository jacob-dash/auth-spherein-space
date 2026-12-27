// /v1/relays/* (board card "API: relays (/v1/relays)"): relays.<domain>, asked as the key's owner with amr ["api"].
// Reads only, counts only: which accounts are connected, paused, how many rules and destinations, when the
// last relay went out, errors, and relays per destination in the last hour, day and week. The app lets the
// API assertion through on its API_ROUTES only (relays src/web.rs: /api/state, /api/activity) and answers it
// a cut-down state. Never a message, member, search, media, token, webhook, account or channel name.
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

const seen = [];   // { method, path, host, auth }
let down = false;
const now = Date.now();
// What relays answers an API assertion (web.rs api_state_body), plus fields a careless or older app might
// add (its owner view): the gateway keeps only what it lists.
const STATE = {
  api: true, time_ms: now, leader: true, paused: false,
  accounts: [
    { id: 1, kind: 'user', enabled: true, state: 'online', state_ms: now - 3600e3, guilds: 12, label: 'SECRETLABEL', username: 'SECRETUSER', detail: 'SECRETDETAIL', user_id: '123456789012345678', token: 'SECRETTOKEN' },
    { id: 2, kind: 'user', enabled: true, state: 'token_rejected', state_ms: now - 60e3, guilds: 0 },
    { id: 3, kind: 'bot', enabled: false, state: 'off', state_ms: now - 86400e3, guilds: 1 },
    { id: 4, kind: 'user', enabled: true, state: 'SOMETHING<odd>', state_ms: now, guilds: 2 },
  ],
  rules: { total: 5, enabled: 4, names: ['SECRETRULE'] },
  destinations: [
    { id: 7, enabled: true, frozen: false, held: 0, name: 'SECRETDEST', webhook: 'https://discord.com/api/webhooks/1/SECRET', channel: 'SECRETCHAN' },
    { id: 8, enabled: true, frozen: true, held: 14 },
    { id: 9, enabled: false, frozen: false, held: 0 },
  ],
  utils: { configured: true, online: true, name: 'SECRETBOT' },
  last_relay_ms: now - 120e3, failed_24h: 2,
  me: 'SECRETLOGIN', settings: { press_role: 'SECRETROLE' }, stats: { messages: 1 },
};
const ACTIVITY = {
  time_ms: now, last_relay_ms: now - 120e3, hour: 3, day: 40, week: 200, copies_day: 5, failed_day: 2,
  destinations: [
    { id: 7, enabled: true, hour: 3, day: 30, week: 150, last_ms: now - 120e3, name: 'SECRETDEST' },
    { id: 8, enabled: true, hour: 0, day: 10, week: 50, last_ms: now - 7200e3 },
    { id: 9, enabled: false, hour: 0, day: 0, week: 0, last_ms: null },
  ],
};

let app, apps, server, port, dataDir;
const K = { id: 'k1', owner: '42' };
const assertFor = (s, k, { write = false } = {}) => `v2.${write ? 'write' : 'read'}.${s.host}.${k.owner}`;
const sites = () => [{ host: 'relays.test', name: 'Relays', upstream: `http://127.0.0.1:${app.address().port}`, mode: 'enforce' }];
const run = (p) => { const u = new URL(`https://api.test${p}`); const r = apps.route(u.pathname); assert.ok(r, `no route ${u.pathname}`); return fits(u.pathname, r.run(K, u)); };
const KEYS = { sph_rl: { id: 'k-rl', name: 'rl', owner: '42', scopes: ['relays'] }, sph_other: { id: 'k-o', name: 'o', owner: '42', scopes: ['eve', 'write'] } };
const counters = new Map();
const limits = { hit: async (k) => { const n = (counters.get(k) || 0) + 1; counters.set(k, n); return n; }, count: async (k) => counters.get(k) || 0 };

before(async () => {
  app = http.createServer((req, res) => {
    seen.push({ method: req.method, path: req.url, host: req.headers.host, auth: req.headers['x-sphere-auth'] });
    if (down) { req.socket.destroy(); return; }
    const send = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (req.method !== 'GET') return send(405, {});
    if (req.url === '/api/state') return send(200, STATE);
    if (req.url === '/api/activity') return send(200, ACTIVITY);
    send(500, { error: 'C:\\secret\\path' });
  });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  apps = createApps({ sites: sites(), fresh: 0, assertFor });
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'api-relays-'));
  const api = createApi({ host: 'api.test', authOrigin: 'https://auth.test', limits, log: () => {}, sites: sites(),
    state: { apiKey: (t) => KEYS[t] || null, touchApiKey: () => {} },
    allowed: { has: (id) => id === '42' }, addrKey: () => 'addr', probe: async () => ({ up: true, ms: 1 }), dataDir, root: dataDir, onEvent: () => {}, assertFor });
  server = http.createServer((req, res) => api.handle(req, res, new URL(req.url, 'https://api.test'), {}).catch((e) => { res.writeHead(500); res.end(String(e.message)); }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(() => { server?.close(); app?.close(); if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true }); });

function req(p, { method = 'GET', key = 'sph_rl' } = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, path: p, method, headers: key ? { authorization: `Bearer ${key}` } : {} }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => { let json = null; try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* empty */ } resolve({ status: res.statusCode, headers: res.headers, json }); });
    });
    r.on('error', reject);
    r.end();
  });
}

const NEVER = /SECRET|C:\\|webhook|"label"|"username"|"user_id"|"detail"|"name"|"channel"|"token"|"settings"|"stats"|"me"|123456789012345678/i;
const ROUTES = ['/v1/relays/state', '/v1/relays/activity'];
const ago = (ms) => new Date(now - ms).toISOString();

test('relays scope: two GETs, never messages, members, search or media', () => {
  assert.match(APP_SCOPES.relays, /never messages, members/);
  for (const p of ROUTES) {
    assert.equal(apps.route(p).scope, 'relays', p);
    assert.notEqual(apps.route(p).method, 'POST', p);
    assert.equal(apps.route(p, 'POST'), null, `${p} takes no POST`);
  }
  for (const p of ['/v1/relays', '/v1/relays/messages', '/v1/relays/members', '/v1/relays/search', '/v1/relays/media', '/v1/relays/feed',
    '/v1/relays/accounts', '/v1/relays/rules', '/v1/relays/destinations', '/v1/relays/trace', '/v1/relays/gates', '/v1/relays/state/1']) {
    assert.equal(apps.route(p), null, `GET ${p}`);
    assert.equal(apps.route(p, 'POST'), null, `POST ${p}`);
  }
});

test('state: accounts connected or not, paused, rules and destinations counted, last relay, errors; no names', async () => {
  const r = await run('/v1/relays/state');
  assert.equal(r.time, new Date(now).toISOString());
  assert.deepEqual([r.leader, r.paused], [true, false]);
  assert.deepEqual({ ...r.accounts, items: undefined }, { total: 4, enabled: 3, connected: 1, down: 2, items: undefined });
  assert.deepEqual(r.accounts.items[0], { id: 1, kind: 'user', enabled: true, state: 'online', connected: true, since: ago(3600e3), servers: 12 });
  assert.deepEqual(r.accounts.items[1], { id: 2, kind: 'user', enabled: true, state: 'token_rejected', connected: false, since: ago(60e3), servers: 0 });
  assert.equal(r.accounts.items[2].state, 'off');
  assert.equal(r.accounts.items[3].state, 'unknown', 'a state the gateway does not know is not passed on');
  assert.deepEqual(r.rules, { total: 5, enabled: 4 });
  assert.deepEqual(r.destinations, { total: 3, enabled: 2, frozen: 1, held: 14 });
  assert.deepEqual(r.utils_bot, { configured: true, online: true });
  assert.equal(r.last_relay_at, ago(120e3));
  assert.deepEqual(r.errors, { accounts: [{ id: 2, state: 'token_rejected' }], failed_deliveries_24h: 2 });
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  const call = seen.findLast((s) => s.path === '/api/state');
  assert.deepEqual([call.method, call.host, call.auth], ['GET', 'relays.test', 'v2.read.relays.test.42']);
});

test('activity: relays per destination in the last hour, 24 h and 7 d, counts only', async () => {
  const r = await run('/v1/relays/activity');
  assert.equal(r.time, new Date(now).toISOString());
  assert.equal(r.last_relay_at, ago(120e3));
  assert.deepEqual(r.totals, { last_hour: 3, last_24h: 40, last_7d: 200, copies_skipped_24h: 5, failed_24h: 2 });
  assert.deepEqual(r.destinations, [
    { id: 7, enabled: true, last_hour: 3, last_24h: 30, last_7d: 150, last_relay_at: ago(120e3) },
    { id: 8, enabled: true, last_hour: 0, last_24h: 10, last_7d: 50, last_relay_at: ago(7200e3) },
    { id: 9, enabled: false, last_hour: 0, last_24h: 0, last_7d: 0, last_relay_at: null },
  ]);
  assert.doesNotMatch(JSON.stringify(r), NEVER);
});

test('summary section: accounts down and relays in the last hour', async () => {
  const s = apps.sections.relays;
  assert.equal(s.scope, 'relays');
  assert.deepEqual(await s.run(K), { accounts_down: 2, relays_last_hour: 3, paused: false });
});

test('relays down is a 503, not old data', async () => {
  down = true;
  try { await assert.rejects(run('/v1/relays/state'), (e) => ['app_down', 'app_error'].includes(e.code)); } finally { down = false; }
});

test('through the API: relays scope reads, another key is refused, a POST is a 405', async () => {
  assert.equal((await req('/v1/relays/state')).status, 200);
  assert.equal((await req('/v1/relays/activity')).status, 200);
  assert.equal((await req('/v1/relays/state', { key: 'sph_other' })).status, 403);
  assert.equal((await req('/v1/relays/state', { method: 'POST' })).status, 405);
  assert.equal((await req('/v1/relays/messages')).status, 404);
  assert.equal((await req('/v1/relays/trace')).status, 404, 'the watermark trace is not in the public API');
});

test('OpenAPI: the GETs under relays, on MCP; summary lists the relays part', () => {
  const doc = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 120, web: 30, stays: 12, translate: 30, captcha: 20 }, dnsTypes: [], games: {}, boards: [] });
  const ids = [['/v1/relays/state', 'getRelaysState'], ['/v1/relays/activity', 'getRelaysActivity']];
  for (const [p, id] of ids) {
    assert.equal(doc.paths[p].get['x-scope'], 'relays', p);
    assert.equal(doc.paths[p].get.operationId, id);
    assert.ok(!doc.paths[p].post);
  }
  for (const n of ['RelaysState', 'RelaysActivity']) assert.ok(doc.components.schemas[n], n);
  assert.ok(doc.components.schemas.Summary.properties.relays);
  assert.match(doc.paths['/v1/summary'].get.parameters[0].description, /\brelays\b/);
  assert.ok(!Object.keys(doc.paths).some((p) => /trace|gate/.test(p)), 'no trace or gate path');
  const tools = mcpTools(doc).map((t) => t.def.name);
  for (const [, id] of ids) assert.ok(tools.includes(id), id);
});

test('every relays path asked is on the app allowlist (web.rs API_ROUTES), always as a read', () => {
  const allow = ['/api/state', '/api/activity'];
  assert.ok(seen.length > 0);
  for (const s of seen) {
    assert.equal(s.method, 'GET', s.path);
    assert.ok(allow.includes(s.path), s.path);
    assert.match(s.auth, /^v2\.read\./);
  }
});
