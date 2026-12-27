// /v1/eve/* (board card "API: donut / EVE (/v1/eve)"): donut.<domain>, asked as the key's owner with amr ["api"].
// Reads only: sightings in the last hour and day, where the clients are, one system, wormholes, gate jumps
// and the launcher version. The hub lets the API assertion through on its eveAPIRoutes only (hub-go
// api_eve.go: /api/eve/stats, /api/eve/coverage, /api/eve/system, /api/eve/jumps, /api/wh) and the
// public /api/launcher/version. Never pilot, character, corporation or alliance names, client
// accounts or addresses, recon streams or frames, client tokens, admin or cyno data.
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
const now = Math.floor(Date.now() / 1000);
// What the hub answers (api_eve.go), plus fields a careless or older hub might add: the gateway keeps only what it lists.
const STATS = {
  ok: true, now,
  sightings: { hour: { ships: 2, pilots: 1, systems: 1 }, day: { ships: 3, pilots: 2, systems: 2 } },
  categoriesDay: [{ category: 'Titan', ships: 1 }, { category: 'Carrier', ships: 1, pilot: 'SECRETPILOT' }],
  topSystemsDay: [{ id: 30004759, name: '1DQ1-A', ships: 2, pilots: ['SECRETPILOT'] }, { id: 30000142, name: 'Jita', ships: 1 }],
  tracked: { ships: 4, capitalShips: 3 },
  scans: { hour: 1, day: 2, litCynos: 1 },
  lastSightingAt: now - 600, lastScanAt: now - 60,
  alliances: [{ name: 'SECRETALLY' }],
};
const COVERAGE = {
  ok: true, now, clients: 4, docked: 1, unknown: 1,
  systems: [
    { id: 30000142, name: 'Jita', region: 'The Forge', clients: 2, docked: 1, chars: ['SECRETCHAR'] },
    { id: 30004759, name: '1DQ1-A', region: 'Delve', clients: 1, docked: 0, egress: '203.0.113.50' },
  ],
};
const SYSTEM = {
  ok: true, now, id: 30004759, name: '1DQ1-A', region: 'Delve', security: -0.38, clients: 1,
  scan: { lit: true, cyno: 1, localCynos: 2, interference: 0.25, seenAt: now - 60, changedAt: now - 300, pilot: 'SECRETPILOT' },
  ships: { hour: 2, day: 2, lastSeenAt: now - 600, categoriesDay: [{ category: 'Titan', ships: 1 }], pilots: ['SECRETPILOT'] },
};
const WH = { wormholes: [{ from: 'Jita', to: 'J123456', fromId: 30000142, toId: 31000005, ageSeconds: 100.4, sig: 'ABC-123', size: 'L', life: 'stable', esId: 'SECRETES' }] };
const JUMPS = { ok: true, from: { id: 30000142, name: 'Jita' }, to: [{ id: 30000144, name: 'Perimeter', jumps: 1 }, { id: 30004759, name: '1DQ1-A', jumps: null }] };
const LAUNCHER = { ok: true, version: '2.4.1', sha256: 'ab'.repeat(32), size: 123456789, notes: 'SECRETNOTES', at: now - 86400, by: 'SECRETBY',
  url: '/launcher/download?v=2.4.1', hubVersion: '20261221-1' };

let app, apps, server, port, dataDir;
const K = { id: 'k1', owner: '42' };
const assertFor = (s, k, { write = false } = {}) => `v2.${write ? 'write' : 'read'}.${s.host}.${k.owner}`;
const sites = () => [{ host: 'donut.test', name: 'Donut', upstream: `http://127.0.0.1:${app.address().port}`, mode: 'sso' }];
const run = (p) => { const u = new URL(`https://api.test${p}`); const r = apps.route(u.pathname); assert.ok(r, `no route ${u.pathname}`); return fits(u.pathname, r.run(K, u)); };
const KEYS = { sph_eve: { id: 'k-eve', name: 'eve', owner: '42', scopes: ['eve'] }, sph_other: { id: 'k-o', name: 'o', owner: '42', scopes: ['crm', 'write'] } };
const counters = new Map();
const limits = { hit: async (k) => { const n = (counters.get(k) || 0) + 1; counters.set(k, n); return n; }, count: async (k) => counters.get(k) || 0 };

before(async () => {
  app = http.createServer((req, res) => {
    seen.push({ method: req.method, path: req.url, host: req.headers.host, auth: req.headers['x-sphere-auth'] });
    if (down) { req.socket.destroy(); return; }
    const send = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    const u = new URL(req.url, 'http://x');
    if (req.method !== 'GET') return send(405, {});
    if (u.pathname === '/api/eve/stats') return send(200, STATS);
    if (u.pathname === '/api/eve/coverage') return send(200, COVERAGE);
    if (u.pathname === '/api/eve/system') {
      const n = (u.searchParams.get('name') || '').toLowerCase();
      if (n === '1dq1-a' || n === 'old man star') return send(200, SYSTEM);
      return send(404, { ok: false, error: 'unknown system' });
    }
    if (u.pathname === '/api/eve/jumps') return send(200, JUMPS);
    if (u.pathname === '/api/wh') return send(200, WH);
    if (u.pathname === '/api/launcher/version') return send(200, LAUNCHER);
    send(500, { error: 'C:\\secret\\path' });
  });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  apps = createApps({ sites: sites(), fresh: 0, assertFor });
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'api-eve-'));
  const api = createApi({ host: 'api.test', authOrigin: 'https://auth.test', limits, log: () => {}, sites: sites(),
    state: { apiKey: (t) => KEYS[t] || null, touchApiKey: () => {} },
    allowed: { has: (id) => id === '42' }, addrKey: () => 'addr', probe: async () => ({ up: true, ms: 1 }), dataDir, root: dataDir, onEvent: () => {}, assertFor });
  server = http.createServer((req, res) => api.handle(req, res, new URL(req.url, 'https://api.test'), {}).catch((e) => { res.writeHead(500); res.end(String(e.message)); }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(() => { server?.close(); app?.close(); if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true }); });

function req(p, { method = 'GET', key = 'sph_eve' } = {}) {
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

const NEVER = /SECRET|203\.0\.113|C:\\|"pilot"|"chars?"|"egress"|"alliances?"|"sha256"|"notes"|"by"|"url"|download|"es_?id"/i;
const ROUTES = ['/v1/eve/intel/stats', '/v1/eve/coverage', '/v1/eve/wormholes', '/v1/eve/jumps', '/v1/eve/launcher'];

test('eve scope: GETs only, nothing about pilots, recon, tokens, admin or cynos', () => {
  assert.match(APP_SCOPES.eve, /never pilot/);
  for (const p of [...ROUTES, '/v1/eve/systems/Jita']) {
    assert.equal(apps.route(p).scope, 'eve', p);
    assert.notEqual(apps.route(p).method, 'POST', p);
    assert.equal(apps.route(p, 'POST'), null, `${p} takes no POST`);
  }
  for (const p of ['/v1/eve', '/v1/eve/intel', '/v1/eve/intel/pilots', '/v1/eve/pilots', '/v1/eve/recon', '/v1/eve/frames', '/v1/eve/clients',
    '/v1/eve/client-token', '/v1/eve/cyno', '/v1/eve/admin', '/v1/eve/systems', '/v1/eve/systems/', '/v1/eve/systems/a/b']) {
    assert.equal(apps.route(p), null, `GET ${p}`);
    assert.equal(apps.route(p, 'POST'), null, `POST ${p}`);
  }
});

test('intel stats: ships, pilots (a count) and systems in the last hour and day, classes, busiest systems, scans', async () => {
  const r = await run('/v1/eve/intel/stats');
  assert.deepEqual(r.last_hour, { ships: 2, pilots: 1, systems: 1 });
  assert.deepEqual(r.last_day, { ships: 3, pilots: 2, systems: 2 });
  assert.deepEqual(r.classes_day, [{ class: 'Titan', ships: 1 }, { class: 'Carrier', ships: 1 }]);
  assert.deepEqual(r.busiest_systems_day, [{ id: 30004759, name: '1DQ1-A', ships: 2 }, { id: 30000142, name: 'Jita', ships: 1 }]);
  assert.deepEqual([r.tracked_ships, r.tracked_capital_ships], [4, 3]);
  assert.deepEqual(r.scans, { last_hour: 1, last_day: 2, lit_cynos: 1 });
  assert.equal(r.last_sighting_at, new Date((now - 600) * 1000).toISOString());
  assert.equal(r.last_scan_at, new Date((now - 60) * 1000).toISOString());
  assert.equal(r.time, new Date(now * 1000).toISOString());
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  const call = seen.findLast((s) => s.path === '/api/eve/stats');
  assert.deepEqual([call.method, call.host, call.auth], ['GET', 'donut.test', 'v2.read.donut.test.42']);
});

test('coverage: systems the live clients are in, with counts; never who', async () => {
  const r = await run('/v1/eve/coverage');
  assert.deepEqual([r.clients, r.docked, r.unknown_location, r.total], [4, 1, 1, 2]);
  assert.deepEqual(r.systems[0], { id: 30000142, name: 'Jita', region: 'The Forge', clients: 2, docked: 1 });
  assert.doesNotMatch(JSON.stringify(r), NEVER);
});

test('one system: place, scan, ships seen in the hour and day; by name, spaces allowed', async () => {
  const r = await run('/v1/eve/systems/1DQ1-A');
  assert.deepEqual({ id: r.id, name: r.name, region: r.region, security: r.security, clients: r.clients },
    { id: 30004759, name: '1DQ1-A', region: 'Delve', security: -0.38, clients: 1 });
  assert.deepEqual(r.scan, { lit: true, cyno: 1, local_cynos: 2, interference: 0.25,
    seen_at: new Date((now - 60) * 1000).toISOString(), changed_at: new Date((now - 300) * 1000).toISOString() });
  assert.deepEqual(r.ships, { last_hour: 2, last_day: 2, last_seen_at: new Date((now - 600) * 1000).toISOString(), classes_day: [{ class: 'Titan', ships: 1 }] });
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  assert.ok(seen.some((s) => s.path === '/api/eve/system?name=1DQ1-A'));
  assert.equal((await run('/v1/eve/systems/Old%20Man%20Star')).name, '1DQ1-A');
  assert.ok(seen.some((s) => s.path === '/api/eve/system?name=Old+Man+Star'));
  await assert.rejects(run('/v1/eve/systems/Nowhere'), (e) => e.code === 'not_found');
  for (const bad of ['%2e%2e', 'a%2Fb', 'x'.repeat(65), '%3Cb%3E', '%E0%A4%A']) {
    const r2 = apps.route(`/v1/eve/systems/${bad}`);
    if (r2) await assert.rejects(r2.run(K, new URL(`https://api.test/v1/eve/systems/${bad}`)), (e) => e.code === 'bad_param', bad);
  }
});

test('wormholes: live connections with signature, size, life and age', async () => {
  const r = await run('/v1/eve/wormholes');
  assert.equal(r.total, 1);
  assert.deepEqual(r.items[0], { from: 'Jita', to: 'J123456', from_id: 30000142, to_id: 31000005, signature: 'ABC-123', size: 'L', life: 'stable', age_seconds: 100 });
  assert.doesNotMatch(JSON.stringify(r), NEVER);
});

test('jumps: gate jumps from one system to up to 10 others', async () => {
  const r = await run('/v1/eve/jumps?from=Jita&to=Perimeter,1DQ1-A');
  assert.deepEqual(r, { from: { id: 30000142, name: 'Jita' }, to: [{ id: 30000144, name: 'Perimeter', jumps: 1 }, { id: 30004759, name: '1DQ1-A', jumps: null }] });
  assert.ok(seen.some((s) => s.path === '/api/eve/jumps?from=Jita&to=Perimeter%2C1DQ1-A'));
  for (const bad of ['', '?from=Jita', '?to=Jita', `?from=Jita&to=${Array(11).fill('Jita').join(',')}`, '?from=..%2F&to=Jita', `?from=${'x'.repeat(65)}&to=Jita`]) {
    await assert.rejects(run(`/v1/eve/jumps${bad}`), (e) => e.code === 'bad_param', bad);
  }
});

test('launcher: the current version and when it came out; never the download or its notes', async () => {
  const r = await run('/v1/eve/launcher');
  assert.deepEqual(r, { version: '2.4.1', released_at: new Date((now - 86400) * 1000).toISOString(), size_bytes: 123456789, hub_version: '20261221-1' });
  assert.doesNotMatch(JSON.stringify(r), NEVER);
});

test('summary section: sightings and coverage', async () => {
  const s = apps.sections.eve;
  assert.equal(s.scope, 'eve');
  assert.deepEqual(await s.run(K), { ships_last_hour: 2, ships_last_day: 3, systems_last_hour: 1, clients: 4, systems_covered: 2 });
});

test('donut down is a 503, not old data', async () => {
  down = true;
  try { await assert.rejects(run('/v1/eve/intel/stats'), (e) => ['app_down', 'app_error'].includes(e.code)); } finally { down = false; }
});

test('through the API: eve scope reads, another key is refused, a POST is a 405', async () => {
  assert.equal((await req('/v1/eve/intel/stats')).status, 200);
  assert.equal((await req('/v1/eve/systems/1DQ1-A')).status, 200);
  assert.equal((await req('/v1/eve/systems/Nowhere')).status, 404);
  assert.equal((await req('/v1/eve/intel/stats', { key: 'sph_other' })).status, 403);
  assert.equal((await req('/v1/eve/intel/stats', { method: 'POST' })).status, 405);
  assert.equal((await req('/v1/eve/intel/pilots')).status, 404);
});

test('OpenAPI: the GETs under eve, on MCP; summary lists the eve part', () => {
  const doc = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 120, web: 30, stays: 12, translate: 30, captcha: 20 }, dnsTypes: [], games: {}, boards: [] });
  const ids = [['/v1/eve/intel/stats', 'getEveIntelStats'], ['/v1/eve/coverage', 'getEveCoverage'], ['/v1/eve/systems/{name}', 'getEveSystem'],
    ['/v1/eve/wormholes', 'getEveWormholes'], ['/v1/eve/jumps', 'getEveJumps'], ['/v1/eve/launcher', 'getEveLauncher']];
  for (const [p, id] of ids) {
    assert.equal(doc.paths[p].get['x-scope'], 'eve', p);
    assert.equal(doc.paths[p].get.operationId, id);
    assert.ok(!doc.paths[p].post);
  }
  for (const n of ['EveIntelStats', 'EveCoverage', 'EveSystem', 'EveWormholes', 'EveJumps', 'EveLauncher']) assert.ok(doc.components.schemas[n], n);
  assert.ok(doc.components.schemas.Summary.properties.eve);
  assert.match(doc.paths['/v1/summary'].get.parameters[0].description, /\beve\b/);
  const tools = mcpTools(doc).map((t) => t.def.name);
  for (const [, id] of ids) assert.ok(tools.includes(id), id);
});

test('every donut path asked is on the hub allowlist (hub-go eveAPIRoutes) or public, always as a read', () => {
  const allow = ['/api/eve/stats', '/api/eve/coverage', '/api/eve/system', '/api/eve/jumps', '/api/wh', '/api/launcher/version'];
  assert.ok(seen.length > 0);
  for (const s of seen) {
    assert.equal(s.method, 'GET', s.path);
    assert.ok(allow.includes(s.path.split('?')[0]), s.path);
    assert.match(s.auth, /^v2\.read\./);
  }
});
