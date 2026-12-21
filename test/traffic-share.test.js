// /v1/traffic across gateway instances (src/traffic-share.js through src/api.js): each instance
// counts what it served and adds the others' numbers from the shared store.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { createApi } from '../src/api.js';
import { memoryShared } from '../src/shared.js';

const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });

function instance(shared, name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-traffic-share-'));
  dirs.push(dir);
  let ingest;
  const api = createApi({ host: 'api.example.com', authOrigin: 'https://auth.example.com', state: {}, limits: {}, log: () => {},
    sites: [{ host: 'manga.example.com', name: 'Manga', upstream: 'http://127.0.0.1:1', mode: 'sso' }],
    probe: async () => ({ up: true, ms: 1, at: Date.now() }), dataDir: dir, onEvent: (f) => { ingest = f; }, root: process.cwd(),
    share: { shared, instance: name, everyMs: 3600e3 } });
  return { api, ingest: (ev) => ingest(ev) };
}
const ev = (o = {}) => ({ time: new Date().toISOString(), 'server.address': 'manga.example.com', 'http.request.method': 'GET',
  'http.response.status_code': 200, duration_ms: 40, ...o });

test('two instances: each answers with both instances\' requests and failed rows', async () => {
  const shared = memoryShared();
  const a = instance(shared, 'gw-0'), b = instance(shared, 'gw-1');
  await new Promise((r) => setTimeout(r, 50));   // the (empty) backfills
  for (let i = 0; i < 3; i++) a.ingest(ev());
  for (let i = 0; i < 2; i++) b.ingest(ev({ 'http.response.status_code': 502, 'error.type': 'ECONNREFUSED', trace_id: `t${i}` }));
  await a.api.flush();
  await b.api.flush();
  const viaA = await routeTraffic(a), viaB = await routeTraffic(b);
  for (const t of [viaA, viaB]) {
    assert.equal(t.instances, 2);
    assert.equal(t.totals.requests, 5);
    assert.equal(t.totals.failed, 2);
    assert.equal(t.complete, true);
  }
  const errs = await routeRows(a, 'errors');
  assert.equal(errs.total, 2, 'b\'s failed requests are listed on a too');
  await shared.close();
});

test('one instance alone counts only itself and says so', async () => {
  const shared = memoryShared();
  const a = instance(shared, 'solo');
  await new Promise((r) => setTimeout(r, 50));
  a.ingest(ev());
  await a.api.flush();
  const t = await routeTraffic(a);
  assert.equal(t.instances, 1);
  assert.equal(t.totals.requests, 1);
  await shared.close();
});

test('the store away: local numbers, complete false', async () => {
  const shared = memoryShared();
  const a = instance({ ...shared, async get() { throw new Error('down'); }, async set() { throw new Error('down'); } }, 'lonely');
  await new Promise((r) => setTimeout(r, 50));
  a.ingest(ev());
  const t = await routeTraffic(a);
  assert.equal(t.totals.requests, 1);
  assert.equal(t.complete, false);
  await shared.close();
});

// The routes, called the way handle() calls them, without keys.
async function routeTraffic(x) { return x.api.route('/v1/traffic').run({ scopes: ['traffic'] }, new URL('https://api.example.com/v1/traffic?since=1h')); }
async function routeRows(x, which) { return x.api.route(`/v1/traffic/${which}`).run({ scopes: ['traffic'] }, new URL(`https://api.example.com/v1/traffic/${which}?since=1h`)); }
