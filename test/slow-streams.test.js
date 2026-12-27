// "Site slow" and event streams, from a real request to the alert (src/proxy.js, telemetry.js, api.js,
// traffic-alerts.js). On 2026-12-27 a page whose event stream had been open for a minute or two raised
// "Site slow" for a site that answered everything in milliseconds.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { createApi } from '../src/api.js';
import { proxyHttp } from '../src/proxy.js';
import * as telemetry from '../src/telemetry.js';
import { trafficAlertSettings } from '../src/traffic-alerts.js';

const HOLD = 5500;   // longer than the 5000 ms step of the figures, so what counts in full is far above LIMIT
const LIMIT = 2500;  // and what answers at once stays below it even on a busy PC
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'slow-streams-'));
const servers = [];
after(() => {
  for (const s of servers) { s.closeAllConnections(); s.close(); }
  fs.rmSync(dataDir, { recursive: true, force: true });
});
const listen = (s) => new Promise((r) => { servers.push(s); s.listen(0, '127.0.0.1', () => r(s.address().port)); });

const SSE = { 'content-type': 'text/event-stream; charset=utf-8' };
const upstream = await listen(http.createServer((req, res) => {
  req.resume();
  const answer = (headers, wait, hold) => setTimeout(() => {
    res.writeHead(200, headers);
    res.write('data: 1\n\n');
    if (hold !== null) setTimeout(() => res.end(), hold);
  }, wait);
  if (req.url === '/events') answer(SSE, 0, HOLD);             // answers at once, stays open
  else if (req.url === '/late-events') answer(SSE, HOLD, null);   // the first answer is late, then it stays open
  else if (req.url === '/cut-events') { res.writeHead(200, SSE); res.write('data: 1\n\n'); setTimeout(() => res.destroy(), HOLD); }   // the site dies
  else answer({ 'content-type': 'application/json' }, 0, HOLD);   // begins at once, then hangs
}));

const events = [], began = [];
telemetry.onEvent((ev) => events.push(ev));
telemetry.onStream((ev) => began.push(ev));
const names = ['manga', 'west', 'crm', 'mcp', 'music', 'anime', 'jobs'];
const settings = trafficAlertSettings({ minRequests: 3, p95Ms: LIMIT });
const api = createApi({ host: 'api.example.com', authOrigin: 'https://auth.example.com', state: {}, limits: {}, log: () => {},
  sites: names.map((n) => ({ host: `${n}.example.com`, name: n, upstream: `http://127.0.0.1:${upstream}`, mode: 'enforce' })),
  allowed: { has: () => true }, addrKey: () => '', probe: async () => ({ up: true, ms: 1 }), dataDir, onEvent: telemetry.onEvent, onStream: telemetry.onStream,
  root: dataDir, alert: async () => true, alertSettings: () => settings });
await new Promise((r) => setTimeout(r, 50));   // the (empty) backfill
// What each site usually takes: without it a site that is always slow raises nothing.
for (const n of names) {
  for (let i = 0; i < 300; i++) {
    api.ingest({ time: new Date(Date.now() - 2 * 3600e3).toISOString(), 'server.address': `${n}.example.com`,
      'http.response.status_code': 200, duration_ms: 5 });
  }
}

const gateway = await listen(http.createServer((req, res) => {
  const t = telemetry.begin(req, res);
  res.on('close', () => telemetry.finish(req, { host: req.headers.host, status: res.statusCode, aborted: !res.writableFinished }));
  if (req.headers.host !== 'jobs.example.com') t.onEventStream = () => telemetry.streamBegan(req, { host: req.headers.host, status: res.statusCode });   // as src/server.js does
  proxyHttp(req, res, `http://127.0.0.1:${upstream}`, {}, null, t);
}));

// One request; `leave`: the visitor goes away after that many ms, whatever has come back.
const ask = (host, p, { method = 'GET', leave = 0 } = {}) => new Promise((resolve) => {
  const rq = http.request({ host: '127.0.0.1', port: gateway, path: p, method, agent: false, headers: { host } }, (r) => { r.resume(); r.on('close', resolve); });
  rq.on('error', resolve);
  rq.end();
  if (leave) setTimeout(() => rq.destroy(), leave);
});
// Four requests, then what the alert check says once all are in `list`.
async function slowFor(name, p, { list = events, ...options } = {}) {
  const host = `${name}.example.com`;
  for (let i = 0; i < 4; i++) ask(host, p, options);
  const mine = () => list.filter((e) => e['server.address'] === host);
  for (const end = Date.now() + 60e3; mine().length < 4;) {   // the log line follows the answer
    assert.ok(Date.now() < end, 'the requests never reached the request log');
    await new Promise((r) => setTimeout(r, 5));
  }
  const row = api.trafficRows(15).find((r) => r.id === name);
  return { events: mine(), timed: row.timed, slow: (await api.checkTraffic()).some((f) => f.key === `traffic:slow:${name}`) };
}
// All at once: each waits HOLD ms for its own site.
const runs = {
  open: slowFor('manga', '/events'),
  late: slowFor('west', '/late-events', { list: began }),
  left: slowFor('music', '/late-events', { leave: HOLD - 1000 }),
  hang: slowFor('crm', '/data'),
  post: slowFor('mcp', '/events', { method: 'POST' }),
  cut: slowFor('anime', '/cut-events'),
  untold: slowFor('jobs', '/events'),
};

test('an event stream that answered at once and stayed open is not slow', async () => {
  const r = await runs.open;
  assert.equal(r.slow, false);
  assert.equal(r.timed, 4, 'each is counted once, not again when it closes');
  assert.ok(r.events.every((e) => e['sphere.event_stream'] === true));
  assert.ok(r.events.every((e) => e.duration_ms >= HOLD - 100), 'the log still says how long it was open');
});

test('an event stream whose first answer is late is slow, while it is still open', async () => {
  const r = await runs.late;
  assert.equal(r.slow, true);
  assert.equal(events.some((e) => e['server.address'] === 'west.example.com'), false, 'none of them has closed');
});

test('a stream the visitor gives up on before any answer counts by the time they waited', async () => {
  const r = await runs.left;
  assert.ok(r.events.every((e) => e['error.type'] === 'client_abort' && !e['sphere.event_stream']));
  assert.equal(r.slow, true);
});

test('an ordinary request that begins at once and then hangs is slow', async () => {
  const r = await runs.hang;
  assert.ok(r.events.every((e) => e['sphere.upstream_ms'] < HOLD - 100), 'it did begin before it hung');
  assert.equal(r.slow, true);
});

test('a POST answered as an event stream counts in full: it ends when its answer is done', async () => {
  assert.equal((await runs.post).slow, true);
});

test('a stream nobody told of as it began is counted when it closes', async () => {
  const r = await runs.untold;
  assert.equal(r.timed, 4);
  assert.equal(r.slow, false);
});

test('a stream the site cuts off is a failure, not a slow answer', async () => {
  const r = await runs.cut;
  assert.ok(r.events.every((e) => e['error.type'] === 'upstream_truncated' && e.duration_ms >= HOLD - 100));
  assert.equal(r.slow, false);
});
