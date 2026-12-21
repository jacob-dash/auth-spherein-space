// Alerts on each site's failed share and slow p95 from the gateway's 5-minute traffic buckets (src/traffic-alerts.js).
import test from 'node:test';
import assert from 'node:assert/strict';
import { TRAFFIC_ALERT_DEFAULTS, trafficAlertSettings, trafficFindings } from '../src/traffic-alerts.js';

const S = trafficAlertSettings(undefined);
const row = (o) => ({ id: 'manga', requests: 200, failed: 0, timed: 200, p95_ms: 80, usual_p95_ms: 80, ...o });

test('settings: defaults, overrides and refusals', () => {
  assert.deepEqual(S, TRAFFIC_ALERT_DEFAULTS);
  assert.equal(trafficAlertSettings({ failedPercent: 20 }).failedPercent, 20);
  assert.throws(() => trafficAlertSettings({ nope: 1 }), /trafficAlerts.nope is not a setting/);
  assert.throws(() => trafficAlertSettings({ failedPercent: 0 }), /failedPercent/);
  assert.throws(() => trafficAlertSettings({ windowMinutes: 7 }), /windowMinutes/);
  assert.throws(() => trafficAlertSettings({ skip: 'manga' }), /skip/);
  assert.throws(() => trafficAlertSettings({ enabled: 'yes' }), /enabled/);
  assert.throws(() => trafficAlertSettings([]), /must be an object/);
});

test('a healthy site raises nothing', () => {
  assert.deepEqual(trafficFindings([row({ failed: 3 })], S), []);
});

test('a high failed share raises one alert naming the service and the share', () => {
  const f = trafficFindings([row({ failed: 40 })], S);
  assert.equal(f.length, 1);
  assert.equal(f[0].key, 'traffic:failed:manga');
  assert.match(f[0].text, /^\*\*Site errors\*\*: manga /);
  assert.match(f[0].text, /20% of 200 requests/);
});

test('too few requests to judge: nothing, however bad the share', () => {
  assert.deepEqual(trafficFindings([row({ requests: 10, timed: 10, failed: 10 })], S), []);
});

test('slow: p95 over the line and well above the site\'s own usual p95', () => {
  const f = trafficFindings([row({ p95_ms: 12000, usual_p95_ms: 900 })], S);
  assert.deepEqual(f.map((x) => x.key), ['traffic:slow:manga']);
  assert.match(f[0].text, /^\*\*Site slow\*\*: manga /);
  assert.match(f[0].text, /12\.0 s/);
});

test('a site that is always slow (long model calls) does not alert on its normal latency', () => {
  assert.deepEqual(trafficFindings([row({ id: 'mcp', p95_ms: 26000, usual_p95_ms: 25000 })], S), []);
});

test('slow needs enough timed requests (websockets are not timed)', () => {
  assert.deepEqual(trafficFindings([row({ timed: 5, p95_ms: 30000, usual_p95_ms: 100 })], S), []);
});

test('skip and enabled', () => {
  const bad = [row({ failed: 100 }), row({ id: 'west', failed: 100 })];
  assert.deepEqual(trafficFindings(bad, { ...S, skip: ['manga'] }).map((x) => x.key), ['traffic:failed:west']);
  assert.deepEqual(trafficFindings(bad, { ...S, enabled: false }), []);
});

test('the catch-all "other" bucket (unknown hosts) is never alerted on', () => {
  assert.deepEqual(trafficFindings([row({ id: 'other', failed: 200 })], S), []);
});

test('the gateway checks its own buckets and alerts once per finding', async () => {
  const fs = await import('node:fs'), os = await import('node:os'), path = await import('node:path');
  const { createApi } = await import('../src/api.js');
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'traffic-alerts-'));
  const sent = [];
  let settings = trafficAlertSettings({});
  const api = createApi({ host: 'api.example.com', authOrigin: 'https://auth.example.com', state: {}, limits: {}, log: () => {},
    sites: [{ host: 'manga.example.com', name: 'Manga', upstream: 'http://127.0.0.1:9', mode: 'enforce' }],
    allowed: { has: () => true }, addrKey: () => '', probe: async () => ({ up: true, ms: 1 }), dataDir, onEvent: () => {},
    root: dataDir, alert: async (key, ttl, text) => { sent.push({ key, ttl, text }); return true; }, alertSettings: () => settings });
  await new Promise((r) => setTimeout(r, 50));   // the (empty) backfill
  const now = Date.now();
  const ev = (status, ms) => ({ time: new Date(now - 60e3).toISOString(), 'server.address': 'manga.example.com',
    'http.response.status_code': status, duration_ms: ms });
  for (let i = 0; i < 80; i++) api.ingest(ev(200, 40));
  assert.deepEqual(await api.checkTraffic(now), []);
  for (let i = 0; i < 20; i++) api.ingest(ev(502, 40));
  const found = await api.checkTraffic(now);
  assert.deepEqual(found.map((f) => f.key), ['traffic:failed:manga']);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].ttl, 3600e3);
  assert.match(sent[0].text, /manga failed 20% of 100 requests/);
  assert.doesNotMatch(sent[0].text, /example\.com|127\.0\.0\.1/);
  settings = trafficAlertSettings({ enabled: false });
  assert.deepEqual(await api.checkTraffic(now), []);
  fs.rmSync(dataDir, { recursive: true, force: true });
});
