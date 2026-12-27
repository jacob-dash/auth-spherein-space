// /v1/crm/* (board card "API: CRM (/v1/crm)"): crm.<domain>, asked as the key's owner with amr ["api"].
// Four reads: pipeline counts and value per stage, what is due today (company names and counts only),
// outreach numbers per week, and the sending and payments status. Never contacts, calls, emails, the
// do-not-call or suppression lists or CSV exports (third-party personal data). No writes.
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
const DAY = 86_400_000;
const SUMMARY = {
  stages: [
    { stage: 'new', n: 3, value_cents: 0 }, { stage: 'contacted', n: 2, value_cents: 250000 },
    { stage: 'interested', n: 1, value_cents: 100000 }, { stage: 'won', n: 4, value_cents: 900000 }, { stage: 'lost', n: 1, value_cents: 5000 },
  ],
  companies: 97, contacts: 40, call_queue: 2, calls_7d: 31, emails_7d: 5, suppressed: 3, dnc_internal: 7, registry_area_codes: 2, callbacks_due: 4,
  live: { calls: true, emails: false, payments: false },
};
// What the CRM answers an API caller (server/routes/today.js apiToday), plus fields an older or
// careless CRM might add: the gateway keeps only what it lists.
const TODAY = {
  now,
  callbacks: [
    { company_id: 5, company_name: 'Acme Roofing', callback_ms: now - 3600e3, due: true, phone: '+15125550101', notes: 'SECRETNOTE', contact_name: 'SECRETPERSON' },
    { company_id: 6, company_name: 'Bolt Plumbing', callback_ms: now + 2 * DAY, due: false },
  ],
  outreach: [{ sequence_id: 1, name: 'Roofers intro', n: 6, first_ms: now + 3600e3 }],
  registry: [{ area_code: '512', expires_ms: now + 3 * DAY, expired: false, leads: 40, numbers: 123456 }],
  stalled: [{ company_id: 7, company_name: 'Cedar Landscaping', stage: 'contacted', value_cents: 250000, last_ms: now - 20 * DAY, title: 'SECRETTITLE' }],
  events: { reply: 2, bounce: 1, complaint: 0, unsubscribe: 0 },
  queue: 2,
};
const REPORT = {
  days: 7, by_source: [{ k: 'SECRETSOURCE' }],
  weeks: [
    { start_ms: now - 7 * DAY, end_ms: now, sent: 4, sent_stub: 1, replied: 2, calls: 30, reached: 12, interested: 3, won: 1, won_cents: 90000 },
    { start_ms: now - 14 * DAY, end_ms: now - 7 * DAY, sent: 0, sent_stub: 0, replied: 0, calls: 20, reached: 8, interested: 1, won: 0, won_cents: 0 },
  ],
};
const OUTREACH = { provider: 'stub', live: false, sender_ready: true, missing: ['POSTMARK_SERVER_TOKEN', 'live.emails'], daily_cap: 200, cap_used_24h: 0, token: 'SECRETTOKEN' };
const PAYMENTS = { mode: 'stub', live_approved: false, allowed: true, webhook_ready: false, missing: ['STRIPE_SECRET_KEY'], key: 'sk_live_SECRET' };

let app, apps, server, port, dataDir;
const K = { id: 'k1', owner: '42' };
const assertFor = (s, k, { write = false } = {}) => `v2.${write ? 'write' : 'read'}.${s.host}.${k.owner}`;
const sites = () => [{ host: 'crm.test', name: 'CRM', upstream: `http://127.0.0.1:${app.address().port}`, mode: 'enforce' }];
const run = (p) => { const u = new URL(`https://api.test${p}`); const r = apps.route(u.pathname); assert.ok(r, `no route ${u.pathname}`); return fits(u.pathname, r.run(K, u)); };
const KEYS = { sph_crm: { id: 'k-crm', name: 'crm', owner: '42', scopes: ['crm'] }, sph_other: { id: 'k-o', name: 'o', owner: '42', scopes: ['captcha', 'write'] } };
const counters = new Map();
const limits = { hit: async (k) => { const n = (counters.get(k) || 0) + 1; counters.set(k, n); return n; }, count: async (k) => counters.get(k) || 0 };

before(async () => {
  app = http.createServer((req, res) => {
    seen.push({ method: req.method, path: req.url, host: req.headers.host, auth: req.headers['x-sphere-auth'] });
    if (down) { req.socket.destroy(); return; }
    const send = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    const u = new URL(req.url, 'http://x');
    if (req.method !== 'GET') return send(405, {});
    if (u.pathname === '/api/summary') return send(200, SUMMARY);
    if (u.pathname === '/api/today') return send(200, TODAY);
    if (u.pathname === '/api/report') {
      const w = Number(u.searchParams.get('weeks'));
      return send(200, { ...REPORT, weeks: [...REPORT.weeks, ...REPORT.weeks].slice(0, w) });
    }
    if (u.pathname === '/api/outreach/status') return send(200, OUTREACH);
    if (u.pathname === '/api/payments/status') return send(200, PAYMENTS);
    send(500, { error: 'C:\\secret\\path' });
  });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  apps = createApps({ sites: sites(), fresh: 0, assertFor });
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'api-crm-'));
  const api = createApi({ host: 'api.test', authOrigin: 'https://auth.test', limits, log: () => {}, sites: sites(),
    state: { apiKey: (t) => KEYS[t] || null, touchApiKey: () => {} },
    allowed: { has: (id) => id === '42' }, addrKey: () => 'addr', probe: async () => ({ up: true, ms: 1 }), dataDir, root: dataDir, onEvent: () => {}, assertFor });
  server = http.createServer((req, res) => api.handle(req, res, new URL(req.url, 'https://api.test'), {}).catch((e) => { res.writeHead(500); res.end(String(e.message)); }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(() => { server?.close(); app?.close(); if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true }); });

function req(p, { method = 'GET', key = 'sph_crm' } = {}) {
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

// "contacts" (a count) and STRIPE_SECRET_KEY (a missing key's name) are fine; anything else from the fixtures is not.
const NEVER = /SECRET(NOTE|PERSON|TITLE|SOURCE|TOKEN|@)|sk_live|\+1512|C:\\|"phone"|"notes"|contact_|"email"|"title"|suppress|dnc|"token"|"key"|"numbers"/;

test('crm scope: four GETs, no writes, nothing about contacts, calls or emails', () => {
  assert.match(APP_SCOPES.crm, /never contacts, calls or emails/);
  for (const p of ['/v1/crm/summary', '/v1/crm/today', '/v1/crm/report', '/v1/crm/outreach']) {
    assert.equal(apps.route(p).scope, 'crm', p);
    assert.equal(apps.route(p).method, 'GET', p);
    assert.equal(apps.route(p, 'POST'), null, `${p} takes no POST`);
  }
  for (const p of ['/v1/crm', '/v1/crm/contacts', '/v1/crm/calls', '/v1/crm/emails', '/v1/crm/dnc', '/v1/crm/suppressions', '/v1/crm/export',
    '/v1/crm/companies', '/v1/crm/payments']) {
    assert.equal(apps.route(p), null, `GET ${p}`);
    assert.equal(apps.route(p, 'POST'), null, `POST ${p}`);
  }
});

test('summary: deals and value per stage, open deals, the counts', async () => {
  const r = await run('/v1/crm/summary');
  assert.deepEqual(r.stages[1], { stage: 'contacted', deals: 2, value_cents: 250000 });
  assert.equal(r.stages.length, 5);
  assert.deepEqual([r.open_deals, r.open_value_cents, r.won_deals, r.won_value_cents], [6, 350000, 4, 900000]);
  assert.deepEqual([r.companies, r.contacts, r.call_queue, r.calls_7d, r.emails_7d, r.callbacks_due], [97, 40, 2, 31, 5, 4]);
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  assert.equal(r.live, undefined, 'the live switches are under /v1/crm/outreach');
  const call = seen.findLast((s) => s.path === '/api/summary');
  assert.deepEqual([call.method, call.host, call.auth], ['GET', 'crm.test', 'v2.read.crm.test.42']);
});

test('today: callbacks and stalled deals by company name, follow-ups, counts; no phones, notes or people', async () => {
  const r = await run('/v1/crm/today');
  assert.equal(r.callbacks.due_now, 1);
  assert.equal(r.callbacks.total, 2);
  assert.deepEqual(r.callbacks.items[0], { company_id: 5, company: 'Acme Roofing', due_at: new Date(now - 3600e3).toISOString(), due: true });
  assert.deepEqual(r.follow_ups, { emails_due_24h: 6, sequences: [{ name: 'Roofers intro', emails: 6, first_at: new Date(now + 3600e3).toISOString() }] });
  assert.deepEqual(r.stalled_deals.items[0], { company_id: 7, company: 'Cedar Landscaping', stage: 'contacted', value_cents: 250000, last_activity_at: new Date(now - 20 * DAY).toISOString() });
  assert.deepEqual(r.registry_expiring, [{ area_code: '512', expires_at: new Date(now + 3 * DAY).toISOString(), expired: false, leads: 40 }]);
  assert.deepEqual(r.email_events_7d, { replies: 2, bounces: 1, complaints: 0, unsubscribes: 0 });
  assert.equal(r.call_queue, 2);
  assert.doesNotMatch(JSON.stringify(r), NEVER);
});

test('today: a fuller answer from the CRM (lists, phones) is cut to the same fields', async () => {
  const save = { events: TODAY.events, queue: TODAY.queue };
  TODAY.events = [{ type: 'reply', email: 'SECRET@x.test' }, { type: 'bounce' }, { type: 'reply' }];
  TODAY.queue = [{ id: 1, phone: '+15125550101' }];
  try {
    const r = await run('/v1/crm/today');
    assert.deepEqual(r.email_events_7d, { replies: 2, bounces: 1, complaints: 0, unsubscribes: 0 });
    assert.equal(r.call_queue, 1);
    assert.doesNotMatch(JSON.stringify(r), NEVER);
  } finally { Object.assign(TODAY, save); }
});

test('report: weeks newest first with sent, replies, calls, reached, interested, won; weeks 1 to 26', async () => {
  const r = await run('/v1/crm/report?weeks=2');
  assert.equal(r.weeks.length, 2);
  assert.deepEqual(r.weeks[0], { start_at: new Date(now - 7 * DAY).toISOString(), end_at: new Date(now).toISOString(),
    emails_sent: 4, emails_recorded_only: 1, replies: 2, calls: 30, reached: 12, interested: 3, won: 1, won_value_cents: 90000 });
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  assert.ok(seen.some((s) => s.path === '/api/report?days=7&weeks=2'));
  assert.equal((await run('/v1/crm/report')).weeks.length, 4, 'four weeks by default');
  for (const bad of ['0', '27', 'x']) await assert.rejects(run(`/v1/crm/report?weeks=${bad}`), (e) => e.code === 'bad_param', bad);
});

test('outreach: sending status, daily cap used, payments status; names only, never keys', async () => {
  const r = await run('/v1/crm/outreach');
  assert.deepEqual(r.emails, { provider: 'stub', live: false, sender_ready: true, missing: ['POSTMARK_SERVER_TOKEN', 'live.emails'], daily_cap: 200, cap_used_24h: 0 });
  assert.deepEqual(r.payments, { mode: 'stub', live_approved: false, allowed: true, webhook_ready: false, missing: ['STRIPE_SECRET_KEY'] });
  assert.doesNotMatch(JSON.stringify(r), NEVER);
});

test('summary section: due today and open deals', async () => {
  const s = apps.sections.crm;
  assert.equal(s.scope, 'crm');
  const r = await s.run(K);
  assert.deepEqual(r, { callbacks_due: 1, follow_ups_due_24h: 6, open_deals: 6, open_value_cents: 350000 });
});

test('the CRM down is a 503, not old data', async () => {
  down = true;
  try { await assert.rejects(run('/v1/crm/summary'), (e) => ['app_down', 'app_error'].includes(e.code)); } finally { down = false; }
});

test('through the API: crm scope reads, another key is refused, a POST is a 405', async () => {
  assert.equal((await req('/v1/crm/summary')).status, 200);
  assert.equal((await req('/v1/crm/today')).status, 200);
  assert.equal((await req('/v1/crm/summary', { key: 'sph_other' })).status, 403);
  assert.equal((await req('/v1/crm/summary', { method: 'POST' })).status, 405);
  assert.equal((await req('/v1/crm/contacts')).status, 404);
});

test('OpenAPI: four GETs under crm, on MCP; summary lists the crm part', () => {
  const doc = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 120, web: 30, stays: 12, translate: 30, captcha: 20 }, dnsTypes: [], games: {}, boards: [] });
  for (const [p, id] of [['/v1/crm/summary', 'getCrmSummary'], ['/v1/crm/today', 'getCrmToday'], ['/v1/crm/report', 'getCrmReport'], ['/v1/crm/outreach', 'getCrmOutreach']]) {
    assert.equal(doc.paths[p].get['x-scope'], 'crm', p);
    assert.equal(doc.paths[p].get.operationId, id);
    assert.ok(!doc.paths[p].post);
  }
  for (const n of ['CrmSummary', 'CrmToday', 'CrmReport', 'CrmOutreach']) assert.ok(doc.components.schemas[n], n);
  assert.ok(doc.components.schemas.Summary.properties.crm);
  assert.match(doc.paths['/v1/summary'].get.parameters[0].description, /\bcrm\b/);
  const tools = mcpTools(doc).map((t) => t.def.name);
  for (const id of ['getCrmSummary', 'getCrmToday', 'getCrmReport', 'getCrmOutreach']) assert.ok(tools.includes(id), id);
});

test('every CRM path asked is on its allowlist (crm server/http.js API_ROUTES), always as a read', () => {
  const allow = ['/api/summary', '/api/today', '/api/report', '/api/outreach/status', '/api/payments/status'];
  assert.ok(seen.length > 0);
  for (const s of seen) {
    assert.equal(s.method, 'GET', s.path);
    assert.ok(allow.includes(s.path.split('?')[0]), s.path);
    assert.match(s.auth, /^v2\.read\./);
  }
});
