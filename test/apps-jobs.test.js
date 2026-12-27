// /v1/jobs/* (board card "API: jobs (/v1/jobs)"): jobs.<domain>, asked as the key's owner with amr ["api"].
// Four reads: the poller's state, the postings list, one posting, and the pipeline counts; plus a summary part.
// Never the profile, the saved answers (resume, phone number), the apply kit or its files, the owner's notes,
// the sources' tokens or key names. No writes.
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
const T = (m) => new Date(Date.parse('2026-12-21T12:00:00Z') + m * 60_000).toISOString();
// What jobs answers its own page on /api/state (server/routes.js), secrets and personal bits included: the
// gateway keeps only what it lists.
const STATE = {
  profile_ready: true, local: false, postings_total: 812,
  counts: { new: 14, tailored: 3, applied: 5, interview: 2, rejected: 4 },
  sources: { total: 30, failing: 2 },
  feeds: { enabled: 27, failing: 2, last_run_at: T(-3), last_pass: { started_at: T(-4), finished_at: T(-3), sources_run: 6 },
    new_since_last_run: 1, new_today: 4, new_24h: 9 },
  ai: { ready: false, why: 'SECRETWHY', model: 'claude-haiku-5-5' },
  alerts: { discord: true, max_age_hours: 48 },
  keys: { ADZUNA_APP_KEY: true, USAJOBS_API_KEY: false },
  kinds: [{ kind: 'greenhouse', name: 'Greenhouse board', token_help: 'SECRETHELP' }],
  statuses: ['new', 'tailored', 'applied', 'interview', 'rejected'],
};
const brief = (id, over = {}) => ({ id, kind: 'greenhouse', company: 'Acme', title: 'Backend Developer', location: 'Remote - US', remote: true,
  url: `https://boards.greenhouse.io/acme/jobs/${id}`, salary: '$90k', posted_at: T(-60), posted_exact: true, seen_at: T(-50), closed_at: null,
  status: 'new', hidden: false, matched: true, fit: 72, baseline: false, dup_of: null, applied_at: null, credit: null, ...over });
const POSTINGS = [brief(11), brief(12, { title: 'Remote Engineer', kind: 'remoteok', url: 'https://remoteok.com/remote-jobs/12', credit: 'Remote OK', remote: null, fit: null }),
  brief(13, { url: 'javascript:alert(1)', kind: 'manual' })];
// What jobs answers an API caller for one posting (no kit, notes or fit detail), plus what an older or careless
// app might still send.
const ONE = { ...brief(11), apply_url: 'https://boards.greenhouse.io/acme/jobs/11#app', description: 'Python, SQL and Docker.', detail_error: 'GET https://x.test/?key=SECRETKEY failed',
  events: [{ at: T(-30), kind: 'status', old: 'new', new: 'tailored' }, { at: T(-20), kind: 'note', old: null, new: 'SECRETNOTE' }],
  notes: 'SECRETNOTE', kit: { resume_text: 'Sam Example (555) 010-0000', answers: [{ key: 'phone', value: '(555) 010-0000' }] },
  fit_detail: { have: ['SECRETSKILL'] }, filters: [1] };

let app, apps, server, port, dataDir;
const K = { id: 'k1', owner: '42' };
const assertFor = (s, k, { write = false } = {}) => `v2.${write ? 'write' : 'read'}.${s.host}.${k.owner}`;
const sites = () => [{ host: 'jobs.test', name: 'Jobs', upstream: `http://127.0.0.1:${app.address().port}`, mode: 'enforce' }];
const run = (p) => { const u = new URL(`https://api.test${p}`); const r = apps.route(u.pathname); assert.ok(r, `no route ${u.pathname}`); return fits(u.pathname, r.run(K, u)); };
const KEYS = { sph_jobs: { id: 'k-jobs', name: 'jobs', owner: '42', scopes: ['jobs'] }, sph_other: { id: 'k-o', name: 'o', owner: '42', scopes: ['crm', 'write'] } };
const counters = new Map();
const limits = { hit: async (k) => { const n = (counters.get(k) || 0) + 1; counters.set(k, n); return n; }, count: async (k) => counters.get(k) || 0 };

before(async () => {
  app = http.createServer((req, res) => {
    seen.push({ method: req.method, path: req.url, host: req.headers.host, auth: req.headers['x-sphere-auth'] });
    if (down) { req.socket.destroy(); return; }
    const send = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    const u = new URL(req.url, 'http://x');
    if (req.method !== 'GET') return send(405, {});
    if (u.pathname === '/api/state') return send(200, STATE);
    if (u.pathname === '/api/postings') {
      const st = u.searchParams.get('status');
      const list = POSTINGS.filter((p) => st === 'all' || p.status === st);
      const off = Number(u.searchParams.get('offset')) || 0, lim = Number(u.searchParams.get('limit')) || 100;
      return send(200, { total: list.length, postings: list.slice(off, off + lim) });
    }
    if (u.pathname === '/api/postings/11') return send(200, ONE);
    if (/^\/api\/postings\/\d+$/.test(u.pathname)) return send(404, { error: { code: 'not_found' } });
    send(500, { error: 'C:\\secret\\path' });
  });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  apps = createApps({ sites: sites(), fresh: 0, assertFor });
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'api-jobs-'));
  const api = createApi({ host: 'api.test', authOrigin: 'https://auth.test', limits, log: () => {}, sites: sites(),
    state: { apiKey: (t) => KEYS[t] || null, touchApiKey: () => {} },
    allowed: { has: (id) => id === '42' }, addrKey: () => 'addr', probe: async () => ({ up: true, ms: 1 }), dataDir, root: dataDir, onEvent: () => {}, assertFor });
  server = http.createServer((req, res) => api.handle(req, res, new URL(req.url, 'https://api.test'), {}).catch((e) => { res.writeHead(500); res.end(String(e.message)); }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(() => { server?.close(); app?.close(); if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true }); });

function req(p, { method = 'GET', key = 'sph_jobs' } = {}) {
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

const NEVER = /SECRET|555|Sam Example|"kit"|"notes"|"answers"|"profile|"keys"|fit_detail|token_help|C:\\|javascript:|"phone"/;

test('jobs scope: four GETs, no writes, nothing about the profile, answers or the kit', () => {
  assert.match(APP_SCOPES.jobs, /never the profile or answers/);
  for (const p of ['/v1/jobs/state', '/v1/jobs/postings', '/v1/jobs/postings/11', '/v1/jobs/pipeline']) {
    assert.equal(apps.route(p).scope, 'jobs', p);
    assert.equal(apps.route(p).method, 'GET', p);
    assert.equal(apps.route(p, 'POST'), null, `${p} takes no POST`);
  }
  for (const p of ['/v1/jobs', '/v1/jobs/profile', '/v1/jobs/answers', '/v1/jobs/sources', '/v1/jobs/filters', '/v1/jobs/postings/11/kit',
    '/v1/jobs/postings/11/file/resume', '/v1/jobs/postings/abc', '/v1/jobs/postings/1234567890', '/v1/jobs/postings/-1']) {
    assert.equal(apps.route(p), null, `GET ${p}`);
    assert.equal(apps.route(p, 'POST'), null, `POST ${p}`);
  }
});

test('state: feeds polled, the last run, feeds failing, new postings since the last run', async () => {
  const r = await run('/v1/jobs/state');
  assert.deepEqual({ ...r, time: null }, { time: null,
    feeds: { enabled: 27, failing: 2, last_run_at: T(-3) },
    last_pass: { started_at: T(-4), finished_at: T(-3), sources_run: 6 },
    new_postings: { since_last_run: 1, today: 4, last_24h: 9 },
    postings_total: 812 });
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  const call = seen.findLast((s) => s.path === '/api/state');
  assert.deepEqual([call.method, call.host, call.auth], ['GET', 'jobs.test', 'v2.read.jobs.test.42']);
});

test('state: a jobs app from before the feeds numbers answers nulls, not zeros', async () => {
  const save = STATE.feeds;
  delete STATE.feeds;
  try {
    const r = await run('/v1/jobs/state');
    assert.deepEqual(r.feeds, { enabled: null, failing: 2, last_run_at: null });
    assert.equal(r.last_pass, null);
    assert.deepEqual(r.new_postings, { since_last_run: null, today: null, last_24h: null });
  } finally { STATE.feeds = save; }
});

test('postings: the matching list, newest first, with title, company, place, remote, posted, score and link', async () => {
  const r = await run('/v1/jobs/postings?status=new&limit=2');
  assert.equal(r.total, 3);
  assert.equal(r.items.length, 2);
  assert.deepEqual(r.items[0], { id: 11, title: 'Backend Developer', company: 'Acme', location: 'Remote - US', remote: true, posted_at: T(-60),
    seen_at: T(-50), score: 72, status: 'new', link: 'https://boards.greenhouse.io/acme/jobs/11', source: 'greenhouse', credit: null });
  assert.deepEqual([r.items[1].remote, r.items[1].score, r.items[1].credit], [null, null, 'Remote OK']);
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  assert.ok(seen.some((s) => s.path === '/api/postings?status=new&matched=1&sort=posted&limit=2&offset=0'), 'only matching postings, newest first');
  // A link that is not http(s) is dropped.
  const all = await run('/v1/jobs/postings?limit=100');
  assert.equal(all.items.find((p) => p.id === 13).link, null);
  assert.equal(all.items.length, 3, 'status=new by default');
  assert.equal((await run('/v1/jobs/postings?status=applied')).total, 0);
  assert.equal((await run('/v1/jobs/postings?status=all')).total, 3);
  assert.equal((await run('/v1/jobs/postings?offset=2')).items[0].id, 13);
  for (const bad of ['status=hidden', 'status=offer', 'limit=0', 'limit=101', 'limit=x', 'offset=-1', 'offset=100001']) {
    await assert.rejects(run(`/v1/jobs/postings?${bad}`), (e) => e.code === 'bad_param', bad);
  }
});

test('one posting: in full, its text and status history; never the kit, notes, fit detail or an error text', async () => {
  const r = await run('/v1/jobs/postings/11');
  assert.deepEqual({ ...r, description: null }, { id: 11, title: 'Backend Developer', company: 'Acme', location: 'Remote - US', remote: true,
    posted_at: T(-60), posted_exact: true, seen_at: T(-50), closed_at: null, score: 72, status: 'new', applied_at: null, salary: '$90k',
    link: 'https://boards.greenhouse.io/acme/jobs/11', apply_link: 'https://boards.greenhouse.io/acme/jobs/11#app', source: 'greenhouse', credit: null,
    description: null, description_missing: false, history: [{ at: T(-30), from: 'new', to: 'tailored' }] });
  assert.equal(r.description, 'Python, SQL and Docker.');
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  assert.ok(seen.some((s) => s.path === '/api/postings/11'));
  await assert.rejects(run('/v1/jobs/postings/99'), (e) => e.code === 'not_found');
});

test('pipeline: postings per stage, and applications in progress', async () => {
  const r = await run('/v1/jobs/pipeline');
  assert.deepEqual(r.stages, [{ stage: 'new', postings: 14 }, { stage: 'tailored', postings: 3 }, { stage: 'applied', postings: 5 },
    { stage: 'interview', postings: 2 }, { stage: 'rejected', postings: 4 }]);
  assert.equal(r.in_progress, 7);
  assert.doesNotMatch(JSON.stringify(r), NEVER);
});

test('summary section: new postings today and applications in progress', async () => {
  const s = apps.sections.jobs;
  assert.equal(s.scope, 'jobs');
  assert.deepEqual(await s.run(K), { new_today: 4, applications_in_progress: 7, feeds_failing: 2 });
});

test('jobs down is a 503, not old data', async () => {
  down = true;
  try { await assert.rejects(run('/v1/jobs/state'), (e) => ['app_down', 'app_error'].includes(e.code)); } finally { down = false; }
});

test('through the API: jobs scope reads, another key is refused, a POST is a 405', async () => {
  assert.equal((await req('/v1/jobs/state')).status, 200);
  assert.equal((await req('/v1/jobs/postings/11')).status, 200);
  assert.equal((await req('/v1/jobs/postings/99')).status, 404);
  assert.equal((await req('/v1/jobs/state', { key: 'sph_other' })).status, 403);
  assert.equal((await req('/v1/jobs/state', { method: 'POST' })).status, 405);
  assert.equal((await req('/v1/jobs/profile')).status, 404);
  const sum = await req('/v1/summary?only=jobs');
  assert.equal(sum.status, 200);
  assert.deepEqual(sum.json.jobs, { new_today: 4, applications_in_progress: 7, feeds_failing: 2 });
});

test('OpenAPI: four GETs under jobs, on MCP; summary lists the jobs part', () => {
  const doc = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 120, web: 30, stays: 12, translate: 30, captcha: 20 }, dnsTypes: [], games: {}, boards: [] });
  for (const [p, id] of [['/v1/jobs/state', 'getJobsState'], ['/v1/jobs/postings', 'listJobPostings'], ['/v1/jobs/postings/{id}', 'getJobPosting'], ['/v1/jobs/pipeline', 'getJobsPipeline']]) {
    assert.equal(doc.paths[p].get['x-scope'], 'jobs', p);
    assert.equal(doc.paths[p].get.operationId, id);
    assert.ok(!doc.paths[p].post);
  }
  for (const n of ['JobsState', 'JobPostings', 'JobPosting', 'JobsPipeline']) assert.ok(doc.components.schemas[n], n);
  assert.ok(doc.components.schemas.Summary.properties.jobs);
  assert.match(doc.paths['/v1/summary'].get.parameters[0].description, /\bjobs\b/);
  const tools = mcpTools(doc).map((t) => t.def.name);
  for (const id of ['getJobsState', 'listJobPostings', 'getJobPosting', 'getJobsPipeline']) assert.ok(tools.includes(id), id);
});

test('every jobs path asked is on its allowlist (jobs server/http.js API_ROUTES), always as a read', () => {
  assert.ok(seen.length > 0);
  for (const s of seen) {
    assert.equal(s.method, 'GET', s.path);
    assert.match(s.path.split('?')[0], /^\/api\/(state|postings|postings\/[A-Za-z0-9_-]{1,128})$/, s.path);
    assert.match(s.auth, /^v2\.read\./);
  }
});
