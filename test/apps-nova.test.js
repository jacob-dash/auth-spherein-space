// /v1/nova/* and /v1/nova/brief (board card "API: Nova"): fixed GETs to Nova's web port as the key's
// owner (amr ["api"]), cut down to the listed fields. Never chat, memory, mail, prompt text (a T3
// job's title is its prompt), error text, paths, places or reminder ids.
import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, test } from 'node:test';
import { APP_SCOPES, createApps } from '../src/apps.js';
import { fits } from './fits.mjs';

const now = Math.floor(Date.now() / 1000);
const seen = [];   // { host, path, auth, method }
let down = false, planFails = false;
const answers = {
  '/api/status': { name: 'Nova', boot: String(now - 3600.5), emotions: ['happy'], gestures: [], sounds: [], tts: true, stt: true,
    avatar_model: 'C:\\Users\\someone\\avatar.model3.json', sleep_after_minutes: 3, image_max_edge: 1568, max_images: 4,
    busy: true, waiting: 2, model: 'Claude Opus 5.5' },
  '/api/usage': { model: 'Claude Opus 5.5 (API key for now; the CLI is unavailable: C:\\secret\\path)',
    today: { calls: 12, input: 50000, output: 4000, cache_write: 100, cache_read: 30000, cost: 1.25, unpriced_calls: 1, since: now - 600,
      subscription_calls: 10, subscription_tokens: 40000, subscription_value: 3.5 },
    total: { calls: 9999, input: 1, output: 1, cache_write: 0, cache_read: 0, cost: 400, unpriced_calls: 0, since: now - 9e6,
      subscription_calls: 0, subscription_tokens: 0, subscription_value: 0 },
    month: { month: '2026-12', calls: 300, input: 900000, output: 70000, cache_write: 0, cache_read: 500000, cost: 31.5, unpriced_calls: 2,
      since: now - 86400 * 20, subscription_calls: 250, subscription_tokens: 800000, subscription_value: 120.25 } },
  '/api/plan-usage': { ok: true, plan: 'max', at: now - 30, stale: false, note: 'token at C:\\Users\\someone\\.claude\\.credentials.json',
    windows: [{ name: '5-hour', percent: 41, resets_at: '2026-12-21T20:00:00+00:00', model: '' }],
    limits: [{ kind: 'five_hour', name: '5-hour', model: '', percent: 41.0, resets_at: '2026-12-21T20:00:00+00:00', active: true },
      { kind: 'seven_day', name: 'weekly', model: '', percent: 63.5, resets_at: '2026-12-25T00:00:00+00:00', active: false },
      { kind: 'seven_day_opus', name: 'Fable weekly', model: 'Fable', percent: 12, resets_at: '', active: false }],
    text: 'Claude plan: 41% of the 5-hour window used' },
  '/api/t3/jobs?hours=24': { hours: 24, at: now - 5, problems: ['C:\\secret problem'], projects: ['newsmap', 'waifu'],
    counts: { needs: 1, working: 1, failed: 1, done: 1 },
    groups: {
      needs: [{ id: 'mcp:aaa', title: 'Deploy the SECRETPROMPT thing', project: 'newsmap', status: 'running', state: 'needs', updated: now - 60, created: now - 600, model: 'Opus', link: '' }],
      working: [{ id: 'mcp:bbb', title: 'SECRETPROMPT two', project: 'waifu', status: 'running', state: 'working', updated: now - 30, created: now - 300, model: 'Opus', link: 'https://x' }],
      failed: [{ id: 'mcp:ccc', title: 'SECRETPROMPT three', project: 'newsmap', status: 'failed', state: 'failed', updated: now - 900, created: now - 1800, model: 'Opus', link: '' }],
      done: [{ id: 'mcp:ddd', title: 'SECRETPROMPT four', project: '', status: 'completed', state: 'done', updated: now - 100, created: now - 4000, model: 'Opus', link: '' }] } },
  '/api/t3/jobs?hours=72': { hours: 72, at: now, problems: [], projects: [], counts: { needs: 0, working: 0, failed: 0, done: 0 }, groups: { needs: [], working: [], failed: [], done: [] } },
  '/api/schedule?days=7': { generated: now, start: '2026-12-21', days: 7, notes: ['Could not read the time for SECRETNOTE.'], writes: { calendar: false, reminders: true },
    events: [
      { title: 'Past thing', at: now - 7200, date: '2026-12-21', time: '9:00 AM to 10:00 AM', allDay: false, place: 'SECRETPLACE', source: 'Work', kind: 'event' },
      { title: 'Holiday', at: now - 3600, date: '2026-12-21', time: 'all day', allDay: true, place: '', source: 'Holidays', kind: 'holiday' },
      { title: 'Dentist', at: now + 3600, date: '2026-12-21', time: '3:00 PM', allDay: false, place: 'SECRETPLACE 1 Main St', source: 'Personal', kind: 'event' },
      { title: 'Call mum', at: now + 7200, date: '2026-12-21', time: '4:00 PM', allDay: false, source: 'discord', kind: 'reminder', repeat: 'daily', projected: false, late: false, id: 77 },
      { title: 'Late one', at: now - 60, date: '2026-12-21', time: '1:00 PM', allDay: false, source: 'discord', kind: 'reminder', repeat: '', projected: false, late: true, id: 78 }] },
  '/api/brief/text?refresh=0&view=0&markdown=0': { text: 'Good morning. Monday, December 21. Since your last brief: 2 new mails.', generated: now - 120 },
};

let server, apps;
const K = { id: 'k1', owner: '42' };
const url = (p) => new URL(`https://api.test${p}`);
const run = (p) => { const u = url(p); const r = apps.route(u.pathname); assert.ok(r, `no route ${u.pathname}`); return fits(u.pathname, r.run(K, u)); };

before(async () => {
  server = http.createServer((req, res) => {
    seen.push({ host: req.headers.host, path: req.url, auth: req.headers['x-sphere-auth'], method: req.method });
    if (down) { req.socket.destroy(); return; }
    if (planFails && req.url === '/api/plan-usage') { res.writeHead(500); return res.end('{"error":"C:\\\\secret"}'); }
    const body = answers[req.url];
    if (!body) { res.writeHead(500); return res.end('{"error":"C:\\\\secret\\\\path"}'); }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const up = `http://127.0.0.1:${server.address().port}`;
  apps = createApps({ sites: [{ host: 'nova.test', name: 'Nova', upstream: up }], fresh: 0, assertFor: (s, k) => `v2.for-${s.host}-${k.owner}` });
});
after(() => server.close());

const NEVER = /SECRET|C:\\|Users|mcp:|https:\/\/x|credentials|\b77\b|\b78\b/;

test('nova scopes: nova never chat, memory or mail; the brief has its own scope', () => {
  assert.match(APP_SCOPES.nova, /never chat, memory or mail/);
  assert.ok(typeof APP_SCOPES.nova_brief === 'string' && /brief/i.test(APP_SCOPES.nova_brief) && /mail/i.test(APP_SCOPES.nova_brief));
  for (const p of ['/v1/nova/status', '/v1/nova/usage', '/v1/nova/jobs', '/v1/nova/schedule']) assert.equal(apps.route(p).scope, 'nova', p);
  assert.equal(apps.route('/v1/nova/brief').scope, 'nova_brief');
  for (const p of ['/v1/nova', '/v1/nova/chat', '/v1/nova/memory', '/v1/nova/mail', '/v1/nova/jobs/abc']) assert.equal(apps.route(p), null, p);
  for (const p of ['/v1/nova/status', '/v1/nova/schedule', '/v1/nova/brief']) assert.equal(apps.route(p, 'POST'), null, p);
});

test('status: up, uptime, model, busy and waiting; nothing else of hers', async () => {
  const r = await run('/v1/nova/status');
  assert.equal(r.up, true);
  assert.equal(r.started_at, new Date((now - 3600.5) * 1000).toISOString());
  assert.ok(r.uptime_seconds >= 3600 && r.uptime_seconds < 3700, String(r.uptime_seconds));
  assert.equal(r.model, 'Claude Opus 5.5');
  assert.equal(r.busy, true);
  assert.equal(r.waiting_messages, 2);
  assert.deepEqual(Object.keys(r).sort(), ['busy', 'model', 'started_at', 'time', 'up', 'uptime_seconds', 'waiting_messages']);
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  const call = seen.find((s) => s.path === '/api/status');
  assert.deepEqual([call.host, call.auth, call.method], ['nova.test', 'v2.for-nova.test-42', 'GET']);
});

test('usage: today and this month in dollars and tokens, plan limits; no billing text or note', async () => {
  const r = await run('/v1/nova/usage');
  assert.equal(r.today.cost_usd, 1.25);
  assert.equal(r.today.calls, 12);
  assert.equal(r.today.input_tokens, 50000);
  assert.equal(r.today.output_tokens, 4000);
  assert.equal(r.today.unpriced_calls, 1);
  assert.equal(r.today.subscription_calls, 10);
  assert.equal(r.today.subscription_value_usd, 3.5);
  assert.equal(r.month.month, '2026-12');
  assert.equal(r.month.cost_usd, 31.5);
  assert.equal(r.plan.plan, 'max');
  assert.equal(r.plan.stale, false);
  assert.equal(r.plan.read_at, new Date((now - 30) * 1000).toISOString());
  assert.deepEqual(r.plan.limits.map((l) => [l.name, l.percent_used, l.percent_left]), [['5-hour', 41, 59], ['weekly', 63.5, 36.5], ['Fable weekly', 12, 88]]);
  assert.equal(r.plan.limits[0].resets_at, '2026-12-21T20:00:00.000Z');
  assert.equal(r.plan.limits[2].resets_at, null);
  assert.equal(r.plan.limits[2].model, 'Fable');
  assert.equal('total' in r, false);
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  assert.doesNotMatch(JSON.stringify(r), /API key for now|unavailable/);
});

test('usage: a failed plan read is null, the spend still answers; a missing month is null', async () => {
  planFails = true;
  try {
    const r = await run('/v1/nova/usage');
    assert.equal(r.plan, null);
    assert.equal(r.today.cost_usd, 1.25);
  } finally { planFails = false; }
  const save = answers['/api/usage'].month;
  answers['/api/usage'].month = null;
  try { assert.equal((await run('/v1/nova/usage')).month, null); } finally { answers['/api/usage'].month = save; }
});

test('jobs: project, state and times only, never the title (her prompt) or thread ids', async () => {
  const r = await run('/v1/nova/jobs');
  assert.equal(r.hours, 24);
  assert.deepEqual(r.counts, { needs_answer: 1, working: 1, failed: 1, done: 1 });
  assert.equal(r.total, 4);
  assert.deepEqual(r.jobs.map((j) => j.state), ['needs_answer', 'working', 'failed', 'done']);
  for (const j of r.jobs) assert.deepEqual(Object.keys(j).sort(), ['finished_at', 'project', 'started_at', 'state', 'updated_at']);
  assert.equal(r.jobs[0].finished_at, null);
  assert.equal(r.jobs[1].finished_at, null);
  assert.equal(r.jobs[2].finished_at, new Date((now - 900) * 1000).toISOString());
  assert.equal(r.jobs[3].started_at, new Date((now - 4000) * 1000).toISOString());
  assert.equal(r.jobs[3].project, null);
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  assert.equal((await run('/v1/nova/jobs?hours=72')).total, 0);
  await assert.rejects(run('/v1/nova/jobs?hours=0'), { code: 'bad_param' });
  await assert.rejects(run('/v1/nova/jobs?hours=721'), { code: 'bad_param' });
  await assert.rejects(run('/v1/nova/jobs?hours=1e3'), { code: 'bad_param' });
});

test('schedule: upcoming events and reminders, title and time only', async () => {
  const r = await run('/v1/nova/schedule');
  assert.equal(r.days, 7);
  // past ones are left out, all-day ones of today are kept, a late reminder is still due
  assert.deepEqual(r.items.map((i) => i.title), ['Holiday', 'Late one', 'Dentist', 'Call mum']);
  assert.equal(r.total, 4);
  for (const i of r.items) assert.deepEqual(Object.keys(i).sort(), ['all_day', 'at', 'kind', 'title']);
  assert.deepEqual(r.items.map((i) => i.kind), ['holiday', 'reminder', 'event', 'reminder']);
  assert.equal(r.items[0].all_day, true);
  assert.equal(r.items[2].at, new Date((now + 3600) * 1000).toISOString());
  assert.doesNotMatch(JSON.stringify(r), NEVER);
  assert.doesNotMatch(JSON.stringify(r), /Work|Personal|discord|daily/);
  await assert.rejects(run('/v1/nova/schedule?days=15'), { code: 'bad_param' });
  assert.equal(seen.filter((s) => s.path.startsWith('/api/schedule')).every((s) => /^\/api\/schedule\?days=\d+$/.test(s.path)), true);
});

test('brief: the cached brief as plain text, never rebuilt or marked seen by the API', async () => {
  const r = await run('/v1/nova/brief');
  assert.match(r.text, /^Good morning/);
  assert.equal(r.written_at, new Date((now - 120) * 1000).toISOString());
  assert.ok(seen.some((s) => s.path === '/api/brief/text?refresh=0&view=0&markdown=0'));
  assert.ok(!seen.some((s) => /refresh=1|view=1/.test(s.path)));
});

test('nova down is a 503, not old data', async () => {
  await run('/v1/nova/status');
  down = true;
  try {
    await assert.rejects(run('/v1/nova/status'), (e) => ['app_down', 'app_error'].includes(e.code) && [502, 503].includes(e.status));
  } finally { down = false; }
});

test('summary section: busy, waiting, model and today\'s spend', async () => {
  const s = apps.sections.nova;
  assert.equal(s.scope, 'nova');
  const r = await s.run(K);
  assert.deepEqual(r, { up: true, busy: true, waiting_messages: 2, model: 'Claude Opus 5.5', spend_today_usd: 1.25, spend_month_usd: 31.5 });
  assert.equal('nova_brief' in apps.sections, false);
});

test('every path Nova is asked for is on her allowlist (waifu app/weblogin.py API_ROUTES)', () => {
  const allowed = new Set(['/api/status', '/api/usage', '/api/plan-usage', '/api/t3/jobs', '/api/schedule', '/api/brief/text']);
  const asked = new Set(seen.map((s) => s.path.split('?')[0]));
  for (const p of asked) assert.ok(allowed.has(p), p);
  assert.ok(seen.every((s) => s.method === 'GET'));
});
