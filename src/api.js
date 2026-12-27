// api.<domain>: a small read-only API, answered by the gateway itself (no extra process).
// The only changes it makes are the few write routes the owner allowed (src/apps.js "Writes"):
// POST, the "write" scope on top of the app's own, their own hourly bucket, never on /mcp.
//
// Everything under /v1 needs an API key made in the portal (auth.<domain>, "API keys"):
//   Authorization: Bearer sph_...      or      X-API-Key: sph_...
// Never in the query string, where it would end up in browser history and logs. Each key has
// scopes (see SCOPES), an optional end date, and rate limits (BUCKETS). Only the reference
// page (/), the OpenAPI document (/openapi.json), its assets and the liveness check /healthz
// ({"ok":true}) answer without a key; they describe the API in general terms and name none of the sites.
//
// What answers never contain: upstream addresses or ports, file paths, visitor IPs, user or
// GitHub ids, session or guest-link details, request paths. Services are named by the
// first label of their public host name, which DNS already tells anyone.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { LOG_FILE_RE, answerMs, readLog } from './telemetry.js';
import { GAMES, BOARDS, createGames } from './games.js';
import { LEGACY, SERVER_INFO, VERSIONS, badArguments, conform, isId, mismatch, outputSchema, readRequest } from './mcp.js';
import { spec } from './openapi.js';
import { APP_BUCKETS, APP_SCOPES, WRITE_MAX_BODY, createApps } from './apps.js';
import { DNS_TYPES, WebError, bodyText, fetchPublic, lookup, readHtml } from './web.js';
import { trafficFindings } from './traffic-alerts.js';
import { createTrafficShare } from './traffic-share.js';

export const SCOPES = {
  health: 'Service status, response times and uptime',
  traffic: 'Request counts, error rates and latency seen by the gateway',
  web: 'Read public web pages, check URLs and TLS, look up DNS',
  games: 'Minecraft and Hytale player data: seen, join date, stats, names, chat, deaths, leaderboards',
  security: 'Sign-in activity: recent attempts and how many failed (no addresses, names or ids)',
  ...APP_SCOPES,
  // Never implied by another scope: a write needs it and the app's own scope (src/apps.js, "Writes").
  write: 'Lets the key make the few changes the API offers (POST: translate an image, skip a captcha check), with that app\'s scope too. Not needed to read; never offered on MCP',
};
// Requests per key: `all` counts every call; a route may also count in one narrower bucket
// (web tools, slow searches, writes).
const BUCKETS = { all: { limit: 120, windowMs: 60e3 }, web: { limit: 30, windowMs: 60e3 }, ...APP_BUCKETS };
const HOURLY = Object.fromEntries(Object.entries(APP_BUCKETS).map(([n, b]) => [n, b.limit]));
const LIMIT = Object.fromEntries(Object.entries(BUCKETS).map(([n, b]) => [n, b.limit]));
const SLOW_MS = 1000;                  // /v1/traffic/slow keeps requests at least this slow
const KEEP_RECENT = 500;               // errors and slow requests kept for /v1/traffic/errors|slow
const BAD_KEYS_MAX = 20;               // failed key checks per address per 10 minutes

const SLOT = 300e3;                    // traffic buckets: 5 minutes
const DAY = 86400e3;
// Latency histogram upper bounds (ms); percentiles are interpolated inside a bucket.
const LAT = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000];
// failed: a 5xx or an upstream error (usually both at once, so it is counted once here).
const F = { req: 0, ok: 1, redirect: 2, client: 3, server: 4, errors: 5, aborted: 6, ws: 7, kb: 8, timed: 9, failed: 10, lat: 11 };
const WIDTH = F.lat + LAT.length;

const iso = (t) => (t ? new Date(t).toISOString() : null);
const round = (n, d = 1) => (Number.isFinite(n) ? Math.round(n * 10 ** d) / 10 ** d : null);
const sizeText = (n) => (n >= 1048576 ? `${round(n / 1048576)} MB` : `${round(n / 1024)} KB`);

// The MCP tools: one per GET operation of the OpenAPI document, named by its operationId. Only GETs,
// and never one marked x-write: a write (POST) is never a tool, so no model can make a change
// through /mcp, whatever the key may do.
export function mcpTools(doc) {
  const tools = [];
  for (const [tpl, item] of Object.entries(doc.paths || {})) {
    const op = item.get;
    if (!op?.operationId || op['x-write']) continue;
    const props = {}, required = [];
    for (const prm of op.parameters || []) {
      props[prm.name] = { ...prm.schema, description: prm.description };
      if (prm.required) required.push(prm.name);
    }
    const answer = op.responses?.[200]?.content?.['application/json']?.schema;
    tools.push({ tpl, scope: op['x-scope'] || null, path: (op.parameters || []).filter((x) => x.in === 'path').map((x) => x.name),
      def: { name: op.operationId, title: op.summary, description: `${op.summary}. ${String(op.description || '').split('\n\nScope:')[0]}`,
        inputSchema: { type: 'object', properties: props, ...(required.length ? { required } : {}), additionalProperties: false },
        ...(answer ? { outputSchema: outputSchema(doc, answer) } : {}),
        annotations: { readOnlyHint: true, openWorldHint: op.tags?.[0] === 'Web' } } });
  }
  return tools;
}

// alert(key, ttlMs, text) and alertSettings() (the live "trafficAlerts"): the traffic alerts
// (src/traffic-alerts.js); without `alert` none are raised.
// share ({ shared, instance }, with several instances): /v1/traffic* adds the other instances'
// numbers through the shared store (src/traffic-share.js).
// appRoutes (tests only): extra app routes, passed to createApps as `extra`.
export function createApi({ host, authOrigin, sites, state, limits, addrKey, allowed, probe, dataDir, onEvent, onStream = null, root, log, games: gamesCfg, assertFor, sources,
  alert = null, alertSettings = () => null, share: shareWith = null, appRoutes = null }) {
  // Everything below that comes from the config (the sites, the game databases, the app
  // sources) is made by derive() and can be replaced on a config reload: prepareConfig() builds
  // a new set (and throws if it can't), and the function it returns swaps it in at once.
  // Traffic, uptime rings of services that stay, and the recent error/slow rows are kept.
  const authHost = new URL(authOrigin).hostname;
  const MIN = 60e3, RING = 1440;
  function derive(sites, gamesCfg, sources, old = null) {
    // ---------- games: player data read from the proxies' stats files (src/games.js) ----------
    // The same section again keeps its database pools.
    const gamesKey = JSON.stringify(gamesCfg ?? null);
    const games = old && old.gamesKey === gamesKey ? old.games : createGames(gamesCfg, { log });
    // ---------- apps: flights, music, manga, west, vpn, status page, metrics (src/apps.js) ----------
    const apps = createApps({ sites, assertFor, sources, log, extra: appRoutes });
    // ---------- services ----------
    // The sites the portal shows, plus the portal itself. id = first label of the host
    // ("home" for the bare domain).
    const services = sites.filter((s) => !s.hidden).map((s) => {
      const h = s.host.toLowerCase(), label = h.split('.')[0];
      return { id: h.split('.').length <= 2 ? 'home' : label, name: s.name, description: s.description || null, host: h, site: s,
        access: s.mode === 'public' ? 'public' : s.mode === 'sso' ? 'open' : 'private' };
    });
    const byId = new Map(services.map((s) => [s.id, s]));
    const idOfHost = new Map(services.map((s) => [s.host, s.id]));
    idOfHost.set(authHost, 'auth');
    idOfHost.set(host, 'api');
    // uptime: one sample per service per minute, kept 24 h in fixed rings
    const rings = new Map(services.map((s) => [s.id, old?.rings.get(s.id) || { at: new Float64Array(RING), ms: new Int32Array(RING) }]));   // ms: -1 down
    return { games, gamesKey, apps, services, byId, idOfHost, rings };
  }
  let { games, gamesKey, apps, services, byId, idOfHost, rings } = derive(sites, gamesCfg, sources);
  let SECTIONS;
  const sectionsOf = (a) => ({ status: SECTIONS_STATUS, ...a.sections, security: SECTIONS_SECURITY });
  function prepareConfig({ sites: s2, games: g2, sources: src2 }) {
    const d = derive(s2, g2, src2, { games, gamesKey, rings });
    const sections = sectionsOf(d.apps);
    return () => { ({ games, gamesKey, apps, services, byId, idOfHost, rings } = d); SECTIONS = sections; };
  }

  // ---------- uptime ----------
  const started = Date.now();
  async function sample() {
    const now = Date.now(), slot = Math.floor(now / MIN), rs = rings;   // the rings of these services, even if a reload swaps them meanwhile
    await Promise.all(services.map(async (s) => {
      const r = await probe(s.site), ring = rs.get(s.id), i = slot % RING;
      ring.at[i] = slot; ring.ms[i] = r.up ? Math.min(r.ms, 2 ** 30) : -1;
    }));
  }
  const timer = setInterval(() => sample().catch(() => {}), MIN);
  timer.unref();
  setTimeout(() => sample().catch(() => {}), 2000).unref();

  function uptime(id, since) {
    const ring = rings.get(id), from = Math.floor(since / MIN);
    let up = 0, n = 0, ms = 0;
    if (!ring) return { n: 0, pct: null, avg: null };   // a service a reload just removed
    for (let i = 0; i < RING; i++) {
      if (!ring.at[i] || ring.at[i] < from) continue;
      n++;
      if (ring.ms[i] >= 0) { up++; ms += ring.ms[i]; }
    }
    return { n, pct: n ? round((up / n) * 100, 2) : null, avg: up ? Math.round(ms / up) : null };
  }
  function uptimeSeries(id, stepMs) {
    const ring = rings.get(id), now = Date.now(), out = new Map();
    if (!ring) return [];
    for (let i = 0; i < RING; i++) {
      const at = ring.at[i] * MIN;
      if (!ring.at[i] || at < now - DAY) continue;
      const k = Math.floor(at / stepMs) * stepMs;
      const b = out.get(k) || { n: 0, up: 0, ms: 0 };
      b.n++; if (ring.ms[i] >= 0) { b.up++; b.ms += ring.ms[i]; }
      out.set(k, b);
    }
    return [...out].sort((a, b) => a[0] - b[0]).map(([t, b]) => ({ time: iso(t), checks: b.n,
      uptime: round((b.up / b.n) * 100, 2), avg_ms: b.up ? Math.round(b.ms / b.up) : null }));
  }

  // ---------- traffic: live 5-minute aggregates from the request log ----------
  const slots = new Map();   // slot -> Map(service id -> Float64Array(WIDTH))
  let lastPrune = 0;
  // The last failed and slow requests, one row each: no path, query, visitor or address.
  const recent = { errors: [], slow: [] };
  let backfilled = false;
  const share = shareWith ? createTrafficShare({ shared: shareWith.shared, instance: shareWith.instance, slots, recent, width: WIDTH,
    slotMs: SLOT, ready: () => backfilled, log, everyMs: shareWith.everyMs }) : null;
  function remember(list, row) {
    list.push(row);
    // The backfill adds older rows after newer live ones, so trim by time, not by arrival.
    if (list.length > KEEP_RECENT * 1.2) { list.sort((a, b) => b.at - a.at); list.length = KEEP_RECENT; }
  }
  const serviceOf = (ev) => idOfHost.get(ev['server.address']) || 'other';
  function bucket(t, id) {
    const slot = Math.floor(t / SLOT);
    share?.changed(slot);
    let m = slots.get(slot);
    if (!m) { m = new Map(); slots.set(slot, m); }
    let a = m.get(id);
    if (!a) { a = new Float64Array(WIDTH); m.set(id, a); }
    return a;
  }
  const rowOf = (ev, t, ms) => ({ at: t, service: serviceOf(ev), method: ev['http.request.method'] || null,
    status: Number(ev['http.response.status_code']) || null, error: ev['error.type'] || null,
    duration_ms: Number.isFinite(ms) ? round(ms, 1) : null, outcome: ev['sphere.outcome'] || null,
    auth: ev['sphere.auth'] || null, websocket: !!ev['sphere.websocket'], request_id: ev.trace_id || null });
  // How long the site took to answer. An event stream is counted here as it begins, not when the page
  // closes it: by then the alerts' window would be long past.
  function ingestTime(ev) {
    const t = Date.parse(ev.time), ms = answerMs(ev);
    if (!(t > Date.now() - DAY) || !Number.isFinite(ms)) return;
    if (ms >= SLOW_MS) { remember(recent.slow, rowOf(ev, t, ms)); share?.recentChanged(); }
    const a = bucket(t, serviceOf(ev));
    a[F.timed]++;
    let i = LAT.findIndex((b) => ms <= b);
    if (i < 0) i = LAT.length - 1;
    a[F.lat + i]++;
  }
  // `timed`: its answer time was counted already (a live event stream).
  function ingest(ev, timed = false) {
    const t = Date.parse(ev.time);
    if (!(t > Date.now() - DAY)) return;
    if (ev['http.response.status_code'] >= 500 || (ev['error.type'] && ev['error.type'] !== 'client_abort')) {
      remember(recent.errors, rowOf(ev, t, ev.duration_ms));
      share?.recentChanged();
    }
    const a = bucket(t, serviceOf(ev));
    const st = Number(ev['http.response.status_code']) || 0, err = ev['error.type'];
    a[F.req]++;
    if (st >= 200 && st < 300) a[F.ok]++;
    else if (st >= 300 && st < 400) a[F.redirect]++;
    else if (st >= 400 && st < 500) a[F.client]++;
    else if (st >= 500) a[F.server]++;
    if (err === 'client_abort') a[F.aborted]++;
    else if (err) a[F.errors]++;
    if (st >= 500 || (err && err !== 'client_abort')) a[F.failed]++;
    a[F.kb] += (Number(ev['http.response.body.size']) || 0) / 1024;
    if (ev['sphere.websocket']) a[F.ws]++;
    else if (!timed) ingestTime(ev);
    if (Date.now() - lastPrune > SLOT) {
      lastPrune = Date.now();
      const old = Math.floor((Date.now() - DAY) / SLOT);
      for (const k of slots.keys()) if (k < old) slots.delete(k);
    }
  }
  onStream?.(ingestTime);
  onEvent((ev) => ingest(ev, !!onStream && !!ev['sphere.event_stream']));
  // The last 24 h from the log files, so a restart doesn't zero the numbers. Only events from
  // before this process started: everything since arrives through onEvent.
  (async () => {
    const dir = path.join(dataDir, 'requests');
    const from = new Date(Date.now() - DAY).toISOString().slice(0, 10);
    try {
      const files = fs.readdirSync(dir).filter((f) => LOG_FILE_RE.test(f) && f.slice(0, 10) >= from).sort();
      for (const f of files) {
        const rl = readLog(path.join(dir, f));
        for await (const line of rl) {
          if (!line) continue;
          let ev; try { ev = JSON.parse(line); } catch { continue; }
          if (Date.parse(ev.time) < started) ingest(ev);
        }
      }
    } catch (e) { if (e.code !== 'ENOENT') log(`api: traffic backfill: ${e.message}`); }
    backfilled = true;
    share?.push().catch((e) => log(`api: could not share traffic (${e.message})`));
  })();

  function pctl(a, p) {
    const n = a[F.timed];
    if (!n) return null;
    const want = p * n;
    let seen = 0;
    for (let i = 0; i < LAT.length; i++) {
      const c = a[F.lat + i];
      if (seen + c >= want && c) {
        const lo = i ? LAT[i - 1] : 0, hi = LAT[i];
        return Math.round(lo + (hi - lo) * ((want - seen) / c));
      }
      seen += c;
    }
    return LAT[LAT.length - 1];
  }
  function totals(a) {
    return { requests: a[F.req], ok: a[F.ok], redirects: a[F.redirect], client_errors: a[F.client], server_errors: a[F.server],
      upstream_errors: a[F.errors], failed: a[F.failed], aborted: a[F.aborted], websockets: a[F.ws], kilobytes: Math.round(a[F.kb]),
      error_rate: a[F.req] ? round((a[F.failed] / a[F.req]) * 100, 2) : 0,
      p50_ms: pctl(a, 0.5), p95_ms: pctl(a, 0.95), p99_ms: pctl(a, 0.99) };
  }
  // This instance's slots plus, with `share`, the others' as last read (pullShared() first).
  const allSlots = () => (share ? [slots, ...share.others()] : [slots]);
  // Reads the other instances' numbers (at most every 30 s); false when that failed.
  const pullShared = async () => (share ? share.pull() : true);
  function traffic(sinceMs, stepMs, only, sharedOk = true) {
    const now = Date.now(), from = Math.floor((now - sinceMs) / SLOT);
    const all = new Float64Array(WIDTH), per = new Map(), series = new Map();
    for (const src of allSlots()) for (const [slot, m] of src) {
      if (slot < from) continue;
      const k = Math.floor((slot * SLOT) / stepMs) * stepMs;
      let s = series.get(k);
      if (!s) { s = new Float64Array(WIDTH); series.set(k, s); }
      for (const [id, a] of m) {
        if (only && id !== only) continue;
        let p = per.get(id);
        if (!p) { p = new Float64Array(WIDTH); per.set(id, p); }
        for (let i = 0; i < WIDTH; i++) { all[i] += a[i]; p[i] += a[i]; s[i] += a[i]; }
      }
    }
    return {
      since: iso(now - sinceMs), until: iso(now), complete: backfilled && sharedOk, instances: 1 + (share?.peerCount() || 0),
      totals: totals(all),
      services: [...per].sort((x, y) => y[1][F.req] - x[1][F.req]).map(([id, a]) => ({ id, ...totals(a) })),
      series: [...series].sort((x, y) => x[0] - y[0]).map(([t, a]) => ({ time: iso(t), requests: a[F.req],
        failed: a[F.failed], p50_ms: pctl(a, 0.5), p95_ms: pctl(a, 0.95) })),
    };
  }

  // ---------- keys and limits ----------
  // Counted in the gateway's rate-limit counters (src/shared.js), so several instances share them.
  async function rate(k, bucket) {
    const b = BUCKETS[bucket], now = Date.now(), slot = Math.floor(now / b.windowMs);
    const n = await limits.hit(`api:${k.id}:${bucket}:${slot}`, b.windowMs * 1.5);
    return { bucket, limit: b.limit, remaining: Math.max(0, b.limit - n), reset: Math.ceil(((slot + 1) * b.windowMs - now) / 1000), over: n > b.limit };
  }
  function keyOf(req) {
    const auth = String(req.headers.authorization || '');
    const m = /^Bearer\s+(\S+)$/i.exec(auth);
    return m ? m[1] : String(req.headers['x-api-key'] || '') || null;
  }

  // ---------- answers ----------
  const BASE = {
    'cache-control': 'no-store', 'cdn-cache-control': 'no-store', 'x-content-type-options': 'nosniff',
    'x-robots-tag': 'noindex, nofollow', 'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'referrer-policy': 'no-referrer',
    // Keys are bearer tokens, never cookies, so any origin may call (a script, another tool).
    'access-control-allow-origin': '*', 'access-control-allow-headers': 'authorization, x-api-key, content-type, if-none-match, mcp-protocol-version',
    'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-max-age': '600',
    'access-control-expose-headers': 'etag, x-request-id, ratelimit-limit, ratelimit-remaining, ratelimit-reset, retry-after',
  };
  function send(res, status, body, type, extra = {}) {
    res.writeHead(status, { ...BASE, 'content-type': type, ...extra });
    res.end(body);
  }
  const json = (res, status, obj, extra, indent = false) => send(res, status, indent ? JSON.stringify(obj, null, 2) : JSON.stringify(obj), 'application/json; charset=utf-8', extra);
  const fail = (res, status, code, message, extra, indent) => json(res, status, { error: { code, message } }, extra, indent);

  const PAGE_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    + "font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
  const ASSETS = {
    '/static/reference.js': ['public/reference.js', 'text/javascript; charset=utf-8'],
    '/static/reference.css': ['public/reference.css', 'text/css; charset=utf-8'],
    '/static/favicon-32.png': ['assets/favicon-32.png', 'image/png'],
    '/static/favicon-64.png': ['assets/favicon-64.png', 'image/png'],
    '/static/apple-touch-icon.png': ['assets/apple-touch-icon.png', 'image/png'],
    '/favicon.ico': ['assets/favicon-32.png', 'image/png'],
  };
  const page = () => `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#0d0d0d">
<title>API reference</title>
<link rel="icon" href="/static/favicon-32.png" type="image/png" sizes="32x32">
<link rel="icon" href="/static/favicon-64.png" type="image/png" sizes="64x64">
<link rel="apple-touch-icon" href="/static/apple-touch-icon.png">
<link rel="stylesheet" href="/static/reference.css">
<script src="/static/reference.js" defer></script></head>
<body data-keys="${authOrigin}/#api-keys"><noscript><p class="noscript">The reference needs JavaScript. The plain spec is at <a href="/openapi.json">/openapi.json</a>.</p></noscript></body></html>`;
  const specJson = JSON.stringify(spec({ host, scopes: SCOPES, limits: LIMIT, dnsTypes: DNS_TYPES, games: GAMES, boards: Object.keys(BOARDS) }));
  const specEtag = `"${crypto.createHash('sha256').update(specJson).digest('base64url').slice(0, 27)}"`;

  const DURATION = /^(\d{1,4})(m|h)$/;
  function window(v, def, maxMs) {
    const m = DURATION.exec(String(v ?? def));
    if (!m) return null;
    const ms = Number(m[1]) * (m[2] === 'm' ? 60e3 : 3600e3);
    return ms >= SLOT && ms <= maxMs ? ms : null;
  }
  const serviceView = (s) => {
    const h = health(s);
    return { id: s.id, name: s.name, description: s.description, url: `https://${s.host}/`, access: s.access, ...h };
  };
  const live = new Map();   // id -> { status, latency_ms, checked_at }
  function health(s) {
    const l = live.get(s.id) || {};
    const d = uptime(s.id, Date.now() - DAY), h = uptime(s.id, Date.now() - 3600e3);
    return { status: l.status || 'unknown', latency_ms: l.latency_ms ?? null, checked_at: l.checked_at || null,
      uptime_1h: h.pct, uptime_24h: d.pct, avg_ms_24h: d.avg };
  }
  async function refresh() {
    await Promise.all(services.map(async (s) => {
      const r = await probe(s.site);
      live.set(s.id, { status: r.up ? 'up' : 'down', latency_ms: r.up ? r.ms : null, checked_at: iso(r.at) });
    }));
  }
  function overall() {
    const list = services.map((s) => live.get(s.id)?.status);
    const up = list.filter((x) => x === 'up').length;
    return { status: up === list.length ? 'up' : up === 0 ? 'down' : 'degraded', up, down: list.length - up, total: list.length };
  }

  // /v1/traffic/errors and /v1/traffic/slow: the kept rows, filtered.
  function recentRows(which, u, order, sharedOk = true) {
    const since = window(u.searchParams.get('since'), '24h', DAY);
    if (!since) throw new WebError('bad_since', 'since is a duration from 5m to 24h, such as 15m, 1h or 24h.', 400);
    const sid = u.searchParams.get('service');
    if (sid && !byId.has(sid) && !['auth', 'api', 'other'].includes(sid)) throw new WebError('not_found', 'No service with that id.', 404);
    const n = Number(u.searchParams.get('limit') ?? 50);
    if (!Number.isInteger(n) || n < 1 || n > 200) throw new WebError('bad_param', 'limit is a whole number from 1 to 200.', 400);
    const minMs = which === 'slow' ? Number(u.searchParams.get('min_ms') ?? SLOW_MS) : 0;
    if (which === 'slow' && (!Number.isFinite(minMs) || minMs < SLOW_MS || minMs > 600e3)) throw new WebError('bad_param', `min_ms is from ${SLOW_MS} to 600000.`, 400);
    const from = Date.now() - since;
    const kept = share ? [...recent[which], ...share.othersRecent(which)] : recent[which];
    const rows = kept.filter((r) => r.at >= from && (!sid || r.service === sid) && (which !== 'slow' || r.duration_ms >= minMs)).sort(order);
    return { since: iso(from), until: iso(Date.now()), complete: backfilled && sharedOk, ...(which === 'slow' ? { min_ms: minMs } : {}),
      total: rows.length, requests: rows.slice(0, n).map(({ at, ...r }) => ({ time: iso(at), ...r })) };
  }

  // ---------- sign-in activity (the gateway's sign-in log, src/security.js) ----------
  // The key owner's own attempts, their People's, and those that named no account, newest first.
  // Never an address, an account name or an id: `account` says only whose it was.
  const SIGNIN_OUTCOMES = ['success', 'failure', 'blocked', 'pending'];
  const LONG = /^(\d{1,4})(m|h|d)$/;
  function signinsOf(owner) {
    const id = String(owner), mine = new Set(state.membersOf(id).map((m) => `m:${m.id}`));
    return state.signins().filter((e) => !e.userId || e.userId === id || mine.has(e.userId));
  }
  const signinView = (e, owner) => ({ time: iso(e.at), outcome: e.outcome, method: e.method || null, reason: e.reason || null,
    account: !e.userId ? null : e.userId === String(owner) ? 'owner' : 'member', country: e.country || null, device: e.device || null,
    service: e.site ? idOfHost.get(String(e.site).toLowerCase()) || null : null, flags: e.flags || [] });
  function signinRows(owner, u) {
    const m = LONG.exec(String(u.searchParams.get('since') ?? '24h'));
    const ms = m ? Number(m[1]) * { m: 60e3, h: 3600e3, d: DAY }[m[2]] : 0;
    if (!(ms >= SLOT && ms <= 90 * DAY)) throw new WebError('bad_since', 'since is a duration from 5m to 90d, such as 1h, 24h or 7d.', 400);
    const n = Number(u.searchParams.get('limit') ?? 50);
    if (!Number.isInteger(n) || n < 1 || n > 200) throw new WebError('bad_param', 'limit is a whole number from 1 to 200.', 400);
    const want = u.searchParams.get('outcome');
    if (want && !SIGNIN_OUTCOMES.includes(want)) throw new WebError('bad_param', `outcome is one of ${SIGNIN_OUTCOMES.join(', ')}.`, 400);
    const from = Date.now() - ms, all = signinsOf(owner).filter((e) => e.at >= from);
    const rows = want ? all.filter((e) => e.outcome === want) : all;
    const count = (o) => all.filter((e) => e.outcome === o).length;
    return { since: iso(from), until: iso(Date.now()), total: rows.length, succeeded: count('success'), failed: count('failure'), blocked: count('blocked'),
      signins: rows.slice(0, n).map((e) => signinView(e, owner)) };
  }
  const SECTIONS_SECURITY = { scope: 'security', run: (k) => {
    const from = Date.now() - DAY, all = signinsOf(k.owner);
    const day = all.filter((e) => e.at >= from), last = all.find((e) => e.outcome === 'success' && e.method !== 'key_check' && e.userId === String(k.owner));
    return { failed_24h: day.filter((e) => e.outcome === 'failure').length, blocked_24h: day.filter((e) => e.outcome === 'blocked').length,
      new_addresses_24h: day.filter((e) => e.outcome === 'success' && (e.flags || []).includes('new_address')).length,
      last_sign_in_at: iso(last?.at), last_failure_at: iso(all.find((e) => e.outcome === 'failure')?.at) };
  } };

  // ---------- routes ----------
  const routes = {
    '/v1/me': { scope: null, run: (k, _u, lim) => ({
      key: { id: k.id, name: k.name, scopes: k.scopes, created_at: iso(k.createdAt), expires_at: iso(k.expiresAt), last_used_at: iso(k.lastUsedAt),
        calls: k.uses || 0, calls_by_endpoint: { ...(k.usage || {}) } },
      rate_limit: { limit: lim.limit, remaining: lim.remaining, reset_seconds: lim.reset, web_limit: LIMIT.web, stays_limit_per_hour: LIMIT.stays, per_hour: HOURLY } }) },
    '/v1/status': { scope: 'health', run: async () => {
      await refresh();
      return { ...overall(), time: iso(Date.now()), gateway: { uptime_seconds: Math.round(process.uptime()), history_since: iso(started) } };
    } },
    '/v1/overview': { scope: 'health', run: async (k) => {
      await refresh();
      const o = overall(), ups = services.map((s) => uptime(s.id, Date.now() - DAY).pct).filter((x) => x !== null);
      const out = { ...o, time: iso(Date.now()), uptime_24h: ups.length ? round(ups.reduce((a, b) => a + b, 0) / ups.length, 2) : null,
        down_now: services.filter((s) => live.get(s.id)?.status === 'down').map((s) => s.id) };
      if (k.scopes.includes('traffic')) {
        await pullShared();
        const t = traffic(DAY, DAY, null).totals;
        out.traffic_24h = { requests: t.requests, error_rate: t.error_rate, p95_ms: t.p95_ms, kilobytes: t.kilobytes };
      }
      return out;
    } },
    '/v1/services': { scope: 'health', run: async () => { await refresh(); return { services: services.map(serviceView) }; } },
    '/v1/traffic': { scope: 'traffic', run: async (_k, u) => {
      const since = window(u.searchParams.get('since'), '1h', DAY);
      if (!since) throw new WebError('bad_since', 'since is a duration from 5m to 24h, such as 15m, 1h or 24h.', 400);
      const step = window(u.searchParams.get('step'), since <= 3600e3 ? '5m' : since <= 6 * 3600e3 ? '15m' : '1h', DAY);
      if (!step) throw new WebError('bad_step', 'step is a duration from 5m to 24h.', 400);
      const sid = u.searchParams.get('service');
      if (sid && !byId.has(sid) && !['auth', 'api', 'other'].includes(sid)) throw new WebError('not_found', 'No service with that id.', 404);
      return traffic(since, step, sid || null, await pullShared());
    } },
    '/v1/traffic/errors': { scope: 'traffic', run: async (_k, u) => recentRows('errors', u, (a, b) => b.at - a.at, await pullShared()) },
    '/v1/traffic/slow': { scope: 'traffic', run: async (_k, u) => recentRows('slow', u, (a, b) => b.duration_ms - a.duration_ms || b.at - a.at, await pullShared()) },
    '/v1/web/read': { scope: 'web', web: true, run: async (_k, u) => {
      const maxChars = Math.max(500, Math.min(100000, Number(u.searchParams.get('max_chars')) || 20000));
      const withLinks = u.searchParams.get('links') !== 'false';
      const r = await fetchPublic(u.searchParams.get('url'));
      const type = String(r.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      const base = { url: r.url.href, status: r.status, content_type: type || null, bytes: r.body.length, body_truncated: r.truncated,
        ms: r.ms, redirects: r.redirects };
      const text = /^(text\/|application\/(json|xml|xhtml\+xml|rss\+xml|atom\+xml|ld\+json))/.test(type) || !type ? bodyText(r.body, r.headers) : null;
      if (text === null) return { ...base, note: 'Not a text document; only its type and size are returned.' };
      if (/html/.test(type) || (!type && /<html|<!doctype html/i.test(text.slice(0, 1000)))) return { ...base, ...readHtml(text, r.url, { maxChars, links: withLinks }) };
      return { ...base, text: text.slice(0, maxChars), text_truncated: text.length > maxChars };
    } },
    '/v1/web/check': { scope: 'web', web: true, run: async (_k, u) => {
      let r;
      try { r = await fetchPublic(u.searchParams.get('url'), { maxBytes: 65536 }); } catch (e) {
        if (e instanceof WebError && ['fetch_failed', 'tls_error', 'timeout', 'dns_failed'].includes(e.code)) {
          return { url: u.searchParams.get('url'), ok: false, error: { code: e.code, message: e.message } };
        }
        throw e;
      }
      const h = r.headers, type = String(h['content-type'] || '');
      const title = /html/i.test(type) ? readHtml(bodyText(r.body, h), r.url, { maxChars: 1, links: false }).title : null;
      return { url: r.url.href, ok: r.status < 400, status: r.status, ms: r.ms, redirects: r.redirects, title,
        tls: r.tls, server: h.server || null, content_type: type || null,
        security_headers: { hsts: !!h['strict-transport-security'], csp: !!h['content-security-policy'],
          x_frame_options: !!h['x-frame-options'], x_content_type_options: !!h['x-content-type-options'],
          referrer_policy: !!h['referrer-policy'], permissions_policy: !!h['permissions-policy'] },
        cache_control: h['cache-control'] || null };
    } },
    '/v1/web/dns': { scope: 'web', web: true, run: (_k, u) => lookup(u.searchParams.get('name'), u.searchParams.get('type')) },
    '/v1/security/signins': { scope: 'security', run: (k, u) => signinRows(k.owner, u) },
  };

  // ---------- /v1/summary ----------
  // One small answer with the headline of every part the key may read. Each part is asked at the
  // same time and has SECTION_MS to answer; a part that fails or is late is listed under
  // `unavailable` with its error instead of failing the whole answer (and never shows old data).
  const SECTION_MS = 8000;
  const SECTIONS_STATUS = { scope: 'health', run: async () => {
    await refresh();
    return { ...overall(), down_now: services.filter((s) => live.get(s.id)?.status === 'down').map((s) => s.id) };
  } };
  SECTIONS = sectionsOf(apps);
  async function summary(k, u) {
    const want = u.searchParams.get('only');
    const names = want ? want.split(',').map((s) => s.trim()).filter(Boolean) : Object.keys(SECTIONS);
    const unknown = names.filter((n) => !SECTIONS[n]);
    if (unknown.length) throw new WebError('bad_param', `only is a comma list of: ${Object.keys(SECTIONS).join(', ')}.`, 400);
    const mine = names.filter((n) => !SECTIONS[n].scope || k.scopes.includes(SECTIONS[n].scope));
    const out = { time: iso(Date.now()) }, unavailable = {};
    await Promise.all(mine.map(async (n) => {
      let t;
      const late = new Promise((_, reject) => { t = setTimeout(() => reject(new WebError('app_timeout', 'Took too long to answer.', 504)), SECTION_MS); });
      try { out[n] = await Promise.race([SECTIONS[n].run(k, u), late]); } catch (e) {
        out[n] = null;
        unavailable[n] = e instanceof WebError ? { code: e.code, message: e.message } : { code: 'error', message: 'Could not answer.' };
        if (!(e instanceof WebError)) log(`api: summary ${n}: ${e.message}`);
      } finally { clearTimeout(t); }
    }));
    out.unavailable = unavailable;
    return out;
  }
  routes['/v1/summary'] = { scope: null, run: summary };
  for (const [name, r] of Object.entries(routes)) r.name = name;

  // The route for a path, with `name` = its template (what usage counts and MCP tools are keyed by).
  // method "POST": the write route for it (src/apps.js), never anything else.
  function resolve(p, method = 'GET') {
    if (method === 'POST') return apps.route(p, 'POST');
    const r = routes[p] || apps.route(p);
    if (r) return r;
    const game = /^\/v1\/(minecraft|hytale)(\/.*)?$/.exec(p);
    if (game) {
      const rest = (game[2] || '').replace(/^\/players\/[^/]+/, '/players/{player}').replace(/^\/uuid\/[^/]+$/, '/uuid/{name}');
      return { name: `/v1/{game}${rest}`, scope: 'games', run: (_k, u) => games.run(game[1], game[2] || '', u) };
    }
    const svc = /^\/v1\/services\/([a-z0-9-]{1,40})$/.exec(p);
    if (svc) return { name: '/v1/services/{id}', scope: 'health', run: async () => {
      const s = byId.get(svc[1]);
      if (!s) throw new WebError('not_found', 'No service with that id.', 404);
      await refresh();
      await pullShared();
      return { ...serviceView(s), history: uptimeSeries(s.id, 3600e3), traffic_24h: totals(trafficFor(s.id)) };
    } };
    return null;
  }

  // ---------- keys ----------
  // The key on a request, or an answer saying why not. A few wrong keys from one address and it
  // has to wait.
  async function authorize(req, trace) {
    const ip = addrKey(req);   // an IPv6 /64 counts as one address
    if (await limits.count(`badkey:${ip}`) >= BAD_KEYS_MAX) return { error: [429, 'too_many_bad_keys', 'Too many wrong keys from here. Wait a few minutes.', { 'retry-after': '600' }] };
    const token = keyOf(req);
    const k = token && state.apiKey(token);
    // A key works only while the account that made it is still allowed here.
    if (!k || !k.owner || !allowed.has(String(k.owner))) {
      if (token) await limits.hit(`badkey:${ip}`, 600e3);
      return { error: [401, token ? 'bad_key' : 'no_key', token ? 'That API key is not valid, has expired or was revoked.'
        : `Send an API key: Authorization: Bearer <key>. Keys are made at ${authOrigin}.`, { 'www-authenticate': 'Bearer realm="api"' }] };
    }
    if (trace) { trace.auth = 'apikey'; trace.onKey?.(state.hashOf(token)); }
    return { k };
  }
  // Runs one route for a key: scope, rate limits, use count. `counted`: the request was already
  // counted toward the key's limit (an MCP call counts once, however it is answered).
  // A write (route.method POST) also needs the "write" scope, and its body is read only once the key
  // has passed every check: `body` reads it (up to the route's maxBody) and run gets it as a Buffer.
  async function execute(k, route, url, trace, { counted = null, body = null } = {}) {
    if (route.scope && !k.scopes.includes(route.scope)) return { status: 403, error: ['missing_scope', `This key lacks the "${route.scope}" scope.`], headers: {} };
    const write = route.method === 'POST';
    if (write && (!body || counted)) return { status: 405, error: ['method_not_allowed', 'A change is made with POST, never through MCP.'], headers: {} };
    if (write && !k.scopes.includes('write')) {
      return { status: 403, error: ['not_write_key', `This key cannot make changes: it needs the "write" scope as well as "${route.scope}".`], headers: {} };
    }
    if (route.scope) trace?.onScope?.(route.scope);
    if (write) trace?.onScope?.('write');
    const extra = route.bucket || (route.web ? 'web' : null);
    const lim = counted || await rate(k, 'all'), wlim = extra ? await rate(k, extra) : null;
    const use = wlim && (wlim.over || wlim.remaining < lim.remaining) ? wlim : lim;
    const headers = { 'ratelimit-limit': String(use.limit), 'ratelimit-remaining': String(use.remaining), 'ratelimit-reset': String(use.reset) };
    if (lim.over || wlim?.over) {
      const b = wlim?.over && BUCKETS[wlim.bucket];
      const msg = b?.what && b.windowMs === 3600e3 ? `${b.what} are limited to ${b.limit} an hour per key. Try again in ${Math.ceil(wlim.reset / 60)} minutes.`
        : 'Rate limit reached. Try again in a minute.';
      return { status: 429, error: ['rate_limited', msg], headers: { ...headers, 'retry-after': String(use.reset) } };
    }
    state.touchApiKey(k, route.name);
    try {
      return { status: 200, body: write ? await route.run(k, url, lim, await body(route.maxBody || WRITE_MAX_BODY)) : await route.run(k, url, lim), headers };
    } catch (e) {
      if (e instanceof WebError) return { status: e.status, error: [e.code, e.message], headers };
      throw e;
    }
  }

  // ---------- answers: compact JSON, ETag ----------
  // Compact unless ?pretty=1. A strong ETag over the exact bytes: a caller that sends it back in
  // If-None-Match gets an empty 304 when nothing changed (the call still counts toward its limit,
  // and the data is still read fresh: the ETag saves bytes, never a check).
  const pretty = (u) => ['1', 'true'].includes(u.searchParams.get('pretty'));
  function answer(req, res, url, r) {
    if (r.error) return fail(res, r.status, r.error[0], r.error[1], r.headers, pretty(url));
    const body = pretty(url) ? JSON.stringify(r.body, null, 2) : JSON.stringify(r.body);
    // A write's answer is the result of that one change: no ETag, nothing to revalidate.
    if (req.method === 'POST') return send(res, 200, body, 'application/json; charset=utf-8', r.headers);
    const etag = `"${crypto.createHash('sha256').update(body).digest('base64url').slice(0, 27)}"`;
    const headers = { ...r.headers, etag, 'cache-control': 'private, no-cache' };
    const inm = String(req.headers['if-none-match'] || '');
    if (inm && inm.split(',').some((t) => t.trim().replace(/^W\//, '') === etag)) {
      res.writeHead(304, { ...BASE, ...headers });
      return res.end();
    }
    return send(res, 200, body, 'application/json; charset=utf-8', headers);
  }

  // ---------- MCP: the same endpoints as tools ----------
  // Streamable HTTP, stateless: POST /mcp with one JSON-RPC message, a JSON answer back, for the
  // 2026-07-28 revision and for older clients that start with `initialize` (src/mcp.js tells them
  // apart). Tools are made from the OpenAPI document (one per GET operation, named by its
  // operationId), and the list a key sees holds only the tools its scopes allow. A tool call runs the
  // endpoint exactly as a GET would (scope, limits, use count), so MCP adds no second set of rules.
  const MCP_MAX_BODY = 64 * 1024;
  const specDoc = JSON.parse(specJson);
  const tools = mcpTools(specDoc);
  const toolByName = new Map(tools.map((t) => [t.def.name, t]));
  const MCP_SERVER = { name: 'sphere-api', title: 'Sphere API', version: specDoc.info.version };
  const MCP_ABOUT = { capabilities: { tools: { listChanged: false } },
    instructions: 'Read-only views of the self-hosted apps: service health and traffic, fares and hotel/car prices, news, media lists, VPN, resources, game proxies and player data, tracked threads and web tools. Times are ISO 8601 UTC. Hotel and car searches are slow (up to a minute) and limited per hour: ask only when the user wants prices.' };
  const mismatched = new Set();   // tools whose answer did not match their outputSchema: logged once each
  // A request body as a Buffer, at most `max` bytes. 15 s for the whole body (60 s past 1 MB): the
  // server has no request timeout of its own, and a body that never finishes would otherwise hold
  // this request (and its socket) for ever.
  function readBody(req, max = MCP_MAX_BODY) {
    return new Promise((resolve, reject) => {
      const chunks = []; let size = 0;
      const declared = Number(req.headers['content-length']);
      if (Number.isFinite(declared) && declared > max) { reject(new WebError('too_large', `Body over ${sizeText(max)}.`, 413)); return; }
      const timer = setTimeout(() => { reject(new WebError('body_timeout', 'The request body took too long.', 408)); req.destroy(); }, max > 1048576 ? 60e3 : 15e3);
      const fail = (e) => { clearTimeout(timer); reject(e); };
      req.on('data', (c) => { size += c.length; if (size > max) { fail(new WebError('too_large', `Body over ${sizeText(max)}.`, 413)); req.destroy(); } else chunks.push(c); });
      req.on('end', () => { clearTimeout(timer); resolve(Buffer.concat(chunks)); });
      req.on('error', fail);
      req.on('close', () => fail(new Error('closed')));
    });
  }
  const rpc = (id, result) => ({ jsonrpc: '2.0', id, result });
  const rpcError = (id, code, message, data) => ({ jsonrpc: '2.0', ...(isId(id) ? { id } : {}), error: { code, message, ...(data ? { data } : {}) } });
  async function mcp(req, res, trace) {
    // A page of any other site may not call it, not even with a key (DNS rebinding). Programs send no Origin.
    const { origin } = req.headers;
    if (origin !== undefined && origin !== `https://${host}`) return fail(res, 403, 'bad_origin', 'MCP does not answer pages of other sites.');
    if (req.method === 'OPTIONS') { res.writeHead(204, BASE); return res.end(); }
    if (req.method !== 'POST') return fail(res, 405, 'method_not_allowed', 'MCP takes POST (no event stream here).', { allow: 'POST, OPTIONS' });
    const a = await authorize(req, trace);
    if (a.error) return fail(res, a.error[0], a.error[1], a.error[2], a.error[3]);
    const { k } = a;
    let msg;
    try { msg = JSON.parse((await readBody(req)).toString('utf8')); } catch (e) {
      if (e instanceof WebError) return fail(res, e.status, e.code, e.message);
      return json(res, 400, rpcError(null, -32700, 'Not JSON.'));
    }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return json(res, 400, rpcError(msg?.id, -32600, 'One JSON-RPC 2.0 message per request.'));
    }
    if (msg.id !== undefined && msg.id !== null && !isId(msg.id)) return json(res, 400, rpcError(null, -32600, 'The id must be a string or a number.'));
    const era = readRequest(req.headers, msg);
    // Notifications need nothing back (an old client's null id counts as one).
    if (msg.id === undefined || (msg.id === null && era.modern === false)) { res.writeHead(202, BASE); return res.end(); }
    const lim = await rate(k, 'all');
    const rl = { 'ratelimit-limit': String(lim.limit), 'ratelimit-remaining': String(lim.remaining), 'ratelimit-reset': String(lim.reset) };
    // -32000 is what old clients know; the new revision asks for codes outside JSON-RPC's own range.
    if (lim.over) return json(res, 429, rpcError(msg.id, era.modern === false ? -32000 : 429, 'Rate limit reached. Try again in a minute.'), { ...rl, 'retry-after': String(lim.reset) });
    if (era.code) return json(res, era.status, rpcError(msg.id, era.code, era.message, era.data), rl);
    const p = msg.params || {};
    // `hints`: how long a client may keep the answer, and whether only for this key.
    const done = (result, hints, headers) => json(res, 200, rpc(msg.id, era.modern
      ? { resultType: 'complete', ...result, ...hints, _meta: { [SERVER_INFO]: MCP_SERVER } } : result), { ...rl, ...headers });
    const refuse = (code, message, status = 200) => json(res, status, rpcError(msg.id, code, message), rl);
    // In the new revision only these three exist; `initialize` and `ping` are the old clients'.
    switch (`${era.modern ? 'modern' : 'legacy'} ${msg.method}`) {
      case 'modern server/discover':
        return done({ supportedVersions: VERSIONS, ...MCP_ABOUT }, { ttlMs: 3600e3, cacheScope: 'public' });
      case 'legacy initialize':
        return done({ protocolVersion: LEGACY.includes(p.protocolVersion) ? p.protocolVersion : LEGACY[0], serverInfo: MCP_SERVER, ...MCP_ABOUT });
      case 'legacy ping': return done({});
      case 'modern tools/list':
      case 'legacy tools/list': {
        if (era.modern && p.cursor !== undefined) return refuse(-32602, 'The list has one page: no cursor is valid.');
        // Private: which tools there are depends on the key's scopes.
        return done({ tools: tools.filter((t) => !t.scope || k.scopes.includes(t.scope)).map((t) => t.def) }, { ttlMs: 300e3, cacheScope: 'private' });
      }
      case 'modern tools/call':
      case 'legacy tools/call': {
        if (typeof p.name !== 'string') return refuse(-32602, 'params.name is required.');
        const t = toolByName.get(p.name);
        if (!t || (t.scope && !k.scopes.includes(t.scope))) return refuse(-32602, `No tool named ${p.name.slice(0, 60)} for this key.`);
        // For old clients anything but an object counts as no arguments, as it always did ([], "", "{}").
        const object = p.arguments !== null && typeof p.arguments === 'object' && !Array.isArray(p.arguments);
        if (era.modern && p.arguments != null && !object) return refuse(-32602, 'arguments must be an object.');
        let args = object ? p.arguments : {};
        // Old clients were never told of an argument the tool does not have (one sends a dummy to a tool that takes none).
        if (!era.modern) args = Object.fromEntries(Object.entries(args).filter(([name]) => Object.hasOwn(t.def.inputSchema.properties, name)));
        // What is wrong with the arguments goes to the model as a tool error, so it can correct itself.
        const toolError = (code, message, headers) => done({ content: [{ type: 'text', text: JSON.stringify({ error: { code, message } }) }], isError: true }, null, headers);
        const wrong = badArguments(t, args);
        if (wrong) return toolError('bad_param', wrong);
        let pathname = t.tpl;
        for (const name of t.path) pathname = pathname.replace(`{${name}}`, encodeURIComponent(String(args[name])));
        const u = new URL(`https://${host}${pathname}`);
        for (const [name, v] of Object.entries(args)) if (!t.path.includes(name) && v !== undefined && v !== null) u.searchParams.set(name, Array.isArray(v) ? v.join(',') : String(v));
        const route = resolve(u.pathname);
        // A value such as game "status" would lead to another endpoint than the tool's own.
        if (route?.name !== t.tpl) return toolError('not_found', 'No such endpoint: check the arguments.');
        const r = await execute(k, route, u, trace, { counted: lim });
        if (r.error) return toolError(r.error[0], r.error[1], r.headers);
        // A strict client refuses a whole answer for one field of the wrong type: that field is null for it, the text has it as it is.
        const off = t.def.outputSchema ? mismatch(t.def.outputSchema, r.body) : null;
        if (off && !mismatched.has(t.def.name)) { mismatched.add(t.def.name); log?.(`mcp: the answer of ${t.def.name} does not match its outputSchema at ${off} (src/openapi.js)`); }
        return done({ content: [{ type: 'text', text: JSON.stringify(r.body) }], structuredContent: off ? conform(t.def.outputSchema, r.body) : r.body }, null, r.headers);
      }
      default: return refuse(-32601, `Unknown method ${msg.method.slice(0, 60)}.`, era.modern ? 404 : 200);
    }
  }

  async function handle(req, res, url, trace) {
    const p = url.pathname;
    if (p === '/mcp') return mcp(req, res, trace);
    if (req.method === 'OPTIONS') { res.writeHead(204, BASE); return res.end(); }
    // Writes: POST to a write route only (src/apps.js "Writes"); a GET path never takes POST.
    if (req.method === 'POST') {
      const w = resolve(p, 'POST');
      if (!w) {
        return resolve(p) ? fail(res, 405, 'method_not_allowed', 'This endpoint takes GET.', { allow: 'GET, HEAD, OPTIONS' })
          : fail(res, 404, 'not_found', 'No such endpoint. See /openapi.json.');
      }
      const a = await authorize(req, trace);
      if (a.error) return fail(res, a.error[0], a.error[1], a.error[2], a.error[3]);
      return answer(req, res, url, await execute(a.k, w, url, trace, { body: (max) => readBody(req, max) }));
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return fail(res, 405, 'method_not_allowed', 'Only GET, and POST to /mcp and the few write endpoints.', { allow: 'GET, HEAD, POST, OPTIONS' });
    if (!resolve(p) && resolve(p, 'POST')) return fail(res, 405, 'method_not_allowed', 'This endpoint makes a change: POST, with a key that has the "write" scope.', { allow: 'POST, OPTIONS' });
    if (p === '/' || p === '/reference') return send(res, 200, page(), 'text/html; charset=utf-8', { 'content-security-policy': PAGE_CSP, 'x-frame-options': 'DENY', 'cache-control': 'no-cache' });
    if (p === '/openapi.json') return send(res, 200, specJson, 'application/json; charset=utf-8', { 'cache-control': 'no-cache', etag: specEtag });
    // liveness for monitors (Nova's App Monitor): no key, no work, says nothing about the sites
    if (p === '/healthz') return json(res, 200, { ok: true }, { 'cache-control': 'no-store' });
    if (ASSETS[p]) {
      const [f, type] = ASSETS[p];
      return send(res, 200, fs.readFileSync(path.join(root, f)), type, { 'cache-control': type.startsWith('image/') ? 'public, max-age=86400' : 'no-cache' });
    }
    const route = resolve(p);
    if (!route) return fail(res, 404, 'not_found', 'No such endpoint. See /openapi.json.');
    const a = await authorize(req, trace);
    if (a.error) return fail(res, a.error[0], a.error[1], a.error[2], a.error[3]);
    return answer(req, res, url, await execute(a.k, route, url, trace));
  }
  function trafficFor(id) {
    const a = new Float64Array(WIDTH), from = Math.floor((Date.now() - DAY) / SLOT);
    for (const src of allSlots()) for (const [slot, m] of src) { if (slot < from) continue; const x = m.get(id); if (x) for (let i = 0; i < WIDTH; i++) a[i] += x[i]; }
    return a;
  }

  // ---------- traffic alerts (src/traffic-alerts.js) ----------
  // Every 5 minutes, once the backfill is in: each site's last `windowMinutes` against its own 24 h.
  function trafficRows(windowMinutes, now = Date.now()) {
    const from = Math.floor((now - windowMinutes * 60e3) / SLOT), dayFrom = Math.floor((now - DAY) / SLOT);
    const win = new Map(), day = new Map();
    for (const [slot, m] of slots) {
      if (slot < dayFrom) continue;
      for (const [id, a] of m) {
        for (const [into, on] of [[day, true], [win, slot >= from]]) {
          if (!on) continue;
          let x = into.get(id);
          if (!x) into.set(id, (x = new Float64Array(WIDTH)));
          for (let i = 0; i < WIDTH; i++) x[i] += a[i];
        }
      }
    }
    return [...win].map(([id, a]) => ({ id, requests: a[F.req], failed: a[F.failed], timed: a[F.timed],
      p95_ms: pctl(a, 0.95), usual_p95_ms: pctl(day.get(id), 0.95) }));
  }
  async function checkTraffic(now = Date.now()) {
    const s = alertSettings();
    if (!alert || !s?.enabled || !backfilled) return [];
    const found = trafficFindings(trafficRows(s.windowMinutes, now), s);
    for (const f of found) await alert(f.key, 3600e3, f.text);
    return found;
  }
  setInterval(() => checkTraffic().catch((e) => log(`api: traffic alert check failed (${e.message})`)), SLOT).unref();

  // A stopping instance writes its last numbers (src/drain.js).
  async function flush() {
    if (!share) return;
    share.stop();
    await share.push().catch((e) => log(`api: could not share traffic (${e.message})`));
  }

  // route(path): the route a path resolves to (tests call its run() directly).
  return { handle, prepareConfig, checkTraffic, trafficRows, ingest, flush, pullShared, route: resolve };
}
