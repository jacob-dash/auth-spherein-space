// api.<domain>: a small read-only API, answered by the gateway itself (no extra process).
//
// Everything under /v1 needs an API key made in the portal (auth.<domain>, "API keys"):
//   Authorization: Bearer sph_...      or      X-API-Key: sph_...
// Never in the query string, where it would end up in browser history and logs. Each key has
// scopes (health, traffic, web), an optional end date, and a rate limit. Only the reference
// page (/), the OpenAPI document (/openapi.json), its assets and the liveness check /healthz
// ({"ok":true}) answer without a key; they describe the API in general terms and name none of the sites.
//
// What answers never contain: upstream addresses or ports, file paths, visitor IPs, user or
// GitHub ids, session or guest-link details, request paths. Services are named by the
// first label of their public host name, which DNS already tells anyone.
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { spec } from './openapi.js';
import { DNS_TYPES, WebError, bodyText, fetchPublic, lookup, readHtml } from './web.js';

export const SCOPES = {
  health: 'Service status, response times and uptime',
  traffic: 'Request counts, error rates and latency seen by the gateway',
  web: 'Read public web pages, check URLs and TLS, look up DNS',
};
const LIMIT = { all: 120, web: 30 };   // requests per minute per key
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

export function createApi({ host, authOrigin, sites, state, limits, addrKey, allowed, probe, dataDir, onEvent, root, log }) {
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
  const authHost = new URL(authOrigin).hostname;
  idOfHost.set(authHost, 'auth');
  idOfHost.set(host, 'api');

  // ---------- uptime: one sample per service per minute, kept 24 h in fixed rings ----------
  const MIN = 60e3, RING = 1440;
  const rings = new Map(services.map((s) => [s.id, { at: new Float64Array(RING), ms: new Int32Array(RING) }]));   // ms: -1 down
  const started = Date.now();
  async function sample() {
    const now = Date.now(), slot = Math.floor(now / MIN);
    await Promise.all(services.map(async (s) => {
      const r = await probe(s.site), ring = rings.get(s.id), i = slot % RING;
      ring.at[i] = slot; ring.ms[i] = r.up ? Math.min(r.ms, 2 ** 30) : -1;
    }));
  }
  const timer = setInterval(() => sample().catch(() => {}), MIN);
  timer.unref();
  setTimeout(() => sample().catch(() => {}), 2000).unref();

  function uptime(id, since) {
    const ring = rings.get(id), from = Math.floor(since / MIN);
    let up = 0, n = 0, ms = 0;
    for (let i = 0; i < RING; i++) {
      if (!ring.at[i] || ring.at[i] < from) continue;
      n++;
      if (ring.ms[i] >= 0) { up++; ms += ring.ms[i]; }
    }
    return { n, pct: n ? round((up / n) * 100, 2) : null, avg: up ? Math.round(ms / up) : null };
  }
  function uptimeSeries(id, stepMs) {
    const ring = rings.get(id), now = Date.now(), out = new Map();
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
  function ingest(ev) {
    const t = Date.parse(ev.time);
    if (!(t > Date.now() - DAY)) return;
    const slot = Math.floor(t / SLOT);
    const id = idOfHost.get(ev['server.address']) || 'other';
    let m = slots.get(slot);
    if (!m) { m = new Map(); slots.set(slot, m); }
    let a = m.get(id);
    if (!a) { a = new Float64Array(WIDTH); m.set(id, a); }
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
    else if (Number.isFinite(ev.duration_ms)) {
      a[F.timed]++;
      let i = LAT.findIndex((b) => ev.duration_ms <= b);
      if (i < 0) i = LAT.length - 1;
      a[F.lat + i]++;
    }
    if (Date.now() - lastPrune > SLOT) {
      lastPrune = Date.now();
      const old = Math.floor((Date.now() - DAY) / SLOT);
      for (const k of slots.keys()) if (k < old) slots.delete(k);
    }
  }
  onEvent(ingest);
  // The last 24 h from the log files, so a restart doesn't zero the numbers. Only events from
  // before this process started: everything since arrives through onEvent.
  let backfilled = false;
  (async () => {
    const dir = path.join(dataDir, 'requests');
    const from = new Date(Date.now() - DAY).toISOString().slice(0, 10);
    try {
      const files = fs.readdirSync(dir).filter((f) => /^\d{4}-\d{2}-\d{2}\.jsonl$/.test(f) && f.slice(0, 10) >= from).sort();
      for (const f of files) {
        const rl = readline.createInterface({ input: fs.createReadStream(path.join(dir, f)), crlfDelay: Infinity });
        for await (const line of rl) {
          if (!line) continue;
          let ev; try { ev = JSON.parse(line); } catch { continue; }
          if (Date.parse(ev.time) < started) ingest(ev);
        }
      }
    } catch (e) { if (e.code !== 'ENOENT') log(`api: traffic backfill: ${e.message}`); }
    backfilled = true;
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
  function traffic(sinceMs, stepMs, only) {
    const now = Date.now(), from = Math.floor((now - sinceMs) / SLOT);
    const all = new Float64Array(WIDTH), per = new Map(), series = new Map();
    for (const [slot, m] of slots) {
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
      since: iso(now - sinceMs), until: iso(now), complete: backfilled,
      totals: totals(all),
      services: [...per].sort((x, y) => y[1][F.req] - x[1][F.req]).map(([id, a]) => ({ id, ...totals(a) })),
      series: [...series].sort((x, y) => x[0] - y[0]).map(([t, a]) => ({ time: iso(t), requests: a[F.req],
        failed: a[F.failed], p50_ms: pctl(a, 0.5), p95_ms: pctl(a, 0.95) })),
    };
  }

  // ---------- keys and limits ----------
  // Counted in the gateway's rate-limit counters (src/shared.js), so several instances share them.
  async function rate(k, bucket) {
    const minute = Math.floor(Date.now() / 60e3);
    const n = await limits.hit(`api:${k.id}:${bucket}:${minute}`, 90e3);
    return { limit: LIMIT[bucket], remaining: Math.max(0, LIMIT[bucket] - n), reset: 60 - Math.floor((Date.now() / 1000) % 60), over: n > LIMIT[bucket] };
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
    'access-control-allow-origin': '*', 'access-control-allow-headers': 'authorization, x-api-key, content-type',
    'access-control-allow-methods': 'GET, OPTIONS', 'access-control-max-age': '600',
    'access-control-expose-headers': 'x-request-id, ratelimit-limit, ratelimit-remaining, ratelimit-reset, retry-after',
  };
  function send(res, status, body, type, extra = {}) {
    res.writeHead(status, { ...BASE, 'content-type': type, ...extra });
    res.end(body);
  }
  const json = (res, status, obj, extra) => send(res, status, JSON.stringify(obj, null, 2), 'application/json; charset=utf-8', extra);
  const fail = (res, status, code, message, extra) => json(res, status, { error: { code, message } }, extra);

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
  const specJson = JSON.stringify(spec({ host, scopes: SCOPES, limits: LIMIT, dnsTypes: DNS_TYPES }), null, 2);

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

  // ---------- routes ----------
  const routes = {
    '/v1/me': { scope: null, run: (k, _u, lim) => ({
      key: { id: k.id, name: k.name, scopes: k.scopes, created_at: iso(k.createdAt), expires_at: iso(k.expiresAt), last_used_at: iso(k.lastUsedAt) },
      rate_limit: { limit: lim.limit, remaining: lim.remaining, reset_seconds: lim.reset, web_limit: LIMIT.web } }) },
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
        const t = traffic(DAY, DAY, null).totals;
        out.traffic_24h = { requests: t.requests, error_rate: t.error_rate, p95_ms: t.p95_ms, kilobytes: t.kilobytes };
      }
      return out;
    } },
    '/v1/services': { scope: 'health', run: async () => { await refresh(); return { services: services.map(serviceView) }; } },
    '/v1/traffic': { scope: 'traffic', run: (_k, u) => {
      const since = window(u.searchParams.get('since'), '1h', DAY);
      if (!since) throw new WebError('bad_since', 'since is a duration from 5m to 24h, such as 15m, 1h or 24h.', 400);
      const step = window(u.searchParams.get('step'), since <= 3600e3 ? '5m' : since <= 6 * 3600e3 ? '15m' : '1h', DAY);
      if (!step) throw new WebError('bad_step', 'step is a duration from 5m to 24h.', 400);
      const sid = u.searchParams.get('service');
      if (sid && !byId.has(sid) && !['auth', 'api', 'other'].includes(sid)) throw new WebError('not_found', 'No service with that id.', 404);
      return traffic(since, step, sid || null);
    } },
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
  };

  async function handle(req, res, url, trace) {
    const p = url.pathname;
    if (req.method === 'OPTIONS') { res.writeHead(204, BASE); return res.end(); }
    if (req.method !== 'GET' && req.method !== 'HEAD') return fail(res, 405, 'method_not_allowed', 'Only GET.', { allow: 'GET, HEAD, OPTIONS' });
    if (p === '/' || p === '/reference') return send(res, 200, page(), 'text/html; charset=utf-8', { 'content-security-policy': PAGE_CSP, 'x-frame-options': 'DENY', 'cache-control': 'no-cache' });
    if (p === '/openapi.json') return send(res, 200, specJson, 'application/json; charset=utf-8', { 'cache-control': 'no-cache' });
    // liveness for monitors (Nova's App Monitor): no key, no work, says nothing about the sites
    if (p === '/healthz') return json(res, 200, { ok: true }, { 'cache-control': 'no-store' });
    if (ASSETS[p]) {
      const [f, type] = ASSETS[p];
      return send(res, 200, fs.readFileSync(path.join(root, f)), type, { 'cache-control': type.startsWith('image/') ? 'public, max-age=86400' : 'no-cache' });
    }
    const svc = /^\/v1\/services\/([a-z0-9-]{1,40})$/.exec(p);
    const route = routes[p] || (svc ? { scope: 'health', run: async () => {
      const s = byId.get(svc[1]);
      if (!s) throw new WebError('not_found', 'No service with that id.', 404);
      await refresh();
      return { ...serviceView(s), history: uptimeSeries(s.id, 3600e3), traffic_24h: totals(trafficFor(s.id)) };
    } } : null);
    if (!route) return fail(res, 404, 'not_found', 'No such endpoint. See /openapi.json.');

    // The key: a few wrong ones from one address and it has to wait.
    const ip = addrKey(req);   // an IPv6 /64 counts as one address
    if (await limits.count(`badkey:${ip}`) >= BAD_KEYS_MAX) return fail(res, 429, 'too_many_bad_keys', 'Too many wrong keys from here. Wait a few minutes.', { 'retry-after': '600' });
    const token = keyOf(req);
    const k = token && state.apiKey(token);
    // A key works only while the account that made it is still allowed here.
    if (!k || !k.owner || !allowed.has(String(k.owner))) {
      if (token) await limits.hit(`badkey:${ip}`, 600e3);
      return fail(res, 401, token ? 'bad_key' : 'no_key', token ? 'That API key is not valid, has expired or was revoked.'
        : `Send an API key: Authorization: Bearer <key>. Keys are made at ${authOrigin}.`, { 'www-authenticate': 'Bearer realm="api"' });
    }
    if (trace) trace.auth = 'apikey';
    if (route.scope && !k.scopes.includes(route.scope)) return fail(res, 403, 'missing_scope', `This key lacks the "${route.scope}" scope.`);
    const lim = await rate(k, 'all'), wlim = route.web ? await rate(k, 'web') : null;
    const use = wlim && wlim.remaining < lim.remaining ? wlim : lim;
    const rl = { 'ratelimit-limit': String(use.limit), 'ratelimit-remaining': String(use.remaining), 'ratelimit-reset': String(use.reset) };
    if (lim.over || wlim?.over) return fail(res, 429, 'rate_limited', 'Rate limit reached. Try again in a minute.', { ...rl, 'retry-after': String(use.reset) });
    state.touchApiKey(k);
    try {
      const out = await route.run(k, url, lim);
      return json(res, 200, out, rl);
    } catch (e) {
      if (e instanceof WebError) return fail(res, e.status, e.code, e.message, rl);
      throw e;
    }
  }
  function trafficFor(id) {
    const a = new Float64Array(WIDTH), from = Math.floor((Date.now() - DAY) / SLOT);
    for (const [slot, m] of slots) { if (slot < from) continue; const x = m.get(id); if (x) for (let i = 0; i < WIDTH; i++) a[i] += x[i]; }
    return a;
  }

  return { handle };
}
