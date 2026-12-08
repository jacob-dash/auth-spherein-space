// Request telemetry: one structured event per request, and W3C Trace Context for the sites.
//
// Every request starts a new trace here. The gateway is the trust boundary, so trace headers
// a visitor sends (traceparent, tracestate, baggage, X-Request-Id) are dropped, never
// continued: otherwise anyone could pick the ids in your logs or push data into a site's
// telemetry. The site gets a fresh `traceparent` (https://www.w3.org/TR/trace-context/) whose
// trace id is also returned to the browser as X-Request-Id, so a broken page can be looked up.
//
// Events are JSON lines in <data>/requests/YYYY-MM-DD.jsonl (UTC), using OpenTelemetry
// semantic-convention names, kept `days` days (default 7). What is never written: query
// strings, cookies, auth headers, bodies, full user agents. Path segments that look like
// tokens, and a site's secret open paths, are replaced before writing.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const TRACE = Symbol('sphere.trace');
// Incoming headers that would otherwise carry a visitor's trace ids or baggage to a site.
export const TRACE_HEADERS = ['traceparent', 'tracestate', 'baggage', 'x-request-id'];

const FLUSH_MS = Number(process.env.SPHERE_AUTH_LOG_FLUSH_MS) || 1000;
const BUFFER_MAX = 5000;          // events waiting to be written; past this they are counted and dropped
const PATH_MAX = 256;
const FILE_RE = /^\d{4}-\d{2}-\d{2}\.jsonl$/;

let dir = null, keepDays = 7;
let buf = [], bufDay = null, timer = null, writing = false, dropped = 0, lastError = 0;
let log = () => {};
const listeners = [];
// Called with every finished event (even with the file log off): api.<domain> keeps its live traffic numbers this way.
export const onEvent = (fn) => { listeners.push(fn); };

export function setup({ dataDir, days = 7, enabled = true, logger }) {
  if (logger) log = logger;
  if (!enabled) return;
  dir = path.join(dataDir, 'requests');
  keepDays = Math.max(1, Math.min(90, Number(days) || 7));
  fs.mkdirSync(dir, { recursive: true });
  prune();
  process.on('exit', flushSync);
}

const day = (t) => new Date(t).toISOString().slice(0, 10);

function prune() {
  const cutoff = day(Date.now() - keepDays * 86400e3);
  try {
    for (const f of fs.readdirSync(dir)) if (FILE_RE.test(f) && f.slice(0, 10) < cutoff) fs.rmSync(path.join(dir, f), { force: true });
  } catch (e) { log(`request log: could not prune: ${e.message}`); }
}

function flush() {
  timer = null;
  if (writing || !buf.length) return;
  const text = buf.join('\n') + '\n', d = bufDay;
  buf = []; writing = true;
  fs.appendFile(path.join(dir, `${d}.jsonl`), text, { mode: 0o600 }, (e) => {
    writing = false;
    if (e && Date.now() - lastError > 60e3) { lastError = Date.now(); log(`request log: write failed: ${e.message}`); }
    if (buf.length && !timer) timer = setTimeout(flush, FLUSH_MS).unref();
  });
}

function flushSync() {
  if (!dir || !buf.length || writing) return;
  try { fs.appendFileSync(path.join(dir, `${bufDay}.jsonl`), buf.join('\n') + '\n', { mode: 0o600 }); } catch { /* exiting */ }
  buf = [];
}

function write(event) {
  if (!dir) return;
  const d = day(Date.now());
  if (bufDay && d !== bufDay) { flushSync(); prune(); }
  bufDay = d;
  if (buf.length >= BUFFER_MAX) { dropped++; return; }
  if (dropped) { event['sphere.dropped_before'] = dropped; log(`request log: dropped ${dropped} events (disk too slow)`); dropped = 0; }
  buf.push(JSON.stringify(event));
  if (!timer) timer = setTimeout(flush, FLUSH_MS).unref();
}

// A path segment that is probably a secret (a play key, an API token): long and
// base64url/hex-shaped, unless it is plainly a lowercase word slug ("some-long-title").
const TOKENISH = /^[A-Za-z0-9_~.%-]{24,}$/;
const SLUG = /^[a-z]+([-_.][a-z]+)*$/;
// `secret(path)` may return true (logged as '/:secret') or a replacement path of its own.
export function cleanPath(rawUrl, secret) {
  let p = String(rawUrl || '').split('?')[0].split('#')[0];
  const hidden = secret?.(p);
  if (hidden) return typeof hidden === 'string' ? hidden : '/:secret';
  p = p.split('/').map((seg) => (TOKENISH.test(seg) && !SLUG.test(seg) ? ':token' : seg)).join('/');
  // eslint-disable-next-line no-control-regex
  p = p.replace(/[\x00-\x1f\x7f]/g, '');
  return p.length > PATH_MAX ? p.slice(0, PATH_MAX) + '…' : p;
}

const hex = (n) => crypto.randomBytes(n).toString('hex');
const safe = (v, re, max = 64) => { const s = String(v ?? ''); return s && re.test(s) ? s.slice(0, max) : undefined; };

// Starts the trace for one request (or upgrade). `res` is absent for upgrades.
export function begin(req, res) {
  let traceId = hex(16), spanId = hex(8);
  // All-zero ids are invalid in Trace Context; 2^-128, but cheap to rule out.
  if (/^0+$/.test(traceId)) traceId = hex(16);
  if (/^0+$/.test(spanId)) spanId = hex(8);
  const t = { traceId, spanId, t0: performance.now(), start: Date.now(), bytes: 0,
    outcome: null, auth: 'none', upstreamMs: undefined, error: undefined, status: undefined, done: false };
  req[TRACE] = t;
  if (res) {
    res.setHeader('x-request-id', traceId);
    const w = res.write, e = res.end;
    const count = (c) => { if (c && typeof c !== 'function') t.bytes += typeof c === 'string' ? Buffer.byteLength(c) : c.length || 0; };
    res.write = function (c, ...a) { count(c); return w.call(this, c, ...a); };
    res.end = function (c, ...a) { count(c); return e.call(this, c, ...a); };
  }
  return t;
}

// The traceparent a site gets: the gateway's span is the parent of whatever the site does.
export const traceparent = (t) => `00-${t.traceId}-${t.spanId}-01`;

// Writes the event once. `extra` overrides (status, bytes for upgrades).
export function finish(req, { host, secret, device, websocket = false, status, bytes, aborted = false } = {}) {
  const t = req[TRACE];
  if (!t || t.done) return;
  t.done = true;
  const ev = {
    time: new Date(t.start).toISOString(),
    duration_ms: Math.round((performance.now() - t.t0) * 10) / 10,
    trace_id: t.traceId,
    span_id: t.spanId,
    'server.address': host || undefined,
    'http.request.method': safe(req.method, /^[A-Z]{1,16}$/),
    'url.path': cleanPath(req.url, secret),
    'http.response.status_code': status ?? t.status,
    'http.response.body.size': bytes ?? t.bytes,
    'client.address': safe(req.headers['cf-connecting-ip'] || req.socket?.remoteAddress, /^[0-9A-Fa-f:.]{2,45}$/),
    'geo.country.iso_code': safe(req.headers['cf-ipcountry'], /^[A-Z0-9]{2}$/),
    'cloudflare.ray': safe(req.headers['cf-ray'], /^[0-9a-f]{8,32}(-[A-Z]{3})?$/),
    'sphere.device': device,
    'sphere.outcome': t.outcome || undefined,
    'sphere.auth': t.auth,
    'sphere.upstream_ms': t.upstreamMs,
    'sphere.websocket': websocket || undefined,
    'error.type': t.error || (aborted ? 'client_abort' : undefined),
  };
  for (const fn of listeners) { try { fn(ev); } catch (e) { log(`request log listener: ${e.message}`); } }
  write(ev);
}
