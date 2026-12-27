// Request telemetry: one structured event per request, and W3C Trace Context for the sites.
//
// Every request starts a new trace here. The gateway is the trust boundary, so trace headers
// a visitor sends (traceparent, tracestate, baggage, X-Request-Id) are dropped, never
// continued: otherwise anyone could pick the ids in your logs or push data into a site's
// telemetry. The site gets a fresh `traceparent` (https://www.w3.org/TR/trace-context/) whose
// trace id is also returned to the browser as X-Request-Id, so a broken page can be looked up.
//
// Events are JSON lines in <data>/requests/YYYY-MM-DD.jsonl (UTC), using OpenTelemetry
// semantic-convention names, kept `days` days (default 7). A finished day is gzipped to
// YYYY-MM-DD.jsonl.gz (at start and a minute after each UTC rollover; about 10x smaller);
// readLog() streams either form. What is never written: query
// strings (only the name of an attack pattern seen in one: "sphere.threat"), cookies, auth headers, bodies, full user agents. Path segments that look like
// tokens, a site's secret open paths, and everything after /bridge/, /play/, /pass/ or /invite/
// are replaced before writing.
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import zlib from 'node:zlib';
import { pipeline } from 'node:stream/promises';
import { classifyUrl } from './threats.js';

export const TRACE = Symbol('sphere.trace');

// Peers whose CF-Connecting-IP header is believed: addresses or CIDRs, comma separated
// (SPHERE_AUTH_TRUSTED_PROXIES). null when none are named: then every peer is believed.
// Two lists, because one BlockList holding both kinds matches IPv4 peers against IPv6 rules.
export function trustedPeers(list) {
  const items = String(list || '').split(',').map((x) => x.trim()).filter(Boolean);
  if (!items.length) return null;
  const out = { 4: new net.BlockList(), 6: new net.BlockList() };
  for (const item of items) {
    const [addr, bits] = item.split('/');
    const fam = net.isIP(addr);
    const n = bits === undefined ? (fam === 4 ? 32 : 128) : Number(bits);
    if (!fam || !Number.isInteger(n) || n < 0 || n > (fam === 4 ? 32 : 128)) throw new Error(`SPHERE_AUTH_TRUSTED_PROXIES: "${item}" is not an address or CIDR`);
    out[fam].addSubnet(addr, n, fam === 4 ? 'ipv4' : 'ipv6');
  }
  return out;
}
const TRUSTED = trustedPeers(process.env.SPHERE_AUTH_TRUSTED_PROXIES);
// The CF-Connecting-IP header when the peer may speak for the visitor, else ''.
export function forwardedIp(req, trusted = TRUSTED) {
  const h = req.headers['cf-connecting-ip'];
  if (!h) return '';
  if (!trusted) return String(h);
  const peer = String(req.socket?.remoteAddress || '').replace(/%.*$/, '').replace(/^::ffff:(?=\d+\.)/i, '');
  const fam = net.isIP(peer);
  return fam && trusted[fam].check(peer, fam === 4 ? 'ipv4' : 'ipv6') ? String(h) : '';
}
// Incoming headers that would otherwise carry a visitor's trace ids or baggage to a site.
export const TRACE_HEADERS = ['traceparent', 'tracestate', 'baggage', 'x-request-id'];

const FLUSH_MS = Number(process.env.SPHERE_AUTH_LOG_FLUSH_MS) || 1000;
const BUFFER_MAX = 5000;          // events waiting to be written; past this they are counted and dropped
const PATH_MAX = 256;
const FILE_RE = /^\d{4}-\d{2}-\d{2}\.jsonl$/;
// Any day's log: plain (today, or not compressed yet) or gzipped.
export const LOG_FILE_RE = /^\d{4}-\d{2}-\d{2}\.jsonl(\.gz)?$/;

let dir = null, keepDays = 7;
let buf = [], bufDay = null, timer = null, writing = false, dropped = 0, lastError = 0;
let log = () => {};
const listeners = [];
// Called with every finished event (even with the file log off): api.<domain> keeps its live traffic numbers this way.
// The second argument is true when the stream listeners below were already told of it.
export const onEvent = (fn) => { listeners.push(fn); };
// Called when an event stream begins to answer. Its event above comes only when the page closes it, hours later perhaps.
const streamListeners = [];
export const onStream = (fn) => { streamListeners.push(fn); };

export function setup({ dataDir, days = 7, enabled = true, logger }) {
  if (logger) log = logger;
  if (!enabled) return;
  dir = path.join(dataDir, 'requests');
  keepDays = Math.max(1, Math.min(90, Number(days) || 7));
  fs.mkdirSync(dir, { recursive: true });
  prune();
  setTimeout(compressOld, 5e3).unref();
  process.on('exit', flushSync);
}

const day = (t) => new Date(t).toISOString().slice(0, 10);

function prune() {
  const cutoff = day(Date.now() - keepDays * 86400e3);
  try {
    for (const f of fs.readdirSync(dir)) if (LOG_FILE_RE.test(f) && f.slice(0, 10) < cutoff) fs.rmSync(path.join(dir, f), { force: true });
  } catch (e) { log(`request log: could not prune: ${e.message}`); }
}

// Gzips every plain day file older than today (UTC), streaming, off the request path. Not
// sphere-kit's gzipOld: that reads the whole file and gzips it synchronously (a 43 MB day
// would stall every request), and it calls a file finished by local midnight and mtime, which
// can catch the current UTC day's file during a quiet spell. If a late write recreated a plain
// file next to its .gz, the new part is appended as a second gzip member (gunzip reads
// concatenated members as one stream), so nothing is overwritten.
let compressing = false;
export async function compressOld() {
  if (!dir || compressing) return 0;
  compressing = true;
  let done = 0;
  try {
    const today = day(Date.now());
    for (const f of fs.readdirSync(dir)) {
      if (!FILE_RE.test(f) || f.slice(0, 10) >= today || f.slice(0, 10) === bufDay) continue;
      const plain = path.join(dir, f), gz = `${plain}.gz`, tmp = `${gz}.${process.pid}.tmp`;
      try {
        const st = fs.statSync(plain);
        await pipeline(fs.createReadStream(plain), zlib.createGzip({ level: 6 }), fs.createWriteStream(tmp, { mode: 0o600 }));
        if (fs.existsSync(gz)) { fs.appendFileSync(gz, fs.readFileSync(tmp)); fs.rmSync(tmp, { force: true }); }
        else fs.renameSync(tmp, gz);
        fs.utimesSync(gz, st.atime, st.mtime);
        fs.rmSync(plain, { force: true });
        done++;
      } catch (e) {
        fs.rmSync(tmp, { force: true });
        log(`request log: could not gzip ${f}: ${e.message}`);
      }
    }
  } catch (e) { log(`request log: gzip pass failed: ${e.message}`); }
  compressing = false;
  return done;
}

// The lines of one day's log (plain or .gz) as an async iterator, without loading it whole.
export function readLog(file) {
  let input = fs.createReadStream(file);
  if (file.endsWith('.gz')) input = input.pipe(zlib.createGunzip());
  return readline.createInterface({ input, crlfDelay: Infinity });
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
  if (bufDay && d !== bufDay) { flushSync(); prune(); setTimeout(compressOld, 60e3).unref(); }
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
// Everything after one of these segments is a key or token (noo's /bridge/<key>, orbi's
// /play/<key>, guest links, invites), right or wrong: a near-miss of a real key is as
// sensitive as the key itself, so it is never written, whatever the answer was.
const SECRET_AFTER = /\/(bridge|play|pass|invite)\/.*$/i;
// `secret(path)` may return true (logged as '/:secret') or a replacement path of its own.
export function cleanPath(rawUrl, secret) {
  let p = String(rawUrl || '').split('?')[0].split('#')[0];
  const hidden = secret?.(p);
  if (hidden) return typeof hidden === 'string' ? hidden : '/:secret';
  p = p.replace(SECRET_AFTER, (_, seg) => `/${seg}/:token`);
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

// How long a request took to answer, ms: the whole of it, but for an event stream the time to its first answer.
export const answerMs = (ev) => (ev['sphere.event_stream'] && Number.isFinite(ev['sphere.upstream_ms'])
  ? ev['sphere.upstream_ms'] : ev.duration_ms);

// The traceparent a site gets: the gateway's span is the parent of whatever the site does.
export const traceparent = (t) => `00-${t.traceId}-${t.spanId}-01`;

// Tells the stream listeners that this request's event stream has begun: the fields its event will have, as far as known.
export function streamBegan(req, { host, status } = {}) {
  const t = req[TRACE];
  if (!t || t.done || t.began) return;
  t.began = true;
  const ev = { time: new Date(t.start).toISOString(), trace_id: t.traceId, 'server.address': host || undefined,
    'http.request.method': safe(req.method, /^[A-Z]{1,16}$/), 'http.response.status_code': status, 'sphere.outcome': t.outcome || undefined,
    'sphere.auth': t.auth, 'sphere.upstream_ms': t.upstreamMs, 'sphere.event_stream': true };
  for (const fn of streamListeners) { try { fn(ev); } catch (e) { log(`request log listener: ${e.message}`); } }
}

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
    'client.address': safe(forwardedIp(req) || req.socket?.remoteAddress, /^[0-9A-Fa-f:.]{2,45}$/),
    'geo.country.iso_code': safe(req.headers['cf-ipcountry'], /^[A-Z0-9]{2}$/),
    'cloudflare.ray': safe(req.headers['cf-ray'], /^[0-9a-f]{8,32}(-[A-Z]{3})?$/),
    'sphere.device': device,
    'sphere.outcome': t.outcome || undefined,
    'sphere.auth': t.auth,
    'sphere.upstream_ms': t.upstreamMs,
    'sphere.websocket': websocket || undefined,
    'sphere.event_stream': t.eventStream,   // duration_ms is how long the page kept it open (src/proxy.js)
    // The attack pattern the full URL (query too) matches, by name only (src/threats.js); signed-out only.
    'sphere.threat': t.auth === 'none' ? classifyUrl(req.url) : undefined,
    'sphere.access_ended': t.accessEnded,   // cut because the visitor's access ended (src/live.js)
    'error.type': t.error || (aborted ? 'client_abort' : undefined),
  };
  for (const fn of listeners) { try { fn(ev, !!t.began); } catch (e) { log(`request log listener: ${e.message}`); } }
  write(ev);
}
