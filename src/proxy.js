// A small reverse proxy: plain HTTP and websocket upgrades, Host header kept as
// the visitor sent it (the sites check it), hop-by-hop headers dropped.
//
// `extra` is merged over the request headers; `fix(headers)` may rewrite the site's
// response headers (an object as Node parses it: set-cookie is an array) before they
// go back to the visitor. `obs` (optional) is filled in for the request log: upstreamMs
// (time to the site's first answer), error (its error code), status (upgrades only), eventStream
// (true: the answer is a page's event stream; `obs.onEventStream()`, if given, is called as it begins).
//
// Each upstream (host:port, so two sites on one app share it) has its own guard: at most
// UPSTREAM.maxWaiting requests waiting for it to start answering, and a breaker that opens
// after UPSTREAM.failures failures in a row (no connection, no answer in time, reset before
// answering) and then answers at once with 503 for a while, letting one request through
// to try it again. One hung app so cannot tie up the connections every other site needs.
import http from 'node:http';
import https from 'node:https';

const HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'te', 'trailer', 'upgrade',
  'proxy-authorization', 'proxy-authenticate']);
const env = (name, def) => { const n = Number(process.env[name]); return Number.isFinite(n) && n > 0 ? n : def; };
// The knobs, one object so tests can turn them down.
export const UPSTREAM = {
  // How long a site may take to start answering. Cloudflare gives up at 100 s anyway; past
  // that a hung site would only hold the connection open here.
  answerMs: 95e3,
  upgradeMs: 15e3,
  // A new connection to a site: every upstream is on this PC or in the cluster, so a connect
  // that takes seconds means it is not coming.
  connectMs: env('SPHERE_AUTH_CONNECT_MS', 3e3),
  // How long an idle kept-alive connection to a site is kept for reuse. Below the 5 s most
  // servers keep one (Node's default): reusing one the site is just closing gives a reset.
  freeSocketMs: 4e3,
  // Per upstream: requests waiting for its first answer, failures in a row that open the
  // breaker, and how long it stays open (doubling while the trial request keeps failing).
  maxWaiting: env('SPHERE_AUTH_UPSTREAM_MAX_WAITING', 128),
  failures: env('SPHERE_AUTH_UPSTREAM_FAILURES', 5),
  openMs: 5e3,
  maxOpenMs: 30e3,
};
// How long a request body may go without a byte arriving. Generous: a site reading a big
// upload slowly (music writes 4 GiB files) pauses the body too.
const BODY_IDLE = Number(process.env.SPHERE_AUTH_BODY_IDLE_MS) || 120e3;

// Our own pool, not the global agent: kept-alive connections are dropped after
// UPSTREAM.freeSocketMs idle (or the site's own Keep-Alive hint, if shorter).
const agentOpts = () => ({ keepAlive: true, keepAliveMsecs: 1000, maxFreeSockets: 64, scheduling: 'lifo', timeout: UPSTREAM.freeSocketMs });
const AGENTS = { http: new http.Agent(agentOpts()), https: new https.Agent({ ...agentOpts(), rejectUnauthorized: false }) };

function outgoingHeaders(req, extra, upgrade) {
  const h = {};
  for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k)) h[k] = v;
  if (upgrade) { h.connection = 'Upgrade'; h.upgrade = req.headers.upgrade; }
  return Object.assign(h, extra);
}

function target(upstream, req) {
  const u = new URL(upstream);
  const tls = u.protocol === 'https:';
  // 'localhost' resolves to ::1 first in Node; the sites listen on 127.0.0.1.
  const hostname = u.hostname === 'localhost' ? '127.0.0.1' : u.hostname;
  const port = u.port || (tls ? 443 : 80);
  return { lib: tls ? https : http, key: `${u.protocol}//${hostname}:${port}`, agent: tls ? AGENTS.https : AGENTS.http,
    opts: { hostname, port, path: req.url, method: req.method, rejectUnauthorized: false } };
}

function responseHeaders(ur, fix) {
  const headers = {};
  for (const [k, v] of Object.entries(ur.headers)) if (!HOP.has(k)) headers[k] = v;
  return fix ? fix(headers) || headers : headers;
}

const failure = (message, code) => Object.assign(new Error(message), { code });
const timedOut = () => failure('the site took too long to answer', 'ETIMEDOUT');

// ---------- per-upstream guard ----------
const guards = new Map();   // key -> { waiting, fails, openUntil, openMs, trial }
function guardOf(key) {
  let g = guards.get(key);
  if (!g) guards.set(key, (g = { waiting: 0, fails: 0, openUntil: 0, openMs: 0, trial: false }));
  return g;
}
// 'ok' (call done(outcome) once: 'ok' | 'fail' | 'gone'), or why not: 'upstream_open' | 'upstream_busy'.
function enter(key) {
  const g = guardOf(key), now = Date.now();
  let trial = false;
  if (g.openUntil) {
    if (now < g.openUntil || g.trial) return { refused: 'upstream_open', retryMs: Math.max(1000, g.openUntil - now) };
    g.trial = trial = true;   // half open: this one request finds out whether the site is back
  } else if (g.waiting >= UPSTREAM.maxWaiting) return { refused: 'upstream_busy', retryMs: 5000 };
  g.waiting++;
  let settled = false;
  return { done(outcome) {
    if (settled) return;
    settled = true;
    g.waiting--;
    if (trial) g.trial = false;
    if (outcome === 'ok') { g.fails = 0; g.openUntil = 0; g.openMs = 0; return; }
    if (outcome !== 'fail') return;   // the visitor went away: says nothing about the site
    g.fails++;
    if (trial || (!g.openUntil && g.fails >= UPSTREAM.failures)) {
      g.openMs = trial ? Math.min(UPSTREAM.maxOpenMs, (g.openMs || UPSTREAM.openMs) * 2) : UPSTREAM.openMs;
      g.openUntil = Date.now() + g.openMs;
    }
  } };
}
// For /healthz-style views and tests: each upstream's state.
export function upstreamState() {
  const now = Date.now();
  return Object.fromEntries([...guards].map(([k, g]) => [k, { waiting: g.waiting, fails: g.fails, open: g.openUntil > now || g.trial }]));
}
export function resetUpstreams() { guards.clear(); }

// A connection that is not made within UPSTREAM.connectMs fails the request.
function connectDeadline(up) {
  up.once('socket', (sock) => {
    if (!sock.connecting) return;
    const t = setTimeout(() => up.destroy(failure('could not connect to the site in time', 'ECONNTIMEOUT')), UPSTREAM.connectMs);
    sock.once('connect', () => clearTimeout(t));
    up.once('close', () => clearTimeout(t));
  });
}

// Errors that mean a kept-alive connection was already closed by the site when it was reused.
const STALE = new Set(['ECONNRESET', 'EPIPE', 'ECONNABORTED']);

// Methods whose requests carry no body. Many small servers (Python's http.server) never
// read one on a GET, so on a kept-alive upstream socket the "body" would be parsed as a
// second request that never passed the sign-in wall: request smuggling.
const BODILESS = new Set(['GET', 'HEAD', 'OPTIONS']);
// True when a request must not be proxied: a bodiless method (or any upgrade) that says
// it has a body anyway. The caller answers 400.
export function smuggledBody(req, upgrade = false) {
  if (!upgrade && !BODILESS.has(req.method)) return false;
  const cl = req.headers['content-length'];
  return (cl !== undefined && String(cl).trim() !== '0') || req.headers['transfer-encoding'] !== undefined;
}

// `errorPage(status, code)` (optional) may return { type, body, headers? } for the answer sent
// when the site cannot be reached; without it, or when it returns null, a line of plain text.
// Returns take(): stops the site's request so that the caller can answer instead. False when it is too late for that
// (the answer has begun, or the visitor is still sending): then only cutting the connection is left.
export function proxyHttp(req, res, upstream, extra, fix, obs = {}, errorPage = null) {
  const { lib, key, agent, opts } = target(upstream, req);
  const t0 = performance.now();
  const bodiless = BODILESS.has(req.method);
  const headers = outgoingHeaders(req, extra, false);
  if (bodiless) delete headers['content-length'];

  function fail(code, status, extraHeaders = {}) {
    obs.error ||= code;
    if (res.headersSent) return res.destroy();
    let page = null;
    try { page = errorPage?.(status, code) || null; } catch { page = null; }
    if (page) {
      res.writeHead(status, { ...page.headers, ...extraHeaders, 'content-type': page.type, 'cache-control': 'no-store' });
      res.end(req.method === 'HEAD' ? undefined : page.body);
      return;
    }
    res.writeHead(status, { ...extraHeaders, 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end(status === 503 && code === 'upstream_busy' ? `The site behind ${req.headers.host} is busy. Try again in a moment.`
      : `The site behind ${req.headers.host} is not answering (${code}).`);
  }

  const pass = enter(key);
  if (!pass.done) {
    req.resume();
    fail(pass.refused, 503, { 'retry-after': String(Math.ceil(pass.retryMs / 1000)) });
    return () => false;
  }
  let gone = false, stall = null, current = null;
  res.on('close', () => { if (!res.writableFinished) { gone = true; pass.done('gone'); } });   // the visitor went away

  // A bodiless request on a reused connection that the site had just closed is sent again,
  // once, on a fresh one: nothing reached the site, and nothing of it was read from the visitor.
  function attempt(retried) {
    const up = lib.request({ ...opts, agent, headers }, (ur) => {
      up.setTimeout(0);   // answering: from here a slow stream (a download, a long poll) is fine
      pass.done('ok');
      obs.upstreamMs = Math.round(performance.now() - t0);
      // A page's event stream (EventSource, always a GET) stays open as long as the page: how long it took says
      // nothing about the site. A POST answered as a stream ends when the answer is done, so it is no such stream.
      obs.eventStream = (req.method === 'GET' && /^\s*text\/event-stream\s*(;|$)/i.test(ur.headers['content-type'] || '')) || undefined;
      res.writeHead(ur.statusCode, ur.statusMessage, responseHeaders(ur, fix));
      if (obs.eventStream) obs.onEventStream?.();
      ur.pipe(res);
      // The site died mid-answer (crash, restart, reset): pipe() alone never ends `res`, so the
      // visitor would wait on a half-sent answer for ever. Cut the connection instead: that is
      // also the only honest signal that a Content-Length or chunked body is incomplete.
      ur.on('close', () => { if (!ur.complete) { obs.error ||= 'upstream_truncated'; res.destroy(); } });
      ur.on('error', () => { obs.error ||= 'upstream_truncated'; res.destroy(); });
    });
    current = up;
    connectDeadline(up);
    up.setTimeout(UPSTREAM.answerMs, () => up.destroy(timedOut()));
    up.on('error', (e) => {
      if (gone) return;
      if (bodiless && !retried && up.reusedSocket && STALE.has(e.code) && !res.headersSent) { obs.retried = true; attempt(true).end(); return; }
      if (stall) clearTimeout(stall);
      pass.done(res.headersSent ? 'ok' : 'fail');
      fail(e.code || 'upstream_error', e.code === 'ETIMEDOUT' || e.code === 'ECONNTIMEOUT' ? 504 : 502);
    });
    res.on('close', () => { if (!res.writableFinished) up.destroy(); });
    return up;
  }
  function take() {
    if (gone || res.headersSent || !(bodiless || req.complete)) return false;
    gone = true;
    pass.done('gone');
    if (stall) clearTimeout(stall);
    current.destroy();
    return true;
  }
  const up = attempt(false);
  if (bodiless) { req.resume(); up.end(); return take; }   // never pass a body on: see BODILESS
  // A body that stops arriving (a stalled or deliberately slow upload) would hold both
  // connections forever, since the server has no request timeout (long polls need that).
  stall = setTimeout(() => {
    obs.error ||= 'body_timeout';
    gone = true;
    pass.done('gone');
    up.destroy();
    if (!res.headersSent) {
      res.writeHead(408, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', connection: 'close' });
      res.end('The upload stopped arriving.');
    }
    req.destroy();
  }, BODY_IDLE);
  req.on('data', () => stall.refresh());
  req.once('end', () => clearTimeout(stall));
  req.once('close', () => clearTimeout(stall));
  req.pipe(up);
  return take;
}

// Open websocket tunnels (visitor socket -> site socket), so a stopping gateway can wait for
// them and then close them.
const tunnels = new Set();
export const openTunnels = () => tunnels.size;
export function closeTunnels() { for (const [a, b] of tunnels) { a.destroy(); b.destroy(); } tunnels.clear(); }

export function proxyUpgrade(req, socket, head, upstream, extra, fix, obs = {}) {
  const { lib, key, opts } = target(upstream, req);
  const t0 = performance.now();
  const pass = enter(key);
  if (!pass.done) {
    obs.error ||= pass.refused; obs.status = 503;
    socket.end(`HTTP/1.1 503 Service Unavailable\r\nretry-after: ${Math.ceil(pass.retryMs / 1000)}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`);
    return;
  }
  const headers = outgoingHeaders(req, extra, true);
  delete headers['content-length'];   // an upgrade has no body (transfer-encoding is hop-by-hop)
  // A connection of its own: an upgraded socket leaves the pool for good anyway.
  const up = lib.request({ ...opts, agent: false, headers });
  connectDeadline(up);
  up.setTimeout(UPSTREAM.upgradeMs, () => up.destroy(timedOut()));
  // The visitor left before the site answered: drop the attempt, or the site's socket (once
  // it upgrades) would be piped to nothing and stay open.
  // The visitor's socket sits paused until then, and a paused socket never reports its end:
  // read it meanwhile, keeping anything it sends early for the site.
  const left = () => { pass.done('gone'); up.destroy(); };
  const early = [];
  const keep = (d) => early.push(d);
  socket.on('data', keep);
  const ended = () => socket.destroy();
  socket.once('end', ended);
  socket.once('close', left);
  up.on('upgrade', (ur, usock, uhead) => {
    up.setTimeout(0);
    pass.done('ok');
    socket.off('close', left);
    socket.off('data', keep);
    socket.off('end', ended);
    socket.pause();
    obs.upstreamMs = Math.round(performance.now() - t0); obs.status = ur.statusCode;
    if (socket.destroyed) { usock.destroy(); return; }
    usock.setTimeout(0);
    const lines = [`HTTP/1.1 ${ur.statusCode} ${ur.statusMessage}`];
    // Upgrade answers keep their Connection/Upgrade headers; only `fix` may drop anything.
    const headers = {};
    for (const [k, v] of Object.entries(ur.headers)) headers[k] = v;
    for (const [k, v] of Object.entries(fix ? fix(headers) || headers : headers)) {
      for (const one of Array.isArray(v) ? v : [v]) lines.push(`${k}: ${one}`);
    }
    socket.write(lines.join('\r\n') + '\r\n\r\n');
    if (uhead?.length) socket.write(uhead);
    if (head?.length) usock.write(head);
    for (const d of early) usock.write(d);
    const pair = [socket, usock];
    tunnels.add(pair);
    usock.pipe(socket).pipe(usock);
    usock.on('error', () => socket.destroy());
    socket.on('error', () => usock.destroy());
    usock.on('close', () => { tunnels.delete(pair); socket.destroy(); });
    socket.on('close', () => { tunnels.delete(pair); usock.destroy(); });
  });
  up.on('response', (ur) => {   // the site refused the upgrade: relay its answer
    up.setTimeout(0);
    pass.done('ok');
    socket.off('data', keep);
    obs.upstreamMs = Math.round(performance.now() - t0); obs.status = ur.statusCode;
    if (socket.destroyed) { ur.destroy(); return; }
    socket.write(`HTTP/1.1 ${ur.statusCode} ${ur.statusMessage}\r\nconnection: close\r\n\r\n`);
    ur.pipe(socket);
  });
  up.on('error', (e) => {
    if (socket.destroyed) return pass.done('gone');
    pass.done('fail');
    obs.error ||= e.code || 'upstream_error'; obs.status ??= 502; socket.destroy();
  });
  socket.on('error', () => up.destroy());
  up.end();
}
