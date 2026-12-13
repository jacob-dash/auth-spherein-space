// A small reverse proxy: plain HTTP and websocket upgrades, Host header kept as
// the visitor sent it (the sites check it), hop-by-hop headers dropped.
//
// `extra` is merged over the request headers; `fix(headers)` may rewrite the site's
// response headers (an object as Node parses it: set-cookie is an array) before they
// go back to the visitor. `obs` (optional) is filled in for the request log: upstreamMs
// (time to the site's first answer), error (its error code), status (upgrades only).
import http from 'node:http';
import https from 'node:https';

const HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'te', 'trailer', 'upgrade',
  'proxy-authorization', 'proxy-authenticate']);
// How long a site may take to start answering. Cloudflare gives up at 100 s anyway; past
// that a hung site would only hold the connection open here.
const ANSWER_WAIT = 95e3;
const UPGRADE_WAIT = 15e3;
// How long a request body may go without a byte arriving. Generous: a site reading a big
// upload slowly (music writes 4 GiB files) pauses the body too.
const BODY_IDLE = Number(process.env.SPHERE_AUTH_BODY_IDLE_MS) || 120e3;

function outgoingHeaders(req, extra, upgrade) {
  const h = {};
  for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k)) h[k] = v;
  if (upgrade) { h.connection = 'Upgrade'; h.upgrade = req.headers.upgrade; }
  return Object.assign(h, extra);
}

function target(upstream, req) {
  const u = new URL(upstream);
  const lib = u.protocol === 'https:' ? https : http;
  // 'localhost' resolves to ::1 first in Node; the sites listen on 127.0.0.1.
  const hostname = u.hostname === 'localhost' ? '127.0.0.1' : u.hostname;
  return { lib, opts: { hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: req.url,
    method: req.method, rejectUnauthorized: false } };
}

function responseHeaders(ur, fix) {
  const headers = {};
  for (const [k, v] of Object.entries(ur.headers)) if (!HOP.has(k)) headers[k] = v;
  return fix ? fix(headers) || headers : headers;
}

const timedOut = () => Object.assign(new Error('the site took too long to answer'), { code: 'ETIMEDOUT' });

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
export function proxyHttp(req, res, upstream, extra, fix, obs = {}, errorPage = null) {
  const { lib, opts } = target(upstream, req);
  const t0 = performance.now();
  const bodiless = BODILESS.has(req.method);
  const headers = outgoingHeaders(req, extra, false);
  if (bodiless) delete headers['content-length'];
  const up = lib.request({ ...opts, headers }, (ur) => {
    up.setTimeout(0);   // answering: from here a slow stream (a download, a long poll) is fine
    obs.upstreamMs = Math.round(performance.now() - t0);
    res.writeHead(ur.statusCode, ur.statusMessage, responseHeaders(ur, fix));
    ur.pipe(res);
    // The site died mid-answer (crash, restart, reset): pipe() alone never ends `res`, so the
    // visitor would wait on a half-sent answer for ever. Cut the connection instead: that is
    // also the only honest signal that a Content-Length or chunked body is incomplete.
    ur.on('close', () => { if (!ur.complete) { obs.error ||= 'upstream_truncated'; res.destroy(); } });
    ur.on('error', () => { obs.error ||= 'upstream_truncated'; res.destroy(); });
  });
  up.setTimeout(ANSWER_WAIT, () => up.destroy(timedOut()));
  up.on('error', (e) => {
    obs.error ||= e.code || 'upstream_error';
    if (!res.headersSent) {
      const status = e.code === 'ETIMEDOUT' ? 504 : 502;
      let page = null;
      try { page = errorPage?.(status, e.code || 'upstream_error') || null; } catch { page = null; }
      if (page) {
        res.writeHead(status, { ...page.headers, 'content-type': page.type, 'cache-control': 'no-store' });
        res.end(req.method === 'HEAD' ? undefined : page.body);
        return;
      }
      res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end(`The site behind ${req.headers.host} is not answering (${e.code || e.message}).`);
    } else res.destroy();
  });
  res.on('close', () => { if (!res.writableFinished) up.destroy(); });   // the visitor went away
  if (bodiless) { req.resume(); up.end(); return; }   // never pass a body on: see BODILESS
  // A body that stops arriving (a stalled or deliberately slow upload) would hold both
  // connections forever, since the server has no request timeout (long polls need that).
  const stall = setTimeout(() => {
    obs.error ||= 'body_timeout';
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
}

export function proxyUpgrade(req, socket, head, upstream, extra, fix, obs = {}) {
  const { lib, opts } = target(upstream, req);
  const t0 = performance.now();
  const headers = outgoingHeaders(req, extra, true);
  delete headers['content-length'];   // an upgrade has no body (transfer-encoding is hop-by-hop)
  const up = lib.request({ ...opts, headers });
  up.setTimeout(UPGRADE_WAIT, () => up.destroy(timedOut()));
  up.on('upgrade', (ur, usock, uhead) => {
    up.setTimeout(0);
    obs.upstreamMs = Math.round(performance.now() - t0); obs.status = ur.statusCode;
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
    usock.pipe(socket).pipe(usock);
    usock.on('error', () => socket.destroy());
    socket.on('error', () => usock.destroy());
    usock.on('close', () => socket.destroy());
    socket.on('close', () => usock.destroy());
  });
  up.on('response', (ur) => {   // the site refused the upgrade: relay its answer
    up.setTimeout(0);
    obs.upstreamMs = Math.round(performance.now() - t0); obs.status = ur.statusCode;
    socket.write(`HTTP/1.1 ${ur.statusCode} ${ur.statusMessage}\r\nconnection: close\r\n\r\n`);
    ur.pipe(socket);
  });
  up.on('error', (e) => { obs.error ||= e.code || 'upstream_error'; obs.status ??= 502; socket.destroy(); });
  socket.on('error', () => up.destroy());
  up.end();
}
