// A small reverse proxy: plain HTTP and websocket upgrades, Host header kept as
// the visitor sent it (the sites check it), hop-by-hop headers dropped.
//
// `extra` is merged over the request headers; `fix(headers)` may rewrite the site's
// response headers (an object as Node parses it: set-cookie is an array) before they
// go back to the visitor.
import http from 'node:http';
import https from 'node:https';

const HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'te', 'trailer', 'upgrade',
  'proxy-authorization', 'proxy-authenticate']);
// How long a site may take to start answering. Cloudflare gives up at 100 s anyway; past
// that a hung site would only hold the connection open here.
const ANSWER_WAIT = 95e3;
const UPGRADE_WAIT = 15e3;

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

export function proxyHttp(req, res, upstream, extra, fix) {
  const { lib, opts } = target(upstream, req);
  const up = lib.request({ ...opts, headers: outgoingHeaders(req, extra, false) }, (ur) => {
    up.setTimeout(0);   // answering: from here a slow stream (a download, a long poll) is fine
    res.writeHead(ur.statusCode, ur.statusMessage, responseHeaders(ur, fix));
    ur.pipe(res);
  });
  up.setTimeout(ANSWER_WAIT, () => up.destroy(timedOut()));
  up.on('error', (e) => {
    if (!res.headersSent) {
      res.writeHead(e.code === 'ETIMEDOUT' ? 504 : 502, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end(`The site behind ${req.headers.host} is not answering (${e.code || e.message}).`);
    } else res.destroy();
  });
  res.on('close', () => { if (!res.writableFinished) up.destroy(); });   // the visitor went away
  req.pipe(up);
}

export function proxyUpgrade(req, socket, head, upstream, extra, fix) {
  const { lib, opts } = target(upstream, req);
  const up = lib.request({ ...opts, headers: outgoingHeaders(req, extra, true) });
  up.setTimeout(UPGRADE_WAIT, () => up.destroy(timedOut()));
  up.on('upgrade', (ur, usock, uhead) => {
    up.setTimeout(0);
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
    socket.write(`HTTP/1.1 ${ur.statusCode} ${ur.statusMessage}\r\nconnection: close\r\n\r\n`);
    ur.pipe(socket);
  });
  up.on('error', () => socket.destroy());
  socket.on('error', () => up.destroy());
  up.end();
}
