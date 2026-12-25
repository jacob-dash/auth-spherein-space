// The proxy's side towards the sites (src/proxy.js): its own keep-alive pool and the retry of a
// request whose reused connection the site had just closed, the per-upstream breaker and cap on
// waiting requests, and websocket handshakes the visitor leaves.
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { after, afterEach, test } from 'node:test';
import { UPSTREAM, proxyHttp, proxyUpgrade, resetUpstreams } from '../src/proxy.js';

const DEFAULTS = { ...UPSTREAM };
const servers = [];
afterEach(() => { Object.assign(UPSTREAM, DEFAULTS); resetUpstreams(); });
after(() => { for (const s of servers) { s.closeAllConnections?.(); s.close(); } });

const listen = (s) => new Promise((r) => { servers.push(s); s.listen(0, '127.0.0.1', () => r(s.address().port)); });
// Waits for something to happen, however long a busy PC takes; only what never happens reaches the limit.
async function until(what, cond) {
  for (const end = performance.now() + 60e3; !cond();) {
    assert.ok(performance.now() < end, `never happened: ${what}`);
    await new Promise((r) => setTimeout(r, 5));
  }
}

// A gateway stand-in: every request goes to `upstream()` through proxyHttp.
async function front(upstream, obsList = []) {
  const s = http.createServer((req, res) => { const obs = {}; obsList.push(obs); proxyHttp(req, res, upstream(), {}, null, obs); });
  s.on('upgrade', (req, socket, head) => proxyUpgrade(req, socket, head, upstream(), {}, null, {}));
  return listen(s);
}
function get(port, p = '/', { method = 'GET', body, agent = false, timeout = 60e3 } = {}) {
  return new Promise((resolve, reject) => {
    const rq = http.request({ host: '127.0.0.1', port, path: p, method, agent, headers: body ? { 'content-length': Buffer.byteLength(body) } : {} }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: b }));
    });
    rq.setTimeout(timeout, () => rq.destroy(new Error('client timed out')));
    rq.on('error', reject);
    rq.end(body);
  });
}

test('a GET on a kept-alive connection the site just closed is sent again on a fresh one', async () => {
  // The site keeps connections open (no Keep-Alive hint) but drops the second request on any
  // connection without answering: what a site closing an idle connection looks like when the
  // proxy reuses it at the same moment.
  let conns = 0;
  const site = net.createServer((sock) => {
    conns++;
    let n = 0, buf = '';
    sock.on('data', (d) => {
      buf += d;
      while (buf.includes('\r\n\r\n')) {
        buf = buf.slice(buf.indexOf('\r\n\r\n') + 4);
        if (++n === 1) sock.write('HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: keep-alive\r\n\r\nok');
        else { sock.destroy(); return; }
      }
    });
    sock.on('error', () => {});
  });
  const port = await listen(site);
  const obs = [];
  const gw = await front(() => `http://127.0.0.1:${port}`, obs);
  assert.equal((await get(gw)).status, 200);
  const second = await get(gw);
  assert.equal(second.status, 200, 'retried on a new connection');
  assert.equal(second.body, 'ok');
  assert.equal(obs[1].retried, true);
  assert.equal(conns, 2);
  // A POST is never sent twice (its body was already read from the visitor): on the reused
  // second connection it fails; the next one gets a fresh connection.
  assert.equal((await get(gw, '/', { method: 'POST', body: 'x' })).status, 502);
  assert.equal((await get(gw, '/', { method: 'POST', body: 'x' })).status, 200);
  assert.equal(conns, 3);
});

test('kept-alive connections to a site are dropped before the site\'s usual 5 s', () => {
  assert.ok(UPSTREAM.freeSocketMs < 5000);
});

test('one hung site: a capped number wait for it, the rest are refused at once, other sites unaffected', async () => {
  UPSTREAM.maxWaiting = 2;
  let held = 0;
  const hung = http.createServer(() => { held++; });   // never answers
  const hungPort = await listen(hung);
  const fine = http.createServer((_q, r) => r.end('fine'));
  const finePort = await listen(fine);
  let to = hungPort;
  const gw = await front(() => `http://127.0.0.1:${to}`);
  UPSTREAM.answerMs = 600e3;   // the two go on waiting for the whole test
  const waiting = [get(gw, '/', { timeout: 0 }).catch(() => null), get(gw, '/', { timeout: 0 }).catch(() => null)];
  await until('both requests wait at the hung site', () => held === 2);
  const third = await get(gw);
  assert.equal(third.status, 503);
  assert.ok(third.headers['retry-after']);
  assert.match(third.body, /is busy/, 'refused at once: the gateway answered while the two still wait');
  assert.equal(held, 2, 'not sent to the site');
  to = finePort;
  assert.equal((await get(gw)).body, 'fine', 'another upstream still answers');
  hung.closeAllConnections();
  await Promise.all(waiting);
});

test('the breaker opens after failures in a row, answers 503 at once, and closes when a trial succeeds', async (t) => {
  // The breaker reads the time from Date: it stands still here and is moved by hand.
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  UPSTREAM.failures = 3; UPSTREAM.openMs = 300; UPSTREAM.answerMs = 500;
  let answer = false, seen = 0;
  const site = http.createServer((_q, r) => { seen++; if (answer) r.end('back'); });
  const port = await listen(site);
  const gw = await front(() => `http://127.0.0.1:${port}`);
  for (let i = 0; i < 3; i++) assert.equal((await get(gw)).status, 504);
  await until('the site saw all three', () => seen === 3);
  UPSTREAM.answerMs = DEFAULTS.answerMs;
  answer = true;
  t.mock.timers.tick(299);
  const r = await get(gw);
  assert.equal(r.status, 503);
  assert.match(r.body, /upstream_open/);
  assert.equal(seen, 3, 'not sent to the site');
  t.mock.timers.tick(1);
  assert.equal((await get(gw)).body, 'back', 'the trial request goes through');
  assert.equal((await get(gw)).body, 'back', 'closed again');
  assert.equal(seen, 5);
});

test('a refused connection counts as a failure too', async () => {
  UPSTREAM.failures = 2; UPSTREAM.openMs = 10e3;
  const s = net.createServer().listen(0, '127.0.0.1');
  await new Promise((r) => s.once('listening', r));
  const dead = s.address().port;
  await new Promise((r) => s.close(r));
  const gw = await front(() => `http://127.0.0.1:${dead}`);
  assert.equal((await get(gw)).status, 502);
  assert.equal((await get(gw)).status, 502);
  const r = await get(gw);
  assert.equal(r.status, 503);
  assert.match(r.body, /upstream_open/);
});

test('a websocket handshake the visitor leaves does not leave the site\'s socket open', async () => {
  UPSTREAM.upgradeMs = 600e3;   // so that only the visitor leaving can close the site's socket
  const open = new Set();
  let came = 0;
  const site = http.createServer();
  site.on('upgrade', (_req, sock) => {
    open.add(sock); came++;
    // A real site reads its socket and closes it when the other side ends it.
    sock.resume();
    sock.on('end', () => sock.end());
    sock.on('close', () => open.delete(sock));
    sock.on('error', () => {});
    // The site never accepts (before: its socket stayed open until the 15 s handshake limit).
  });
  const port = await listen(site);
  const gw = await front(() => `http://127.0.0.1:${port}`);
  const c = net.connect(gw, '127.0.0.1');
  c.on('error', () => {});
  await new Promise((r) => c.once('connect', r));
  c.write('GET /ws HTTP/1.1\r\nhost: x\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n');
  await until('the handshake reached the site', () => came === 1);
  assert.equal(open.size, 1);
  c.destroy();   // the visitor leaves before the site answered
  await until('the site\'s side was closed', () => open.size === 0);
});
