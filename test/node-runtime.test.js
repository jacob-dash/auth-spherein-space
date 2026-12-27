// Behaviour of Node itself that the gateway relies on. It checks the Node it runs with, so run it with the version in
// the Dockerfile before moving to that version.
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import test from 'node:test';

const HEADERS_MS = 200;
async function server(t) {
  const s = http.createServer({ connectionsCheckingInterval: 50 }, (req, res) => res.end('ok'));
  s.keepAliveTimeout = 60e3;
  s.headersTimeout = HEADERS_MS;
  s.requestTimeout = 0;
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  t.after(() => { s.closeAllConnections(); s.close(); });
  return s.address().port;
}

// server.js keeps connections open for 120 s but allows only 30 s for a request's headers. That works only while Node
// does not count the idle time between two requests as time spent on headers.
test('an idle kept-alive connection outlives headersTimeout', async (t) => {
  const port = await server(t), agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  t.after(() => agent.destroy());
  const get = () => new Promise((resolve, reject) => {
    const rq = http.get({ host: '127.0.0.1', port, agent }, (r) => { r.resume(); r.on('end', () => resolve({ status: r.statusCode, reused: rq.reusedSocket })); });
    rq.on('error', reject);
  });
  assert.equal((await get()).status, 200);
  await new Promise((r) => setTimeout(r, HEADERS_MS * 5));
  assert.deepEqual(await get(), { status: 200, reused: true });
});

test('headers that never end are cut off by headersTimeout', { timeout: 20e3 }, async (t) => {
  const port = await server(t);
  const answer = await new Promise((resolve, reject) => {
    let b = '';
    const c = net.connect(port, '127.0.0.1', () => c.write('GET / HTTP/1.1\r\nHost: x\r\n'));
    c.on('data', (d) => { b += d; }); c.on('error', reject); c.on('close', () => resolve(b));
  });
  assert.match(answer, /^HTTP\/1\.1 408 /);
});
