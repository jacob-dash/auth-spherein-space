// Behaviour of Node itself that the gateway relies on. Run it on a new Node version before moving to it.
import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';

// server.js keeps connections open for 120 s but allows only 30 s for a request's headers. That works only while Node
// does not count the idle time between two requests as time spent on headers.
test('an idle kept-alive connection outlives headersTimeout', async () => {
  const server = http.createServer({ connectionsCheckingInterval: 50 }, (req, res) => res.end('ok'));
  server.keepAliveTimeout = 60e3;
  server.headersTimeout = 200;
  server.requestTimeout = 0;
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const get = () => new Promise((resolve, reject) => {
    const rq = http.get({ host: '127.0.0.1', port: server.address().port, agent }, (r) => { r.resume(); r.on('end', () => resolve({ status: r.statusCode, reused: rq.reusedSocket })); });
    rq.on('error', reject);
  });
  try {
    assert.equal((await get()).status, 200);
    await new Promise((r) => setTimeout(r, 1000));
    assert.deepEqual(await get(), { status: 200, reused: true });
  } finally { agent.destroy(); server.closeAllConnections(); server.close(); }
});
