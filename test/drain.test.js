// Stopping without dropping what is in flight (src/drain.js), the gateway's SIGTERM path.
import assert from 'node:assert/strict';
import http from 'node:http';
import { test } from 'node:test';
import { createDrain } from '../src/drain.js';

// A promise with its own go(): the tests wait for the thing itself, not for a while a busy PC may exceed.
const signal = () => { let go; const p = new Promise((r) => { go = r; }); return Object.assign(p, { go }); };
function get(port, p, agent) {
  return new Promise((resolve, reject) => {
    const rq = http.request({ host: '127.0.0.1', port, path: p, agent }, (r) => {
      let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: b }));
    });
    rq.on('error', reject);
    rq.end();
  });
}

async function setup(opts) {
  const events = [], reached = signal(), release = signal();
  let drain;
  const server = http.createServer((req, res) => {
    drain.mark(res);
    if (req.url === '/healthz') { res.writeHead(drain.draining ? 503 : 200); return res.end(); }
    if (req.url === '/slow') { reached.go(); return release.then(() => res.end('slow done')); }
    if (req.url === '/hang') return reached.go();   // never ends: cut at the deadline
    res.end('ok');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  drain = createDrain({ server, log: (m) => events.push(m), finish: async () => { events.push('finish'); },
    exit: () => events.push('exit'), ...opts });
  return { server, drain, events, reached, release, port: server.address().port };
}

test('a request running when the stop comes finishes; health says 503; stores close last, then exit', { timeout: 60e3 }, async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });   // the delay ends when the test says so
  const { server, drain, events, reached, release, port } = await setup({ delayMs: 200, waitMs: 600e3 });
  const agent = new http.Agent({ keepAlive: true });
  const slow = get(port, '/slow', agent);
  await reached;
  const stopped = drain.start('SIGTERM');
  assert.equal((await get(port, '/healthz')).status, 503, 'not ready while it drains');
  const during = await get(port, '/x', agent);
  assert.equal(during.status, 200, 'still served during the delay');
  assert.equal(during.headers.connection, 'close', 'and told the connection ends');
  t.mock.timers.tick(200);
  while (server.listening) await new Promise((r) => setImmediate(r));
  assert.deepEqual(events.filter((e) => e === 'finish' || e === 'exit'), [], 'waits for the request still running');
  release.go();
  const r = await slow;
  assert.equal(r.body, 'slow done');
  let over = false;
  stopped.then(() => { over = true; });
  while (!over) { t.mock.timers.tick(100); await new Promise((r) => setImmediate(r)); }   // it looks every 100 ms
  assert.deepEqual(events.slice(-2), ['finish', 'exit']);
  await assert.rejects(get(port, '/x'), 'no longer listening');
  agent.destroy();
});

test('what is still open at the deadline is cut, and the stop still finishes', { timeout: 60e3 }, async () => {
  const { drain, events, reached, port } = await setup({ delayMs: 0, waitMs: 300 });
  const hung = get(port, '/hang').catch((e) => e);
  await reached;
  await drain.start('SIGTERM');   // the request never ends by itself: this returns only because it is cut
  assert.ok(await hung instanceof Error, 'the hung request was cut');
  assert.ok(events.some((e) => /cutting what is still open/.test(e)));
  assert.deepEqual(events.slice(-2), ['finish', 'exit']);
});

test('a second signal changes nothing', async () => {
  const { drain, events } = await setup({ delayMs: 0, waitMs: 100 });
  await Promise.all([drain.start('SIGTERM'), drain.start('SIGINT')]);
  assert.equal(events.filter((e) => e === 'exit').length, 1);
});
