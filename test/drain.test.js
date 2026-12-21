// Stopping without dropping what is in flight (src/drain.js), the gateway's SIGTERM path.
import assert from 'node:assert/strict';
import http from 'node:http';
import { test } from 'node:test';
import { createDrain } from '../src/drain.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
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
  const events = [];
  let drain;
  const server = http.createServer((req, res) => {
    drain.mark(res);
    if (req.url === '/healthz') { res.writeHead(drain.draining ? 503 : 200); return res.end(); }
    if (req.url === '/slow') return setTimeout(() => res.end('slow done'), 400);
    if (req.url === '/hang') return;   // never ends: cut at the deadline
    res.end('ok');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  drain = createDrain({ server, log: (m) => events.push(m), finish: async () => { events.push('finish'); },
    exit: () => events.push('exit'), ...opts });
  return { server, drain, events, port: server.address().port };
}

test('a request running when the stop comes finishes; health says 503; stores close last, then exit', async () => {
  const { drain, events, port } = await setup({ delayMs: 200, waitMs: 3000 });
  const agent = new http.Agent({ keepAlive: true });
  const slow = get(port, '/slow', agent);
  await sleep(50);
  const stopped = drain.start('SIGTERM');
  assert.equal((await get(port, '/healthz')).status, 503, 'not ready while it drains');
  const during = await get(port, '/x', agent);
  assert.equal(during.status, 200, 'still served during the delay');
  assert.equal(during.headers.connection, 'close', 'and told the connection ends');
  const r = await slow;
  assert.equal(r.body, 'slow done');
  await stopped;
  assert.deepEqual(events.slice(-2), ['finish', 'exit']);
  await assert.rejects(get(port, '/x'), 'no longer listening');
  agent.destroy();
});

test('what is still open at the deadline is cut, and the stop still finishes', async () => {
  const { drain, events, port } = await setup({ delayMs: 0, waitMs: 300 });
  const hung = get(port, '/hang').catch((e) => e);
  await sleep(50);
  const t0 = Date.now();
  await drain.start('SIGTERM');
  assert.ok(Date.now() - t0 < 1500);
  assert.ok(await hung instanceof Error, 'the hung request was cut');
  assert.ok(events.some((e) => /cutting what is still open/.test(e)));
  assert.deepEqual(events.slice(-2), ['finish', 'exit']);
});

test('a second signal changes nothing', async () => {
  const { drain, events } = await setup({ delayMs: 0, waitMs: 100 });
  await Promise.all([drain.start('SIGTERM'), drain.start('SIGINT')]);
  assert.equal(events.filter((e) => e === 'exit').length, 1);
});
