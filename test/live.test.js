// Connections that stay open and the access behind them (src/live.js), without a gateway. Two gateways: revoke.test.js.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import net from 'node:net';
import { after, test } from 'node:test';
import { createLive } from '../src/live.js';

const servers = [];
after(() => { for (const s of servers) { s.closeAllConnections(); s.close(); } });
// However long a busy PC takes; only what never happens reaches the limit.
async function until(what, cond) {
  for (const end = performance.now() + 60e3; !cond();) {
    assert.ok(performance.now() < end, `never happened: ${what}`);
    await new Promise((r) => setTimeout(r, 5));
  }
}

test('a connection is cut once its access ended, and forgotten when it closes by itself', async () => {
  const live = createLive({ everyMs: 1e6 }), res = [];
  let ok = true;
  const cut = [];
  const server = http.createServer((q, r) => { res.push(r); live.holdStream(r, () => ok, () => cut.push(q.url)); r.write('x'); });
  servers.push(server);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const get = (p) => new Promise((resolve) => { const c = http.get({ port: server.address().port, path: p, agent: false }, (r) => { r.on('error', () => {}); r.once('data', () => resolve(c)); r.on('close', () => { c.done = true; }); }); c.on('error', () => {}); });
  const a = await get('/a'), b = await get('/b');
  live.sweep();
  assert.equal(live.size(), 2);
  a.destroy(); await until('closed by itself', () => live.size() < 2);
  assert.equal(live.size(), 1);
  ok = false; live.kick(); live.kick(); await until('the other one was cut', () => b.done && live.size() === 0);
  assert.deepEqual([live.size(), b.done, cut.join()], [0, true, '/b']);
  live.stop();
});

test('a visitor who left while they were still being checked leaves nothing behind', async () => {
  const live = createLive({ everyMs: 1e6 });
  let held = 0, got = false;
  const server = http.createServer(async (_q, r) => { got = true; await once(r, 'close'); live.holdStream(r, () => true, () => {}); held++; r.end('x'); });
  servers.push(server);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const c = net.connect(server.address().port, '127.0.0.1', () => { c.write('GET / HTTP/1.1\r\nhost: x\r\n\r\n'); });
  await until('the request is being checked', () => got);
  c.destroy();
  await until('the check ended after they left', () => held === 1);
  assert.equal(live.size(), 0);
  live.stop();
});
