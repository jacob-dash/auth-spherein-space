// Connections that stay open and the access behind them (src/live.js), without a gateway. Two gateways: revoke.test.js.
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { after, test } from 'node:test';
import { createLive } from '../src/live.js';

const servers = [];
after(() => { for (const s of servers) { s.closeAllConnections(); s.close(); } });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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
  a.destroy(); await sleep(100);
  assert.equal(live.size(), 1, 'closed by itself');
  ok = false; live.kick(); live.kick(); await sleep(100);
  assert.deepEqual([live.size(), b.done, cut.join()], [0, true, '/b']);
  live.stop();
});

test('a visitor who left while they were still being checked leaves nothing behind', async () => {
  const live = createLive({ everyMs: 1e6 });
  let held = 0;
  const server = http.createServer(async (_q, r) => { await sleep(150); live.holdStream(r, () => true, () => {}); held++; r.end('x'); });
  servers.push(server);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const c = net.connect(server.address().port, '127.0.0.1', () => { c.write('GET / HTTP/1.1\r\nhost: x\r\n\r\n'); setTimeout(() => c.destroy(), 30); });
  await sleep(500);
  assert.equal(held, 1);
  assert.equal(live.size(), 0);
  live.stop();
});
