// The Anubis gate's breaker (src/anubis.js): an Anubis that does not answer is skipped for a
// while instead of making every signed-out request wait out the check first.
import assert from 'node:assert/strict';
import http from 'node:http';
import { after, test } from 'node:test';
import { createAnubis } from '../src/anubis.js';

let asked = 0, mode = 'hang';
const anubis = http.createServer((req, res) => { asked++; if (mode === 'pass') res.end('ok'); });
await new Promise((r) => anubis.listen(0, '127.0.0.1', r));
after(() => { anubis.closeAllConnections(); anubis.close(); });

const gateArgs = () => ({ host: 'pub.test', path: '/', ip: '203.0.113.9', skip: false, open: false, fix: (h) => h, t: {} });
const req = () => ({ method: 'GET', url: '/', headers: { 'user-agent': 'x' } });

test('after failed checks in a row it stops asking, then tries again once', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });   // the breaker reads the time from Date: moved by hand
  const logs = [];
  const a = createAnubis({ url: `http://127.0.0.1:${anubis.address().port}`, hosts: ['pub.test'] }, (m) => logs.push(m),
    { checkMs: 1000, failures: 3, openMs: 300 });
  for (let i = 0; i < 3; i++) assert.equal(await a.gate(req(), {}, gateArgs()), false, 'let through');
  assert.equal(asked, 3);
  t.mock.timers.tick(299);
  for (let i = 0; i < 5; i++) {
    const g = gateArgs();
    assert.equal(await a.gate(req(), {}, g), false);
    assert.equal(g.t.anubis, 'unavailable');
  }
  assert.equal(asked, 3, 'not asked while open, so nothing to wait for');
  assert.ok(logs.some((m) => /3 checks failed in a row/.test(m)));
  t.mock.timers.tick(1);
  mode = 'pass';
  const g = gateArgs();
  assert.equal(await a.gate(req(), {}, g), false);
  assert.equal(g.t.anubis, 'pass', 'the trial check went through');
  assert.equal(asked, 4);
  assert.equal(a.breaker().fails, 0);
});
