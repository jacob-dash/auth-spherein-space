// Board card "Review 02": a PostgreSQL restart must not take the gateway down.
//   - start-up waits for the database (with backoff) instead of exiting, so a pod started during an outage comes up
//     when the database does, not through CrashLoopBackOff;
//   - while the database is away the instance keeps its records in memory and says the database is unreachable,
//     which /healthz uses to stay ready (every instance is equally deaf then; see src/readiness.js);
//   - when it is back the change feed resumes and the instance is current again.
// Needs a throwaway PostgreSQL (SPHERE_TEST_DATABASE_URL). The outage is a TCP relay in this test that is cut and
// restored, so the database server itself is never stopped.
import assert from 'node:assert/strict';
import net from 'node:net';
import { test } from 'node:test';
import { openPostgres } from '../src/store-pg.js';

const PG = process.env.SPHERE_TEST_DATABASE_URL;
const skip = !PG && 'SPHERE_TEST_DATABASE_URL not set';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, fn, ms = 20e3) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return; await sleep(100); }
  assert.fail(`timed out waiting for ${what}`);
}

// A relay to the test database that can be cut (every connection dropped, the port refusing) and restored.
async function relay() {
  const target = new URL(PG);
  const free = net.createServer();
  await new Promise((r) => free.listen(0, '127.0.0.1', r));
  const port = free.address().port;
  await new Promise((r) => free.close(r));
  const sockets = new Set();
  let server = null;
  const r = {
    url: Object.assign(new URL(PG), { host: `127.0.0.1:${port}` }).toString(),
    async up() {
      server = net.createServer((c) => {
        const s = net.connect(Number(target.port || 5432), target.hostname);
        sockets.add(c); sockets.add(s);
        const drop = () => { c.destroy(); s.destroy(); sockets.delete(c); sockets.delete(s); };
        c.on('error', drop); s.on('error', drop); c.on('close', drop); s.on('close', drop);
        c.pipe(s); s.pipe(c);
      });
      await new Promise((ok) => server.listen(port, '127.0.0.1', ok));
    },
    async cut() {
      const s = server; server = null;
      for (const x of sockets) x.destroy();
      sockets.clear();
      if (s) await new Promise((ok) => s.close(ok));
    },
  };
  return r;
}

test('start-up waits for the database instead of failing', { skip }, async () => {
  const r = await relay();
  const logs = [];
  const opening = openPostgres(r.url, { log: (m) => logs.push(m) });
  let opened = null;
  opening.then((b) => { opened = b; }, (e) => { opened = e; });
  await sleep(1500);
  assert.equal(opened, null, 'still waiting while the database is away (the old code threw ECONNREFUSED here)');
  await r.up();
  const b = await opening;
  try {
    assert.ok(Array.isArray(await b.load()));
    assert.ok(logs.some((m) => /waiting for the database/.test(m)), logs.join('\n'));
  } finally { await b.close(); await r.cut(); }
});

test('an outage: records stay in memory, the database is reported unreachable, and it all resumes', { skip }, async () => {
  const r = await relay();
  await r.up();
  const b = await openPostgres(r.url, {});
  try {
    await until('the change feed', () => b.staleMs() === 0);
    await until('the database answering', () => b.reachable());

    await r.cut();
    await until('the feed to be lost', () => b.staleMs() > 0);
    await until('the database reported unreachable', () => !b.reachable());

    await r.up();
    await until('the database back', () => b.reachable());
    await until('the change feed back', () => b.staleMs() === 0);
  } finally { await b.close(); await r.cut(); }
});
