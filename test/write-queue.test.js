// src/write-queue.js: the gateway's database writes stay in order and one at a time, and the queue stays
// bounded during an outage (Review 09): merged per record, low-value writes dropped while failing, new
// writes refused when full. No database: `attempt` is a stand-in that can hold the head write.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeQueue } from '../src/write-queue.js';

// A queue whose head write waits until open() and reports "failing" meanwhile (as store-pg's attempt
// does while it retries).
function held(limits) {
  const ran = [];
  let open, gate = new Promise((r) => { open = r; });
  const attempt = async (run, failing) => { failing(true); await gate; return run(); };
  const q = writeQueue({ attempt, limits });
  const w = (meta, result = 'ok') => q.push((v) => { ran.push([meta.op, meta.kind, meta.key, v]); return result; }, meta);
  return { q, w, ran, open: () => open(), reset: () => { gate = new Promise((r) => { open = r; }); } };
}

test('writes run one at a time, in the order they were made', async () => {
  const ran = [];
  let busy = 0;
  const q = writeQueue();
  const ps = [1, 2, 3, 4].map((n) => q.push(async () => {
    busy++; assert.equal(busy, 1, 'never two at once');
    await new Promise((r) => setTimeout(r, 5));
    ran.push(n); busy--; return n;
  }, { op: 'put', kind: 'users', key: `u${n}`, value: n }));
  assert.deepEqual(await Promise.all(ps), [1, 2, 3, 4]);
  assert.deepEqual(ran, [1, 2, 3, 4]);
});

test('a waiting update of the same record takes the newer value; both callers hear when it lands', async () => {
  const h = held();
  const first = h.w({ op: 'put', kind: 'users', key: 'head', value: 0 });   // held at the head
  const a = h.w({ op: 'update', kind: 'sessions', key: 's1', value: { seenAt: 1 } });
  const b = h.w({ op: 'update', kind: 'sessions', key: 's1', value: { seenAt: 2 } });
  assert.equal(h.q.stats().merged, 1);
  h.open();
  await Promise.all([first, a, b]);
  assert.deepEqual(h.ran.map((r) => r.slice(0, 3)), [['put', 'users', 'head'], ['update', 'sessions', 's1']]);
  assert.deepEqual(h.ran[1][3], { seenAt: 2 });
});

test('a delete between two updates keeps all three, in order (no merge across it)', async () => {
  const h = held();
  h.w({ op: 'put', kind: 'users', key: 'head', value: 0 });
  h.w({ op: 'update', kind: 'members', key: 'm', value: 1 });
  h.w({ op: 'del', kind: 'members', key: 'm' });
  h.w({ op: 'update', kind: 'members', key: 'm', value: 2 });
  h.w({ op: 'put', kind: 'members', key: 'm', value: 3 });
  h.open();
  await h.q.idle();
  assert.deepEqual(h.ran.slice(1).map((r) => [r[0], r[3]]), [['update', 1], ['del', undefined], ['update', 2], ['put', 3]]);
  assert.equal(h.q.stats().merged, 0);
});

test('while the database is failing, low-value writes are dropped and security writes are kept', async () => {
  const h = held();
  h.w({ op: 'put', kind: 'users', key: 'head', value: 0 });
  await new Promise((r) => setImmediate(r));                     // the head has started and is failing
  assert.equal(h.q.stats().failing, true);
  const touch = h.w({ op: 'update', kind: 'apikeys', key: 'k', value: { lastUsedAt: 1 }, low: true });
  assert.equal(await touch, true, 'a dropped touch answers at once, as landed');
  const revoke = h.w({ op: 'del', kind: 'sessions', key: 's' });
  const made = h.w({ op: 'put', kind: 'credentials', key: 'c', value: {} });
  const authAt = h.w({ op: 'update', kind: 'sessions', key: 's2', value: { authAt: 1 } });   // not low
  assert.equal(h.q.stats().dropped, 1);
  h.open();
  await Promise.all([revoke, made, authAt]);
  assert.deepEqual(h.ran.map((r) => r[2]), ['head', 's', 'c', 's2']);
});

test('a low-value write is kept when the database is fine', async () => {
  const h = held();
  h.open();                                                      // nothing held: not failing
  await h.w({ op: 'put', kind: 'users', key: 'u', value: 0 });
  await h.w({ op: 'update', kind: 'members', key: 'm', value: { seenAt: 1 }, low: true });
  assert.equal(h.q.stats().dropped, 0);
  assert.equal(h.ran.length, 2);
});

test('sign-in log writes beyond the cap are dropped while degraded', async () => {
  const h = held({ signins: 3 });
  h.w({ op: 'put', kind: 'users', key: 'head', value: 0 });
  await new Promise((r) => setImmediate(r));
  for (let i = 0; i < 10; i++) h.w({ op: 'put', kind: 'signins', key: `e${i}`, value: { i } });
  assert.equal(h.q.stats().dropped, 7);
  h.open();
  await h.q.idle();
  assert.deepEqual(h.ran.slice(1).map((r) => r[2]), ['e0', 'e1', 'e2']);
});

test('a full queue refuses new writes instead of growing', async () => {
  const h = held({ max: 5, soft: 100, signins: 100 });
  h.w({ op: 'put', kind: 'users', key: 'head', value: 0 });      // running: not counted as waiting
  await new Promise((r) => setImmediate(r));
  for (let i = 0; i < 5; i++) h.w({ op: 'put', kind: 'users', key: `u${i}`, value: i });
  await assert.rejects(h.w({ op: 'put', kind: 'users', key: 'u9', value: 9 }), { code: 'QUEUE_FULL' });
  // A write that merges into one already waiting still goes through.
  const merged = h.w({ op: 'put', kind: 'users', key: 'u4', value: 44 });
  assert.equal(h.q.stats().refused, 1);
  h.open();
  await merged;
  await h.q.idle();
  assert.equal(h.ran.at(-1)[3], 44);
  assert.equal(h.q.stats().waiting, 0);
});

test('a failed write rejects all of its callers and the queue goes on', async () => {
  const q = writeQueue();
  let first = true;
  const run = () => { if (first) { first = false; throw new Error('refused'); } return 'ok'; };
  const a = q.push(run, { op: 'put', kind: 'users', key: 'x', value: 1 });
  await assert.rejects(a, /refused/);
  assert.equal(await q.push(run, { op: 'put', kind: 'users', key: 'x', value: 2 }), 'ok');
});

test('an older decision of who may do what, sent again, goes under a newer one that is waiting', async () => {
  let open; const gate = new Promise((r) => { open = r; }), wrote = [];
  const wq = writeQueue({ attempt: async (run) => { await gate; return run(); } });
  const update = (value) => wq.push((v) => { wrote.push(v); }, { op: 'update', kind: 'members', key: 'm', value });
  wq.push(() => {}, { op: 'put', kind: 'users', key: 'x', value: {} });
  await null; await null;
  update({ hosts: ['a'], reachAt: 5 });
  update({ hosts: ['a', 'b'], reachAt: 3, name: 'Sam' });
  update({ seenAt: 9 });
  const last = update({ hosts: ['c'], reachAt: 7 });
  open(); await last;
  assert.deepEqual(wrote, [{ hosts: ['c'], reachAt: 7, name: 'Sam', seenAt: 9 }]);
  update({ hosts: ['a'], reachAt: 9 });
  await update({ hosts: ['a', 'b'], reachAt: 8 });
  assert.deepEqual(wrote[1], { hosts: ['a'], reachAt: 9 });
});
