// The map in Redis that tells instances of access taken away (src/access-share.js), against a map in memory.
// With real services and two gateways: revoke.test.js.
import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { createAccessShare } from '../src/access-share.js';

const shares = [];
after(() => Promise.all(shares.map((s) => s.stop())));
function instance(name, map, opts = {}) {
  const st = { taken: new Map(), pending: new Set(), foreign: new Map(), adopted: [], retried: 0,
    takeTaken() { const t = this.taken; this.taken = new Map(); return t; }, waiting(id) { return this.pending.has(id); },
    setForeign(p) { this.foreign = p; }, staleMs: () => 0, retryFailed() { this.retried++; }, backend: { queue: () => ({ failing: false }) },
    adopt(e) { this.adopted.push(e); if (st.refuse) return false; st.take(`${e.kind} ${e.key}`, e.fields); return true; },
    take(id, fields) { this.taken.set(id, { fields }); this.pending.add(id); } };
  const shared = { mapSet: async (_m, k, v) => { map.set(k, v); }, mapDel: async (_m, k) => { map.delete(k); }, mapAll: async () => Object.fromEntries(map) };
  const share = createAccessShare({ state: st, shared, instance: name, everyMs: 1e6, ...opts });
  shares.push(share);
  return { st, round: () => share.round() };
}
const at = (map, id) => JSON.parse(map.get(id) || 'null');

test('Redis restarted empty: a removal still waiting is said again', async () => {
  const map = new Map(), a = instance('a', map), b = instance('b', map);
  a.st.take('sessions x', null);
  await a.round(); await b.round();
  assert.ok(b.st.foreign.has('sessions x'));
  map.clear();
  await a.round(); await b.round();
  assert.ok(b.st.foreign.has('sessions x'));
});

test('a removal stands over another instance\'s change of the same record; of two changes the later stands', async () => {
  const map = new Map(), a = instance('a', map), b = instance('b', map);
  a.st.take('members m', null);
  await a.round();
  b.st.take('members m', { hosts: ['x'], reachAt: Date.now() + 5 });   // before b heard of it
  await b.round(); await a.round(); await a.round(); await b.round();
  assert.equal(at(map, 'members m').f, null);
  assert.equal(b.st.foreign.get('members m').fields, null);
  a.st.take('apikeys k', { scopes: ['p'], reachAt: 1 });
  await a.round(); await new Promise((r) => setTimeout(r, 5));
  b.st.take('apikeys k', { scopes: ['q'], reachAt: 2 });
  await b.round(); await a.round(); await a.round();
  assert.deepEqual(at(map, 'apikeys k').f, { scopes: ['q'], reachAt: 2 });
});

test('a change nobody finished is adopted once, and taken out when nothing is left to do', async () => {
  const map = new Map(), b = instance('b', map, { adoptMs: 10 });
  map.set('sessions s', JSON.stringify({ o: 'dead', at: Date.now() - 1000, f: null, done: false }));
  await b.round(); await b.round(); await b.round();
  assert.equal(b.st.adopted.length, 1);
  assert.equal(at(map, 'sessions s').o, 'b');
  b.st.pending.clear();
  await b.round();
  assert.equal(at(map, 'sessions s').done, true);
  b.st.refuse = true;
  map.set('members old', JSON.stringify({ o: 'dead', at: 1, f: { hosts: [], reachAt: 1 }, done: false }));
  await b.round();
  assert.equal(map.has('members old'), false);
});
