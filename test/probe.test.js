// The portal's "is this site up" probe (src/probe.js).
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createProbe } from '../src/probe.js';

// A site whose answers per method are given; records what it was asked.
async function site(codes) {
  const seen = [];
  const srv = http.createServer((req, res) => {
    seen.push(`${req.method} ${req.url} ${req.headers.host}`);
    res.writeHead(codes[req.method] ?? 200, { 'content-type': 'text/plain' });
    res.end(req.method === 'HEAD' ? undefined : 'x'.repeat(100_000));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { seen, srv, upstream: `http://127.0.0.1:${srv.address().port}` };
}

test('a site that refuses HEAD with 501 (Python http.server) is up when GET answers', async (t) => {
  const s = await site({ HEAD: 501, GET: 200 });
  t.after(() => s.srv.close());
  const r = await createProbe()({ host: 'models.test', upstream: s.upstream });
  assert.equal(r.up, true);
  assert.deepEqual(s.seen, ['HEAD / models.test', 'GET / models.test']);
});

test('a 405 to HEAD is asked again with GET too', async (t) => {
  const s = await site({ HEAD: 405, GET: 302 });
  t.after(() => s.srv.close());
  assert.equal((await createProbe()({ host: 'a.test', upstream: s.upstream })).up, true);
});

test('HEAD that works is the only request', async (t) => {
  const s = await site({ HEAD: 200 });
  t.after(() => s.srv.close());
  assert.equal((await createProbe()({ host: 'a.test', upstream: s.upstream })).up, true);
  assert.deepEqual(s.seen, ['HEAD / a.test']);
});

test('down: 5xx to HEAD, 5xx to the GET retry, or nothing listening', async (t) => {
  const a = await site({ HEAD: 503 }), b = await site({ HEAD: 501, GET: 500 });
  t.after(() => { a.srv.close(); b.srv.close(); });
  const probe = createProbe();
  assert.equal((await probe({ host: 'a.test', upstream: a.upstream })).up, false);
  assert.deepEqual(a.seen, ['HEAD / a.test']);
  assert.equal((await probe({ host: 'b.test', upstream: b.upstream })).up, false);
  assert.equal((await probe({ host: 'c.test', upstream: 'http://127.0.0.1:1' })).up, false);
});

test('answers are kept, and forget() drops one', async (t) => {
  const s = await site({ HEAD: 200 });
  t.after(() => s.srv.close());
  const probe = createProbe(), x = { host: 'a.test', upstream: s.upstream };
  await probe(x); await probe(x);
  assert.equal(s.seen.length, 1);
  probe.forget('a.test'); await probe(x);
  assert.equal(s.seen.length, 2);
});
