// Things that must stay cheap or closed whatever a stranger sends: the page reader's running
// time, whose word is taken for a visitor's address, and enrolment links used once.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { State } from '../src/store.js';
import { forwardedIp, trustedPeers } from '../src/telemetry.js';
import { readHtml } from '../src/web.js';

const dirs = [];
const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-hardening-test-')); dirs.push(d); return d; };
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); });
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

// Milliseconds of processor time this process has used: a busy PC makes the clock run on, not this.
const cpuMs = () => { const c = process.cpuUsage(); return (c.user + c.system) / 1000; };

test('reading a page takes time in step with its size, whatever it holds', () => {
  const base = new URL('https://example.com/');
  const SIZE = 400 * 1024;
  const fill = (unit) => unit.repeat(Math.ceil(SIZE / unit.length)).slice(0, SIZE);
  // Each of these made some pattern rescan the rest of the page from every tag.
  const hostile = {
    'unclosed <svg': fill('<svg '),
    'unclosed <svg>': fill('<svg>'),
    'unclosed <script>': fill('<script>'),
    'unclosed comments': fill('<!-- '),
    'unclosed <a>': fill('<a href="/x">t'),
    'unclosed <title>': fill('<title>'),
    'unclosed <h1>': fill('<h1>'),
    'bare <': fill('<'),
    'bare < then one >': fill('<') + '>',
    'unclosed <meta': fill('<meta '),
    '<meta with a long name': `<meta ${fill('a')}>`,
    '<meta with spaced names': `<meta ${fill('a ')}>`,
    '<meta with unclosed quotes': `<meta ${fill('a="')}>`,
    'unclosed </svg': fill('<svg></svg '),
    'entities': fill('&amp'),
    'nested hidden': fill('<head><svg><noscript>'),
  };
  for (const [name, html] of Object.entries(hostile)) {
    const t0 = cpuMs();
    readHtml(html, base);
    const ms = cpuMs() - t0;
    // A linear pass over 400 KB takes a few ms; the quadratic ones took 8 to 30 s.
    assert.ok(ms < 1500, `${name}: ${Math.round(ms)} ms`);
  }
});

test('the page reader keeps its old answers on ordinary and sloppy markup', () => {
  const base = new URL('https://example.com/dir/page');
  // </head> left out (legal, and what minifiers do): the body text must still be there
  const r = readHtml('<html lang=de><head><title>T</title><meta name=description content="D"><body><p>Hello<p>world', base);
  assert.equal(r.title, 'T');
  assert.equal(r.lang, 'de');
  assert.equal(r.description, 'D');
  assert.ok(r.text.includes('Hello\nworld'));
  // a title inside an svg is not the page's title; og:title stands in when there is none
  const s = readHtml('<meta property="og:title" content="OG"><svg><title>icon</title></svg><p>x</p>', base);
  assert.equal(s.title, 'OG');
  assert.ok(!s.text.includes('icon'));
  // headings and links carry their inner text without the tags; an unclosed <a> ends at the next one
  const l = readHtml('<h2>A <b>bold</b> one</h2><a href="a">first <i>x</i><a href="/b">second</a><a href="a">again</a><a>none</a>', base);
  assert.deepEqual(l.headings, [{ level: 2, text: 'A bold one' }]);
  assert.deepEqual(l.links.map((x) => [x.url, x.text]), [['https://example.com/dir/a', 'first x'], ['https://example.com/b', 'second']]);
  // script and style never reach the text, upper case and spaced closers included
  const c = readHtml('<SCRIPT>var a = "<p>no</p>";</SCRIPT ><style>p{}</style><p>yes &lt;3</p>', base);
  assert.equal(c.text, 'yes <3');
  // a stray "<" is text
  assert.equal(readHtml('1 < 2 and 3', base).text, '1 < 2 and 3');
  assert.equal(readHtml('', base).text, '');
  assert.equal(readHtml('<a href="/x">t</a>', base, { links: false }).links, undefined);
  // at most 200 links
  assert.equal(readHtml(Array.from({ length: 300 }, (_, i) => `<a href="/p${i}">x</a>`).join(''), base).links.length, 200);
});

test('CF-Connecting-IP counts only from the peers named as trusted', () => {
  const req = (peer, ip) => ({ headers: ip ? { 'cf-connecting-ip': ip } : {}, socket: { remoteAddress: peer } });
  // none named: any peer is believed (the default: only the tunnel and this machine reach the port)
  assert.equal(trustedPeers(''), null);
  assert.equal(trustedPeers(undefined), null);
  assert.equal(forwardedIp(req('203.0.113.9', '198.51.100.1'), null), '198.51.100.1');
  assert.equal(forwardedIp(req('203.0.113.9'), null), '');
  const t = trustedPeers('10.42.0.0/16, 127.0.0.1, fd00::/8');
  assert.equal(forwardedIp(req('10.42.0.1', '198.51.100.1'), t), '198.51.100.1');
  assert.equal(forwardedIp(req('::ffff:10.42.3.4', '198.51.100.1'), t), '198.51.100.1');
  assert.equal(forwardedIp(req('127.0.0.1', '198.51.100.1'), t), '198.51.100.1');
  assert.equal(forwardedIp(req('fd00::5', '198.51.100.1'), t), '198.51.100.1');
  // anyone else writing the header is ignored
  assert.equal(forwardedIp(req('10.43.0.1', '198.51.100.1'), t), '');
  assert.equal(forwardedIp(req('203.0.113.9', '198.51.100.1'), t), '');
  assert.equal(forwardedIp(req('::1', '198.51.100.1'), t), '');
  assert.equal(forwardedIp(req(undefined, '198.51.100.1'), t), '');
  // an IPv4 peer is never matched by an IPv6 rule
  assert.equal(forwardedIp(req('10.0.0.1', '198.51.100.1'), trustedPeers('::/0')), '');
  for (const bad of ['nonsense', '10.0.0.0/33', '10.0.0.0/x', 'fd00::/129', '10.0.0.1/-1']) assert.throws(() => trustedPeers(bad), /TRUSTED_PROXIES/, bad);
});

test('an enrolment link in the store is used once, and not after it expires', async () => {
  const st = await State.open({ dataDir: tmp() });
  const hash = sha('token'), old = sha('old');
  st.backend.put('enrolls', hash, { userId: '1', login: 'owner', expiresAt: Date.now() + 60e3 });
  st.backend.put('enrolls', old, { userId: '1', login: 'owner', expiresAt: Date.now() - 1 });
  st.reloaded(st.backend.load());
  assert.equal(st.enrollment(sha('other')), null);
  assert.equal(st.enrollment(old), null, 'expired');
  assert.equal(await st.takeEnrollment(old), false);
  assert.equal(st.enrollment(hash).login, 'owner');
  assert.equal(await st.takeEnrollment(hash), true);
  assert.equal(await st.takeEnrollment(hash), false, 'only once');
  assert.equal(st.enrollment(hash), null);
  st.prune();
  assert.equal(st.counts().enrolls, 0, 'expired ones are cleared out');
  await st.close();
});

test('two instances on one database: an enrolment link written by the script reaches both, and one uses it', async () => {
  // A table both instances write through, with the database deciding who takes a row (as PostgreSQL does).
  const table = new Map(), heard = [];
  const backend = () => ({
    name: 'fake', shared: true,
    load: async () => [...table.values()],
    put: async (k, key, v) => { table.set(`${k} ${key}`, [k, key, v]); },
    del: async (k, key) => { table.delete(`${k} ${key}`); },
    update: async (k, key, v) => (table.has(`${k} ${key}`) ? (table.set(`${k} ${key}`, [k, key, v]), true) : false),
    insert: async (k, key, v) => (table.has(`${k} ${key}`) ? false : (table.set(`${k} ${key}`, [k, key, v]), true)),
    take: async (k, key) => table.delete(`${k} ${key}`),
    close: async () => {},
  });
  const a = await State.open({ backend: backend(), dataDir: tmp() });
  const b = await State.open({ backend: backend(), dataDir: tmp() });
  heard.push(a, b);
  // scripts/enroll.mjs: one row straight into the table, announced to every instance
  const hash = sha('link'), rec = { userId: '1', login: 'owner', expiresAt: Date.now() + 60e3 };
  table.set(`enrolls ${hash}`, ['enrolls', hash, rec]);
  for (const st of heard) st.heard('enrolls', hash, rec);
  assert.ok(a.enrollment(hash) && b.enrollment(hash), 'both know it');
  const took = await Promise.all([a.takeEnrollment(hash), b.takeEnrollment(hash)]);
  assert.deepEqual(took.sort(), [false, true], 'exactly one instance signs the link in');
  assert.equal(a.enrollment(hash), null);
  assert.equal(b.enrollment(hash), null);
  await a.close(); await b.close();
});
