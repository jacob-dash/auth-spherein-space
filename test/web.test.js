// The web tools' building blocks: which addresses are off limits, and reading HTML.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { blocked, cleanName, decodeEntities, nameText, parseUrl, readHtml } from '../src/web.js';

test('private, loopback and reserved addresses are blocked; public ones are not', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.4.118', '169.254.169.254', '100.64.0.1', '0.0.0.0',
    '224.0.0.1', '255.255.255.255', '::1', '::', 'fe80::1', 'fd00::1', 'fc00::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '64:ff9b::a00:1',
    '2002:7f00:1::', '2001:db8::1', 'not-an-ip']) assert.ok(blocked(ip), ip);
  for (const ip of ['1.1.1.1', '8.8.8.8', '172.32.0.1', '93.184.216.34', '2606:4700:4700::1111', '2a00:1450:4001::200e']) assert.ok(!blocked(ip), ip);
});

test('host names are checked and punycoded', () => {
  assert.equal(cleanName('Example.COM.'), 'example.com');
  assert.equal(cleanName('bücher.de'), 'xn--bcher-kva.de');
  for (const bad of ['localhost', 'a', '-x.com', 'x..com', 'a b.com', '']) assert.equal(cleanName(bad), null, bad);
});

test('only plain http(s) URLs on the usual ports', () => {
  assert.equal(parseUrl('https://example.com/a#frag').href, 'https://example.com/a');
  for (const bad of ['javascript:alert(1)', 'http://a:b@example.com/', 'http://example.com:6379/', 'gopher://x', '']) {
    assert.throws(() => parseUrl(bad), bad);
  }
});

test('HTML becomes title, meta, headings, text and links', () => {
  const html = `<!doctype html><html lang="en"><head><title> Hello &amp; welcome </title>
    <meta name="description" content="A page"><meta property="og:image" content="/i.png">
    <link rel="canonical" href="/c"><link rel="alternate" type="application/rss+xml" href="/feed.xml" title="Feed">
    <style>.x{}</style><script>var hidden = 1;</script></head>
    <body><nav><a href="/a">A</a> <a href="https://other.org/b#x">B</a> <a href="javascript:x">no</a></nav>
    <h1>Main</h1><p>First&nbsp;line<br>second &#8212; line</p><!-- note --><noscript>nope</noscript></body></html>`;
  const r = readHtml(html, new URL('https://example.com/page'));
  assert.equal(r.title, 'Hello & welcome');
  assert.equal(r.lang, 'en');
  assert.equal(r.description, 'A page');
  assert.equal(r.canonical, 'https://example.com/c');
  assert.equal(r.feeds[0].url, 'https://example.com/feed.xml');
  assert.deepEqual(r.headings, [{ level: 1, text: 'Main' }]);
  assert.ok(r.text.includes('First line\nsecond — line'));
  assert.ok(!/hidden|nope|note|\.x/.test(r.text));
  assert.deepEqual(r.links.map((l) => [l.url, l.external]), [['https://example.com/a', false], ['https://other.org/b', true]]);
  assert.equal(readHtml(html, new URL('https://example.com/'), { maxChars: 5 }).text_truncated, true);
});

test('entities decode without throwing on junk', () => {
  assert.equal(decodeEntities('&lt;a&gt; &#x1F600; &#0; &bogus; &#xD800;'), '<a> \u{1F600} &#0; &bogus; &#xD800;');
});

test('a certificate that repeats a name gives text, not a list', () => {
  assert.equal(nameText(['Org A', 'Org B']), 'Org A, Org B');
  assert.equal(nameText('Org'), 'Org');
  for (const none of [undefined, null, '']) assert.equal(nameText(none), null);
});
