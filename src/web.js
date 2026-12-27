// Web tools behind api.<domain> (scope "web"): read a public page, check a URL, look up DNS.
//
// These run on the PC, so they must never become a way into it or the LAN: every hop of a
// fetch (redirects included) resolves the name first, refuses it when any address is private,
// loopback, link-local or otherwise reserved, and then connects to exactly the address that
// was checked (no second lookup a rebinding DNS server could answer differently). Only
// http/https on the usual ports, 5 redirects, 10 s, 2 MB (decompressed) per fetch. DNS
// lookups go to public resolvers, never the PC's own, so LAN names stay unknown.
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { domainToASCII } from 'node:url';
import zlib from 'node:zlib';

const UA = 'Mozilla/5.0 (compatible; sphere-api/1.0)';
const PORTS = new Set(['', '80', '443', '8080', '8443']);
const MAX_BYTES = 2 * 1024 * 1024;
const TIMEOUT = 10e3;
const MAX_REDIRECTS = 5;

// Two lists: one BlockList holding both kinds matches every IPv4 address against an IPv6 rule
// for ::ffff:0:0/96 (it treats IPv4 as v4-mapped), which would block the whole internet.
const V4 = new net.BlockList(), V6 = new net.BlockList();
for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]]) V4.addSubnet(a, p, 'ipv4');
for (const [a, p] of [['::', 128], ['::1', 128], ['::ffff:0:0', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64],
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]]) V6.addSubnet(a, p, 'ipv6');

export const blocked = (ip) => {
  const fam = net.isIP(ip);
  if (fam === 4) return V4.check(ip, 'ipv4');
  // v4-mapped (::ffff:a.b.c.d) is never needed for a real site: always refused.
  if (fam === 6) return /^::ffff:/i.test(ip) || V6.check(ip, 'ipv6');
  return true;
};

export class WebError extends Error {
  constructor(code, message, status = 422) { super(message); this.code = code; this.status = status; }
}

const HOSTNAME = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
// A name in a certificate as text. A certificate may repeat a field, and Node gives a list then.
export const nameText = (v) => [].concat(v ?? []).join(', ') || null;

export function cleanName(name) {
  const ascii = domainToASCII(String(name || '').trim().replace(/\.$/, '').toLowerCase());
  return ascii && HOSTNAME.test(ascii) ? ascii : null;
}

export function parseUrl(raw) {
  let u;
  try { u = new URL(String(raw || '').trim()); } catch { throw new WebError('bad_url', 'Give a full http:// or https:// URL.', 400); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new WebError('bad_url', 'Only http and https URLs.', 400);
  if (u.username || u.password) throw new WebError('bad_url', 'URLs with a user name or password are not fetched.', 400);
  if (!PORTS.has(u.port)) throw new WebError('bad_url', 'Only ports 80, 443, 8080 and 8443.', 400);
  u.hash = '';
  return u;
}

// The one address this hop may connect to.
async function vet(u) {
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host)) {
    if (blocked(host)) throw new WebError('blocked_address', 'That address is private or reserved.', 403);
    return { address: host, family: net.isIP(host) };
  }
  // Single-label and local-only names (localhost, a LAN device's name) are the LAN by definition.
  if (!host.includes('.') || /\.(localhost|local|lan|internal|home\.arpa)$/i.test(host)) {
    throw new WebError('blocked_address', 'Only public host names.', 403);
  }
  if (!cleanName(host)) throw new WebError('bad_url', 'That host name is not valid.', 400);
  let list;
  try { list = await dns.promises.lookup(host, { all: true, verbatim: true }); } catch {
    throw new WebError('dns_failed', `${host} does not resolve.`, 422);
  }
  if (!list.length || list.some((a) => blocked(a.address))) throw new WebError('blocked_address', `${host} points at a private or reserved address.`, 403);
  return list[0];
}

function decoder(res) {
  const enc = String(res.headers['content-encoding'] || '').trim().toLowerCase();
  const z = enc === 'gzip' || enc === 'x-gzip' ? zlib.createGunzip() : enc === 'deflate' ? zlib.createInflate()
    : enc === 'br' ? zlib.createBrotliDecompress() : null;
  if (!z) return res;
  res.pipe(z);
  res.on('error', (e) => z.destroy(e));
  return z;   // the reader stops at `max` decompressed bytes, so a zip bomb costs at most that
}

function once(u, target, deadline, maxBytes) {
  return new Promise((resolve, reject) => {
    const lib = u.protocol === 'https:' ? https : http;
    const left = deadline - Date.now();
    const late = () => new WebError('timeout', 'The site took too long to answer.', 504);
    if (left <= 0) return reject(late());
    const t0 = performance.now();
    const host = u.hostname.replace(/^\[|\]$/g, '');
    // The deadline is absolute: a socket idle timeout alone lets a site that sends one byte
    // every few seconds hold the request (and a slot of the caller's budget) for hours.
    let onDeadline = () => rq.destroy(late());
    const timer = setTimeout(() => onDeadline(), left);
    const resolveOnce = resolve, rejectOnce = reject;
    resolve = (v) => { clearTimeout(timer); resolveOnce(v); };
    reject = (e) => { clearTimeout(timer); rejectOnce(e); };
    const rq = lib.request({
      protocol: u.protocol, hostname: host, port: u.port || undefined,
      path: u.pathname + u.search, method: 'GET', servername: net.isIP(host) ? undefined : host,
      lookup: (_h, opts, cb) => (opts?.all ? cb(null, [target]) : cb(null, target.address, target.family)),
      headers: { 'user-agent': UA, accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
        'accept-encoding': 'gzip, deflate, br', 'accept-language': 'en' },
      agent: false,
    }, (res) => {
      const ms = Math.round(performance.now() - t0);
      let tls = null;
      if (res.socket.getPeerCertificate) {
        const c = res.socket.getPeerCertificate();
        if (c && c.valid_to) {
          const to = Date.parse(c.valid_to);
          tls = { protocol: res.socket.getProtocol?.() || null, issuer: nameText(c.issuer?.O) || nameText(c.issuer?.CN), subject: nameText(c.subject?.CN),
            valid_from: new Date(Date.parse(c.valid_from)).toISOString(), valid_to: new Date(to).toISOString(),
            days_left: Math.floor((to - Date.now()) / 86400e3), alt_names: String(c.subjectaltname || '').split(', ').map((s) => s.replace(/^DNS:/, '')).filter(Boolean).slice(0, 20) };
        }
      }
      const base = { status: res.statusCode, headers: res.headers, ms, tls, address: target.address };
      if (maxBytes === 0 || (res.statusCode >= 300 && res.statusCode < 400)) { res.resume(); rq.destroy(); return resolve({ ...base, body: Buffer.alloc(0), truncated: false }); }
      const stream = decoder(res);
      const chunks = []; let size = 0, truncated = false;
      stream.on('data', (c) => {
        if (truncated) return;
        size += c.length;
        if (size > maxBytes) { truncated = true; chunks.push(c.subarray(0, c.length - (size - maxBytes))); rq.destroy(); stream.destroy(); finish(); }
        else chunks.push(c);
      });
      let done = false;
      const finish = () => { if (!done) { done = true; resolve({ ...base, body: Buffer.concat(chunks), truncated }); } };
      onDeadline = () => {
        if (chunks.length) { truncated = true; finish(); } else reject(late());
        rq.destroy(); stream.destroy();
      };
      stream.on('end', finish);
      stream.on('close', finish);
      stream.on('error', (e) => (chunks.length ? finish() : reject(new WebError('fetch_failed', `Reading the answer failed: ${e.code || e.message}`, 502))));
    });
    rq.on('error', (e) => reject(e instanceof WebError ? e : new WebError(tlsCode(e) ? 'tls_error' : 'fetch_failed',
      `${tlsCode(e) ? 'TLS failed' : 'Could not connect'}: ${e.code || e.message}`, 502)));
    rq.end();
  });
}
const tlsCode = (e) => /CERT|SSL|TLS|SELF_SIGNED|ALTNAME/i.test(String(e?.code || ''));

// GET a public URL, following redirects (each hop vetted again).
export async function fetchPublic(raw, { maxBytes = MAX_BYTES } = {}) {
  const deadline = Date.now() + TIMEOUT;
  let u = parseUrl(raw);
  const redirects = [];
  for (let hop = 0; ; hop++) {
    const target = await vet(u);
    const r = await once(u, target, deadline, maxBytes);
    if ([301, 302, 303, 307, 308].includes(r.status) && r.headers.location) {
      redirects.push({ url: u.href, status: r.status, ms: r.ms });
      if (hop >= MAX_REDIRECTS) throw new WebError('too_many_redirects', 'More than 5 redirects.', 422);
      let next;
      try { next = new URL(String(r.headers.location), u).href; } catch { throw new WebError('bad_redirect', 'The site redirected to an invalid URL.', 422); }
      u = parseUrl(next);
      continue;
    }
    return { ...r, url: u, redirects };
  }
}

// ---------- HTML to something useful ----------
const NAMED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', ndash: '–', mdash: '—', hellip: '…', copy: '©', reg: '®',
  trade: '™', laquo: '«', raquo: '»', lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', middot: '·', bull: '•', times: '×', deg: '°', euro: '€' };
export function decodeEntities(s) {
  return String(s).replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,8});/gi, (m, e) => {
    if (e[0] === '#') {
      const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return n > 0 && n <= 0x10ffff && !(n >= 0xd800 && n <= 0xdfff) ? String.fromCodePoint(n) : m;
    }
    return NAMED[e.toLowerCase()] ?? m;
  });
}
const squash = (s) => decodeEntities(String(s)).replace(/\s+/g, ' ').trim();
// The value is optional in the pattern so that a name without one is consumed as a match:
// otherwise a long run of name characters is rescanned from every offset (quadratic).
function attrs(tag) {
  const out = {};
  for (const m of tag.matchAll(/([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*("([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g)) {
    if (m[2] === undefined) continue;
    const k = m[1].toLowerCase();
    if (!(k in out)) out[k] = decodeEntities(m[3] ?? m[4] ?? m[5] ?? '');
  }
  return out;
}

function charsetOf(headers, head) {
  const h = /charset=["']?([\w-]+)/i.exec(String(headers['content-type'] || ''))?.[1]
    || /<meta[^>]+charset=["']?([\w-]+)/i.exec(head)?.[1];
  return h ? h.toLowerCase() : 'utf-8';
}
export function bodyText(buf, headers) {
  const cs = charsetOf(headers, buf.subarray(0, 2048).toString('latin1'));
  try { return new TextDecoder(cs).decode(buf); } catch { return buf.toString('utf8'); }
}

const RAW = new Set(['script', 'style']);   // contents are not markup: jumped over
const HIDDEN = new Set(['noscript', 'svg', 'template', 'head', 'iframe', 'object', 'canvas']);   // contents are not page text
const BLOCK = new Set(('br hr p div section article main header footer nav aside li ul ol tr table h1 h2 h3 h4 h5 h6 blockquote pre '
  + 'figure figcaption dd dt dl form').split(' '));
const META_KEYS = ['description', 'keywords', 'author', 'robots', 'generator', 'theme-color'];
const CAPTURE = 2000;   // characters kept of one title, heading or link text before it is cleaned

// One pass over the markup, front to back. The page comes from any site on the internet,
// so the time this takes must grow with its size and nothing else: no pattern here can be
// made to rescan the rest of the document from every tag (lazy `<x[\s\S]*?</x>` patterns
// did, and 200 KB of unclosed "<svg" held the process for 8 s). Every search either moves
// the position past what it found or is remembered as "not in the rest of the page".
export function readHtml(html, base, { maxChars = 20000, links: withLinks = true } = {}) {
  const meta = {}, og = {}, feeds = [], headings = [], links = [], seen = new Set(), out = [];
  let canonical = null, title = null, lang = null, sawHtml = false;
  let titleCap = null, headCap = null, linkCap = null;
  const wantLinks = withLinks;
  const n = html.length, lastGt = html.lastIndexOf('>');

  const closers = new Map();   // tag name -> its closing-tag pattern, or false once none is left
  const closeOf = (name, from) => {
    let re = closers.get(name);
    if (re === false) return -1;
    if (!re) closers.set(name, re = new RegExp(`</${name}\\s*>`, 'gi'));
    re.lastIndex = from;
    const m = re.exec(html);
    if (!m) { closers.set(name, false); return -1; }
    return m.index + m[0].length;
  };
  const keep = (cap, s) => { if (cap.size < CAPTURE) { cap.parts.push(s.slice(0, CAPTURE - cap.size)); cap.size += s.length; } };
  const endLink = () => {
    const l = linkCap; linkCap = null;
    if (!l) return;
    let u; try { u = new URL(l.href, base); } catch { return; }
    if (!['http:', 'https:'].includes(u.protocol)) return;
    u.hash = '';
    if (seen.has(u.href)) return;
    seen.add(u.href);
    links.push({ url: u.href, text: squash(l.parts.join('')).slice(0, 200), external: u.host !== base.host });
    if (links.length >= 200) withLinks = false;
  };

  let i = 0, hiddenUntil = 0, hiddenBy = null;
  while (i < n) {
    const lt = html.indexOf('<', i);
    const end = lt < 0 || lt > lastGt ? n : lt;   // a "<" with no ">" after it opens no tag: the rest is text
    if (end > i) {
      const s = html.slice(i, end), hidden = i < hiddenUntil;
      if (titleCap && (!hidden || hiddenBy === 'head')) keep(titleCap, s);
      if (!hidden) {
        if (headCap) keep(headCap, s);
        if (linkCap) keep(linkCap, s);
        out.push(s);
      }
    }
    if (end === n) break;
    if (html.startsWith('<!--', lt)) {
      const e = html.indexOf('-->', lt + 4);
      if (lt >= hiddenUntil) out.push(' ');
      i = e < 0 ? n : e + 3;
      continue;
    }
    const gt = html.indexOf('>', lt + 1);   // exists: lt < lastGt
    const inner = html.slice(lt + 1, gt);
    i = gt + 1;
    const m = /^(\/?)([a-zA-Z][a-zA-Z0-9:-]*)/.exec(inner);
    if (!m) { if (lt >= hiddenUntil) out.push(' '); continue; }   // <!doctype>, <?xml?>, stray "<...>"
    const closing = m[1] === '/', name = m[2].toLowerCase();
    if (!closing && RAW.has(name)) {
      const e = closeOf(name, gt + 1);
      if (e >= 0) { if (lt >= hiddenUntil) out.push(' '); i = e; continue; }
    }
    if (!closing && lt >= hiddenUntil && HIDDEN.has(name)) {
      // Hidden only when it is closed further on (an optional </head> is often left out).
      const e = closeOf(name, gt + 1);
      if (e >= 0) { hiddenUntil = e; hiddenBy = name; out.push(' '); }
    }
    const hidden = lt < hiddenUntil;
    const inHead = !hidden || hiddenBy === 'head';   // where <title>, <meta> and <link> count

    if (name === 'html' && !closing && !sawHtml) { sawHtml = true; lang = attrs(inner).lang || null; }
    else if (name === 'meta' && !closing && inHead) {
      const a = attrs(inner);
      const key = (a.property || a.name || '').toLowerCase();
      if (key && a.content !== undefined) {
        if (key.startsWith('og:') || key.startsWith('twitter:')) { if (Object.keys(og).length < 24 && !(key in og)) og[key] = a.content.slice(0, 500); }
        else if (META_KEYS.includes(key) && !(key in meta)) meta[key] = a.content.slice(0, 500);
      }
    } else if (name === 'link' && !closing && inHead) {
      const a = attrs(inner), rel = String(a.rel || '').toLowerCase().split(/\s+/);
      let href = null;
      if (a.href) { try { href = new URL(a.href, base).href; } catch { /* not a URL */ } }
      if (href) {
        if (rel.includes('canonical') && !canonical) canonical = href;
        if (rel.includes('alternate') && /rss|atom|feed\+json/i.test(a.type || '') && feeds.length < 10) feeds.push({ url: href, type: a.type, title: a.title || null });
      }
    } else if (name === 'title' && inHead) {
      if (!closing) { if (title === null && !titleCap) titleCap = { parts: [], size: 0 }; }
      else if (titleCap) { title = squash(titleCap.parts.join('')); titleCap = null; }
    } else if (!hidden && (name === 'h1' || name === 'h2' || name === 'h3')) {
      const level = Number(name[1]);
      if (!closing) headCap = { level, parts: [], size: 0 };
      else if (headCap && headCap.level === level) {
        const text = squash(headCap.parts.join(''));
        if (text && headings.length < 60) headings.push({ level, text: text.slice(0, 300) });
        headCap = null;
      }
    } else if (!hidden && name === 'a' && (withLinks || linkCap)) {
      endLink();   // a new <a> ends an unclosed one, as in a browser
      if (!closing && withLinks) {
        const href = attrs(inner).href;
        if (href) linkCap = { href, parts: [], size: 0 };
      }
    }
    if (!hidden) out.push(BLOCK.has(name) ? '\n' : ' ');
  }
  title = title || og['og:title'] || null;
  let text = decodeEntities(out.join(''))
    .replace(/[ \t\f\v ]+/g, ' ').split('\n').map((l) => l.trim()).filter(Boolean).join('\n');
  const words = text ? text.split(/\s+/).length : 0;
  const truncated = text.length > maxChars;
  if (truncated) text = text.slice(0, maxChars);
  return { title, lang, description: meta.description || og['og:description'] || null, canonical, meta, open_graph: og,
    feeds, headings, words, text, text_truncated: truncated, links: wantLinks ? links : undefined };
}

// ---------- DNS ----------
export const DNS_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'CAA', 'SOA', 'SRV'];
const resolver = new dns.promises.Resolver({ timeout: 3000, tries: 2 });
resolver.setServers(['1.1.1.1', '8.8.8.8', '2606:4700:4700::1111']);
export async function lookup(name, type) {
  const host = cleanName(name);
  if (!host) throw new WebError('bad_name', 'Give a domain name such as example.com.', 400);
  const t = String(type || 'A').toUpperCase();
  if (!DNS_TYPES.includes(t)) throw new WebError('bad_type', `type is one of ${DNS_TYPES.join(', ')}.`, 400);
  const t0 = performance.now();
  try {
    const raw = await resolver.resolve(host, t);
    const answers = t === 'TXT' ? raw.map((parts) => parts.join(''))
      : t === 'SOA' ? [raw] : raw;
    return { name: host, type: t, answers, ms: Math.round(performance.now() - t0) };
  } catch (e) {
    if (['ENODATA', 'ENOTFOUND', 'NXDOMAIN'].includes(e.code)) return { name: host, type: t, answers: [], ms: Math.round(performance.now() - t0), note: e.code === 'ENODATA' ? 'no records of that type' : 'no such domain' };
    throw new WebError('dns_failed', `DNS lookup failed: ${e.code || e.message}`, 502);
  }
}
