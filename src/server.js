// sphere-auth: one sign-in for every *.spherein.space site.
//
// The Cloudflare tunnel sends every hostname here (127.0.0.1:8700). Requests for
// auth.spherein.space are the portal itself; every other host is proxied to the
// site's own local port. When the visitor holds a portal session, the proxied
// request carries a signed X-Sphere-Auth header (src/assertion.js) the site can
// trust instead of asking for its own sign-in. Per-site mode:
//   sso      pass through either way: signed in here -> header; not -> the site
//            works for anyone, as before (News: the public map)
//   enforce  nothing reaches the site without a portal session, except the paths
//            in its `open` list (home-screen manifest, icons): visitors land on the
//            portal's sign-in page instead of the site's own
//   public   no header, no wall (status page, the party chat relay)
// A site's `login` paths (its own sign-in page and "Sign in with GitHub" start) go
// to the portal's sign-in page while the visitor has no portal session, so every
// site signs in the same way. With a session they pass through untouched, so a site
// that does not trust X-Sphere-Auth yet can still finish its own sign-in.
// A site's `passHeaders` lists the X-Sphere-* headers its own clients send it (the Sphere hub's
// key, fleet and client credentials); every other x-sphere-* header a visitor sends is deleted.
//
// Signing in: a security key alone (discoverable credential + PIN), or GitHub and
// then the security key. GitHub alone only works until the first key is registered.
// Devices that cannot take a key (a TV, a phone) sign in with another device: they
// show a code, and a browser already signed in with a key approves it at /link.
//
// Guest links let someone else into one site only, for a set time: the portal makes
// https://<site>/.sphere/pass/<token>, and opening it leaves a host-only cookie on that
// site. The site then gets X-Sphere-Auth as if you were signed in (sites only trust your
// GitHub id), marked amr ["guest"] and login "guest". Turning the link off in the portal
// stops it on the next request. A guest never gets a portal session or any other site.
// Only sites marked "guests": true can be shared, and the verifiers in clients/ turn
// guests away unless the site asks for them.
//
// A guest link may cover several sites: it then opens on the portal (/pass/<token>), which
// links to each site's own /.sphere/pass/<token>.
//
// People (members) are guests with a name and a passkey of their own: the portal adds them
// with a chosen set of sites (only "guests": true ones) and an optional end date, and hands
// out a one-time invite link (/invite/<token>) where they make the passkey. They sign in on
// the same page as you; the sites get the same assertion a guest link gives (your GitHub id,
// amr ["guest", "member"], login "guest"), and nothing else on the portal is theirs.
//
// API keys (made in the portal) open api.<domain>, which this process answers itself:
// see src/api.js.
//
// Cross-site requests (a POST, or a websocket, whose Origin is not the site itself) go
// through without the visitor's identity: every site shares the portal cookie, so one
// site with a script-injection bug could otherwise act as you on all the others.
//
// Every request is logged as one structured event and gets a fresh W3C traceparent for the
// site, its trace id returned as X-Request-Id (src/telemetry.js; `requestLog` in the config).
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { createApprovals } from './approval.js';
import { HEADER, signV2 } from './assertion.js';
import { closeTunnels, openTunnels, proxyHttp, proxyUpgrade, smuggledBody } from './proxy.js';
import { createDrain } from './drain.js';
import { DATA_DIR, State, discord, github, keyCheckedAt, signingKeys } from './store.js';
import { openShared } from './shared.js';
import { attacksPage, downPage, invitePage, linkPage, loginPage, memberPage, passLandingPage, passPage, portalPage } from './pages.js';
import { createAttacks } from './attacks.js';
import { SCOPES, createApi } from './api.js';
import { createAnubis } from './anubis.js';
import { createSecurity, crossSiteFetch, plain } from './security.js';
import { buildConfig, describeDiff, diffConfig, revOf, watchConfig } from './config.js';
import { createAccessShare } from './access-share.js';
import { createLive } from './live.js';
import { createPeerCheck } from './peers.js';
import { createProbe } from './probe.js';
import { portalReadiness, STALE_MS } from './readiness.js';
import { buildInfo } from './sphere-kit.js';
import { createErrors, pgStore } from './sphere-errors.js';
import * as telemetry from './telemetry.js';
import { TRACE, TRACE_HEADERS } from './telemetry.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const BUILD = buildInfo(ROOT);
// The config (src/config.js). `C` is the one live reference: a reload builds a whole new one
// beside it and swaps it in one assignment, so code must read C.x when it runs, never keep a
// copy of a value from it. A request takes C once where it must see one config throughout.
const CONFIG_FILE = path.resolve(process.env.SPHERE_AUTH_CONFIG || path.join(ROOT, 'sphere.config.json'));
let C = buildConfig(fs.readFileSync(CONFIG_FILE, 'utf8'));
for (const n of C.notes) console.log(new Date().toISOString(), n);
const configState = { loadedAt: Date.now(), rev: C.rev, error: null };
// Bound at start (RESTART_ONLY in src/config.js): a reload keeps these as they are.
const AUTH = C.auth;
const ORIGIN = C.origin;
const RP_ID = C.domain;
const DOMAIN = C.domain;
const API = C.api;
// Whether this visitor (a session, a member or a guest) may be signed in on this site.
// Guests never are where requireAmr is set, whatever else their amr holds.
function amrOk(site, v) {
  if (!site.requireAmr) return true;
  const amr = Array.isArray(v?.amr) ? v.amr : [];
  return !amr.includes('guest') && site.requireAmr.some((a) => amr.includes(a));
}
const SIGNER = signingKeys();
console.log(new Date().toISOString(), `signing with key ${SIGNER.kid}${SIGNER.accepted.length ? `; also accepted: ${SIGNER.accepted.join(', ')}` : ''}`);
// The seal on device approvals kept in the shared store (src/approval.js).
const approvals = createApprovals(SIGNER.privateKey);
const assertion = (site, s) => signV2(SIGNER.privateKey, { sub: s.userId, login: s.login, host: site.host.toLowerCase(), amr: s.amr });
// Records that last (keys, sessions, guest links, people, API keys): src/store.js.
const state = await State.open({ log });
// Unhandled errors, one row per problem, in this gateway's own database (docs/errors.md). Never their text: it could name
// a visitor. Without PostgreSQL nothing is recorded.
const errors = createErrors({ app: 'auth', store: state.backend.query ? pgStore(state.backend.query) : null, messages: false, root: ROOT, build: BUILD.commit });
errors.start();
// What lasts minutes (sign-in flows, device codes) and the rate-limit counters: src/shared.js.
const { shared, limits } = await openShared({ log });
// Open websockets, streams and downloads, cut when the access they were opened with ends (src/live.js).
const live = createLive({ log });
state.onAccess = live.kick;
// What is taken away here, told to the other instances through Redis too (src/access-share.js).
const accessShare = shared.remote ? createAccessShare({ state, shared, log, privateKey: SIGNER.privateKey, instance: crypto.randomBytes(8).toString('hex') }) : null;
await accessShare?.round();   // what was taken away while this instance was not running
// The store could not take or confirm something a sign-in depends on: the visitor gets a 503
// and tries again, never a half-made sign-in.
class Busy extends Error {
  constructor(message, shown = 'Sign-in is briefly unavailable. Try again in a moment.') { super(message); this.shown = shown; }
}
const kv = Object.fromEntries(['get', 'set', 'del', 'take'].map((op) => [op, async (...a) => {
  try { return await shared[op](...a); } catch (e) { throw new Busy(`shared store: ${e.message}`); }
}]));
// A new session or key counts once the store has it. At once for state.db; a database on
// another machine may be away, and then the session is taken back.
async function saved(token) {
  if (await state.durable()) return;
  if (token) state.endSession(token);
  throw new Busy('the database did not confirm the write');
}
// The same for something being ended or removed. It stays queued and is applied when the
// database is back, but the visitor must not be told it is done while other instances
// still honour it.
async function settled(what) {
  if (await state.durable()) return;
  throw new Busy(`${what}: not confirmed by the database yet (queued)`, 'That could not be confirmed yet. Try again in a moment.');
}

const SESSION = '__Secure-sphere';
const FLOW = '__Host-sphere-flow';
const FLOW_TTL = 10 * 60e3;
// A flow: { exp, oauthState?, challenge?, pending?: {id, login}, rd }, kept in the shared store
// as "flow:<id>" with the id in the flow cookie.
const DEVICE = '__Host-sphere-device';
const DEVICE_TTL = 10 * 60e3;
// Codes started in ten minutes, over every address. One address gets 10 (and 3 waiting), so
// this only bites a flood from hundreds of addresses; it bounds what the store must hold
// (about 300 bytes each) and is high enough that such a flood cannot easily shut real devices out.
const DEVICES_MAX = 5000;
const DEVICES_PER_IP = 3;
// A waiting device, in the shared store: "dev:<code>" -> { poll (hash of the device's cookie), exp, rd,
// ua, ip, from, country, approved?: {userId, login, by} }; "devpoll:<that hash>" -> its code;
// "devfrom:<address>" -> the codes one address has waiting. An approved record also carries `seal`
// (src/approval.js): the store may be shared with other things, so `approved` alone is never believed.
// A device signed in with a code gets a shorter session than a key does (C.deviceSessionDays).
const HSTS = 'max-age=31536000; includeSubDomains';
// Guest links. __Host-: set by the site's own host, never shared with another subdomain.
const PASS = '__Host-sphere-pass';
const PASS_PATH = '/.sphere/pass/';
const PASS_HOURS = [1, 24, 24 * 7, 24 * 30];
const PASSES_MAX = 50;
const PASS_AHEAD = 90 * 86400e3;                 // a link can be extended to at most this far from now
// The cookie outlives the link on purpose (400 days is the most a browser keeps one): the record decides when
// access ends, so a link that is extended goes on working for whoever already opened it.
const PASS_COOKIE = 400 * 86400;
// People (members) and their invites; API keys.
const MEMBER_DAYS = [0, 7, 30, 90, 365];         // 0: no end date
const MEMBERS_MAX = 50;
const INVITE_TTL = 7 * 86400e3;
const APIKEY_DAYS = [0, 30, 90, 365];
const APIKEYS_MAX = 25;

const STATIC = {
  '/static/app.js': ['public/app.js', 'text/javascript'],
  '/static/attacks.js': ['public/attacks.js', 'text/javascript'],   // the live attack view (/attacks)
  '/static/tv.js': ['public/tv.js', 'text/javascript'],   // shared TV / remote support (generated from clients/tv.js)
  '/static/sphere-ui.css': ['public/sphere-ui.css', 'text/css'],   // shared tokens (generated from clients/sphere-ui.css)
  '/static/style.css': ['public/style.css', 'text/css'],
  '/static/webauthn.js': ['node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js', 'text/javascript'],
  '/static/logo-192.png': ['assets/logo-192.png', 'image/png'],
  '/static/favicon-32.png': ['assets/favicon-32.png', 'image/png'],
  '/static/favicon-64.png': ['assets/favicon-64.png', 'image/png'],
  '/static/apple-touch-icon.png': ['assets/apple-touch-icon.png', 'image/png'],
  '/favicon.ico': ['assets/favicon-32.png', 'image/png'],
};
// The portal's own files, kept in memory: they are asked for on every sign-in page, and a
// read from disk on each request blocks every site's traffic for as long as the disk takes.
// A changed file (a deploy restarts anyway; this is for working on the pages) is picked up
// within 5 s, looked at in the background.
const staticCache = new Map();   // file -> { body, m, checked, busy }
function staticFile(f) {
  const full = path.join(ROOT, f);
  let c = staticCache.get(f);
  if (!c) { c = { body: fs.readFileSync(full), m: fs.statSync(full).mtimeMs, checked: Date.now(), busy: false }; staticCache.set(f, c); }
  else if (!c.busy && Date.now() - c.checked > 5000) {
    c.busy = true;
    fs.promises.stat(full).then(async (st) => { if (st.mtimeMs !== c.m) { c.body = await fs.promises.readFile(full); c.m = st.mtimeMs; } })
      .catch(() => { /* keep what we have */ }).finally(() => { c.checked = Date.now(); c.busy = false; });
  }
  return c.body;
}
const SECURITY = {
  'content-security-policy': "default-src 'self'; img-src 'self' https://avatars.githubusercontent.com data:; object-src 'none'; "
    + "frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://github.com",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'same-origin',
  // No other window keeps a handle on the portal's pages, and only spherein.space pages may
  // load its files (a site's wall page uses the portal's stylesheet and mark).
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-site',
  // Security keys and passkeys here only; nothing else a page could ask the browser for.
  'permissions-policy': 'publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), '
    + 'geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), hid=(), display-capture=(), browsing-topics=()',
  'strict-transport-security': HSTS,
  'cache-control': 'no-store',
  'cdn-cache-control': 'no-store',
  'x-robots-tag': 'noindex, nofollow',
};

// ---------- small helpers ----------
function cookieList(req) {
  const out = [];
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    let value = part.slice(i + 1).trim();
    // A malformed value (a stray %) stays as sent: it must never throw.
    try { value = decodeURIComponent(value); } catch { /* keep it raw */ }
    out.push([part.slice(0, i).trim(), value]);
  }
  return out;
}
// First one wins. Fine for __Host- cookies (only this host can set them); the portal's own
// session cookie goes through cookieValues instead.
function cookies(req) {
  const out = Object.create(null);
  for (const [name, value] of cookieList(req)) if (!(name in out)) out[name] = value;
  return out;
}
// Every value sent under a name. Another subdomain can set a cookie with the session's name
// for a more specific path, which the browser then sends first: that must not hide the real one.
// Only token-shaped values (32 random bytes, base64url: 43 characters) count, and up to 32 of
// them, so a pile of junk cookies planted on narrower paths cannot push the real one out.
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;
const cookieValues = (req, name) => cookieList(req).filter(([n, v]) => n === name && TOKEN_SHAPE.test(v)).map(([, v]) => v).slice(0, 32);
function setCookie(res, name, value, { maxAge, domain } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'Secure', 'HttpOnly', 'SameSite=Lax'];
  if (domain) parts.push(`Domain=${domain}`);
  if (maxAge !== undefined) parts.push(`Max-Age=${maxAge}`);
  const prev = res.getHeader('set-cookie') || [];
  res.setHeader('set-cookie', [...prev, parts.join('; ')]);
}
// How long an address (or the account it named) is still locked out of signing in, in seconds,
// for the request that was turned away: its 429 says so in Retry-After.
const lockedFor = new WeakMap();
function send(res, status, body, type = 'text/html; charset=utf-8', extra = {}) {
  const wait = status === 429 && res.req ? lockedFor.get(res.req) : 0;
  res.writeHead(status, { ...SECURITY, 'content-type': type, ...(wait ? { 'retry-after': String(wait) } : {}), ...extra });
  res.end(body);
}
const json = (res, status, obj) => send(res, status, JSON.stringify(obj), 'application/json');
const redirect = (res, to) => { res.writeHead(303, { ...SECURITY, location: to }); res.end(); };
// The visitor's address. CF-Connecting-IP is whatever the peer wrote, so with
// SPHERE_AUTH_TRUSTED_PROXIES set (addresses or CIDRs, comma separated: where the tunnel's
// connector reaches this port from) it only counts from those peers; from anyone else the
// header is ignored and the peer's own address is used. Unset: any peer is believed, which
// is right only while nothing but the tunnel and this machine can reach the port.
const TRUSTED = telemetry.trustedPeers(process.env.SPHERE_AUTH_TRUSTED_PROXIES);
const forwardedIp = (req) => telemetry.forwardedIp(req, TRUSTED);
const clientIp = (req) => String(forwardedIp(req) || req.socket.remoteAddress || '');
// Who a rate limit counts: the address, or for IPv6 its /64, since one connection
// usually holds a whole /64 and could otherwise use a fresh address for every request.
function addrKey(req) {
  const ip = clientIp(req).slice(0, 80).replace(/%.*$/, '').replace(/^::ffff:(?=\d+\.)/i, '');
  if (!ip.includes(':')) return ip;
  const [head, tail] = ip.split('::');
  const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  return groups.slice(0, 4).map((g) => (parseInt(g, 16) || 0).toString(16)).join(':') + '::/64';
}

// A JSON object from the request body. Anything else that parses (null, a number, a list)
// is refused here, so no handler has to wonder what `body.x` does on it; and the body has
// 15 s to arrive, since the server itself has no request timeout (long polls need that).
const BODY_WAIT = 15e3;
function readJson(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    const timer = setTimeout(() => { reject(new Error('body took too long')); req.destroy(); }, BODY_WAIT);
    const fail = (e) => { clearTimeout(timer); reject(e); };
    req.on('data', (c) => { size += c.length; if (size > limit) { fail(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => {
      clearTimeout(timer);
      try {
        const v = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error('not a JSON object');
        resolve(v);
      } catch (e) { reject(e); }
    });
    req.on('error', fail);
    req.on('close', () => fail(new Error('closed')));
  });
}

// Only https URLs on the portal or a known site may be returned to after signing in.
function safeReturn(rd) {
  try {
    const u = new URL(String(rd || ''));
    if (u.protocol === 'https:' && (u.hostname === AUTH || C.sites.has(u.hostname)) && !u.username && !u.port) return u.href;
  } catch { /* fall through */ }
  return `${ORIGIN}/`;
}

// "Nova" for a return address on nova.spherein.space; nothing for the portal itself.
function siteName(rd) {
  try { return C.sites.get(new URL(String(rd)).hostname)?.name || null; } catch { return null; }
}

function sessionOf(req) {
  for (const token of cookieValues(req, SESSION)) {
    const s = state.session(token);
    if (s && C.allowed.has(s.userId)) return { ...s, token };
  }
  return null;
}

// A person you added (People in the portal), signed in with their own passkey. Never an owner
// session: their user id is "m:<id>", which C.allowed never holds.
function memberOf(req) {
  for (const token of cookieValues(req, SESSION)) {
    const s = state.session(token);
    if (!s || !s.userId.startsWith('m:')) continue;
    const m = state.member(s.userId.slice(2));
    if (m && C.allowed.has(m.owner)) return { ...s, token, member: m };
  }
  return null;
}
// What a member is on one site: a guest (sites already limit guests), if the site is theirs.
// `sitecfg`: the entry the request was routed by (never looked up again: a reload may have
// replaced it since, and one request must not mix two configs).
function memberOn(req, host, sitecfg) {
  if (!sitecfg?.guests) return null;
  const ms = memberOf(req);
  if (!ms || !ms.member.hosts.includes(host)) return null;
  state.touchMember(ms.member);
  return { userId: ms.member.owner, login: 'guest', amr: ['guest', 'member'], member: ms.member.id, token: ms.token };
}
// Sites a member may open right now (shareable, not hidden).
const memberSites = (m) => m.hosts.map((h) => C.sites.get(h)).filter((x) => x && x.guests && !x.hidden);

const FLOW_ID = /^[A-Za-z0-9_-]{32}$/;
const flowIds = new WeakMap();   // a flow as read from the store -> its id
function flowId(req) {
  const id = cookies(req)[FLOW];
  return typeof id === 'string' && FLOW_ID.test(id) ? id : null;
}
async function startFlow(res, data) {
  const id = crypto.randomBytes(24).toString('base64url');
  const f = { ...data, exp: Date.now() + FLOW_TTL };
  await kv.set(`flow:${id}`, f, FLOW_TTL);
  setCookie(res, FLOW, id, { maxAge: FLOW_TTL / 1000 });
  flowIds.set(f, id);
  return f;
}
async function flowOf(req) {
  const id = flowId(req);
  const f = id && await kv.get(`flow:${id}`);
  if (!f || !(f.exp > Date.now())) return null;
  flowIds.set(f, id);
  return f;
}
// A change to a flow counts only once it is saved.
async function saveFlow(f) {
  const id = flowIds.get(f);
  if (id) await kv.set(`flow:${id}`, f, f.exp - Date.now());
}
// Takes a flow for one use of its one-time value (`field`: its challenge, or its OAuth state).
// The first to ask gets it, on whichever instance; anyone replaying the same answer finds the
// flow gone, or back in the store without that value, and gets nothing. The caller saves the
// flow again when the sign-in goes on.
async function claimFlow(f, field) {
  const id = flowIds.get(f);
  const got = id ? await kv.take(`flow:${id}`) : null;
  if (!got) return false;
  if (typeof f[field] === 'string' && f[field] && got[field] === f[field]) {
    for (const k of Object.keys(f)) delete f[k];
    Object.assign(f, got);   // carry on with what the store held, not a copy read earlier
    return true;
  }
  await kv.set(`flow:${id}`, got, got.exp - Date.now());   // someone else's turn with it: put it back as it was
  return false;
}
async function endFlow(req, res) {
  const id = flowId(req);
  if (id) await kv.del(`flow:${id}`);
  setCookie(res, FLOW, '', { maxAge: 0 });
}

// Failed sign-ins: logged, slowed down, then locked out, per address and per account, with
// alerts (src/security.js; "security" in the config).
const IP_SHAPE = /^[0-9A-Fa-f:.]{2,45}$/;
// The visitor's address, country and browser, cleaned up for keeping.
function visitorInfo(req) {
  const ip = clientIp(req).replace(/%.*$/, '').replace(/^::ffff:(?=\d+\.)/i, ''), country = String(req.headers['cf-ipcountry'] || '');
  return { ip: IP_SHAPE.test(ip) ? ip : '', country: /^[A-Z0-9]{2}$/.test(country) ? country : '',
    // eslint-disable-next-line no-control-regex
    ua: String(req.headers['user-agent'] || '').replace(/[\x00-\x1f\x7f]/g, '').slice(0, 200) };
}
const security = createSecurity({ state, limits, log, settings: () => C.security,
  outbox: process.env.SPHERE_AUTH_ALERT_OUTBOX || '',
  pendingWaitMs: Number(process.env.SPHERE_AUTH_PENDING_WAIT_MS) || FLOW_TTL + 5000,
  who: (req) => {
    const ua = String(req.headers['user-agent'] || '');
    return { ...visitorInfo(req), addr: addrKey(req), device: ua ? device(ua) : '', rid: req[TRACE]?.traceId };
  } });
// True when this address (or the account in `about`) is locked out; else it has waited its turn.
async function limited(req, about) {
  const secs = await security.check(req, about);
  if (secs) lockedFor.set(req, secs);
  return secs > 0;
}
const failed = (req, ev) => security.failure(req, ev);
// "Too many failed attempts. Try again in about 15 minutes."
function tooManyFails(req, what = 'failed attempts') {
  const m = Math.ceil((lockedFor.get(req) || 60) / 60);
  return `Too many ${what}. Try again in ${m < 90 ? `about ${m} minute${m === 1 ? '' : 's'}` : `about ${Math.round(m / 60)} hours`}.`;
}
// The site a sign-in is on its way to (from its return address), for the log.
function rdHost(rd) {
  try { const h = new URL(String(rd)).hostname; return C.sites.has(h) ? h : null; } catch { return null; }
}
const methodOf = (amr) => (amr.includes('device') ? 'device' : amr.includes('enroll') ? 'enroll'
  : amr.includes('hwk') ? (amr.includes('github') ? 'github_key' : amr.includes('discord') ? 'discord_key' : 'key')
    : amr.includes('discord') ? 'discord' : 'github');

// Requests per address that make the gateway remember something (a sign-in flow, a
// device code), so nobody can fill those tables and push real sign-ins out of them.
async function tooMany(req, kind, max, windowMs = 600e3) {
  return await limits.hit(`start:${kind}:${addrKey(req)}`, windowMs) > max;
}
const TOO_MANY = 'Too many sign-in attempts from here. Try again in a few minutes.';

// Traffic per address, on every host: requests a minute and requests open at once (websockets
// included). The owner's own sessions are never counted (a World page or a vault grid fires
// hundreds at once: 862 a minute seen), nor requests made on this PC without the tunnel.
// Measured 2026-12-09 over two days: the busiest signed-out address peaked at 107 a minute.
const TRAFFIC = {
  anon: { perMinute: 600, open: 64 },
  guest: { perMinute: 1500, open: 128 },   // guest links and People browse like the owner does
};
const TRAFFIC_MAX = 20000;
const traffic = new Map();   // address -> { minute, n, open }
setInterval(() => {
  const minute = Math.floor(Date.now() / 60e3);
  for (const [k, e] of traffic) if (!e.open && e.minute < minute) traffic.delete(k);
}, 60e3).unref();
const LOOPBACK = /^(127\.|::1$|::ffff:127\.)/;
// The tier a request is counted under, or null when it is not counted.
function trafficTier(req, host, cfg) {
  if (!forwardedIp(req) && LOOPBACK.test(req.socket.remoteAddress || '')) return null;
  if (sessionOf(req)) return null;
  if (memberOf(req)) return 'guest';
  const p = cfg.sites.get(host)?.guests ? state.pass(cookies(req)[PASS]) : null;
  return p && p.hosts.includes(host) && C.allowed.has(p.userId) ? 'guest' : 'anon';
}
// Counts one request. Returns a release function (call it when the request is over), or null
// when the address is over its tier's limits; then nothing is counted.
// With several instances the per-minute count is shared (src/shared.js); requests open at
// once are counted by the instance that holds them.
async function admit(req, host, cfg) {
  const tier = trafficTier(req, host, cfg);
  if (!tier) return () => {};
  const lim = TRAFFIC[tier], k = addrKey(req), minute = Math.floor(Date.now() / 60e3);
  let e = traffic.get(k);
  if (!e) {
    if (traffic.size >= TRAFFIC_MAX) traffic.delete(traffic.keys().next().value);
    traffic.set(k, (e = { minute, n: 0, open: 0 }));
  }
  if (e.minute !== minute) { e.minute = minute; e.n = 0; }
  if (e.n >= lim.perMinute || e.open >= lim.open) return null;
  e.n++; e.open++;
  let done = false;
  const release = () => { if (!done) { done = true; e.open--; } };
  if (limits.remote && await limits.hit(`traffic:${k}:${minute}`, 90e3) > lim.perMinute) { release(); return null; }
  return release;
}
const retryAfter = () => String(60 - Math.floor((Date.now() / 1000) % 60));

async function signIn(req, res, user, amr, rd) {
  const token = state.newSession(user.id, user.login, amr, C.sessionDays, req.headers['user-agent']);
  await saved(token);
  setCookie(res, SESSION, token, { maxAge: C.sessionDays * 86400, domain: DOMAIN });
  await endFlow(req, res);
  log(`signed in ${user.login} (${amr.join('+')}) from ${clientIp(req)}`);
  await security.success(req, { method: methodOf(amr), user: user.login, userId: user.id, site: rdHost(rd), kind: 'users', id: user.id });
  return safeReturn(rd);
}

// A member's session never outlives their end date. Back to the site they came from if it is
// one of theirs, else their own page on the portal.
async function memberSignIn(req, res, m, rd) {
  const days = m.expiresAt ? Math.min(C.sessionDays, Math.max(0, (m.expiresAt - Date.now()) / 86400e3)) : C.sessionDays;
  const token = state.newSession(`m:${m.id}`, m.name, ['passkey', 'member'], days, req.headers['user-agent']);
  await saved(token);
  setCookie(res, SESSION, token, { maxAge: Math.round(days * 86400), domain: DOMAIN });
  await endFlow(req, res);
  state.touchMember(m);
  log(`member ${m.id} signed in from ${clientIp(req)}`);
  await security.success(req, { method: 'passkey', user: m.name, userId: `m:${m.id}`, site: rdHost(rd), kind: 'members', id: m.id });
  const back = safeReturn(rd);
  return m.hosts.includes(new URL(back).hostname) ? back : `${ORIGIN}/`;
}

function log(msg) { console.log(new Date().toISOString(), msg); }
telemetry.setup({ dataDir: DATA_DIR, days: C.raw.requestLog?.days, enabled: C.raw.requestLog?.enabled !== false, logger: log });

// Two secrets compared in constant time. Their hashes are compared, so the two may differ in length
// (timingSafeEqual throws on that, and a string's length in characters says nothing of its bytes).
const sameSecret = (a, b) => crypto.timingSafeEqual(crypto.createHash('sha256').update(String(a)).digest(), crypto.createHash('sha256').update(String(b)).digest());

// ---------- GitHub ----------
async function githubStart(req, res, url) {
  const gh = github();
  if (!gh) return send(res, 503, loginPage({ error: 'GitHub sign-in is not set up yet (github.json missing).' }));
  if (await tooMany(req, 'flow', 30)) return send(res, 429, loginPage({ error: TOO_MANY }));
  const oauthState = crypto.randomBytes(24).toString('base64url');
  await startFlow(res, { oauthState, rd: url.searchParams.get('rd') });
  const q = new URLSearchParams({ client_id: gh.client_id, redirect_uri: `${ORIGIN}/auth/github/callback`,
    state: oauthState, scope: '', allow_signup: 'false' });
  redirect(res, `https://github.com/login/oauth/authorize?${q}`);
}

async function githubCallback(req, res, url) {
  const flow = await flowOf(req), gh = github();
  const st = url.searchParams.get('state') || '';
  if (await limited(req, { method: 'github', site: rdHost(flow?.rd) })) return send(res, 429, loginPage({ error: tooManyFails(req) }));
  if (!gh || !flow?.oauthState || !sameSecret(st, flow.oauthState)) {
    await failed(req, { method: 'github', reason: 'bad_state', site: rdHost(flow?.rd) });
    return send(res, 400, loginPage({ error: 'That GitHub sign-in expired or was not started here. Try again.' }));
  }
  // The state is good for one callback only.
  if (!await claimFlow(flow, 'oauthState')) return send(res, 400, loginPage({ error: 'That GitHub sign-in expired or was not started here. Try again.' }));
  try {
    const t = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST', headers: { accept: 'application/json', 'content-type': 'application/json' },
      body: JSON.stringify({ client_id: gh.client_id, client_secret: gh.client_secret,
        code: url.searchParams.get('code'), redirect_uri: `${ORIGIN}/auth/github/callback` }),
      signal: AbortSignal.timeout(15000),
    }).then((r) => r.json());
    if (!t.access_token) throw new Error(t.error || 'no token');
    const u = await fetch('https://api.github.com/user', {
      headers: { authorization: `Bearer ${t.access_token}`, accept: 'application/vnd.github+json', 'user-agent': 'sphere-auth' },
      signal: AbortSignal.timeout(15000),
    }).then((r) => r.json());
    // The token was only needed to learn who this is; let it go.
    fetch(`https://api.github.com/applications/${gh.client_id}/token`, {
      method: 'DELETE', headers: { authorization: 'Basic ' + Buffer.from(`${gh.client_id}:${gh.client_secret}`).toString('base64'),
        accept: 'application/vnd.github+json', 'user-agent': 'sphere-auth' }, body: JSON.stringify({ access_token: t.access_token }),
    }).catch(() => {});
    const id = String(u.id || '');
    if (!C.allowed.has(id)) {
      await failed(req, { method: 'github', reason: 'not_allowed', user: u.login, site: rdHost(flow.rd) });
      log(`refused GitHub account ${u.login} (${id}) from ${clientIp(req)}`);
      return send(res, 403, loginPage({ error: `GitHub account ${u.login || '?'} is not allowed here.` }));
    }
    state.user(id, u.login);
    const user = { id, login: u.login };
    if (state.credentialsOf(id).length) {
      // GitHub is only the first half once a key exists: the key finishes it.
      flow.pending = user; flow.oauthState = null;
      await saveFlow(flow);
      await security.pending(req, { method: 'github', user: u.login, userId: id, site: rdHost(flow.rd) });
      return redirect(res, `${ORIGIN}/login?step=key`);
    }
    return redirect(res, await signIn(req, res, user, ['github'], flow.rd));
  } catch (e) {
    if (e instanceof Busy) throw e;
    log(`GitHub sign-in failed: ${e.message}`);
    // Logged, not counted: GitHub being slow must not lock anyone out.
    await security.failure(req, { method: 'github', reason: 'provider_error', site: rdHost(flow.rd), uncounted: true });
    return send(res, 502, loginPage({ error: 'GitHub did not complete the sign-in. Try again.' }));
  }
}

// ---------- Discord ----------
// Same place as GitHub in the sign-in, for an owner whose Discord id is in discordOwners: it
// only names the account, and the security key always finishes it (no Discord-only bootstrap).
// The session is the owner's GitHub id, so sites see no difference.
const DISCORD_CALLBACK = `${ORIGIN}/auth/discord/callback`;
const discordReady = () => !!discord() && C.discordOwners.size > 0;

async function discordStart(req, res, url) {
  const dc = discord();
  if (!discordReady()) return send(res, 503, loginPage({ error: 'Discord sign-in is not set up.' }));
  if (await tooMany(req, 'flow', 30)) return send(res, 429, loginPage({ error: TOO_MANY }));
  const oauthState = crypto.randomBytes(24).toString('base64url');
  await startFlow(res, { oauthState, rd: url.searchParams.get('rd') });
  const q = new URLSearchParams({ client_id: dc.client_id, redirect_uri: DISCORD_CALLBACK, response_type: 'code',
    scope: 'identify', state: oauthState, prompt: 'none' });
  redirect(res, `https://discord.com/oauth2/authorize?${q}`);
}

async function discordCallback(req, res, url) {
  const flow = await flowOf(req), dc = discord();
  const st = url.searchParams.get('state') || '';
  const expired = 'That Discord sign-in expired or was not started here. Try again.';
  if (await limited(req, { method: 'discord', site: rdHost(flow?.rd) })) return send(res, 429, loginPage({ error: tooManyFails(req) }));
  if (!dc || !flow?.oauthState || !sameSecret(st, flow.oauthState)) {
    await failed(req, { method: 'discord', reason: 'bad_state', site: rdHost(flow?.rd) });
    return send(res, 400, loginPage({ error: expired }));
  }
  if (!await claimFlow(flow, 'oauthState')) return send(res, 400, loginPage({ error: expired }));
  // Cancelled on Discord's page: back to the choices, not an error.
  if (url.searchParams.get('error') === 'access_denied') return redirect(res, `${ORIGIN}/login`);
  const basic = 'Basic ' + Buffer.from(`${encodeURIComponent(dc.client_id)}:${encodeURIComponent(dc.client_secret)}`).toString('base64');
  try {
    const t = await fetch('https://discord.com/api/v10/oauth2/token', {
      method: 'POST', headers: { authorization: basic, 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: new URLSearchParams({ grant_type: 'authorization_code', code: url.searchParams.get('code') || '', redirect_uri: DISCORD_CALLBACK }),
      signal: AbortSignal.timeout(15000),
    }).then((r) => r.json());
    if (!t.access_token) throw new Error(t.error || 'no token');
    const u = await fetch('https://discord.com/api/v10/users/@me', {
      headers: { authorization: `Bearer ${t.access_token}`, accept: 'application/json', 'user-agent': 'sphere-auth' },
      signal: AbortSignal.timeout(15000),
    }).then((r) => r.json());
    // The token was only needed to learn who this is; let it go.
    fetch('https://discord.com/api/v10/oauth2/token/revoke', {
      method: 'POST', headers: { authorization: basic, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: t.access_token, token_type_hint: 'access_token' }),
    }).catch(() => {});
    const did = String(u.id || ''), owner = C.discordOwners.get(did);
    if (!owner) {
      await failed(req, { method: 'discord', reason: 'not_allowed', user: u.username, site: rdHost(flow.rd) });
      log(`refused Discord account ${u.username} (${did}) from ${clientIp(req)}`);
      return send(res, 403, loginPage({ error: `Discord account ${u.username || '?'} is not allowed here.` }));
    }
    if (!state.credentialsOf(owner).length) {
      log(`Discord sign-in for ${owner} refused: no security key registered yet`);
      await security.failure(req, { method: 'discord', reason: 'no_key', user: state.user(owner).login, userId: owner, site: rdHost(flow.rd), uncounted: true });
      return send(res, 403, loginPage({ error: 'Register a security key first (sign in with GitHub); Discord then works as the first step.' }));
    }
    const login = state.user(owner).login;
    flow.pending = { id: owner, login, via: 'discord' }; flow.oauthState = null;
    await saveFlow(flow);
    await security.pending(req, { method: 'discord', user: login, userId: owner, site: rdHost(flow.rd) });
    return redirect(res, `${ORIGIN}/login?step=key`);
  } catch (e) {
    if (e instanceof Busy) throw e;
    log(`Discord sign-in failed: ${e.message}`);
    await security.failure(req, { method: 'discord', reason: 'provider_error', site: rdHost(flow.rd), uncounted: true });
    return send(res, 502, loginPage({ error: 'Discord did not complete the sign-in. Try again.' }));
  }
}

// ---------- WebAuthn ----------
async function loginOptions(req, res) {
  if (await tooMany(req, 'flow', 30)) return json(res, 429, { error: TOO_MANY });
  const flow = (await flowOf(req)) || await startFlow(res, {});
  const body = await readJson(req).catch(() => ({}));
  if (body.rd) flow.rd = body.rd;
  const pending = flow.pending;
  const opts = await generateAuthenticationOptions({
    rpID: RP_ID,
    userVerification: pending ? 'preferred' : 'required',
    allowCredentials: pending ? state.credentialsOf(pending.id).map((c) => ({ id: c.id, transports: c.transports })) : [],
  });
  flow.challenge = opts.challenge;
  await saveFlow(flow);
  json(res, 200, opts);
}

async function loginVerify(req, res) {
  const flow = await flowOf(req);
  if (!flow?.challenge) {
    if (await limited(req, { site: rdHost(flow?.rd) })) return json(res, 429, { error: tooManyFails(req) });
    return json(res, 400, { error: 'This sign-in expired. Reload and try again.' });
  }
  const body = await readJson(req).catch(() => null);
  const cred = body && state.credential(body.id);
  // The account this attempt is about: the one the first step named, else the key's own.
  const about = flow.pending ? { id: flow.pending.id, login: flow.pending.login }
    : cred ? { id: cred.userId, login: cred.userId.startsWith('m:') ? state.member(cred.userId.slice(2))?.name : state.user(cred.userId).login } : null;
  const via = flow.pending ? (flow.pending.via === 'discord' ? 'discord_key' : 'github_key') : cred?.userId.startsWith('m:') ? 'passkey' : 'key';
  const tried = { method: via, user: about?.login, userId: about?.id, account: about?.id, site: rdHost(flow.rd) };
  if (await limited(req, tried)) return json(res, 429, { error: tooManyFails(req) });
  // A member's passkey: only on its own (never as GitHub's second half), only while they may sign in.
  const member = cred?.userId.startsWith('m:') ? state.member(cred.userId.slice(2)) : null;
  const ownerKey = cred && C.allowed.has(cred.userId);
  if (!cred || (!ownerKey && !(member && C.allowed.has(member.owner) && !flow.pending))
      || (flow.pending && flow.pending.id !== cred.userId)) {
    // Against the account only when the first step named it: an unknown key names nobody.
    await failed(req, { ...tried, reason: 'unknown_key', ...(flow.pending ? {} : { user: undefined, userId: undefined, account: undefined }) });
    return json(res, 400, { error: 'That security key is not registered here.' });
  }
  // A challenge is answered once: the flow is taken, and goes back without it.
  if (!await claimFlow(flow, 'challenge')) return json(res, 400, { error: 'This sign-in expired. Reload and try again.' });
  const challenge = flow.challenge;
  flow.challenge = null;
  await saveFlow(flow);
  let v;
  try {
    v = await verifyAuthenticationResponse({
      response: body, expectedChallenge: challenge, expectedOrigin: ORIGIN, expectedRPID: RP_ID,
      requireUserVerification: !flow.pending,
      credential: { id: cred.id, publicKey: Buffer.from(cred.publicKey, 'base64url'), counter: cred.counter, transports: cred.transports },
    });
  } catch (e) { v = { verified: false, err: e.message }; }
  if (!v.verified) {
    await failed(req, { ...tried, reason: 'key_check_failed' });
    log(`security key check failed from ${clientIp(req)}: ${v.err || 'not verified'}`);
    return json(res, 400, { error: 'The security key check did not pass.' });
  }
  state.usedCredential(cred, v.authenticationInfo.newCounter);
  if (member) return json(res, 200, { ok: true, next: await memberSignIn(req, res, member, flow.rd) });
  const u = state.user(cred.userId);
  const amr = flow.pending ? [flow.pending.via === 'discord' ? 'discord' : 'github', 'hwk'] : ['hwk'];
  json(res, 200, { ok: true, next: await signIn(req, res, { id: cred.userId, login: u.login }, amr, flow.rd) });
}

async function registerOptions(req, res, s) {
  const u = state.user(s.userId, s.login);
  const existing = state.credentialsOf(s.userId);
  if (existing.length && !s.amr.includes('hwk') && !s.amr.includes('enroll')) {
    return json(res, 403, { error: 'Sign in with one of your security keys first to add another.' });
  }
  // A session another device approved never registers keys, whatever the account holds.
  if (!['hwk', 'enroll', 'github'].some((a) => s.amr.includes(a))) return json(res, 403, { error: WEAK });
  if (needKey(res, s)) return;
  const opts = await generateRegistrationOptions({
    rpName: 'spherein.space', rpID: RP_ID, userName: s.login, userDisplayName: s.login,
    userID: Buffer.from(u.webauthnId, 'base64url'), attestationType: 'none',
    excludeCredentials: existing.map((c) => ({ id: c.id, transports: c.transports })),
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  });
  await startFlow(res, { challenge: opts.challenge, register: s.userId });
  json(res, 200, opts);
}

async function registerVerify(req, res, s) {
  // The same strength checks as registerOptions: a weaker session in the same browser must not
  // be able to finish a registration a key session started.
  if (state.credentialsOf(s.userId).length && !s.amr.includes('hwk') && !s.amr.includes('enroll')) {
    return json(res, 403, { error: 'Sign in with one of your security keys first to add another.' });
  }
  if (!['hwk', 'enroll', 'github'].some((a) => s.amr.includes(a))) return json(res, 403, { error: WEAK });
  const flow = await flowOf(req);
  if (!flow?.challenge || flow.register !== s.userId) return json(res, 400, { error: 'This registration expired. Try again.' });
  const body = await readJson(req).catch(() => null);
  if (!await claimFlow(flow, 'challenge')) return json(res, 400, { error: 'This registration expired. Try again.' });
  let v;
  try {
    v = await verifyRegistrationResponse({ response: body?.response, expectedChallenge: flow.challenge,
      expectedOrigin: ORIGIN, expectedRPID: RP_ID, requireUserVerification: true });
  } catch (e) { await endFlow(req, res); return json(res, 400, { error: `The key could not be registered: ${e.message}` }); }
  await endFlow(req, res);
  if (!v.verified) return json(res, 400, { error: 'The key could not be registered.' });
  const c = v.registrationInfo.credential;
  const name = String(body.name || '').trim().slice(0, 40) || `Key ${state.credentialsOf(s.userId).length + 1}`;
  // Once across instances: the database decides whether this id is new (src/store.js).
  const added = await state.insertCredential({ id: c.id, publicKey: Buffer.from(c.publicKey).toString('base64url'), counter: c.counter,
    transports: c.transports || [], userId: s.userId, login: s.login, name,
    aaguid: v.registrationInfo.aaguid, createdAt: Date.now(), lastUsedAt: null }).catch((e) => { throw new Busy(e.message); });
  if (!added) {
    log(`refused a security key whose id is already registered (${s.login}, ${clientIp(req)})`);
    return json(res, 409, { error: 'That key is already registered.' });
  }
  // A bootstrap (GitHub-only) session is upgraded: from now on GitHub alone is not enough.
  if (!s.amr.includes('hwk')) { state.addAmr(s.token, 'hwk'); state.keyChecked(s.token); }
  await saved();
  log(`registered security key "${name}" for ${s.login}`);
  json(res, 200, { ok: true });
}

// ---------- enrolment ----------
// `npm run enroll` makes a one-time link and stores only its hash: as an `enrolls` record in
// the shared database when there is one (every instance hears of it, and the database decides
// which one uses it), else as enroll.json in the data folder of the one process there is.
// Opening it gives a one-hour session meant for registering a key. canApprove() also accepts
// it, so for that hour it can do what a key session does on the portal: approve devices, make
// guest links, People and API keys, sign other browsers out. That is accepted on purpose:
// making the link needs a command on this PC, and whoever can run one could change the
// gateway anyway. It is not a key session on the sites: requireAmr ["hwk"] turns it away.
async function enroll(req, res, url) {
  const given = crypto.createHash('sha256').update(String(url.searchParams.get('t') || '')).digest('hex');
  if (await limited(req, { method: 'enroll' })) return send(res, 429, loginPage({ error: tooManyFails(req) }));
  let e = null;
  const rec = state.enrollment(given);
  if (rec) {
    // Taken before it is honoured: of two requests (or two instances) only one gets a session.
    let mine = false;
    try { mine = await state.takeEnrollment(given); } catch (err) { throw new Busy(`enrolment: ${err.message}`); }
    if (mine) e = { userId: rec.userId, login: rec.login };
  } else {
    const f = path.join(DATA_DIR, 'enroll.json');
    let j = null;
    try { j = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { /* none */ }
    if (j && typeof j === 'object' && typeof j.hash === 'string' && j.exp > Date.now() && given.length === j.hash.length
        && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(j.hash))) {
      fs.rmSync(f, { force: true });
      e = { userId: j.userId, login: j.login };
    }
  }
  if (!e || !C.allowed.has(String(e.userId))) {
    await failed(req, { method: 'enroll', reason: 'bad_link' });
    return send(res, 400, loginPage({ error: 'That enrolment link is used up or expired. Run npm run enroll again.' }));
  }
  e.login = typeof e.login === 'string' && e.login ? e.login.slice(0, 64) : String(e.userId);
  state.user(String(e.userId), e.login);
  const token = state.newSession(String(e.userId), e.login, ['enroll'], 1 / 24, req.headers['user-agent']);
  await saved(token);
  setCookie(res, SESSION, token, { maxAge: 3600, domain: DOMAIN });
  log(`enrolment link used from ${clientIp(req)}`);
  await security.success(req, { method: 'enroll', user: e.login, userId: String(e.userId), kind: 'users', id: String(e.userId), note: 'Enrolment link used' });
  redirect(res, `${ORIGIN}/`);
}

// ---------- sign in with another device ----------
// The device asks for a code and keeps checking; its cookie holds a secret only it
// knows, so the code alone (shown on screen) cannot be used to collect the session.
// A browser signed in with a key (or before any key exists) approves the code.
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';   // no 0/O, 1/I
const sha = (v) => crypto.createHash('sha256').update(String(v)).digest('hex');
const cleanCode = (c) => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const showCode = (c) => `${c.slice(0, 4)}-${c.slice(4)}`;

const POLL = /^[A-Za-z0-9_-]{32}$/;
const pollHash = (req) => { const p = cookies(req)[DEVICE]; return typeof p === 'string' && POLL.test(p) ? sha(p) : null; };

async function deviceStart(req, res, url) {
  // Only the sign-in page itself asks for codes (or a client without fetch metadata, such as a TV
  // browser). A page on another site could otherwise make a visitor's browser ask, and use up
  // the codes that address may have waiting; the browser's own cookie rules already keep the
  // answer from it.
  const fetchSite = req.headers['sec-fetch-site'];
  if (fetchSite === 'cross-site' || fetchSite === 'same-site') return json(res, 403, { error: 'forbidden' });
  const now = Date.now();
  // A device asking again replaces its earlier code.
  const old = pollHash(req);
  if (old) {
    const was = await kv.take(`devpoll:${old}`);
    if (typeof was === 'string') await kv.del(`dev:${was}`);
  }
  const ip = clientIp(req), from = addrKey(req);
  const waiting = [];
  const mine = await kv.get(`devfrom:${from}`);
  for (const c of Array.isArray(mine) ? mine : []) if (await kv.get(`dev:${c}`)) waiting.push(c);
  if (waiting.length >= DEVICES_PER_IP || await tooMany(req, 'device', 10)) {
    return json(res, 429, { error: TOO_MANY });
  }
  if (await limits.hit('devices', DEVICE_TTL) > DEVICES_MAX) return json(res, 503, { error: 'Too many sign-ins waiting. Try again in a few minutes.' });
  let code;
  do code = Array.from(crypto.randomBytes(8), (b) => CODE_CHARS[b % 32]).join(''); while (await kv.get(`dev:${code}`));
  const poll = crypto.randomBytes(24).toString('base64url');
  await kv.set(`dev:${code}`, { poll: sha(poll), exp: now + DEVICE_TTL, rd: url.searchParams.get('rd') || (await flowOf(req))?.rd || '',
    ua: String(req.headers['user-agent'] || '').slice(0, 160), ip, from,
    country: String(req.headers['cf-ipcountry'] || '').slice(0, 8) }, DEVICE_TTL);
  await kv.set(`devpoll:${sha(poll)}`, code, DEVICE_TTL);
  await kv.set(`devfrom:${from}`, [...waiting, code], DEVICE_TTL);
  setCookie(res, DEVICE, poll, { maxAge: DEVICE_TTL / 1000 });
  json(res, 200, { code: showCode(code), expiresIn: DEVICE_TTL / 1000 });
}

async function devicePoll(req, res) {
  const hash = pollHash(req);
  const code = hash && await kv.get(`devpoll:${hash}`);
  const d = typeof code === 'string' ? await kv.get(`dev:${code}`) : null;
  if (!d || d.poll !== hash || d.exp < Date.now()) return json(res, 410, { error: 'That code expired. Get a new one.' });
  if (!d.approved) return json(res, 200, { waiting: true });
  // Collected once, by the device that holds the cookie, on whichever instance it asks.
  const won = await kv.take(`dev:${code}`);
  if (!won?.approved || won.poll !== hash || !C.allowed.has(String(won.approved.userId))) return json(res, 410, { error: 'That code expired. Get a new one.' });
  // Only an approval a gateway instance made (deviceApprove) becomes a session, never one that something
  // else wrote into the shared store.
  if (!approvals.sealed(code, won)) {
    await kv.del(`devpoll:${hash}`);
    log(`refused a device approval no gateway instance made (device at ${clientIp(req)})`);
    security.alert('device:unsealed', 3600e3, '**Device sign-in refused**: a device code was marked approved in the shared store without the gateway\'s seal. '
      + 'Unless a gateway deploy was under way just then (an approval made by the older build), something else is writing to the gateway\'s Valkey: check what holds its password.')
      .catch((e) => log(`alert not sent (${e.message})`));
    return json(res, 410, { error: 'That code expired. Get a new one.' });
  }
  await kv.del(`devpoll:${hash}`);
  const token = state.newSession(won.approved.userId, won.approved.login, ['device'], C.deviceSessionDays, req.headers['user-agent']);
  await saved(token);
  setCookie(res, DEVICE, '', { maxAge: 0 });
  setCookie(res, SESSION, token, { maxAge: Math.round(C.deviceSessionDays * 86400), domain: DOMAIN });
  log(`signed in ${won.approved.login} (device, approved from ${won.approved.by}) from ${clientIp(req)}`);
  await security.success(req, { method: 'device', user: won.approved.login, userId: String(won.approved.userId), site: rdHost(won.rd),
    kind: 'users', id: String(won.approved.userId) });
  json(res, 200, { ok: true, next: safeReturn(won.rd) });
}

// The live attack view's numbers for the portal page: every site, so only a session that may manage
// the account. Failed and blocked sign-ins this account can see (security.list) are added as rows.
async function attacksApi(res, s, url) {
  if (!canApprove(s)) return json(res, 403, { error: WEAK });
  const since = Number(url.searchParams.get('since')) || 0;
  const extra = security.list(s.userId, { limit: 500 })
    .filter((e) => e.outcome === 'failure' || e.outcome === 'blocked')
    .map((e) => ({ at: e.at, kind: 'signin_failed', host: e.site || AUTH, method: e.method, path: e.reason || e.what,
      status: null, outcome: e.outcome, ip: e.ip, country: e.country, rid: null, user: e.user }));
  return json(res, 200, await attacks.view({ since, limit: since ? 200 : 100, extra }));
}

// Only a session a key (or the PC's enrolment link) made can let another device in, or
// manage the account (rename keys, sign other browsers out). Before the first key exists
// GitHub alone signs in anywhere, so it may too. A device session never can: whoever
// talked a code out of you must not be able to throw you out or lock you out.
function canApprove(s) {
  return s.amr.includes('hwk') || s.amr.includes('enroll') || (s.amr.includes('github') && !state.credentialsOf(s.userId).length);
}
const WEAK = 'Do this from a browser signed in with your security key.';

// A sensitive change in the portal (API keys, security keys, People, guest links, approving a
// device) also needs the security key shown in this session within "security.keyCheckMinutes":
// a session cookie taken from a browser must not be enough to hand out lasting access. An
// enrolment session (one hour, made on the PC) and an account with no key yet have no key to
// show, and pass. The portal's script answers the 403 with a key check (/webauthn/check/*) and
// tries again.
function keyFresh(s) {
  const mins = C.security.keyCheckMinutes;
  if (!mins || s.amr.includes('enroll') || !state.credentialsOf(s.userId).length) return true;
  return Date.now() - keyCheckedAt(s) <= mins * 60e3;
}
// True (and the 403 sent) when the key must be shown first.
function needKey(res, s) {
  if (keyFresh(s)) return false;
  json(res, 403, { error: 'Show your security key again to do this.', keyCheck: true });
  return true;
}

async function keyCheckOptions(req, res, s) {
  if (!canApprove(s)) return json(res, 403, { error: WEAK });
  if (await tooMany(req, 'flow', 30)) return json(res, 429, { error: TOO_MANY });
  const opts = await generateAuthenticationOptions({ rpID: RP_ID, userVerification: 'preferred',
    allowCredentials: state.credentialsOf(s.userId).map((c) => ({ id: c.id, transports: c.transports })) });
  await startFlow(res, { challenge: opts.challenge, keyCheck: state.hashOf(s.token) });
  json(res, 200, opts);
}

// Goes through the sign-in log and lockout like a sign-in (method key_check): a stolen cookie
// cannot try keys without limit.
async function keyCheckVerify(req, res, s) {
  const tried = { method: 'key_check', user: s.login, userId: s.userId, account: s.userId };
  if (await limited(req, tried)) return json(res, 429, { error: tooManyFails(req) });
  const flow = await flowOf(req);
  if (!flow?.challenge || flow.keyCheck !== state.hashOf(s.token)) return json(res, 400, { error: 'This check expired. Try again.' });
  const body = await readJson(req).catch(() => null);
  if (!await claimFlow(flow, 'challenge')) return json(res, 400, { error: 'This check expired. Try again.' });
  await endFlow(req, res);
  const cred = body && state.credential(body.id);
  if (!cred || cred.userId !== s.userId) {
    await failed(req, { ...tried, reason: 'unknown_key' });
    return json(res, 400, { error: 'That security key is not one of yours.' });
  }
  let v;
  try {
    v = await verifyAuthenticationResponse({ response: body, expectedChallenge: flow.challenge, expectedOrigin: ORIGIN, expectedRPID: RP_ID,
      requireUserVerification: false,
      credential: { id: cred.id, publicKey: Buffer.from(cred.publicKey, 'base64url'), counter: cred.counter, transports: cred.transports } });
  } catch (e) { v = { verified: false, err: e.message }; }
  if (!v.verified) {
    await failed(req, { ...tried, reason: 'key_check_failed' });
    return json(res, 400, { error: 'The security key check did not pass.' });
  }
  state.usedCredential(cred, v.authenticationInfo.newCounter);
  state.keyChecked(s.token);
  await saved();
  await security.success(req, { method: 'key_check', user: s.login, userId: s.userId, kind: 'users', id: s.userId });
  json(res, 200, { ok: true });
}

async function deviceFind(req, s) {
  const { code } = await readJson(req).catch(() => ({}));
  const c = cleanCode(code), d = /^[A-Z0-9]{8}$/.test(c) ? await kv.get(`dev:${c}`) : null;
  // A wrong code typed by a signed-in owner: counted per address, never against the account.
  if (!d || d.exp < Date.now() || d.approved) { await failed(req, { method: 'device_code', reason: 'wrong_code', user: s.login, userId: s.userId }); return null; }
  return { c, d };
}

async function deviceCheck(req, res, s) {
  if (!canApprove(s)) return json(res, 403, { error: 'Approve devices from a browser signed in with your security key.' });
  if (await limited(req, { method: 'device_code' })) return json(res, 429, { error: tooManyFails(req, 'wrong codes') });
  const hit = await deviceFind(req, s);
  if (!hit) return json(res, 404, { error: 'No device is waiting with that code. Check it, or get a new one on the device.' });
  const { c, d } = hit;
  json(res, 200, { code: showCode(c), device: device(d.ua), ip: d.ip, country: d.country, site: siteName(d.rd) });
}

async function deviceApprove(req, res, s) {
  if (!canApprove(s)) return json(res, 403, { error: 'Approve devices from a browser signed in with your security key.' });
  if (needKey(res, s)) return;
  if (await limited(req, { method: 'device_code' })) return json(res, 429, { error: tooManyFails(req, 'wrong codes') });
  const hit = await deviceFind(req, s);
  if (!hit) return json(res, 404, { error: 'That code expired or was already used. Get a new one on the device.' });
  hit.d.approved = { userId: s.userId, login: s.login, by: device(req.headers['user-agent']) };
  hit.d.exp = Math.min(hit.d.exp, Date.now() + 120e3);   // the device collects it within seconds
  hit.d.seal = approvals.seal(hit.c, hit.d);
  await kv.set(`dev:${hit.c}`, hit.d, hit.d.exp - Date.now());
  log(`${s.login} approved a device sign-in (${device(hit.d.ua)}, ${hit.d.ip})`);
  json(res, 200, { ok: true });
}

// ---------- portal ----------
// Whether each site answers (src/probe.js), kept 30 s.
const probe = createProbe();

// Each site's own icon, fetched through its local port as the signed-in user, kept an hour.
const icons = new Map();    // host -> { at, type, body } (body null: none)
// "icon": "builtin:<name>" is a drawing the gateway carries (public/icons/<name>.svg), for a site that serves none.
const BUILTIN_ICON = /^builtin:([a-z0-9-]+)$/;
function builtinIcon(name) {
  try { return { type: 'image/svg+xml', body: staticFile(`public/icons/${name}.svg`) }; } catch { return { type: null, body: null }; }
}
function siteIcon(site, s) {
  // A session the site would not take gets no assertion for it, not even for its icon
  // (and the miss is not kept, so a stronger session still gets the icon).
  if (site.mode !== 'public' && !amrOk(site, s)) return Promise.resolve({ type: null, body: null });
  const own = BUILTIN_ICON.exec(site.icon || '');
  if (own) return Promise.resolve(builtinIcon(own[1]));
  const hit = icons.get(site.host);
  if (hit && Date.now() - hit.at < 3600e3) return Promise.resolve(hit);
  const u = new URL(site.upstream);
  return new Promise((resolve) => {
    let done = false;
    const keep = (type, body, at = Date.now()) => { if (done) return; done = true; const r = { at, type, body }; icons.set(site.host, r); resolve(r); };
    // The site did not answer (restarting, hung, cut off): asked again in a minute, not an hour.
    const miss = () => keep(null, null, Date.now() - 3600e3 + 60e3);
    if (!site.icon) return keep(null, null);
    const rq = http.get({ hostname: u.hostname === 'localhost' ? '127.0.0.1' : u.hostname, port: u.port || 80, path: site.icon,
      headers: { host: site.host, ...(site.mode === 'public' ? {} : { [HEADER]: assertion(site, s) }) },
      timeout: 3000 }, (r) => {
      const type = String(r.headers['content-type'] || '').split(';')[0];
      const chunks = []; let size = 0;
      r.on('data', (c) => { size += c.length; if (size < 512e3) chunks.push(c); });
      r.on('end', () => (r.statusCode === 200 && /^image\//.test(type) && size < 512e3 ? keep(type, Buffer.concat(chunks)) : keep(null, null)));
      // An answer cut off half way emits no 'end': without these the portal page that asked would never finish.
      r.on('error', miss);
      r.on('close', miss);
    });
    rq.on('timeout', () => rq.destroy());
    rq.on('error', miss);
    // 3 s for the whole answer, not only between its bytes.
    setTimeout(() => { if (!done) { rq.destroy(); miss(); } }, 3000);
  });
}

// A short device label from the user agent: "Chrome on Windows".
function device(ua = '') {
  const tv = /Tizen/.test(ua) ? 'Samsung TV' : /Web0S|webOS/.test(ua) ? 'LG TV' : /AFT[A-Z]/.test(ua) ? 'Fire TV'
    : /CrKey/.test(ua) ? 'Chromecast' : /Android TV|GoogleTV|BRAVIA/.test(ua) ? 'Android TV' : /Roku/.test(ua) ? 'Roku'
      : /PlayStation/.test(ua) ? 'PlayStation' : /Xbox/.test(ua) ? 'Xbox' : /SMART-TV|SmartTV|HbbTV/i.test(ua) ? 'Smart TV' : '';
  if (tv) return tv;
  const b = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox'
    : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  const o = /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows'
    : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
  return o ? `${b} on ${o}` : b;
}

async function me(s) {
  const u = state.user(s.userId);
  const current = state.hashOf(s.token);
  const visible = C.siteList.filter((x) => !x.hidden);
  const status = await Promise.all(visible.map(probe));
  return {
    login: u.login, id: s.userId, amr: s.amr, avatar: `https://avatars.githubusercontent.com/u/${s.userId}?s=96`,
    manage: canApprove(s), removeKeys: s.amr.includes('hwk'),
    github: !!github(),
    keys: state.credentialsOf(s.userId).map(({ id, name, createdAt, lastUsedAt, transports }) => ({ id, name, createdAt, lastUsedAt, transports })),
    sessions: state.sessionsOf(s.userId).sort((a, b) => (b.hash === current) - (a.hash === current) || b.seenAt - a.seenAt).map((x) => ({
      key: x.key, current: x.hash === current, device: device(x.ua), amr: x.amr, createdAt: x.createdAt, seenAt: x.seenAt, expiresAt: x.expiresAt })),
    sites: visible.map(({ host, name, description, mode, icon, guests, group, statusGroup }, i) => ({ url: `https://${host}/`, host, name, description, mode,
      icon: icon ? `/site-icon/${host}` : null, up: status[i].up, share: guests, group: group || statusGroup || null })),
    passes: canApprove(s) ? state.passesOf(s.userId).sort((a, b) => b.createdAt - a.createdAt).map(publicPass) : [],
    members: canApprove(s) ? state.membersOf(s.userId).sort((a, b) => b.createdAt - a.createdAt).map(publicMember) : [],
    apikeys: canApprove(s) ? state.apiKeysOf(s.userId).sort((a, b) => b.createdAt - a.createdAt).map(publicApiKey) : [],
    scopes: SCOPES, api: API ? `https://${API}` : null,
    // Sign-in activity: only for a session that may manage the account (it lists addresses).
    signins: canApprove(s) ? security.list(s.userId, { limit: 50 }) : [],
    signinsFailed: canApprove(s) ? security.failedSince(s.userId) : 0,
  };
}

// ---------- guest links ----------
function publicPass({ id, hosts, label, createdAt, expiresAt, uses, seenAt, visitors }) {
  return { id, hosts, site: hosts.map((h) => C.sites.get(h)?.name || h).join(', '), label, createdAt, expiresAt, uses: uses || 0, seenAt,
    visitors: visitors?.length || 0 };
}
// Who used a guest link (?pass=<id>), or a person's sign-ins (?member=<id>): address, country, browser, newest first.
function visitorsApi(res, s, url) {
  if (!canApprove(s)) return json(res, 403, { error: WEAK });
  const pass = url.searchParams.get('pass'), member = url.searchParams.get('member');
  if (pass) {
    const p = state.passesOf(s.userId).find((x) => x.id === pass);
    if (!p) return json(res, 404, { error: 'No such link.' });
    return json(res, 200, { visitors: (p.visitors || []).map(({ ip, country, ua, firstAt, at }) => ({ ip, country, ua, device: ua ? device(ua) : '', firstAt, at })) });
  }
  if (!member || !state.membersOf(s.userId).some((m) => m.id === member)) return json(res, 404, { error: 'No such person.' });
  return json(res, 200, { signins: security.list(s.userId, { limit: 100, about: `m:${member}` }) });
}
// The apps a request names (hosts: [...], or the older host: "..."), each shareable, no repeats. Null: not usable.
function shareableHosts(body) {
  const list = Array.isArray(body.hosts) ? body.hosts : body.host ? [body.host] : [];
  const out = [...new Set(list.slice(0, 50).map((h) => String(h || '').toLowerCase()))];
  return out.length && out.every((h) => C.sites.get(h)?.guests && !C.sites.get(h).hidden) ? out : null;
}

async function passCreate(req, res, s) {
  if (!canApprove(s)) return json(res, 403, { error: WEAK });
  if (needKey(res, s)) return;
  const body = await readJson(req).catch(() => ({}));
  const { label, hours } = body;
  const hosts = shareableHosts(body);
  if (!hosts) return json(res, 400, { error: 'Pick the apps to share.' });
  if (!PASS_HOURS.includes(Number(hours))) return json(res, 400, { error: 'Pick how long the link works.' });
  if (state.passesOf(s.userId).length >= PASSES_MAX) return json(res, 409, { error: 'Too many guest links. Turn some off first.' });
  const clean = String(label || '').trim().slice(0, 40);
  const token = state.newPass(s.userId, hosts, clean, Number(hours) * 3600e3);
  await saved();
  log(`${s.login} made a guest link for ${hosts.join(', ')}${clean ? ` (${clean})` : ''}, ${hours} h`);
  // One app: straight to it. Several: a page on the portal that opens each (the cookie is per site).
  json(res, 200, { ok: true, url: hosts.length === 1 ? `https://${hosts[0]}${PASS_PATH}${token}` : `${ORIGIN}/pass/${token}` });
}

// More time on a link that still works; the link itself stays the same.
async function passExtend(req, res, s) {
  if (!canApprove(s)) return json(res, 403, { error: WEAK });
  if (needKey(res, s)) return;
  const body = await readJson(req).catch(() => ({})), id = String(body.id || ''), hours = Number(body.hours);
  const gone = () => json(res, 404, { error: 'That link has expired or was turned off. Make a new one.' });
  if (!PASS_HOURS.includes(hours)) return json(res, 400, { error: 'Pick how much longer the link works.' });
  // `from`: the end date the portal showed.
  const p = state.extendPass(s.userId, id, Number(body.from), hours * 3600e3, PASS_AHEAD);
  if (p === null) return gone();
  if (p === 'changed') return json(res, 409, { error: 'The link ends at another time by now. Close this and try again.' });
  if (p === 'max') return json(res, 400, { error: `A link can work for at most ${PASS_AHEAD / 86400e3} days from now.` });
  await settled('extending a guest link');
  if (!state.passesOf(s.userId).some((x) => x.id === id)) return gone();   // turned off on another instance meanwhile
  log(`${s.login} extended a guest link by ${hours} h`);
  json(res, 200, { ok: true, pass: publicPass(p) });
}

// Opening a guest link on the site it names: leave the cookie and go to the front page.
async function passRedeem(req, res, host, sitecfg) {
  const token = req.url.slice(PASS_PATH.length).split('?')[0];
  const page = (status, error) => send(res, status, passPage({ error, origin: ORIGIN }), 'text/html; charset=utf-8', {
    'content-security-policy': `default-src 'none'; style-src ${ORIGIN}; img-src ${ORIGIN}; base-uri 'none'; frame-ancestors 'none'`,
  });
  if (await limited(req, { method: 'guest_link', site: host })) return page(429, tooManyFails(req, 'tries from here'));
  const p = /^[A-Za-z0-9_-]{40,60}$/.test(token) ? state.pass(token) : null;
  if (!p || !p.hosts.includes(host) || !C.allowed.has(p.userId) || !sitecfg.guests) {
    await failed(req, { method: 'guest_link', reason: 'bad_link', site: host });
    return page(410, 'This link has expired or was turned off. Ask for a new one.');
  }
  state.touchPass(p, true, visitorInfo(req));
  setCookie(res, PASS, token, { maxAge: PASS_COOKIE });
  log(`guest link for ${host}${p.label ? ` (${p.label})` : ''} opened from ${clientIp(req)} (${device(req.headers['user-agent'])})`);
  await security.success(req, { method: 'guest_link', user: p.label ? `guest (${p.label})` : 'guest', userId: p.userId, site: host });
  redirect(res, `https://${host}/`);
}

// The guest on this site, if the browser holds a live link for it (and nothing better).
function guestOf(req, host, sitecfg) {
  if (!sitecfg?.guests) return null;
  const p = state.pass(cookies(req)[PASS]);
  if (!p || !p.hosts.includes(host) || !C.allowed.has(p.userId)) return null;
  state.touchPass(p, false, visitorInfo(req));
  return { userId: p.userId, login: 'guest', amr: ['guest'], guest: p.id, token: cookies(req)[PASS] };
}
// Whether the visitor a request was let in as may still be on this site: the checks of sessionOf, memberOn,
// guestOf and amrOk again, on the records and the config as they are now. A closure over the token's hash.
function stillAllowed(v, host) {
  const hash = state.hashOf(v.token), { member, guest } = v;
  return () => {
    const sitecfg = C.sites.get(host);
    if (!sitecfg) return false;
    if (guest) {
      const p = state.passByHash(hash);
      return !!p && !!sitecfg.guests && p.hosts.includes(host) && C.allowed.has(p.userId) && amrOk(sitecfg, { amr: ['guest'] });
    }
    const s = state.sessionByHash(hash);
    if (!s) return false;
    if (!member) return C.allowed.has(s.userId) && amrOk(sitecfg, s);
    const m = s.userId === `m:${member}` ? state.member(member) : null;
    return !!m && !!sitecfg.guests && m.hosts.includes(host) && C.allowed.has(m.owner) && amrOk(sitecfg, { amr: ['guest', 'member'] });
  };
}
// Keeps an answer (or an upgraded socket) only as long as `still()` says so. `t`: noted in the request log.
// `answer()`: may answer instead of the cut, while nothing has been sent; true when it did.
function holdOpen(stream, still, t, answer = () => false) {
  live.holdStream(stream, still, () => { t.accessEnded = true; return answer(); });
}

// A guest link for several apps opens here first: one button per app, each leaving that
// app's own cookie. Nothing else on the portal is reachable with it.
async function passLanding(req, res, token) {
  if (await limited(req, { method: 'guest_link' })) return send(res, 429, passLandingPage({ error: tooManyFails(req, 'tries from here') }));
  const p = /^[A-Za-z0-9_-]{40,60}$/.test(token) ? state.pass(token) : null;
  const apps = p && C.allowed.has(p.userId) ? p.hosts.map((h) => C.sites.get(h)).filter((x) => x?.guests && !x.hidden) : [];
  if (!apps.length) { await failed(req, { method: 'guest_link', reason: 'bad_link' }); return send(res, 410, passLandingPage({ error: 'This link has expired or was turned off. Ask for a new one.' })); }
  send(res, 200, passLandingPage({ expiresAt: p.expiresAt,
    apps: apps.map((x) => ({ name: x.name, description: x.description, url: `https://${x.host.toLowerCase()}${PASS_PATH}${token}` })) }));
}

// ---------- people (members) ----------
function publicMember(m) {
  const now = Date.now();
  return { id: m.id, name: m.name, hosts: m.hosts, sites: memberSites(m).map((x) => x.name), createdAt: m.createdAt,
    expiresAt: m.expiresAt, seenAt: m.seenAt, active: !m.expiresAt || m.expiresAt > now,
    passkeys: state.credentialsOf(`m:${m.id}`).length, invitePending: !!state.inviteOf(m.id) };
}
const cleanName = (v) => String(v || '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 40);

async function memberApi(req, res, s, action) {
  if (!canApprove(s)) return json(res, 403, { error: WEAK });
  const body = await readJson(req).catch(() => ({}));
  // Handed out only once the store has it: another instance must know the invite too.
  const inviteUrl = async (id) => { const link = `${ORIGIN}/invite/${state.newInvite(id, INVITE_TTL)}`; await saved(); return link; };
  if (action === 'create') {
    if (needKey(res, s)) return;
    const name = cleanName(body.name), hosts = shareableHosts(body), days = Number(body.days ?? 0);
    if (!name) return json(res, 400, { error: 'Give them a name.' });
    if (!hosts) return json(res, 400, { error: 'Pick at least one app.' });
    if (!MEMBER_DAYS.includes(days)) return json(res, 400, { error: 'Pick how long their access lasts.' });
    if (state.membersOf(s.userId).length >= MEMBERS_MAX) return json(res, 409, { error: 'Too many people. Remove someone first.' });
    const m = state.newMember(s.userId, name, hosts, days * 86400e3);
    await saved();
    log(`${s.login} added member ${m.id} for ${hosts.join(', ')}`);
    return json(res, 200, { ok: true, member: publicMember(m), invite: await inviteUrl(m.id) });
  }
  const m = state.membersOf(s.userId).find((x) => x.id === String(body.id || ''));
  if (!m) return json(res, 404, { error: 'No such person.' });
  if (action !== 'remove' && needKey(res, s)) return;
  if (action === 'update') {
    const change = {};
    if (body.name !== undefined) { change.name = cleanName(body.name); if (!change.name) return json(res, 400, { error: 'Give them a name.' }); }
    if (body.hosts !== undefined) { change.hosts = shareableHosts(body); if (!change.hosts) return json(res, 400, { error: 'Pick at least one app.' }); }
    if (body.days !== undefined) {
      const days = Number(body.days);
      if (!MEMBER_DAYS.includes(days)) return json(res, 400, { error: 'Pick how long their access lasts.' });
      change.ms = days * 86400e3;
    }
    state.updateMember(s.userId, m.id, change);
    await settled('changing a member');
    log(`${s.login} changed member ${m.id}`);
    return json(res, 200, { ok: true, member: publicMember(m) });
  }
  if (action === 'invite') {
    if (!state.member(m.id)) return json(res, 409, { error: 'Their access has ended. Extend it first.' });
    log(`${s.login} made a new invite for member ${m.id}`);
    return json(res, 200, { ok: true, invite: await inviteUrl(m.id) });
  }
  if (action === 'remove') {
    state.removeMember(s.userId, m.id);
    await settled('removing a member');
    log(`${s.login} removed member ${m.id}`);
    return json(res, 200, { ok: true });
  }
  return json(res, 404, { error: 'Not found' });
}

// Opening an invite: the page offers to make a passkey. The invite itself goes into a sign-in
// flow (a __Host- cookie), so the page's script never handles it.
async function inviteOpen(req, res, token) {
  if (await limited(req, { method: 'invite' })) return send(res, 429, invitePage({ error: tooManyFails(req, 'tries from here') }));
  const inv = /^[A-Za-z0-9_-]{40,60}$/.test(token) ? state.invite(token) : null;
  if (!inv) { await failed(req, { method: 'invite', reason: 'bad_link' }); return send(res, 410, invitePage({ error: 'This invite has expired or was replaced by a newer one. Ask for a new link.' })); }
  if (await tooMany(req, 'flow', 30)) return send(res, 429, invitePage({ error: TOO_MANY }));
  await startFlow(res, { invite: inv.hash });
  send(res, 200, invitePage({ name: inv.member.name, apps: memberSites(inv.member).map((x) => x.name) }));
}

async function inviteOptions(req, res) {
  const flow = await flowOf(req), inv = flow?.invite && state.inviteByHash(flow.invite);
  if (!inv) return json(res, 400, { error: 'This invite expired. Open the link again.' });
  const m = inv.member;
  const opts = await generateRegistrationOptions({
    rpName: 'spherein.space', rpID: RP_ID, userName: m.name, userDisplayName: m.name,
    userID: Buffer.from(m.webauthnId, 'base64url'), attestationType: 'none',
    excludeCredentials: state.credentialsOf(`m:${m.id}`).map((c) => ({ id: c.id, transports: c.transports })),
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  });
  flow.challenge = opts.challenge;
  await saveFlow(flow);
  json(res, 200, opts);
}

async function inviteVerify(req, res) {
  const flow = await flowOf(req), inv = flow?.invite && state.inviteByHash(flow.invite);
  if (await limited(req, { method: 'invite' })) return json(res, 429, { error: tooManyFails(req) });
  if (!inv || !flow.challenge) return json(res, 400, { error: 'This invite expired. Open the link again.' });
  const invited = { method: 'invite', reason: 'passkey_rejected', user: inv.member.name, userId: `m:${inv.member.id}` };
  const body = await readJson(req).catch(() => null);
  // A challenge is answered once: the flow is taken, and goes back without it.
  if (!await claimFlow(flow, 'challenge')) return json(res, 400, { error: 'This invite expired. Open the link again.' });
  const challenge = flow.challenge;
  flow.challenge = null;
  await saveFlow(flow);
  let v;
  try {
    v = await verifyRegistrationResponse({ response: body?.response, expectedChallenge: challenge,
      expectedOrigin: ORIGIN, expectedRPID: RP_ID, requireUserVerification: true });
  } catch (e) { await failed(req, invited); return json(res, 400, { error: `The passkey could not be saved: ${e.message}` }); }
  if (!v.verified) { await failed(req, invited); return json(res, 400, { error: 'The passkey could not be saved.' }); }
  const m = inv.member, c = v.registrationInfo.credential;
  // The invite is good for one passkey: it is used up first, and only the one request (on
  // whichever instance) that took it goes on to save a passkey.
  if (!await state.takeInvite(inv.hash).catch((e) => { throw new Busy(e.message); })) {
    return json(res, 400, { error: 'This invite expired. Open the link again.' });
  }
  const added = await state.insertCredential({ id: c.id, publicKey: Buffer.from(c.publicKey).toString('base64url'), counter: c.counter,
    transports: c.transports || [], userId: `m:${m.id}`, login: m.name, name: device(req.headers['user-agent']),
    aaguid: v.registrationInfo.aaguid, createdAt: Date.now(), lastUsedAt: Date.now() }).catch((e) => { throw new Busy(e.message); });
  if (!added) {
    await failed(req, invited);
    log(`refused a passkey whose id is already registered (member ${m.id}, ${clientIp(req)})`);
    return json(res, 409, { error: 'That passkey could not be saved. Ask for a new invite and try another device.' });
  }
  await saved();
  log(`member ${m.id} saved a passkey`);
  json(res, 200, { ok: true, next: await memberSignIn(req, res, m, null) });
}

// ---------- API keys ----------
function publicApiKey(k) {
  const { id, name, scopes, hint, createdAt, expiresAt, lastUsedAt, uses, usage } = k;
  return { id, name, scopes, hint, createdAt, expiresAt, lastUsedAt, uses: uses || 0, usage: { ...(usage || {}) }, ...apiKeyNotes(k) };
}

// Keys nobody uses and keys about to end: marked in the portal, and an alert about each (the
// first once a week while it lasts, the second once a month), so a forgotten key gets revoked and
// a key still in use gets replaced before it stops working.
const APIKEY_IDLE_DAYS = 30, APIKEY_ENDING_DAYS = 7;
function apiKeyNotes(k, now = Date.now()) {
  return { idle: now - (k.lastUsedAt || k.createdAt) > APIKEY_IDLE_DAYS * 86400e3,
    ending: !!k.expiresAt && k.expiresAt - now < APIKEY_ENDING_DAYS * 86400e3 };
}
async function apiKeySweep() {
  for (const owner of C.allowed) {
    for (const k of state.apiKeysOf(owner)) {
      const n = apiKeyNotes(k);
      if (n.ending) {
        await security.alert(`apikey:ending:${k.id}`, APIKEY_ENDING_DAYS * 86400e3, `**API key ending**: ${plain(k.name)} (ending ${plain(k.hint)}) stops working on ${new Date(k.expiresAt).toISOString().slice(0, 10)}. Make a new one in the portal if something still uses it.`);
      }
      if (n.idle) {
        await security.alert(`apikey:idle:${k.id}`, APIKEY_IDLE_DAYS * 86400e3, `**API key unused**: ${plain(k.name)} (ending ${plain(k.hint)}) has not been used for ${APIKEY_IDLE_DAYS} days. Revoke it in the portal if nothing needs it.`);
      }
    }
  }
}
const sweepKeys = () => apiKeySweep().catch((e) => log(`api keys: check failed (${e.message})`));
setInterval(sweepKeys, 3600e3).unref();
setTimeout(sweepKeys, Number(process.env.SPHERE_AUTH_KEY_SWEEP_DELAY_MS) || 120e3).unref();
async function apiKeyApi(req, res, s, action) {
  if (!canApprove(s)) return json(res, 403, { error: WEAK });
  const body = await readJson(req).catch(() => ({}));
  if (action === 'create') {
    if (needKey(res, s)) return;
    const name = cleanName(body.name), days = Number(body.days ?? 0);
    const scopes = [...new Set(Array.isArray(body.scopes) ? body.scopes.map(String) : [])];
    if (!name) return json(res, 400, { error: 'Name the key, e.g. after what will use it.' });
    if (!scopes.length || !scopes.every((x) => x in SCOPES)) return json(res, 400, { error: 'Pick at least one scope.' });
    if (!APIKEY_DAYS.includes(days)) return json(res, 400, { error: 'Pick how long the key works.' });
    if (state.apiKeysOf(s.userId).length >= APIKEYS_MAX) return json(res, 409, { error: 'Too many API keys. Revoke some first.' });
    const key = state.newApiKey(s.userId, name, scopes, days * 86400e3);
    await saved();
    log(`${s.login} made an API key (${scopes.join(', ')})`);
    return json(res, 200, { ok: true, key });
  }
  if (action === 'edit') {
    if (needKey(res, s)) return;
    const name = body.name === undefined ? undefined : cleanName(body.name);
    const scopes = body.scopes === undefined ? undefined : [...new Set(Array.isArray(body.scopes) ? body.scopes.map(String) : [])];
    if (name !== undefined && !name) return json(res, 400, { error: 'Name the key.' });
    if (scopes !== undefined && (!scopes.length || !scopes.every((x) => x in SCOPES))) return json(res, 400, { error: 'Pick at least one scope.' });
    const k = state.editApiKey(s.userId, String(body.id || ''), { name, scopes });
    if (!k) return json(res, 404, { error: 'No such key.' });
    await settled('changing an API key');
    log(`${s.login} changed an API key (${k.scopes.join(', ')})`);
    return json(res, 200, { ok: true, key: publicApiKey(k) });
  }
  if (action === 'revoke') {
    const ok = state.endApiKey(s.userId, String(body.id || ''));
    await settled('revoking an API key');
    if (ok) log(`${s.login} revoked an API key`);
    return json(res, ok ? 200 : 404, ok ? { ok } : { error: 'No such key.' });
  }
  return json(res, 404, { error: 'Not found' });
}

const UNKNOWN_ENDED_MAX = 40;   // sessions this instance does not know, "signed out" per address in ten minutes
async function portal(req, res, url) {
  const p = url.pathname;
  if (STATIC[p]) {
    const [f, type] = STATIC[p];
    return send(res, 200, staticFile(f), type,
      { 'cache-control': type.startsWith('image/') ? 'public, max-age=86400' : 'no-cache' });
  }
  // An instance that has not heard the others' changes for a minute (while the database answers)
  // says so, and the balancer stops sending to it: it could still honour a session that was ended
  // elsewhere. Also which config and build this instance runs: two instances with different revs, or a
  // config error, show here.
  // A stopping instance (src/drain.js) answers 503 too, so it is taken out before it closes.
  // Readiness, and when the database is away not a 503 on every instance at once: src/readiness.js.
  if (p === '/healthz') {
    const body = { config: configHealth(), build: BUILD, signing_key: { kid: SIGNER.kid, accepted: SIGNER.accepted } };
    const stale = state.staleMs();
    const { status, ...r } = portalReadiness({ draining: drain.draining, staleMs: stale, dbReachable: stale > STALE_MS ? state.dbReachable() : true });
    return json(res, status, { ...r, ...body });
  }
  // Liveness: the process answers. Never a dependency's state (a restart fixes none of them).
  if (p === '/livez') return json(res, 200, { ok: true });
  if (req.method === 'POST' && req.headers.origin !== ORIGIN) return json(res, 403, { error: 'forbidden' });

  const s = sessionOf(req);
  const ms = s ? null : memberOf(req);
  if (s) req[TRACE].auth = s.amr.join('+');
  else if (ms) req[TRACE].auth = 'member';
  if (p === '/' && req.method === 'GET') {
    if (s) return send(res, 200, portalPage());
    if (ms) {
      const list = memberSites(ms.member), status = await Promise.all(list.map(probe));
      return send(res, 200, memberPage({ name: ms.member.name, expiresAt: ms.member.expiresAt,
        apps: list.map((x, i) => ({ name: x.name, description: x.description, host: x.host.toLowerCase(), icon: !!x.icon, up: status[i].up })) }));
    }
    return redirect(res, '/login');
  }
  if (p.startsWith('/pass/') && req.method === 'GET') return passLanding(req, res, p.slice('/pass/'.length));
  if (p.startsWith('/invite/') && req.method === 'GET') return inviteOpen(req, res, p.slice('/invite/'.length));
  if (p === '/invite/options' && req.method === 'POST') return inviteOptions(req, res);
  if (p === '/invite/verify' && req.method === 'POST') return inviteVerify(req, res);
  if (p === '/login' && req.method === 'GET') {
    const rd = url.searchParams.get('rd');
    // A session that site would not take (a device-code one on a requireAmr site) signs in
    // again here: sending it back would only loop between the two.
    const back = safeReturn(rd), backSite = C.sites.get(new URL(back).hostname);
    const weak = s && backSite && !amrOk(backSite, s);
    if (s && !weak && url.searchParams.get('step') !== 'key') return redirect(res, back);
    // A member is already in: back to the site if it is theirs, else their page (it says what they can open).
    if (ms) return redirect(res, ms.member.hosts.includes(new URL(back).hostname) ? back : '/');
    const flow = await flowOf(req);
    const step = url.searchParams.get('step') === 'key' && flow?.pending ? 'key' : 'start';
    const pending = flow?.pending;
    return send(res, 200, loginPage({ step, github: !!github(), discord: discordReady(), login: pending?.login, id: pending?.id, via: pending?.via,
      site: siteName(step === 'key' ? flow?.rd : rd),
      error: weak && step === 'start' ? `${backSite.name} needs a sign-in with your security key on this browser.` : undefined }));
  }
  if (p === '/auth/github' && req.method === 'GET') return githubStart(req, res, url);
  if (p === '/auth/github/callback' && req.method === 'GET') return githubCallback(req, res, url);
  if (p === '/auth/discord' && req.method === 'GET') return discordStart(req, res, url);
  if (p === '/auth/discord/callback' && req.method === 'GET') return discordCallback(req, res, url);
  if (p === '/webauthn/login/options' && req.method === 'POST') return loginOptions(req, res);
  if (p === '/webauthn/login/verify' && req.method === 'POST') return loginVerify(req, res);
  if (p === '/enroll' && req.method === 'GET') return enroll(req, res, url);
  // GET, not POST: older TV browsers do not always send Origin. Neither can be abused
  // cross-site: the answer is unreadable there, and a session only lands on the browser
  // that holds the device cookie.
  if (p === '/device/start' && req.method === 'GET') return deviceStart(req, res, url);
  if (p === '/device/poll' && req.method === 'GET') return devicePoll(req, res);
  if (p === '/link' && req.method === 'GET') {
    return s ? send(res, 200, linkPage({ allowed: canApprove(s) }))
      : redirect(res, `/login?rd=${encodeURIComponent(`${ORIGIN}/link${url.search}`)}`);
  }
  if (p === '/logout' && req.method === 'POST') {
    // Every session the browser sent, not only the first (cookieValues), and also one this instance does not know: it
    // may not have heard of it yet, and "signed out" must be true. Unknown ones are counted: anyone can make them up.
    let refused = false;
    for (const v of cookieValues(req, SESSION)) {
      if (state.endSession(v)) continue;
      if (await limits.hit(`unheard:${addrKey(req)}`, 600e3) > UNKNOWN_ENDED_MAX) refused = true;
      else if (!state.endSession(v, { unheard: true })) throw new Busy('too many writes waiting to end a session');
    }
    if (refused && !s && !ms) return json(res, 429, { error: 'Too many tries from here. Wait a few minutes.' });
    if (s) log(`signed out ${s.login}`);
    if (ms) log(`member ${ms.member.id} signed out`);
    await settled('sign-out');
    setCookie(res, SESSION, '', { maxAge: 0, domain: DOMAIN });
    return json(res, 200, { ok: true });
  }
  // A member's page shows the icons of their own apps, fetched as a guest.
  if (ms && p.startsWith('/site-icon/') && req.method === 'GET') {
    const host = p.slice('/site-icon/'.length), sitecfg = C.sites.get(host);
    if (!sitecfg || !memberSites(ms.member).includes(sitecfg)) return send(res, 404, '', 'text/plain');
    const ic = await siteIcon(sitecfg, { userId: ms.member.owner, login: 'guest', amr: ['guest', 'member'] });
    if (!ic?.body) return send(res, 404, '', 'text/plain');
    return send(res, 200, ic.body, ic.type, { 'cache-control': 'private, max-age=3600', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'" });
  }

  if (p === '/attacks' && req.method === 'GET') {
    return s ? send(res, 200, attacksPage({ allowed: canApprove(s) }))
      : redirect(res, `/login?rd=${encodeURIComponent(`${ORIGIN}/attacks`)}`);
  }

  if (!s) return json(res, 401, { error: 'Not signed in.' });
  if (p === '/api/attacks' && req.method === 'GET') return attacksApi(res, s, url);
  if (p === '/api/me' && req.method === 'GET') return json(res, 200, await me(s));
  if (p.startsWith('/site-icon/') && req.method === 'GET') {
    const sitecfg = C.sites.get(p.slice('/site-icon/'.length));
    const ic = sitecfg && await siteIcon(sitecfg, s);
    if (!ic?.body) return send(res, 404, '', 'text/plain');
    return send(res, 200, ic.body, ic.type, { 'cache-control': 'private, max-age=3600', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'" });
  }
  if (p === '/api/keys/rename' && req.method === 'POST') {
    if (!canApprove(s)) return json(res, 403, { error: WEAK });
    const { id, name } = await readJson(req).catch(() => ({}));
    const clean = String(name || '').trim().slice(0, 40);
    if (!clean) return json(res, 400, { error: 'Give the key a name.' });
    return state.renameCredential(s.userId, id, clean) ? json(res, 200, { ok: true }) : json(res, 404, { error: 'No such key.' });
  }
  if (p === '/api/sessions/end' && req.method === 'POST') {
    if (!canApprove(s)) return json(res, 403, { error: WEAK });
    const { key } = await readJson(req).catch(() => ({}));
    const ok = state.endSessionByKey(s.userId, String(key || ''));
    await settled('ending a session');
    return json(res, ok ? 200 : 404, ok ? { ok } : { error: 'No such session.' });
  }
  if (p === '/api/passes/create' && req.method === 'POST') return passCreate(req, res, s);
  if (p === '/api/passes/extend' && req.method === 'POST') return passExtend(req, res, s);
  if (p === '/api/visitors' && req.method === 'GET') return visitorsApi(res, s, url);
  if (p === '/api/passes/end' && req.method === 'POST') {
    if (!canApprove(s)) return json(res, 403, { error: WEAK });
    const { id } = await readJson(req).catch(() => ({}));
    const ok = state.endPass(s.userId, String(id || ''));
    await settled('turning off a guest link');
    if (ok) log(`${s.login} turned off a guest link`);
    return json(res, ok ? 200 : 404, ok ? { ok } : { error: 'No such link.' });
  }
  const people = /^\/api\/members\/(create|update|invite|remove)$/.exec(p);
  if (people && req.method === 'POST') return memberApi(req, res, s, people[1]);
  const keyAction = /^\/api\/apikeys\/(create|edit|revoke)$/.exec(p);
  if (keyAction && req.method === 'POST') return apiKeyApi(req, res, s, keyAction[1]);
  if (p === '/api/device/check' && req.method === 'POST') return deviceCheck(req, res, s);
  if (p === '/api/device/approve' && req.method === 'POST') return deviceApprove(req, res, s);
  if (p === '/webauthn/register/options' && req.method === 'POST') return registerOptions(req, res, s);
  if (p === '/webauthn/check/options' && req.method === 'POST') return keyCheckOptions(req, res, s);
  if (p === '/webauthn/check/verify' && req.method === 'POST') return keyCheckVerify(req, res, s);
  if (p === '/webauthn/register/verify' && req.method === 'POST') return registerVerify(req, res, s);
  if (p === '/api/keys/delete' && req.method === 'POST') {
    const { id } = await readJson(req).catch(() => ({}));
    if (!s.amr.includes('hwk')) return json(res, 403, { error: 'Sign in with a security key to remove keys.' });
    if (needKey(res, s)) return;
    const mine = state.credentialsOf(s.userId);
    if (!mine.some((c) => c.id === id)) return json(res, 404, { error: 'No such key.' });
    // Once a key protects the account it stays protected: removing the last one would quietly
    // let GitHub alone sign in again. (Lost every key? `npm run enroll` on the PC.)
    if (mine.length === 1) return json(res, 409, { error: 'This is your only key. Add another one before removing it.' });
    const ok = state.removeCredential(s.userId, id);
    await settled('removing a security key');
    if (ok) log(`removed a security key for ${s.login}`);
    return json(res, ok ? 200 : 404, ok ? { ok } : { error: 'No such key.' });
  }
  if (p === '/logout-all' && req.method === 'POST') {
    if (!canApprove(s)) return json(res, 403, { error: WEAK });
    state.endAllSessions(s.userId);
    await settled('signing out everywhere');
    setCookie(res, SESSION, '', { maxAge: 0, domain: DOMAIN });
    log(`signed out everywhere: ${s.login}`);
    return json(res, 200, { ok: true });
  }
  return send(res, 404, 'Not found', 'text/plain');
}

// ---------- the sites ----------
// Headers a visitor could send to make a site think it was reached under another name, or
// to pose as the gateway. Compared with _ read as - (some servers treat X_Sphere_User as
// X-Sphere-User). The gateway sets the forwarding ones itself. Every x-sphere-* header goes
// too, except the ones a site's `passHeaders` names (its own clients' credentials, such as the
// Sphere hub's X-Sphere-Key; config.js refuses the gateway's own two there).
const SPOOFABLE = new Set(['forwarded', 'x-forwarded-host', 'x-forwarded-server', 'x-forwarded-port', 'x-forwarded-prefix',
  'x-forwarded-for', 'x-forwarded-proto', 'x-real-ip', 'x-original-url', 'x-original-host', 'x-rewrite-url', 'x-host']);

// The portal cookie is the portal's business: it never travels on to a site.
function siteHeaders(req, site, s) {
  const extra = {};
  const kept = String(req.headers.cookie || '').split(';').filter((c) => {
    const n = c.split('=')[0].trim();
    return n && n !== SESSION && n !== FLOW && n !== PASS;
  }).join(';').trim();
  extra.cookie = kept || undefined;
  if (!kept) delete req.headers.cookie;
  for (const k of Object.keys(req.headers)) {
    const n = k.replace(/_/g, '-');
    if (n !== k || SPOOFABLE.has(n) || (n.startsWith('x-sphere-') && !site.passHeaders?.has(n)) || TRACE_HEADERS.includes(n)) delete req.headers[k];
  }
  if (req[TRACE]) extra.traceparent = telemetry.traceparent(req[TRACE]);
  extra['x-forwarded-host'] = site.host.toLowerCase();
  extra['x-forwarded-proto'] = 'https';
  const ip = clientIp(req);
  if (ip) { extra['x-forwarded-for'] = ip; extra['x-real-ip'] = ip; }
  if (s && site.mode !== 'public') {
    extra[HEADER] = assertion(site, s);
    extra['x-sphere-user'] = s.login;
  }
  for (const k of Object.keys(extra)) if (extra[k] === undefined) delete extra[k];
  return extra;
}

// A site's answer on its way out: it may not set the portal's cookies (they are shared
// across spherein.space, so a site could otherwise plant or clear them), and every site
// is https-only.
//
// Unless `edgeCache`, Cloudflare must not keep the answer either: it caches by URL alone,
// so a page a signed-in visitor got (or anything a site marked public behind the wall)
// would be handed to the next visitor without the gateway being asked.
const PORTAL_COOKIES = new Set([SESSION.toLowerCase(), FLOW.toLowerCase(), PASS.toLowerCase()]);
function siteResponse(headers, edgeCache = true, traceId) {
  delete headers['x-request-id'];
  if (traceId) headers['x-request-id'] = traceId;
  if (headers['set-cookie']) {
    headers['set-cookie'] = [].concat(headers['set-cookie'])
      .filter((c) => !PORTAL_COOKIES.has(String(c).split('=')[0].trim().toLowerCase()));
    if (!headers['set-cookie'].length) delete headers['set-cookie'];
  }
  headers['strict-transport-security'] ||= HSTS;
  // Safe defaults for answers that set none of their own (a site's own value always wins).
  // X-Frame-Options only where the site has no CSP frame-ancestors either (that one overrides it
  // in browsers): no site is framed by another origin through the gateway. NewsMap frames
  // Nova's status page and the Market Wall frames Nova at 127.0.0.1 directly, not through here;
  // a site framing its own pages (NewsMap's /streamwall/) is same-origin.
  headers['x-content-type-options'] ||= 'nosniff';
  headers['referrer-policy'] ||= 'strict-origin-when-cross-origin';
  if (!headers['x-frame-options'] && !/frame-ancestors/i.test(String(headers['content-security-policy'] || ''))) {
    headers['x-frame-options'] = 'SAMEORIGIN';
  }
  if (!edgeCache) {
    for (const k of ['cdn-cache-control', 'cloudflare-cdn-cache-control', 'surrogate-control']) delete headers[k];
    headers['cdn-cache-control'] = 'no-store';
    headers['cloudflare-cdn-cache-control'] = 'no-store';
    // Browsers may still keep it; shared caches may not.
    const cc = String(headers['cache-control'] || '').split(',').map((d) => d.trim())
      .filter((d) => d && !/^(public|s-maxage\s*=.*|proxy-revalidate)$/i.test(d));
    if (!cc.some((d) => /^(private|no-store)$/i.test(d))) cc.unshift('private');
    headers['cache-control'] = cc.join(', ');
  }
  return headers;
}

// A request that changes something (or opens a websocket) sent by a page on another
// origin, including another spherein.space site. Browsers always send Origin on these;
// clients without one (scripts, TV apps) are not browsers carrying your cookie.
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
function crossSite(req, host, upgrade = false) {
  if (!upgrade && SAFE_METHODS.has(req.method)) return false;
  const origin = req.headers.origin;
  if (origin !== undefined) return origin !== `https://${host}`;
  const fetchSite = req.headers['sec-fetch-site'];
  return fetchSite === 'cross-site' || fetchSite === 'same-site';
}
// The visitor, as far as this request may act for them.
// A session the site's requireAmr does not accept counts as no session at all there.
function visitorOf(req, sitecfg, host, upgrade = false) {
  if (crossSite(req, host, upgrade)) return null;
  const v = sessionOf(req) || (sitecfg.mode !== 'public' ? memberOn(req, host, sitecfg) || guestOf(req, host, sitecfg) : null);
  if (v && !amrOk(sitecfg, v)) {
    if (req[TRACE]) req[TRACE].auth = `${v.amr.join('+')}:refused`;
    return null;
  }
  return v;
}

// The path exactly as the site will get it, when the sign-in wall has to decide on it.
// Anything a site might read differently from a plain string compare (dot segments,
// encoded dots, slashes, backslashes or NULs, doubled slashes) gives null: not open.
function wallPath(req) {
  const p = String(req.url || '').split('?')[0];
  if (!p.startsWith('/') || p.includes('//') || p.includes('\\') || /%(2e|2f|5c|00)/i.test(p)
      || /(^|\/)\.\.?(\/|$)/.test(p)) return null;
  return p;
}
// A site may keep secret open paths (the VPN's websocket path) in its own data folder
// instead of this repo: `openFile` names a JSON file { "open": ["/path", ...] }, with
// %VARIABLES% expanded. It is read again whenever it changes; unreadable means none.
// It is read once at start, and its mtime checked every OPEN_FILE_RECHECK_MS in the
// background, so a change (Orbi rewrites its file) takes effect within about 2 s. No request
// ever waits on the file: it can sit on a mount of another machine's disk, and a blocking
// stat there held every site's requests while that mount was slow.
const OPEN_FILE_RECHECK_MS = 2000;
const openFilePath = (sitecfg) => sitecfg.openFile.replace(/%([A-Za-z0-9_]+)%/g, (_, k) => process.env[k] || '');
function openList(text) {
  const list = JSON.parse(String(text).replace(/^﻿/, '')).open;
  return new Set(Array.isArray(list) ? list.filter((x) => typeof x === 'string' && x.startsWith('/') && x.length > 8) : []);
}
async function refreshOpen(sitecfg) {
  const c = sitecfg.openCache;
  if (c.busy) return;   // the last look has not come back: never pile them up
  c.busy = true;
  try {
    const f = openFilePath(sitecfg);
    const m = (await fs.promises.stat(f)).mtimeMs;
    if (c.m !== m || !c.set) { c.set = openList(await fs.promises.readFile(f, 'utf8')); c.m = m; }
  } catch { c.m = null; c.set = null; }
  c.busy = false;
}
// At start: read at once (nothing is served yet). One timer looks at whatever sites the live
// config has, so a reload needs no timers of its own.
for (const sitecfg of C.sites.values()) {
  if (!sitecfg.openFile) continue;
  sitecfg.openCache = { m: null, set: null, busy: false };
  try {
    const f = openFilePath(sitecfg);
    sitecfg.openCache.m = fs.statSync(f).mtimeMs;
    sitecfg.openCache.set = openList(fs.readFileSync(f, 'utf8'));
  } catch { sitecfg.openCache.m = null; sitecfg.openCache.set = null; }
}
setInterval(() => { for (const s of C.sites.values()) if (s.openCache) refreshOpen(s); }, OPEN_FILE_RECHECK_MS).unref();
// On a reload: a site that keeps the same openFile keeps what was read (no gap); a new or
// changed one is read before the swap, in the background.
async function prepareOpenFiles(next) {
  await Promise.all(next.siteList.filter((s) => s.openFile).map(async (s) => {
    const old = C.sites.get(s.host.toLowerCase());
    if (old?.openCache && old.openFile === s.openFile) { s.openCache = old.openCache; return; }
    s.openCache = { m: null, set: null, busy: false };
    await refreshOpen(s);
  }));
}
const openFromFile = (sitecfg) => sitecfg.openCache?.set || null;
const isOpen = (sitecfg, req) => {
  const p = wallPath(req);
  return p !== null && (sitecfg.open.has(p) || !!openFromFile(sitecfg)?.has(p));
};

// Where to come back to after the portal sign-in: the page the site's own sign-in
// was asked to return to (?next= or ?rd=, same site only), else the site's front page.
function siteReturn(host, url, sitecfg) {
  const next = url.searchParams.get('next') || url.searchParams.get('rd');
  if (next) {
    try {
      const u = new URL(next, `https://${host}/`);
      if (u.protocol === 'https:' && u.hostname === host && !u.port && !u.username
          && !sitecfg.login.has(u.pathname)) return u.href;
    } catch { /* fall through */ }
  }
  return `https://${host}/`;
}

// What someone gets who may not be on this site: a page is sent to sign in, anything else is told to.
function wall(req, res, host, sitecfg, t) {
  t.outcome = 'wall';
  const html = req.method === 'GET' && String(req.headers.accept || '').includes('text/html');
  // A member signed in for other apps: sending them to sign in again would only loop.
  if (html && memberOf(req)) {
    return send(res, 403, passPage({ title: 'No access', error: `Your access doesn't include ${sitecfg.name}. Ask for it to be added.`,
      origin: ORIGIN, back: `${ORIGIN}/` }), 'text/html; charset=utf-8', {
      'content-security-policy': `default-src 'none'; style-src ${ORIGIN}; img-src ${ORIGIN}; base-uri 'none'; frame-ancestors 'none'`,
    });
  }
  if (html) return redirect(res, `${ORIGIN}/login?rd=${encodeURIComponent(`https://${host}${req.url}`)}`);
  return json(res, 401, { error: 'Sign in at ' + ORIGIN });
}

// `sitecfg`: the entry the request was routed by (a reload in the meantime does not change it).
function site(req, res, url, host, sitecfg) {
  const t = req[TRACE];
  // A GET/HEAD/OPTIONS with a body is how a second request gets smuggled past the wall.
  if (smuggledBody(req)) return (t.outcome = 'refused'), send(res, 400, 'Bad request', 'text/plain', { connection: 'close' });
  if (url.pathname.startsWith(PASS_PATH) && (req.method === 'GET' || req.method === 'HEAD')) return (t.outcome = 'guest_link'), passRedeem(req, res, host, sitecfg);
  const s = visitorOf(req, sitecfg, host);
  if (s) t.auth = s.amr.join('+');
  t.outcome = 'redirect';
  if (url.pathname === '/.sphere/login') return redirect(res, `${ORIGIN}/login?rd=${encodeURIComponent(`https://${host}/`)}`);
  if (url.pathname === '/.sphere/portal') return redirect(res, `${ORIGIN}/`);
  if (!s && sitecfg.login.has(url.pathname) && (req.method === 'GET' || req.method === 'HEAD')) {
    return redirect(res, `${ORIGIN}/login?rd=${encodeURIComponent(siteReturn(host, url, sitecfg))}`);
  }
  if (sitecfg.mode === 'enforce' && !s && !isOpen(sitecfg, req)) return wall(req, res, host, sitecfg, t);
  // The edge may keep what everyone gets alike: a public site, or for someone not signed in
  // an sso site's page or a path the config lists as open. Never an answer made for a visitor
  // the site was told about (an open path too gets their assertion), and never a secret path
  // from a site's openFile: its URL is the key, and an edge copy would outlive a rotated key.
  const wp = wallPath(req);
  const edgeCache = sitecfg.mode === 'public' || (!s && (sitecfg.mode === 'sso' || (wp !== null && sitecfg.open.has(wp))));
  t.outcome = 'proxy';
  t.onEventStream = () => telemetry.streamBegan(req, { host, status: res.statusCode });
  // An answer made for someone ends with their access too: an event stream or a download can last for hours.
  // One the site has not begun to answer gets the wall's answer instead of a dropped connection.
  let take = () => false;
  if (s && sitecfg.mode !== 'public') {
    holdOpen(res, stillAllowed(s, host), t, () => { if (!take()) return false; wall(req, res, host, sitecfg, t); return true; });
  }
  take = proxyHttp(req, res, sitecfg.upstream, siteHeaders(req, sitecfg, s), (h) => siteResponse(h, edgeCache, t.traceId), t,
    (status) => siteDownPage(req, sitecfg, status, t.traceId));
}

// What a browser gets when the site cannot be reached: a page saying so, with a way to try again.
// Scripts, fetches and API clients (anything not loading a page) keep the one line of text.
function siteDownPage(req, sitecfg, status, rid) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return null;
  if (!/\btext\/html\b/.test(String(req.headers.accept || ''))) return null;
  return { type: 'text/html; charset=utf-8', body: downPage({ site: sitecfg.name || sitecfg.host, origin: ORIGIN, status, rid }),
    headers: { 'content-security-policy': `default-src 'none'; style-src ${ORIGIN}; img-src ${ORIGIN}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      'x-content-type-options': 'nosniff', 'referrer-policy': 'same-origin' } };
}

// Only origin-form targets ("/path?query"). An absolute one ("GET http://vault.../ HTTP/1.1")
// names a host other than the Host header, and two sites share an upstream.
const originForm = (req) => String(req.url || '').startsWith('/');

// What the request log needs to know about a request once it is over.
// The site entry a request was routed by, so the log masks that entry's secret paths even if a
// reload removed it while the request ran.
const routedBy = new WeakMap();
function logged(req, host, extra) {
  const sitecfg = routedBy.get(req) || C.sites.get(host);
  telemetry.finish(req, { host: host === AUTH || (API && host === API) || sitecfg ? host : 'unknown',
    secret: sitecfg ? (p) => (p.startsWith(PASS_PATH) ? `${PASS_PATH}:token` : !!openFromFile(sitecfg)?.has(p)) : null,
    device: req.headers['user-agent'] ? device(String(req.headers['user-agent'])) : undefined, ...extra });
}

// Its sites, game databases and sources follow config reloads (api.prepareConfig); the owner
// list is read through C on every call.
const api = API ? createApi({ host: API, authOrigin: ORIGIN, sites: C.siteList, state, limits, addrKey, allowed: { has: (id) => C.allowed.has(id) },
  probe, dataDir: DATA_DIR, onEvent: telemetry.onEvent, onStream: telemetry.onStream, root: ROOT, log, games: C.raw.games, sources: C.raw.apiSources,
  alert: security.alert, alertSettings: () => C.trafficAlerts,   // the per-site traffic alerts (src/traffic-alerts.js)
  // With several instances, /v1/traffic* counts them all (src/traffic-share.js). An instance is named
  // by its host and data folder: whose request log it counts, the same after a restart.
  share: shared.remote ? { shared, instance: process.env.SPHERE_AUTH_INSTANCE
    || `${os.hostname()}:${crypto.createHash('sha256').update(path.resolve(DATA_DIR)).digest('hex').slice(0, 8)}` } : null,
  // App connectors (src/apps.js) call a site as the key's owner, marked amr ["api"]: never "hwk" or "guest".
  // A write the key was allowed to make (its "write" scope, checked in api.js) adds "write"; a site's
  // apiRoutes accept a "POST ..." entry only with it (clients/: amrAllows).
  assertFor: (site, k, { write = false } = {}) => assertion(site, { userId: k.owner, login: state.user(k.owner).login, amr: write ? ['api', 'write'] : ['api'] }) }) : null;

// The live attack view (src/attacks.js, portal /attacks): blocked and probing requests from the request log
// events, all instances' through the shared store. Read-only: it never changes what happens to a request.
const attacks = createAttacks({ onEvent: telemetry.onEvent, dataDir: DATA_DIR, log,
  shared: shared.remote ? shared : null,
  instance: process.env.SPHERE_AUTH_INSTANCE || `${os.hostname()}:${crypto.createHash('sha256').update(path.resolve(DATA_DIR)).digest('hex').slice(0, 8)}` });

// Anubis for visitors who are not signed in, on the hosts its config section lists (src/anubis.js).
// Part of the config bundle (C.anubis), so a reload swaps it with the sites it names.
C.anubis = createAnubis(C.raw.anubis, log);
// Paths that must answer without a browser: health checks, the portal's own files (a site's
// wall page uses its stylesheet), a site's open paths (icons, manifest, secret openFile paths)
// and guest links.
function anubisOpen(host, req, p, cfg) {
  if (p === '/healthz' || p === '/livez') return true;
  if (host === AUTH) return !!STATIC[p];
  const sitecfg = cfg.sites.get(host);
  return !sitecfg || isOpen(sitecfg, req) || p.startsWith(PASS_PATH);
}
function anubisGate(req, res, url, host, t, cfg) {
  const local = !forwardedIp(req) && LOOPBACK.test(req.socket.remoteAddress || '');
  return cfg.anubis.gate(req, res, { host, path: url.pathname, ip: clientIp(req), t,
    skip: local || !!sessionOf(req) || !!memberOf(req),
    open: anubisOpen(host, req, url.pathname, cfg),
    fix: (h) => siteResponse(h, false, t.traceId) });
}

// ---------- config reload ----------
// The file is watched (src/config.js). A change is read and built by the same code as at start,
// beside the running config, with every derived part made ready (Anubis, openFile lists, the
// API's site views). Only when all of that worked is it swapped in, in one synchronous step,
// so a request sees all of the old config or all of the new. Anything wrong: the old config
// stays, the error is logged once and shown in /healthz until a good file arrives.
let configSeen = C.rev;   // the content last acted on, kept or refused: the same bytes again do nothing
let reloading = null, reloadAgain = false;
function configHealth() {
  const c = { loaded_at: new Date(configState.loadedAt).toISOString(), rev: configState.rev, error: configState.error };
  if (configState.needsRestart?.length) c.needs_restart = configState.needsRestart;
  return c;
}
function reloadConfig() {
  // One at a time: a change while one is being built is looked at once it is done.
  if (reloading) { reloadAgain = true; return reloading; }
  reloading = (async () => {
    try {
      do { reloadAgain = false; await reloadOnce(); } while (reloadAgain);
    } catch (e) { log(`config: reload failed: ${e.stack || e}`); } finally { reloading = null; }
  })();
  return reloading;
}
async function reloadOnce() {
  let text;
  try { text = await fs.promises.readFile(CONFIG_FILE, 'utf8'); } catch (e) {
    const err = `cannot read the config file (${e.code || e.message})`;
    if (configState.error !== err) log(`config: ${err}; keeping rev ${configState.rev}`);
    configState.error = err;
    configAlert(`read:${e.code || 'error'}`, `**Config not read**: ${err}. Still running rev ${configState.rev}.`);
    configSeen = null;
    return;
  }
  const rev = revOf(text);
  if (rev === configSeen) return;
  configSeen = rev;
  const old = C;
  let next, commitApi;
  try {
    next = buildConfig(text, { pinned: old.raw });
    next.anubis = JSON.stringify(next.raw.anubis) === JSON.stringify(old.raw.anubis) ? old.anubis : createAnubis(next.raw.anubis, log);
    await prepareOpenFiles(next);
    commitApi = api?.prepareConfig({ sites: next.siteList, games: next.raw.games, sources: next.raw.apiSources });
  } catch (e) {
    configState.error = e.message;
    log(`config: rev ${rev} refused, still on rev ${configState.rev}: ${e.message}`);
    configAlert(`refused:${rev}`, `**Config refused**: rev ${rev} was not loaded (${e.message}). Still running rev ${configState.rev}.`);
    return;
  }
  const d = diffConfig(old, next);
  // The swap: nothing awaited from here to the end.
  C = next;
  commitApi?.();
  live.kick();
  for (const h of [...d.changed, ...d.removed]) { probe.forget(h); icons.delete(h); }
  Object.assign(configState, { loadedAt: Date.now(), rev, error: null, needsRestart: next.needsRestart });
  for (const n of next.notes) log(n);
  for (const f of next.needsRestart) log(`config: ${f} changed: needs a restart (the old value stays in use)`);
  if (next.needsRestart.length) {
    configAlert(`restart:${next.needsRestart.join(',')}`, `**Config needs a restart**: ${next.needsRestart.join(', ')} changed in rev ${rev}; the old value stays in use until the gateway restarts.`);
  }
  log(`config: rev ${rev} loaded (${describeDiff(d)})`);
}
// A config problem goes out like a sign-in alert (log, and the owner's DM when an outbox is set),
// once an hour for the same problem, across instances.
function configAlert(key, text) {
  security.alert(`config:${key}`, 3600e3, text).catch((e) => log(`config: alert not sent (${e.message})`));
}
// With several instances: do they all run the same rev (src/peers.js)?
const peers = shared.remote ? createPeerCheck({ shared, instance: `${os.hostname()}-${process.pid}`,
  current: () => ({ rev: configState.rev, error: configState.error }), alert: security.alert, log,
  everyMs: Number(process.env.SPHERE_AUTH_PEER_CHECK_MS) || 60e3 }) : null;
peers?.start();
const configWatch = watchConfig(CONFIG_FILE, reloadConfig, {
  pollMs: Number(process.env.SPHERE_AUTH_CONFIG_POLL_MS) || 2000,
  debounceMs: Number(process.env.SPHERE_AUTH_CONFIG_DEBOUNCE_MS) || 500, log });

const server = http.createServer(async (req, res) => {
  const host = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
  const t = telemetry.begin(req, res);
  drain.mark(res);
  res.once('close', () => logged(req, host, { status: res.statusCode, aborted: !res.writableFinished }));
  if (!originForm(req)) return (t.outcome = 'refused'), send(res, 400, 'Bad request', 'text/plain');
  let url;
  try { url = new URL(req.url, `https://${host || AUTH}`); } catch { return (t.outcome = 'refused'), send(res, 400, 'Bad request', 'text/plain'); }
  const cfg = C;   // one config for the whole request, whatever a reload does meanwhile
  if (cfg.sites.has(host)) routedBy.set(req, cfg.sites.get(host));
  const release = await admit(req, host, cfg);
  // Gone while the count was being asked for: nothing would ever give the slot back.
  if (req.socket.destroyed) { release?.(); return; }
  if (!release) {
    t.outcome = 'rate_limited';
    return send(res, 429, 'Too many requests from here. Try again in a minute.', 'text/plain; charset=utf-8',
      { 'retry-after': retryAfter() });
  }
  res.once('close', release);
  try {
    if (cfg.anubis?.hosts.has(host) && await anubisGate(req, res, url, host, t, cfg)) return;
    if (host === AUTH) { t.outcome = 'portal'; return await portal(req, res, url); }
    if (api && host === API) {
      t.outcome = 'api';
      // A call still being answered (a translation can take minutes) ends with its key, or with a scope it runs under.
      const needs = new Set();
      t.onScope = (scope) => needs.add(scope);
      t.onKey = (hash) => holdOpen(res, () => { const k = state.apiKeyByHash(hash); return !!k && C.allowed.has(k.owner) && [...needs].every((x) => k.scopes.includes(x)); }, t);
      return await api.handle(req, res, url, t);
    }
    const sitecfg = cfg.sites.get(host);
    if (sitecfg) return await site(req, res, url, host, sitecfg);
    t.outcome = 'unknown_host';
    send(res, 404, `Nothing is published at ${host}.`, 'text/plain');
  } catch (e) {
    if (e instanceof Busy) {
      t.error = 'store_unavailable';
      log(`store unavailable on ${host}${url.pathname} [${t.traceId}]: ${e.message}`);
      if (res.headersSent) return;
      res.removeHeader('set-cookie');
      const msg = e.shown;
      return req.method === 'POST' || String(req.headers.accept || '').includes('json')
        ? send(res, 503, JSON.stringify({ error: msg }), 'application/json', { 'retry-after': '5' })
        : send(res, 503, msg, 'text/plain; charset=utf-8', { 'retry-after': '5' });
    }
    t.error = 'gateway_error';
    log(`error on ${host}${url.pathname} [${t.traceId}]: ${e.stack || e}`);
    errors.report(e, { method: req.method, route: `/${t.outcome || 'request'}`, traceparent: `00-${t.traceId}-0000000000000001-01` });
    if (!res.headersSent) send(res, 500, 'Something went wrong.', 'text/plain');
  }
});

// Nothing here may throw past this handler: an upgrade has no response object to turn an
// error into a 500, and an uncaught throw would take every site down with the gateway.
server.on('upgrade', async (req, socket, head) => {
  socket.on('error', () => socket.destroy());
  const host = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
  const t = telemetry.begin(req);
  // Counted on the connection itself: since Node 26 `socket` is a wrapper without bytesWritten when the request has a body.
  const conn = req.socket, written = conn.bytesWritten;
  socket.once('close', () => logged(req, host, { websocket: true, status: t.status ?? 0, bytes: conn.bytesWritten - written }));
  try {
    const sitecfg = C.sites.get(host);
    if (sitecfg) routedBy.set(req, sitecfg);
    if (!sitecfg || !originForm(req)) { t.outcome = sitecfg ? 'refused' : 'unknown_host'; return socket.destroy(); }
    // Stopping: a new websocket would only be cut at the end of the drain. The client retries
    // and lands on another instance.
    if (drain.draining) {
      t.outcome = 'draining'; t.status = 503;
      socket.end('HTTP/1.1 503 Service Unavailable\r\nretry-after: 1\r\nconnection: close\r\ncontent-length: 0\r\n\r\n');
      return;
    }
    if (smuggledBody(req, true)) {
      t.outcome = 'refused'; t.status = 400;
      socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\n\r\n');
      return;
    }
    const release = await admit(req, host, { sites: new Map([[host, sitecfg]]) });
    if (socket.destroyed) { release?.(); return; }
    if (!release) {
      t.outcome = 'rate_limited'; t.status = 429;
      socket.end(`HTTP/1.1 429 Too Many Requests\r\nretry-after: ${retryAfter()}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`);
      return;
    }
    socket.once('close', release);
    const s = visitorOf(req, sitecfg, host, true);
    if (s) t.auth = s.amr.join('+');
    if (sitecfg.mode === 'enforce' && !s && !isOpen(sitecfg, req)) {
      t.outcome = 'wall'; t.status = 401;
      socket.end('HTTP/1.1 401 Unauthorized\r\nconnection: close\r\n\r\n');
      return;
    }
    t.outcome = 'proxy';
    // From here on, so access that ends while the site is still answering the upgrade counts too.
    if (s && sitecfg.mode !== 'public') holdOpen(socket, stillAllowed(s, host), t);
    proxyUpgrade(req, socket, head, sitecfg.upstream, siteHeaders(req, sitecfg, s), (h) => siteResponse(h, true, t.traceId), t);
  } catch (e) {
    t.error = 'gateway_error';
    log(`error on upgrade to ${host} [${t.traceId}]: ${e.stack || e}`);
    errors.report(e, { method: 'GET', route: '/upgrade', traceparent: `00-${t.traceId}-0000000000000001-01` });
    socket.destroy();
  }
});

// Last line of defence: log and keep serving rather than drop every site.
// One stray error is survived. A run of them means the process is no longer in a state worth
// trusting (the same fault on every request, or damage that keeps resurfacing): then it exits
// and whatever supervises it (the cluster, the scheduled task) starts a clean one, while the
// other instance keeps serving.
const CRASH_WINDOW = 60e3, CRASH_MAX = 20;
let crashes = [];
function survived(kind, e) {
  log(`${kind}: ${e?.stack || e}`);
  errors.report(e);
  const now = Date.now();
  crashes = crashes.filter((t) => now - t < CRASH_WINDOW);
  crashes.push(now);
  if (crashes.length < CRASH_MAX) return;
  log(`${CRASH_MAX} unexpected errors within a minute: exiting to be restarted`);
  errors.flush().catch(() => {});
  setTimeout(() => process.exit(1), 250).unref();
}
process.on('uncaughtException', (e) => survived('uncaught', e));
process.on('unhandledRejection', (e) => survived('unhandled rejection', e));
// ...except when the listener itself fails (port taken): exit so the scheduled task retries.
server.on('error', (e) => { log(`server error: ${e.stack || e}`); process.exit(1); });

// The tunnel (cloudflared) keeps its connections here open for about 90 s between requests.
// Closing one sooner races a request it is just sending on it, and that request fails (502).
server.keepAliveTimeout = 120e3;
// From a request's first byte to the end of its headers (slow-header attacks). On Node 22 and 26 it
// does not run while a kept-alive connection sits idle (checked), so it can stay well below
// keepAliveTimeout.
server.headersTimeout = 30000;
server.requestTimeout = 0;   // long polls and downloads on the sites (a stalled upload: BODY_IDLE in proxy.js)
server.maxConnections = 4096;   // a ceiling for the whole PC; per address: TRAFFIC
// 127.0.0.1 unless told otherwise (a container, where only the tunnel's network can reach it).
// Whatever can reach this port is trusted to say who the visitor is (CF-Connecting-IP), so it
// must never be open to the internet directly.
const BIND = process.env.SPHERE_AUTH_BIND || '127.0.0.1';
// A container is stopped with SIGTERM: stop being ready, let what is running finish (src/drain.js),
// close the stores last, then go. SPHERE_AUTH_DRAIN_DELAY_MS: how long it still takes new
// connections first (the cluster sets it; 0 elsewhere); SPHERE_AUTH_DRAIN_WAIT_MS: how long it
// waits for open requests and websockets.
const msEnv = (name, def) => { const n = Number(process.env[name]); return Number.isFinite(n) && n >= 0 ? n : def; };
const drain = createDrain({ server, log, tunnels: openTunnels, closeTunnels,
  delayMs: msEnv('SPHERE_AUTH_DRAIN_DELAY_MS', 0), waitMs: msEnv('SPHERE_AUTH_DRAIN_WAIT_MS', 15e3),
  finish: async () => {
    configWatch.close();
    peers?.stop();
    live.stop();
    // Beside the rest: a Redis that is away must not use up the time the queued database writes need.
    const told = Promise.resolve(accessShare?.stop()).catch(() => {});
    await api?.flush?.();
    await errors.close();
    await Promise.allSettled([state.close(), told.then(() => shared.close())]);
  } });
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => drain.start(sig));
server.listen(C.port, BIND, () => log(`sphere-auth on ${BIND}:${C.port} (data: ${DATA_DIR}, store: ${state.backend.name}, shared: ${shared.remote ? 'redis' : 'memory'}, GitHub ${github() ? 'ready' : 'NOT set up'}, Discord ${discordReady() ? 'ready' : 'off'})`));
