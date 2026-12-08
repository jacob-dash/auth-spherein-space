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
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { HEADER, sign, signV2 } from './assertion.js';
import { proxyHttp, proxyUpgrade, smuggledBody } from './proxy.js';
import { DATA_DIR, State, github, sharedKey, signingKeys } from './store.js';
import { invitePage, linkPage, loginPage, memberPage, passLandingPage, passPage, portalPage } from './pages.js';
import { SCOPES, createApi } from './api.js';
import * as telemetry from './telemetry.js';
import { TRACE, TRACE_HEADERS } from './telemetry.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const CFG = JSON.parse(fs.readFileSync(process.env.SPHERE_AUTH_CONFIG || path.join(ROOT, 'sphere.config.json'), 'utf8'));
const AUTH = CFG.authHost.toLowerCase();
const ORIGIN = `https://${AUTH}`;
const RP_ID = CFG.domain;
const SITES = new Map(CFG.sites.map((s) => [s.host.toLowerCase(), s]));
// api.<domain>: answered here, not proxied (src/api.js). Optional.
const API = String(CFG.apiHost || '').toLowerCase();
if (API && (SITES.has(API) || API === AUTH)) throw new Error('apiHost must not also be a site or the portal');
// Fetched by browsers without cookies (a page saved to the home screen) or by crawlers.
const ALWAYS_OPEN = ['/favicon.ico', '/robots.txt', '/manifest.json', '/manifest.webmanifest'];
for (const s of SITES.values()) {
  s.open = new Set([...ALWAYS_OPEN, ...(s.open || [])]);
  s.login = new Set(s.login || []);
  s.guests = s.guests === true && s.mode !== 'public';
  s.assertion ||= 'v1';
  if (!['v1', 'v2'].includes(s.assertion)) throw new Error(`${s.host}: "assertion" must be "v1" or "v2"`);
}
const ALLOWED = new Set(CFG.allowedGithubIds.map(String));
// The shared HMAC key is only made (and kept) while some site still verifies v1.
// Public sites never get an assertion, so their (default) v1 doesn't count.
const KEY = [...SITES.values()].some((s) => s.mode !== 'public' && s.assertion === 'v1') ? sharedKey() : null;
const SIGNER = signingKeys();
function assertion(site, s) {
  const who = { sub: s.userId, login: s.login, host: site.host.toLowerCase(), amr: s.amr };
  return site.assertion === 'v2' ? signV2(SIGNER.privateKey, who) : sign(KEY, who);
}
const state = new State();

const SESSION = '__Secure-sphere';
const FLOW = '__Host-sphere-flow';
const FLOW_TTL = 10 * 60e3;
const FLOWS_MAX = 20000;
const flows = new Map();   // flow id -> { exp, oauthState?, challenge?, pending?: {id, login}, rd }
const DEVICE = '__Host-sphere-device';
const DEVICE_TTL = 10 * 60e3;
const DEVICES_MAX = 1000;
const DEVICES_PER_IP = 3;
const devices = new Map(); // code -> { poll (hash of the device's cookie), exp, rd, ua, ip, from, country, approved?: {userId, login, by} }
// A device signed in with a code gets a shorter session than a key does: the code can be
// talked out of you, the key can't.
const DEVICE_SESSION_DAYS = Math.min(CFG.deviceSessionDays ?? 7, CFG.sessionDays);
const HSTS = 'max-age=31536000; includeSubDomains';
// Guest links. __Host-: set by the site's own host, never shared with another subdomain.
const PASS = '__Host-sphere-pass';
const PASS_PATH = '/.sphere/pass/';
const PASS_HOURS = [1, 24, 24 * 7, 24 * 30];
const PASSES_MAX = 50;
// People (members) and their invites; API keys.
const MEMBER_DAYS = [0, 7, 30, 90, 365];         // 0: no end date
const MEMBERS_MAX = 50;
const INVITE_TTL = 7 * 86400e3;
const APIKEY_DAYS = [0, 30, 90, 365];
const APIKEYS_MAX = 25;

const STATIC = {
  '/static/app.js': ['public/app.js', 'text/javascript'],
  '/static/tv.js': ['public/tv.js', 'text/javascript'],   // shared TV / remote support (copy of AnimeViewer's web/tv.js)
  '/static/style.css': ['public/style.css', 'text/css'],
  '/static/webauthn.js': ['node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js', 'text/javascript'],
  '/static/logo-192.png': ['assets/logo-192.png', 'image/png'],
  '/static/favicon-32.png': ['assets/favicon-32.png', 'image/png'],
  '/static/favicon-64.png': ['assets/favicon-64.png', 'image/png'],
  '/static/apple-touch-icon.png': ['assets/apple-touch-icon.png', 'image/png'],
  '/favicon.ico': ['assets/favicon-32.png', 'image/png'],
};
const SECURITY = {
  'content-security-policy': "default-src 'self'; img-src 'self' https://avatars.githubusercontent.com data:; "
    + "frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://github.com",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'same-origin',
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
const cookieValues = (req, name) => cookieList(req).filter(([n]) => n === name).map(([, v]) => v).slice(0, 8);
function setCookie(res, name, value, { maxAge, domain } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'Secure', 'HttpOnly', 'SameSite=Lax'];
  if (domain) parts.push(`Domain=${domain}`);
  if (maxAge !== undefined) parts.push(`Max-Age=${maxAge}`);
  const prev = res.getHeader('set-cookie') || [];
  res.setHeader('set-cookie', [...prev, parts.join('; ')]);
}
function send(res, status, body, type = 'text/html; charset=utf-8', extra = {}) {
  res.writeHead(status, { ...SECURITY, 'content-type': type, ...extra });
  res.end(body);
}
const json = (res, status, obj) => send(res, status, JSON.stringify(obj), 'application/json');
const redirect = (res, to) => { res.writeHead(303, { ...SECURITY, location: to }); res.end(); };
const clientIp = (req) => String(req.headers['cf-connecting-ip'] || req.socket.remoteAddress || '');
// Who a rate limit counts: the address, or for IPv6 its /64, since one connection
// usually holds a whole /64 and could otherwise use a fresh address for every request.
function addrKey(req) {
  const ip = clientIp(req).replace(/%.*$/, '').replace(/^::ffff:(?=\d+\.)/i, '');
  if (!ip.includes(':')) return ip;
  const [head, tail] = ip.split('::');
  const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  return groups.slice(0, 4).map((g) => (parseInt(g, 16) || 0).toString(16)).join(':') + '::/64';
}

function readJson(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}

// Only https URLs on the portal or a known site may be returned to after signing in.
function safeReturn(rd) {
  try {
    const u = new URL(String(rd || ''));
    if (u.protocol === 'https:' && (u.hostname === AUTH || SITES.has(u.hostname)) && !u.username && !u.port) return u.href;
  } catch { /* fall through */ }
  return `${ORIGIN}/`;
}

// "Nova" for a return address on nova.spherein.space; nothing for the portal itself.
function siteName(rd) {
  try { return SITES.get(new URL(String(rd)).hostname)?.name || null; } catch { return null; }
}

function sessionOf(req) {
  for (const token of cookieValues(req, SESSION)) {
    const s = state.session(token);
    if (s && ALLOWED.has(s.userId)) return { ...s, token };
  }
  return null;
}

// A person you added (People in the portal), signed in with their own passkey. Never an owner
// session: their user id is "m:<id>", which ALLOWED never holds.
function memberOf(req) {
  for (const token of cookieValues(req, SESSION)) {
    const s = state.session(token);
    if (!s || !s.userId.startsWith('m:')) continue;
    const m = state.member(s.userId.slice(2));
    if (m && ALLOWED.has(m.owner)) return { ...s, token, member: m };
  }
  return null;
}
// What a member is on one site: a guest (sites already limit guests), if the site is theirs.
function memberOn(req, host) {
  const sitecfg = SITES.get(host);
  if (!sitecfg?.guests) return null;
  const ms = memberOf(req);
  if (!ms || !ms.member.hosts.includes(host)) return null;
  state.touchMember(ms.member);
  return { userId: ms.member.owner, login: 'guest', amr: ['guest', 'member'], member: ms.member.id };
}
// Sites a member may open right now (shareable, not hidden).
const memberSites = (m) => m.hosts.map((h) => SITES.get(h)).filter((x) => x && x.guests && !x.hidden);

function startFlow(res, data) {
  const id = crypto.randomBytes(24).toString('base64url');
  const now = Date.now();
  for (const [k, f] of flows) if (f.exp < now) flows.delete(k);
  if (flows.size >= FLOWS_MAX) flows.delete(flows.keys().next().value);
  flows.set(id, { ...data, exp: now + FLOW_TTL });
  setCookie(res, FLOW, id, { maxAge: FLOW_TTL / 1000 });
  return flows.get(id);
}
function flowOf(req) {
  const f = flows.get(cookies(req)[FLOW]);
  return f && f.exp > Date.now() ? f : null;
}
function endFlow(req, res) { flows.delete(cookies(req)[FLOW]); setCookie(res, FLOW, '', { maxAge: 0 }); }

// Failed sign-ins per address, so nobody can grind at it.
const failures = new Map();
function limited(req) {
  const now = Date.now(), ip = addrKey(req);
  const list = (failures.get(ip) || []).filter((t) => now - t < 600e3);
  failures.set(ip, list);
  if (failures.size > 5000) failures.delete(failures.keys().next().value);
  return list.length >= 10;
}
const failed = (req) => failures.set(addrKey(req), [...(failures.get(addrKey(req)) || []), Date.now()]);

// Requests per address that make the gateway remember something (a sign-in flow, a
// device code), so nobody can fill those tables and push real sign-ins out of them.
const starts = new Map();   // "kind ip" -> [times]
function tooMany(req, kind, max, windowMs = 600e3) {
  const now = Date.now(), k = `${kind} ${addrKey(req)}`;
  const list = (starts.get(k) || []).filter((t) => now - t < windowMs);
  if (list.length >= max) { starts.set(k, list); return true; }
  list.push(now);
  starts.set(k, list);
  if (starts.size > 10000) starts.delete(starts.keys().next().value);
  return false;
}
const TOO_MANY = 'Too many sign-in attempts from here. Try again in a few minutes.';

function signIn(req, res, user, amr, rd) {
  const token = state.newSession(user.id, user.login, amr, CFG.sessionDays, req.headers['user-agent']);
  setCookie(res, SESSION, token, { maxAge: CFG.sessionDays * 86400, domain: CFG.domain });
  endFlow(req, res);
  log(`signed in ${user.login} (${amr.join('+')}) from ${clientIp(req)}`);
  return safeReturn(rd);
}

// A member's session never outlives their end date. Back to the site they came from if it is
// one of theirs, else their own page on the portal.
function memberSignIn(req, res, m, rd) {
  const days = m.expiresAt ? Math.min(CFG.sessionDays, Math.max(0, (m.expiresAt - Date.now()) / 86400e3)) : CFG.sessionDays;
  const token = state.newSession(`m:${m.id}`, m.name, ['passkey', 'member'], days, req.headers['user-agent']);
  setCookie(res, SESSION, token, { maxAge: Math.round(days * 86400), domain: CFG.domain });
  endFlow(req, res);
  state.touchMember(m);
  log(`member ${m.id} signed in from ${clientIp(req)}`);
  const back = safeReturn(rd);
  return m.hosts.includes(new URL(back).hostname) ? back : `${ORIGIN}/`;
}

function log(msg) { console.log(new Date().toISOString(), msg); }
telemetry.setup({ dataDir: DATA_DIR, days: CFG.requestLog?.days, enabled: CFG.requestLog?.enabled !== false, logger: log });

// ---------- GitHub ----------
async function githubStart(req, res, url) {
  const gh = github();
  if (!gh) return send(res, 503, loginPage({ error: 'GitHub sign-in is not set up yet (github.json missing).' }));
  if (tooMany(req, 'flow', 30)) return send(res, 429, loginPage({ error: TOO_MANY }));
  const oauthState = crypto.randomBytes(24).toString('base64url');
  startFlow(res, { oauthState, rd: url.searchParams.get('rd') });
  const q = new URLSearchParams({ client_id: gh.client_id, redirect_uri: `${ORIGIN}/auth/github/callback`,
    state: oauthState, scope: '', allow_signup: 'false' });
  redirect(res, `https://github.com/login/oauth/authorize?${q}`);
}

async function githubCallback(req, res, url) {
  const flow = flowOf(req), gh = github();
  const st = url.searchParams.get('state') || '';
  if (limited(req)) return send(res, 429, loginPage({ error: 'Too many failed attempts. Try again in a few minutes.' }));
  if (!gh || !flow?.oauthState || st.length !== flow.oauthState.length
      || !crypto.timingSafeEqual(Buffer.from(st), Buffer.from(flow.oauthState))) {
    failed(req);
    return send(res, 400, loginPage({ error: 'That GitHub sign-in expired or was not started here. Try again.' }));
  }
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
    if (!ALLOWED.has(id)) {
      failed(req);
      log(`refused GitHub account ${u.login} (${id}) from ${clientIp(req)}`);
      return send(res, 403, loginPage({ error: `GitHub account ${u.login || '?'} is not allowed here.` }));
    }
    state.user(id, u.login);
    const user = { id, login: u.login };
    if (state.credentialsOf(id).length) {
      // GitHub is only the first half once a key exists: the key finishes it.
      flow.pending = user; flow.oauthState = null;
      return redirect(res, `${ORIGIN}/login?step=key`);
    }
    return redirect(res, signIn(req, res, user, ['github'], flow.rd));
  } catch (e) {
    log(`GitHub sign-in failed: ${e.message}`);
    return send(res, 502, loginPage({ error: 'GitHub did not complete the sign-in. Try again.' }));
  }
}

// ---------- WebAuthn ----------
async function loginOptions(req, res) {
  if (tooMany(req, 'flow', 30)) return json(res, 429, { error: TOO_MANY });
  const flow = flowOf(req) || startFlow(res, {});
  const body = await readJson(req).catch(() => ({}));
  if (body.rd) flow.rd = body.rd;
  const pending = flow.pending;
  const opts = await generateAuthenticationOptions({
    rpID: RP_ID,
    userVerification: pending ? 'preferred' : 'required',
    allowCredentials: pending ? state.credentialsOf(pending.id).map((c) => ({ id: c.id, transports: c.transports })) : [],
  });
  flow.challenge = opts.challenge;
  json(res, 200, opts);
}

async function loginVerify(req, res) {
  const flow = flowOf(req);
  if (limited(req)) return json(res, 429, { error: 'Too many failed attempts. Try again in a few minutes.' });
  if (!flow?.challenge) return json(res, 400, { error: 'This sign-in expired. Reload and try again.' });
  const body = await readJson(req).catch(() => null);
  const cred = body && state.credential(body.id);
  // A member's passkey: only on its own (never as GitHub's second half), only while they may sign in.
  const member = cred?.userId.startsWith('m:') ? state.member(cred.userId.slice(2)) : null;
  const ownerKey = cred && ALLOWED.has(cred.userId);
  if (!cred || (!ownerKey && !(member && ALLOWED.has(member.owner) && !flow.pending))
      || (flow.pending && flow.pending.id !== cred.userId)) {
    failed(req);
    return json(res, 400, { error: 'That security key is not registered here.' });
  }
  let v;
  try {
    v = await verifyAuthenticationResponse({
      response: body, expectedChallenge: flow.challenge, expectedOrigin: ORIGIN, expectedRPID: RP_ID,
      requireUserVerification: !flow.pending,
      credential: { id: cred.id, publicKey: Buffer.from(cred.publicKey, 'base64url'), counter: cred.counter, transports: cred.transports },
    });
  } catch (e) { v = { verified: false, err: e.message }; }
  flow.challenge = null;
  if (!v.verified) {
    failed(req);
    log(`security key check failed from ${clientIp(req)}: ${v.err || 'not verified'}`);
    return json(res, 400, { error: 'The security key check did not pass.' });
  }
  cred.counter = v.authenticationInfo.newCounter;
  cred.lastUsedAt = Date.now();
  state.save();
  if (member) return json(res, 200, { ok: true, next: memberSignIn(req, res, member, flow.rd) });
  const u = state.user(cred.userId);
  const amr = flow.pending ? ['github', 'hwk'] : ['hwk'];
  json(res, 200, { ok: true, next: signIn(req, res, { id: cred.userId, login: u.login }, amr, flow.rd) });
}

async function registerOptions(req, res, s) {
  const u = state.user(s.userId, s.login);
  const existing = state.credentialsOf(s.userId);
  if (existing.length && !s.amr.includes('hwk') && !s.amr.includes('enroll')) {
    return json(res, 403, { error: 'Sign in with one of your security keys first to add another.' });
  }
  const opts = await generateRegistrationOptions({
    rpName: 'spherein.space', rpID: RP_ID, userName: s.login, userDisplayName: s.login,
    userID: Buffer.from(u.webauthnId, 'base64url'), attestationType: 'none',
    excludeCredentials: existing.map((c) => ({ id: c.id, transports: c.transports })),
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  });
  startFlow(res, { challenge: opts.challenge, register: s.userId });
  json(res, 200, opts);
}

async function registerVerify(req, res, s) {
  const flow = flowOf(req);
  if (!flow?.challenge || flow.register !== s.userId) return json(res, 400, { error: 'This registration expired. Try again.' });
  const body = await readJson(req).catch(() => null);
  let v;
  try {
    v = await verifyRegistrationResponse({ response: body?.response, expectedChallenge: flow.challenge,
      expectedOrigin: ORIGIN, expectedRPID: RP_ID, requireUserVerification: true });
  } catch (e) { return json(res, 400, { error: `The key could not be registered: ${e.message}` }); }
  endFlow(req, res);
  if (!v.verified) return json(res, 400, { error: 'The key could not be registered.' });
  const c = v.registrationInfo.credential;
  const name = String(body.name || '').trim().slice(0, 40) || `Key ${state.credentialsOf(s.userId).length + 1}`;
  state.addCredential({ id: c.id, publicKey: Buffer.from(c.publicKey).toString('base64url'), counter: c.counter,
    transports: c.transports || [], userId: s.userId, login: s.login, name,
    aaguid: v.registrationInfo.aaguid, createdAt: Date.now(), lastUsedAt: null });
  // A bootstrap (GitHub-only) session is upgraded: from now on GitHub alone is not enough.
  if (!s.amr.includes('hwk')) { const live = state.session(s.token); if (live) { live.amr = [...live.amr, 'hwk']; state.save(); } }
  log(`registered security key "${name}" for ${s.login}`);
  json(res, 200, { ok: true });
}

// ---------- enrolment ----------
// `npm run enroll` on the PC writes a one-time link (enroll.json holds only its hash).
// Opening it gives a one-hour session whose only real use is registering a key:
// whoever can run commands on this PC could change the gateway anyway.
function enroll(req, res, url) {
  const f = path.join(DATA_DIR, 'enroll.json');
  let e = null;
  try { e = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { /* none */ }
  const given = crypto.createHash('sha256').update(String(url.searchParams.get('t') || '')).digest('hex');
  if (limited(req)) return send(res, 429, loginPage({ error: 'Too many failed attempts. Try again in a few minutes.' }));
  if (!e || e.exp < Date.now() || given.length !== e.hash.length
      || !crypto.timingSafeEqual(Buffer.from(given), Buffer.from(e.hash)) || !ALLOWED.has(String(e.userId))) {
    failed(req);
    return send(res, 400, loginPage({ error: 'That enrolment link is used up or expired. Run npm run enroll again.' }));
  }
  fs.rmSync(f, { force: true });
  state.user(String(e.userId), e.login);
  const token = state.newSession(String(e.userId), e.login, ['enroll'], 1 / 24, req.headers['user-agent']);
  setCookie(res, SESSION, token, { maxAge: 3600, domain: CFG.domain });
  log(`enrolment link used from ${clientIp(req)}`);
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

function deviceStart(req, res, url) {
  const now = Date.now();
  for (const [k, d] of devices) if (d.exp < now) devices.delete(k);
  // A device asking again replaces its earlier code.
  const old = cookies(req)[DEVICE];
  if (old) for (const [k, d] of devices) if (d.poll === sha(old)) devices.delete(k);
  const ip = clientIp(req), from = addrKey(req);
  if ([...devices.values()].filter((d) => d.from === from).length >= DEVICES_PER_IP || tooMany(req, 'device', 10)) {
    return json(res, 429, { error: TOO_MANY });
  }
  if (devices.size >= DEVICES_MAX) return json(res, 503, { error: 'Too many sign-ins waiting. Try again in a few minutes.' });
  let code;
  do code = Array.from(crypto.randomBytes(8), (b) => CODE_CHARS[b % 32]).join(''); while (devices.has(code));
  const poll = crypto.randomBytes(24).toString('base64url');
  devices.set(code, { poll: sha(poll), exp: now + DEVICE_TTL, rd: url.searchParams.get('rd') || flowOf(req)?.rd || '',
    ua: String(req.headers['user-agent'] || '').slice(0, 160), ip, from,
    country: String(req.headers['cf-ipcountry'] || '') });
  setCookie(res, DEVICE, poll, { maxAge: DEVICE_TTL / 1000 });
  json(res, 200, { code: showCode(code), expiresIn: DEVICE_TTL / 1000 });
}

function devicePoll(req, res) {
  const poll = cookies(req)[DEVICE];
  const hit = poll && [...devices].find(([, d]) => d.poll === sha(poll));
  if (!hit || hit[1].exp < Date.now()) return json(res, 410, { error: 'That code expired. Get a new one.' });
  const [code, d] = hit;
  if (!d.approved) return json(res, 200, { waiting: true });
  devices.delete(code);
  setCookie(res, DEVICE, '', { maxAge: 0 });
  const token = state.newSession(d.approved.userId, d.approved.login, ['device'], DEVICE_SESSION_DAYS, req.headers['user-agent']);
  setCookie(res, SESSION, token, { maxAge: Math.round(DEVICE_SESSION_DAYS * 86400), domain: CFG.domain });
  log(`signed in ${d.approved.login} (device, approved from ${d.approved.by}) from ${clientIp(req)}`);
  json(res, 200, { ok: true, next: safeReturn(d.rd) });
}

// Only a session a key (or the PC's enrolment link) made can let another device in, or
// manage the account (rename keys, sign other browsers out). Before the first key exists
// GitHub alone signs in anywhere, so it may too. A device session never can: whoever
// talked a code out of you must not be able to throw you out or lock you out.
function canApprove(s) {
  return s.amr.includes('hwk') || s.amr.includes('enroll') || !state.credentialsOf(s.userId).length;
}
const WEAK = 'Do this from a browser signed in with your security key.';

async function deviceFind(req) {
  const { code } = await readJson(req).catch(() => ({}));
  const c = cleanCode(code), d = devices.get(c);
  if (!d || d.exp < Date.now() || d.approved) { failed(req); return null; }
  return { c, d };
}

async function deviceCheck(req, res, s) {
  if (!canApprove(s)) return json(res, 403, { error: 'Approve devices from a browser signed in with your security key.' });
  if (limited(req)) return json(res, 429, { error: 'Too many wrong codes. Try again in a few minutes.' });
  const hit = await deviceFind(req);
  if (!hit) return json(res, 404, { error: 'No device is waiting with that code. Check it, or get a new one on the device.' });
  const { c, d } = hit;
  json(res, 200, { code: showCode(c), device: device(d.ua), ip: d.ip, country: d.country, site: siteName(d.rd) });
}

async function deviceApprove(req, res, s) {
  if (!canApprove(s)) return json(res, 403, { error: 'Approve devices from a browser signed in with your security key.' });
  if (limited(req)) return json(res, 429, { error: 'Too many wrong codes. Try again in a few minutes.' });
  const hit = await deviceFind(req);
  if (!hit) return json(res, 404, { error: 'That code expired or was already used. Get a new one on the device.' });
  hit.d.approved = { userId: s.userId, login: s.login, by: device(req.headers['user-agent']) };
  hit.d.exp = Math.min(hit.d.exp, Date.now() + 120e3);   // the device collects it within seconds
  log(`${s.login} approved a device sign-in (${device(hit.d.ua)}, ${hit.d.ip})`);
  json(res, 200, { ok: true });
}

// ---------- portal ----------
// Whether each site answers, asked locally (the same request the tunnel would make), kept 30 s.
const health = new Map();   // host -> { at, up, ms }
function probe(site) {
  const hit = health.get(site.host);
  if (hit && Date.now() - hit.at < 30e3) return Promise.resolve(hit);
  const u = new URL(site.upstream), t0 = Date.now();
  return new Promise((resolve) => {
    const done = (up) => { const r = { at: Date.now(), up, ms: Date.now() - t0 }; health.set(site.host, r); resolve(r); };
    const rq = http.request({ hostname: u.hostname === 'localhost' ? '127.0.0.1' : u.hostname, port: u.port || 80,
      path: '/', method: 'HEAD', headers: { host: site.host }, timeout: 2500 }, (r) => { r.resume(); done(r.statusCode < 500); });
    rq.on('timeout', () => rq.destroy());
    rq.on('error', () => done(false));
    rq.end();
  });
}

// Each site's own icon, fetched through its local port as the signed-in user, kept an hour.
const icons = new Map();    // host -> { at, type, body } (body null: none)
function siteIcon(site, s) {
  const hit = icons.get(site.host);
  if (hit && Date.now() - hit.at < 3600e3) return Promise.resolve(hit);
  const u = new URL(site.upstream);
  return new Promise((resolve) => {
    const keep = (type, body) => { const r = { at: Date.now(), type, body }; icons.set(site.host, r); resolve(r); };
    if (!site.icon) return keep(null, null);
    const rq = http.get({ hostname: u.hostname === 'localhost' ? '127.0.0.1' : u.hostname, port: u.port || 80, path: site.icon,
      headers: { host: site.host, ...(site.mode === 'public' ? {} : { [HEADER]: assertion(site, s) }) },
      timeout: 3000 }, (r) => {
      const type = String(r.headers['content-type'] || '').split(';')[0];
      const chunks = []; let size = 0;
      r.on('data', (c) => { size += c.length; if (size < 512e3) chunks.push(c); });
      r.on('end', () => (r.statusCode === 200 && /^image\//.test(type) && size < 512e3 ? keep(type, Buffer.concat(chunks)) : keep(null, null)));
    });
    rq.on('timeout', () => rq.destroy());
    rq.on('error', () => keep(null, null));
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
  const visible = CFG.sites.filter((x) => !x.hidden);
  const status = await Promise.all(visible.map(probe));
  return {
    login: u.login, id: s.userId, amr: s.amr, avatar: `https://avatars.githubusercontent.com/u/${s.userId}?s=96`,
    manage: canApprove(s), removeKeys: s.amr.includes('hwk'),
    github: !!github(),
    keys: state.credentialsOf(s.userId).map(({ id, name, createdAt, lastUsedAt, transports }) => ({ id, name, createdAt, lastUsedAt, transports })),
    sessions: state.sessionsOf(s.userId).sort((a, b) => (b.hash === current) - (a.hash === current) || b.seenAt - a.seenAt).map((x) => ({
      key: x.key, current: x.hash === current, device: device(x.ua), amr: x.amr, createdAt: x.createdAt, seenAt: x.seenAt, expiresAt: x.expiresAt })),
    sites: visible.map(({ host, name, description, mode, icon, guests }, i) => ({ url: `https://${host}/`, host, name, description, mode,
      icon: icon ? `/site-icon/${host}` : null, up: status[i].up, share: guests })),
    passes: canApprove(s) ? state.passesOf(s.userId).sort((a, b) => b.createdAt - a.createdAt).map(publicPass) : [],
    members: canApprove(s) ? state.membersOf(s.userId).sort((a, b) => b.createdAt - a.createdAt).map(publicMember) : [],
    apikeys: canApprove(s) ? state.apiKeysOf(s.userId).sort((a, b) => b.createdAt - a.createdAt).map(publicApiKey) : [],
    scopes: SCOPES, api: API ? `https://${API}` : null,
  };
}

// ---------- guest links ----------
function publicPass({ id, hosts, label, createdAt, expiresAt, uses, seenAt }) {
  return { id, hosts, site: hosts.map((h) => SITES.get(h)?.name || h).join(', '), label, createdAt, expiresAt, uses: uses || 0, seenAt };
}
// The apps a request names (hosts: [...], or the older host: "..."), each shareable, no repeats. Null: not usable.
function shareableHosts(body) {
  const list = Array.isArray(body.hosts) ? body.hosts : body.host ? [body.host] : [];
  const out = [...new Set(list.slice(0, 50).map((h) => String(h || '').toLowerCase()))];
  return out.length && out.every((h) => SITES.get(h)?.guests && !SITES.get(h).hidden) ? out : null;
}

async function passCreate(req, res, s) {
  if (!canApprove(s)) return json(res, 403, { error: WEAK });
  const body = await readJson(req).catch(() => ({}));
  const { label, hours } = body;
  const hosts = shareableHosts(body);
  if (!hosts) return json(res, 400, { error: 'Pick the apps to share.' });
  if (!PASS_HOURS.includes(Number(hours))) return json(res, 400, { error: 'Pick how long the link works.' });
  if (state.passesOf(s.userId).length >= PASSES_MAX) return json(res, 409, { error: 'Too many guest links. Turn some off first.' });
  const clean = String(label || '').trim().slice(0, 40);
  const token = state.newPass(s.userId, hosts, clean, Number(hours) * 3600e3);
  log(`${s.login} made a guest link for ${hosts.join(', ')}${clean ? ` (${clean})` : ''}, ${hours} h`);
  // One app: straight to it. Several: a page on the portal that opens each (the cookie is per site).
  json(res, 200, { ok: true, url: hosts.length === 1 ? `https://${hosts[0]}${PASS_PATH}${token}` : `${ORIGIN}/pass/${token}` });
}

// Opening a guest link on the site it names: leave the cookie and go to the front page.
function passRedeem(req, res, host) {
  const token = req.url.slice(PASS_PATH.length).split('?')[0];
  const page = (status, error) => send(res, status, passPage({ error, origin: ORIGIN }), 'text/html; charset=utf-8', {
    'content-security-policy': `default-src 'none'; style-src ${ORIGIN}; img-src ${ORIGIN}; base-uri 'none'; frame-ancestors 'none'`,
  });
  if (limited(req)) return page(429, 'Too many tries from here. Wait a few minutes and open the link again.');
  const p = /^[A-Za-z0-9_-]{40,60}$/.test(token) ? state.pass(token) : null;
  if (!p || !p.hosts.includes(host) || !ALLOWED.has(p.userId) || !SITES.get(host).guests) {
    failed(req);
    return page(410, 'This link has expired or was turned off. Ask for a new one.');
  }
  state.touchPass(p, true);
  setCookie(res, PASS, token, { maxAge: Math.floor((p.expiresAt - Date.now()) / 1000) });
  log(`guest link for ${host}${p.label ? ` (${p.label})` : ''} opened from ${clientIp(req)} (${device(req.headers['user-agent'])})`);
  redirect(res, `https://${host}/`);
}

// The guest on this site, if the browser holds a live link for it (and nothing better).
function guestOf(req, host) {
  if (!SITES.get(host)?.guests) return null;
  const p = state.pass(cookies(req)[PASS]);
  if (!p || !p.hosts.includes(host) || !ALLOWED.has(p.userId)) return null;
  state.touchPass(p, false);
  return { userId: p.userId, login: 'guest', amr: ['guest'], guest: p.id };
}

// A guest link for several apps opens here first: one button per app, each leaving that
// app's own cookie. Nothing else on the portal is reachable with it.
function passLanding(req, res, token) {
  if (limited(req)) return send(res, 429, passLandingPage({ error: 'Too many tries from here. Wait a few minutes and open the link again.' }));
  const p = /^[A-Za-z0-9_-]{40,60}$/.test(token) ? state.pass(token) : null;
  const apps = p && ALLOWED.has(p.userId) ? p.hosts.map((h) => SITES.get(h)).filter((x) => x?.guests && !x.hidden) : [];
  if (!apps.length) { failed(req); return send(res, 410, passLandingPage({ error: 'This link has expired or was turned off. Ask for a new one.' })); }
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
  const inviteUrl = (id) => `${ORIGIN}/invite/${state.newInvite(id, INVITE_TTL)}`;
  if (action === 'create') {
    const name = cleanName(body.name), hosts = shareableHosts(body), days = Number(body.days ?? 0);
    if (!name) return json(res, 400, { error: 'Give them a name.' });
    if (!hosts) return json(res, 400, { error: 'Pick at least one app.' });
    if (!MEMBER_DAYS.includes(days)) return json(res, 400, { error: 'Pick how long their access lasts.' });
    if (state.membersOf(s.userId).length >= MEMBERS_MAX) return json(res, 409, { error: 'Too many people. Remove someone first.' });
    const m = state.newMember(s.userId, name, hosts, days * 86400e3);
    log(`${s.login} added member ${m.id} for ${hosts.join(', ')}`);
    return json(res, 200, { ok: true, member: publicMember(m), invite: inviteUrl(m.id) });
  }
  const m = state.membersOf(s.userId).find((x) => x.id === String(body.id || ''));
  if (!m) return json(res, 404, { error: 'No such person.' });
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
    log(`${s.login} changed member ${m.id}`);
    return json(res, 200, { ok: true, member: publicMember(m) });
  }
  if (action === 'invite') {
    if (!state.member(m.id)) return json(res, 409, { error: 'Their access has ended. Extend it first.' });
    log(`${s.login} made a new invite for member ${m.id}`);
    return json(res, 200, { ok: true, invite: inviteUrl(m.id) });
  }
  if (action === 'remove') {
    state.removeMember(s.userId, m.id);
    log(`${s.login} removed member ${m.id}`);
    return json(res, 200, { ok: true });
  }
  return json(res, 404, { error: 'Not found' });
}

// Opening an invite: the page offers to make a passkey. The invite itself goes into a sign-in
// flow (a __Host- cookie), so the page's script never handles it.
function inviteOpen(req, res, token) {
  if (limited(req)) return send(res, 429, invitePage({ error: 'Too many tries from here. Wait a few minutes and open the link again.' }));
  const inv = /^[A-Za-z0-9_-]{40,60}$/.test(token) ? state.invite(token) : null;
  if (!inv) { failed(req); return send(res, 410, invitePage({ error: 'This invite has expired or was replaced by a newer one. Ask for a new link.' })); }
  if (tooMany(req, 'flow', 30)) return send(res, 429, invitePage({ error: TOO_MANY }));
  startFlow(res, { invite: inv.hash });
  send(res, 200, invitePage({ name: inv.member.name, apps: memberSites(inv.member).map((x) => x.name) }));
}

async function inviteOptions(req, res) {
  const flow = flowOf(req), inv = flow?.invite && state.inviteByHash(flow.invite);
  if (!inv) return json(res, 400, { error: 'This invite expired. Open the link again.' });
  const m = inv.member;
  const opts = await generateRegistrationOptions({
    rpName: 'spherein.space', rpID: RP_ID, userName: m.name, userDisplayName: m.name,
    userID: Buffer.from(m.webauthnId, 'base64url'), attestationType: 'none',
    excludeCredentials: state.credentialsOf(`m:${m.id}`).map((c) => ({ id: c.id, transports: c.transports })),
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  });
  flow.challenge = opts.challenge;
  json(res, 200, opts);
}

async function inviteVerify(req, res) {
  const flow = flowOf(req), inv = flow?.invite && state.inviteByHash(flow.invite);
  if (limited(req)) return json(res, 429, { error: 'Too many failed attempts. Try again in a few minutes.' });
  if (!inv || !flow.challenge) return json(res, 400, { error: 'This invite expired. Open the link again.' });
  const body = await readJson(req).catch(() => null);
  let v;
  try {
    v = await verifyRegistrationResponse({ response: body?.response, expectedChallenge: flow.challenge,
      expectedOrigin: ORIGIN, expectedRPID: RP_ID, requireUserVerification: true });
  } catch (e) { failed(req); return json(res, 400, { error: `The passkey could not be saved: ${e.message}` }); }
  flow.challenge = null;
  if (!v.verified) { failed(req); return json(res, 400, { error: 'The passkey could not be saved.' }); }
  const m = inv.member, c = v.registrationInfo.credential;
  state.addCredential({ id: c.id, publicKey: Buffer.from(c.publicKey).toString('base64url'), counter: c.counter,
    transports: c.transports || [], userId: `m:${m.id}`, login: m.name, name: device(req.headers['user-agent']),
    aaguid: v.registrationInfo.aaguid, createdAt: Date.now(), lastUsedAt: Date.now() });
  state.endInvite(inv.hash);
  log(`member ${m.id} saved a passkey`);
  json(res, 200, { ok: true, next: memberSignIn(req, res, m, null) });
}

// ---------- API keys ----------
function publicApiKey({ id, name, scopes, hint, createdAt, expiresAt, lastUsedAt, uses }) {
  return { id, name, scopes, hint, createdAt, expiresAt, lastUsedAt, uses: uses || 0 };
}
async function apiKeyApi(req, res, s, action) {
  if (!canApprove(s)) return json(res, 403, { error: WEAK });
  const body = await readJson(req).catch(() => ({}));
  if (action === 'create') {
    const name = cleanName(body.name), days = Number(body.days ?? 0);
    const scopes = [...new Set(Array.isArray(body.scopes) ? body.scopes.map(String) : [])];
    if (!name) return json(res, 400, { error: 'Name the key, e.g. after what will use it.' });
    if (!scopes.length || !scopes.every((x) => x in SCOPES)) return json(res, 400, { error: 'Pick at least one scope.' });
    if (!APIKEY_DAYS.includes(days)) return json(res, 400, { error: 'Pick how long the key works.' });
    if (state.apiKeysOf(s.userId).length >= APIKEYS_MAX) return json(res, 409, { error: 'Too many API keys. Revoke some first.' });
    const key = state.newApiKey(s.userId, name, scopes, days * 86400e3);
    log(`${s.login} made an API key (${scopes.join(', ')})`);
    return json(res, 200, { ok: true, key });
  }
  if (action === 'revoke') {
    const ok = state.endApiKey(s.userId, String(body.id || ''));
    if (ok) log(`${s.login} revoked an API key`);
    return json(res, ok ? 200 : 404, ok ? { ok } : { error: 'No such key.' });
  }
  return json(res, 404, { error: 'Not found' });
}

async function portal(req, res, url) {
  const p = url.pathname;
  if (STATIC[p]) {
    const [f, type] = STATIC[p];
    return send(res, 200, fs.readFileSync(path.join(ROOT, f)), type,
      { 'cache-control': type.startsWith('image/') ? 'public, max-age=86400' : 'no-cache' });
  }
  if (p === '/healthz') return json(res, 200, { ok: true });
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
    if (s && url.searchParams.get('step') !== 'key') return redirect(res, safeReturn(rd));
    // A member is already in: back to the site if it is theirs, else their page (it says what they can open).
    if (ms) { const back = safeReturn(rd); return redirect(res, ms.member.hosts.includes(new URL(back).hostname) ? back : '/'); }
    const step = url.searchParams.get('step') === 'key' && flowOf(req)?.pending ? 'key' : 'start';
    const pending = flowOf(req)?.pending;
    return send(res, 200, loginPage({ step, github: !!github(), login: pending?.login, id: pending?.id,
      site: siteName(step === 'key' ? flowOf(req)?.rd : rd) }));
  }
  if (p === '/auth/github' && req.method === 'GET') return githubStart(req, res, url);
  if (p === '/auth/github/callback' && req.method === 'GET') return githubCallback(req, res, url);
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
    if (s) { state.endSession(s.token); log(`signed out ${s.login}`); }
    if (ms) { state.endSession(ms.token); log(`member ${ms.member.id} signed out`); }
    setCookie(res, SESSION, '', { maxAge: 0, domain: CFG.domain });
    return json(res, 200, { ok: true });
  }
  // A member's page shows the icons of their own apps, fetched as a guest.
  if (ms && p.startsWith('/site-icon/') && req.method === 'GET') {
    const host = p.slice('/site-icon/'.length), sitecfg = SITES.get(host);
    if (!sitecfg || !memberSites(ms.member).includes(sitecfg)) return send(res, 404, '', 'text/plain');
    const ic = await siteIcon(sitecfg, { userId: ms.member.owner, login: 'guest', amr: ['guest', 'member'] });
    if (!ic?.body) return send(res, 404, '', 'text/plain');
    return send(res, 200, ic.body, ic.type, { 'cache-control': 'private, max-age=3600', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'" });
  }

  if (!s) return json(res, 401, { error: 'Not signed in.' });
  if (p === '/api/me' && req.method === 'GET') return json(res, 200, await me(s));
  if (p.startsWith('/site-icon/') && req.method === 'GET') {
    const sitecfg = SITES.get(p.slice('/site-icon/'.length));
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
    return json(res, ok ? 200 : 404, ok ? { ok } : { error: 'No such session.' });
  }
  if (p === '/api/passes/create' && req.method === 'POST') return passCreate(req, res, s);
  if (p === '/api/passes/end' && req.method === 'POST') {
    if (!canApprove(s)) return json(res, 403, { error: WEAK });
    const { id } = await readJson(req).catch(() => ({}));
    const ok = state.endPass(s.userId, String(id || ''));
    if (ok) log(`${s.login} turned off a guest link`);
    return json(res, ok ? 200 : 404, ok ? { ok } : { error: 'No such link.' });
  }
  const people = /^\/api\/members\/(create|update|invite|remove)$/.exec(p);
  if (people && req.method === 'POST') return memberApi(req, res, s, people[1]);
  const keyAction = /^\/api\/apikeys\/(create|revoke)$/.exec(p);
  if (keyAction && req.method === 'POST') return apiKeyApi(req, res, s, keyAction[1]);
  if (p === '/api/device/check' && req.method === 'POST') return deviceCheck(req, res, s);
  if (p === '/api/device/approve' && req.method === 'POST') return deviceApprove(req, res, s);
  if (p === '/webauthn/register/options' && req.method === 'POST') return registerOptions(req, res, s);
  if (p === '/webauthn/register/verify' && req.method === 'POST') return registerVerify(req, res, s);
  if (p === '/api/keys/delete' && req.method === 'POST') {
    const { id } = await readJson(req).catch(() => ({}));
    if (!s.amr.includes('hwk')) return json(res, 403, { error: 'Sign in with a security key to remove keys.' });
    const mine = state.credentialsOf(s.userId);
    if (!mine.some((c) => c.id === id)) return json(res, 404, { error: 'No such key.' });
    // Once a key protects the account it stays protected: removing the last one would quietly
    // let GitHub alone sign in again. (Lost every key? `npm run enroll` on the PC.)
    if (mine.length === 1) return json(res, 409, { error: 'This is your only key. Add another one before removing it.' });
    const ok = state.removeCredential(s.userId, id);
    if (ok) log(`removed a security key for ${s.login}`);
    return json(res, ok ? 200 : 404, ok ? { ok } : { error: 'No such key.' });
  }
  if (p === '/logout-all' && req.method === 'POST') {
    if (!canApprove(s)) return json(res, 403, { error: WEAK });
    state.endAllSessions(s.userId);
    setCookie(res, SESSION, '', { maxAge: 0, domain: CFG.domain });
    log(`signed out everywhere: ${s.login}`);
    return json(res, 200, { ok: true });
  }
  return send(res, 404, 'Not found', 'text/plain');
}

// ---------- the sites ----------
// Headers a visitor could send to make a site think it was reached under another name, or
// to pose as the gateway. Compared with _ read as - (some servers treat X_Sphere_User as
// X-Sphere-User). The gateway sets the forwarding ones itself.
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
    if (n !== k || SPOOFABLE.has(n) || n.startsWith('x-sphere-') || TRACE_HEADERS.includes(n)) delete req.headers[k];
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
function visitorOf(req, sitecfg, host, upgrade = false) {
  if (crossSite(req, host, upgrade)) return null;
  return sessionOf(req) || (sitecfg.mode !== 'public' ? memberOn(req, host) || guestOf(req, host) : null);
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
function openFromFile(sitecfg) {
  if (!sitecfg.openFile) return null;
  try {
    const f = sitecfg.openFile.replace(/%([A-Za-z0-9_]+)%/g, (_, k) => process.env[k] || '');
    const m = fs.statSync(f).mtimeMs;
    if (sitecfg.openCache?.m !== m) {
      const list = JSON.parse(fs.readFileSync(f, 'utf8').replace(/^﻿/, '')).open;
      const ok = Array.isArray(list) ? list.filter((x) => typeof x === 'string' && x.startsWith('/') && x.length > 8) : [];
      sitecfg.openCache = { m, set: new Set(ok) };
    }
    return sitecfg.openCache.set;
  } catch { return null; }
}
const isOpen = (sitecfg, req) => {
  const p = wallPath(req);
  return p !== null && (sitecfg.open.has(p) || !!openFromFile(sitecfg)?.has(p));
};

// Where to come back to after the portal sign-in: the page the site's own sign-in
// was asked to return to (?next= or ?rd=, same site only), else the site's front page.
function siteReturn(host, url) {
  const next = url.searchParams.get('next') || url.searchParams.get('rd');
  if (next) {
    try {
      const u = new URL(next, `https://${host}/`);
      if (u.protocol === 'https:' && u.hostname === host && !u.port && !u.username
          && !SITES.get(host).login.has(u.pathname)) return u.href;
    } catch { /* fall through */ }
  }
  return `https://${host}/`;
}

function site(req, res, url, host) {
  const sitecfg = SITES.get(host);
  const t = req[TRACE];
  // A GET/HEAD/OPTIONS with a body is how a second request gets smuggled past the wall.
  if (smuggledBody(req)) return (t.outcome = 'refused'), send(res, 400, 'Bad request', 'text/plain', { connection: 'close' });
  if (url.pathname.startsWith(PASS_PATH) && (req.method === 'GET' || req.method === 'HEAD')) return (t.outcome = 'guest_link'), passRedeem(req, res, host);
  const s = visitorOf(req, sitecfg, host);
  if (s) t.auth = s.amr.join('+');
  t.outcome = 'redirect';
  const here = `https://${host}${req.url}`;
  if (url.pathname === '/.sphere/login') return redirect(res, `${ORIGIN}/login?rd=${encodeURIComponent(`https://${host}/`)}`);
  if (url.pathname === '/.sphere/portal') return redirect(res, `${ORIGIN}/`);
  if (!s && sitecfg.login.has(url.pathname) && (req.method === 'GET' || req.method === 'HEAD')) {
    return redirect(res, `${ORIGIN}/login?rd=${encodeURIComponent(siteReturn(host, url))}`);
  }
  if (sitecfg.mode === 'enforce' && !s && !isOpen(sitecfg, req)) {
    t.outcome = 'wall';
    const html = req.method === 'GET' && String(req.headers.accept || '').includes('text/html');
    // A member signed in for other apps: sending them to sign in again would only loop.
    if (html && memberOf(req)) {
      return send(res, 403, passPage({ title: 'No access', error: `Your access doesn't include ${sitecfg.name}. Ask for it to be added.`,
        origin: ORIGIN, back: `${ORIGIN}/` }), 'text/html; charset=utf-8', {
        'content-security-policy': `default-src 'none'; style-src ${ORIGIN}; img-src ${ORIGIN}; base-uri 'none'; frame-ancestors 'none'`,
      });
    }
    if (html) {
      return redirect(res, `${ORIGIN}/login?rd=${encodeURIComponent(here)}`);
    }
    return json(res, 401, { error: 'Sign in at ' + ORIGIN });
  }
  // The edge may keep what everyone gets alike: a public site, an open path, or an sso
  // site's page for someone not signed in.
  const edgeCache = sitecfg.mode === 'public' || isOpen(sitecfg, req) || (sitecfg.mode === 'sso' && !s);
  t.outcome = 'proxy';
  proxyHttp(req, res, sitecfg.upstream, siteHeaders(req, sitecfg, s), (h) => siteResponse(h, edgeCache, t.traceId), t);
}

// Only origin-form targets ("/path?query"). An absolute one ("GET http://vault.../ HTTP/1.1")
// names a host other than the Host header, and two sites share an upstream.
const originForm = (req) => String(req.url || '').startsWith('/');

// What the request log needs to know about a request once it is over.
function logged(req, host, extra) {
  const sitecfg = SITES.get(host);
  telemetry.finish(req, { host: host === AUTH || (API && host === API) || sitecfg ? host : 'unknown',
    secret: sitecfg ? (p) => (p.startsWith(PASS_PATH) ? `${PASS_PATH}:token` : !!openFromFile(sitecfg)?.has(p)) : null,
    device: req.headers['user-agent'] ? device(String(req.headers['user-agent'])) : undefined, ...extra });
}

const api = API ? createApi({ host: API, authOrigin: ORIGIN, sites: CFG.sites, state, probe, dataDir: DATA_DIR,
  onEvent: telemetry.onEvent, root: ROOT, log }) : null;

const server = http.createServer(async (req, res) => {
  const host = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
  const t = telemetry.begin(req, res);
  res.once('close', () => logged(req, host, { status: res.statusCode, aborted: !res.writableFinished }));
  if (!originForm(req)) return (t.outcome = 'refused'), send(res, 400, 'Bad request', 'text/plain');
  let url;
  try { url = new URL(req.url, `https://${host || AUTH}`); } catch { return (t.outcome = 'refused'), send(res, 400, 'Bad request', 'text/plain'); }
  try {
    if (host === AUTH) { t.outcome = 'portal'; return await portal(req, res, url); }
    if (api && host === API) { t.outcome = 'api'; return await api.handle(req, res, url, t); }
    if (SITES.has(host)) return site(req, res, url, host);
    t.outcome = 'unknown_host';
    send(res, 404, `Nothing is published at ${host}.`, 'text/plain');
  } catch (e) {
    t.error = 'gateway_error';
    log(`error on ${host}${url.pathname} [${t.traceId}]: ${e.stack || e}`);
    if (!res.headersSent) send(res, 500, 'Something went wrong.', 'text/plain');
  }
});

// Nothing here may throw past this handler: an upgrade has no response object to turn an
// error into a 500, and an uncaught throw would take every site down with the gateway.
server.on('upgrade', (req, socket, head) => {
  socket.on('error', () => socket.destroy());
  const host = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
  const t = telemetry.begin(req);
  const written = socket.bytesWritten;
  socket.once('close', () => logged(req, host, { websocket: true, status: t.status ?? 0, bytes: socket.bytesWritten - written }));
  try {
    const sitecfg = SITES.get(host);
    if (!sitecfg || !originForm(req)) { t.outcome = sitecfg ? 'refused' : 'unknown_host'; return socket.destroy(); }
    if (smuggledBody(req, true)) {
      t.outcome = 'refused'; t.status = 400;
      socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\n\r\n');
      return;
    }
    const s = visitorOf(req, sitecfg, host, true);
    if (s) t.auth = s.amr.join('+');
    if (sitecfg.mode === 'enforce' && !s && !isOpen(sitecfg, req)) {
      t.outcome = 'wall'; t.status = 401;
      socket.end('HTTP/1.1 401 Unauthorized\r\nconnection: close\r\n\r\n');
      return;
    }
    t.outcome = 'proxy';
    proxyUpgrade(req, socket, head, sitecfg.upstream, siteHeaders(req, sitecfg, s), (h) => siteResponse(h, true, t.traceId), t);
  } catch (e) {
    t.error = 'gateway_error';
    log(`error on upgrade to ${host} [${t.traceId}]: ${e.stack || e}`);
    socket.destroy();
  }
});

// Last line of defence: log and keep serving rather than drop every site.
process.on('uncaughtException', (e) => log(`uncaught: ${e.stack || e}`));
process.on('unhandledRejection', (e) => log(`unhandled rejection: ${e?.stack || e}`));
// ...except when the listener itself fails (port taken): exit so the scheduled task retries.
server.on('error', (e) => { log(`server error: ${e.stack || e}`); process.exit(1); });

server.headersTimeout = 30000;
server.requestTimeout = 0;   // long polls and downloads on the sites
server.listen(CFG.port, '127.0.0.1', () => log(`sphere-auth on 127.0.0.1:${CFG.port} (data: ${DATA_DIR}, GitHub ${github() ? 'ready' : 'NOT set up'})`));
