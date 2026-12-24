// sphere.config.json: read at start and again whenever the file changes.
//
// buildConfig() is the one way a config is read: it parses, checks and builds everything the
// gateway derives from the file (the site table with its open/login sets, the owner list, the
// Discord map). The start and every reload go through it, so a file the gateway would refuse at
// start is refused on a reload too, and the running config stays as it was.
//
// watchConfig() notices a change: fs.watch on the folder (the cluster's config-sync sidecar
// replaces the file by rename) plus a stat every couple of seconds, since watch events do not
// arrive on every mount. A change is acted on once the file has been quiet for a moment.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { trafficAlertSettings } from './traffic-alerts.js';

// Fetched by browsers without cookies (a page saved to the home screen) or by crawlers.
export const ALWAYS_OPEN = ['/favicon.ico', '/robots.txt', '/manifest.json', '/manifest.webmanifest'];
const MODES = new Set(['enforce', 'sso', 'public']);

// Fields bound at start. A reload keeps the running value and says a restart is needed:
//   port       the listening socket
//   domain     the WebAuthn relying party (every key is bound to it) and the session cookie's domain
//   authHost   the portal's origin: WebAuthn's expected origin, OAuth callback URLs, the cookie flows
//   apiHost    whether api.<domain> is answered at all, and its name in the API's own records
//   requestLog where and for how long the request log is written (set up once)
export const RESTART_ONLY = ['port', 'domain', 'authHost', 'apiHost', 'requestLog'];

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
export const revOf = (text) => crypto.createHash('sha256').update(text).digest('hex').slice(0, 12);

// "security": failed sign-ins, per address and per account (src/security.js). All optional:
//   windowMinutes  how long a failure counts (15)
//   slowAfter      failures after which every further try waits: slowMs, doubling, 8 s at most (2, 1000)
//   lockAfter      failures that lock the address or the account out (5)
//   lockMinutes    how long, for the first, second and later lockouts within a day ([15, 60, 240])
//   alertAfter     failures that raise an alert (3)
//   alertNewAddress  an alert when an owner or a member signs in from an address new to them (true)
//   keyCheckMinutes  how recently the security key must have been shown before a sensitive change in
//                  the portal (API keys, security keys, People, guest links, approving a device);
//                  older, and the portal asks for the key again first. 0: never asks (10)
export const SECURITY_DEFAULTS = { windowMinutes: 15, slowAfter: 2, slowMs: 1000, lockAfter: 5, lockMinutes: [15, 60, 240],
  alertAfter: 3, alertNewAddress: true, keyCheckMinutes: 10 };
function securitySettings(given) {
  if (given === undefined || given === null) return { ...SECURITY_DEFAULTS };
  if (typeof given !== 'object' || Array.isArray(given)) throw new Error('"security" must be an object');
  const s = { ...SECURITY_DEFAULTS, ...given };
  for (const k of Object.keys(given)) if (!(k in SECURITY_DEFAULTS)) throw new Error(`security.${k} is not a setting`);
  for (const k of ['windowMinutes', 'lockAfter', 'alertAfter', 'slowAfter']) {
    if (!Number.isInteger(s[k]) || s[k] < 1 || s[k] > 10000) throw new Error(`security.${k} must be a whole number of 1 or more`);
  }
  if (!Number.isInteger(s.slowMs) || s.slowMs < 0 || s.slowMs > 8000) throw new Error('security.slowMs must be 0 to 8000');
  if (!Number.isInteger(s.keyCheckMinutes) || s.keyCheckMinutes < 0 || s.keyCheckMinutes > 1440) {
    throw new Error('security.keyCheckMinutes must be a whole number of minutes from 0 (off) to 1440');
  }
  if (!Array.isArray(s.lockMinutes) || !s.lockMinutes.length || s.lockMinutes.length > 10
      || !s.lockMinutes.every((m) => Number.isFinite(m) && m > 0 && m <= 7 * 1440)) {
    throw new Error('security.lockMinutes must be a list of minutes, e.g. [15, 60, 240]');
  }
  if (typeof s.alertNewAddress !== 'boolean') throw new Error('security.alertNewAddress must be true or false');
  return s;
}

// The parsed, checked config and everything derived from it. Throws with a plain message on
// anything the gateway cannot run with. `pinned`: the running raw config, whose RESTART_ONLY
// fields win over the file's (see above). `notes` collects harmless remarks for the log.
export function buildConfig(text, { pinned = null } = {}) {
  let raw;
  // The parser's message can quote a piece of the file; only where it broke is passed on
  // (the error is shown in /healthz).
  try { raw = JSON.parse(String(text).replace(/^﻿/, '')); } catch (e) {
    const at = /position \d+( \(line \d+ column \d+\))?/.exec(e.message);
    throw new Error(`not valid JSON${at ? ` at ${at[0]}` : ''}`);
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('not a JSON object');
  const needsRestart = [];
  if (pinned) {
    raw = { ...raw };
    for (const f of RESTART_ONLY) {
      if (same(raw[f], pinned[f])) continue;
      needsRestart.push(f);
      if (pinned[f] === undefined) delete raw[f]; else raw[f] = pinned[f];
    }
  }
  const str = (v, name) => {
    if (typeof v !== 'string' || !v.trim()) throw new Error(`"${name}" must be a non-empty string`);
    return v.trim().toLowerCase();
  };
  const auth = str(raw.authHost, 'authHost');
  const domain = str(raw.domain, 'domain');
  if (!Number.isInteger(raw.port) || raw.port < 1 || raw.port > 65535) throw new Error('"port" must be a port number');
  if (!(Number(raw.sessionDays) > 0)) throw new Error('"sessionDays" must be a positive number');
  if (raw.deviceSessionDays !== undefined && !(Number(raw.deviceSessionDays) > 0)) throw new Error('"deviceSessionDays" must be a positive number');
  if (!Array.isArray(raw.allowedGithubIds)) throw new Error('"allowedGithubIds" must be a list');
  if (!Array.isArray(raw.sites)) throw new Error('"sites" must be a list');

  const notes = [];
  const sites = new Map();
  for (const [i, entry] of raw.sites.entries()) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw new Error(`sites[${i}] is not an object`);
    const host = str(entry.host, `sites[${i}].host`);
    if (sites.has(host)) throw new Error(`${host} is listed twice`);
    let up;
    try { up = new URL(entry.upstream); } catch { throw new Error(`${host}: "upstream" is not a URL`); }
    if (up.protocol !== 'http:' && up.protocol !== 'https:') throw new Error(`${host}: "upstream" must be http:// or https://`);
    // A copy: `raw` stays exactly as the file had it (diffs and the pinned fields compare it).
    const s = { ...entry };
    if (s.mode !== undefined && !MODES.has(s.mode)) throw new Error(`${host}: "mode" must be enforce, sso or public`);
    // No mode is the private one: an entry that forgot it must not put a site on the internet with no wall.
    if (s.mode === undefined) { s.mode = 'enforce'; notes.push(`${host}: no "mode", so it is private (enforce)`); }
    for (const k of ['open', 'login']) {
      if (s[k] !== undefined && !Array.isArray(s[k])) throw new Error(`${host}: "${k}" must be a list`);
    }
    s.open = new Set([...ALWAYS_OPEN, ...(s.open || [])]);
    s.login = new Set(s.login || []);
    s.guests = s.guests === true && s.mode !== 'public';
    // v2 (Ed25519) is the only kind: v1 (one HMAC key shared by every site) was retired on 2026-12-07.
    s.assertion ||= 'v2';
    if (s.assertion !== 'v2') throw new Error(`${s.host}: "assertion" must be "v2" (v1 is retired)`);
    // "requireAmr": ["hwk"]: only a session made with one of these sign-in methods counts as
    // signed in on this site (a device-code session does not, so a code talked out of you
    // never reaches Nova, the VPN panel, noo or orbi). Such a site never takes guests or People.
    s.requireAmr = Array.isArray(s.requireAmr) && s.requireAmr.length ? s.requireAmr.map(String) : null;
    if (s.requireAmr && s.guests) {
      s.guests = false;
      notes.push(`${s.host}: "requireAmr" set, so "guests" is ignored`);
    }
    if (s.openFile !== undefined && (typeof s.openFile !== 'string' || !s.openFile)) throw new Error(`${host}: "openFile" must be a file name`);
    // "passHeaders": X-Sphere-* request headers this site's own clients send it and the gateway must let
    // through (the Sphere hub's X-Sphere-Key, X-Sphere-Fleet and X-Sphere-Client credentials). Every other
    // x-sphere-* header a visitor sends is still deleted, and the two the gateway itself sets
    // (X-Sphere-Auth, X-Sphere-User) can never be listed: a visitor could pose as the gateway with them.
    if (s.passHeaders !== undefined && !Array.isArray(s.passHeaders)) throw new Error(`${host}: "passHeaders" must be a list`);
    s.passHeaders = new Set((s.passHeaders || []).map((h) => {
      const n = String(h).trim().toLowerCase();
      if (!/^x-sphere-[a-z0-9-]+$/.test(n)) throw new Error(`${host}: passHeaders: "${h}" is not an X-Sphere-* header name`);
      if (n === 'x-sphere-auth' || n === 'x-sphere-user') throw new Error(`${host}: passHeaders may not list ${h}: the gateway sets that header itself`);
      return n;
    }));
    sites.set(host, s);
  }
  // api.<domain>: answered here, not proxied (src/api.js). Optional.
  const api = String(raw.apiHost || '').toLowerCase();
  if (api && (sites.has(api) || api === auth)) throw new Error('apiHost must not also be a site or the portal');
  if (sites.has(auth)) throw new Error('authHost must not also be a site');
  const a = raw.anubis;
  if (a !== undefined && a !== null) {
    if (typeof a !== 'object' || Array.isArray(a)) throw new Error('"anubis" must be an object');
    if (a.hosts !== undefined && !Array.isArray(a.hosts)) throw new Error('anubis.hosts must be a list');
    if (a.url) {
      let u;
      try { u = new URL(a.url); } catch { throw new Error('anubis.url is not a URL'); }
      if (u.protocol !== 'http:') throw new Error('anubis.url must be http://');
    }
    for (const h of a.hosts || []) {
      const lh = String(h).toLowerCase();
      if (lh !== auth && !sites.has(lh)) throw new Error(`anubis.hosts: ${h} is not a site or the portal`);
    }
  }
  const security = securitySettings(raw.security);
  const trafficAlerts = trafficAlertSettings(raw.trafficAlerts);   // src/traffic-alerts.js
  const allowed = new Set(raw.allowedGithubIds.map(String));
  // Discord user id -> the owner's GitHub id it stands for. Only an owner can be named here.
  const discordOwners = new Map(Object.entries(raw.discordOwners || {})
    .map(([d, g]) => [String(d), String(g)]).filter(([, g]) => allowed.has(g)));
  const sessionDays = Number(raw.sessionDays);
  return {
    raw, rev: revOf(String(text)), needsRestart, notes,
    auth, origin: `https://${auth}`, domain, api, port: raw.port,
    sites, siteList: [...sites.values()], allowed, discordOwners, sessionDays, security, trafficAlerts,
    // A device signed in with a code gets a shorter session than a key does: the code can be
    // talked out of you, the key can't.
    deviceSessionDays: Math.min(Number(raw.deviceSessionDays ?? 7), sessionDays),
  };
}

// What changed between two built configs, by site host: { added, removed, changed, other }
// (other: top-level fields besides "sites").
export function diffConfig(old, next) {
  const added = [], removed = [], changed = [];
  const before = new Map((old.raw.sites || []).map((s) => [String(s.host).toLowerCase(), s]));
  const after = new Map((next.raw.sites || []).map((s) => [String(s.host).toLowerCase(), s]));
  for (const [h, s] of after) {
    if (!before.has(h)) added.push(h);
    else if (!same(before.get(h), s)) changed.push(h);
  }
  for (const h of before.keys()) if (!after.has(h)) removed.push(h);
  const keys = new Set([...Object.keys(old.raw), ...Object.keys(next.raw)]);
  const other = [...keys].filter((k) => k !== 'sites' && !same(old.raw[k], next.raw[k])).sort();
  return { added, removed, changed, other };
}
export function describeDiff(d) {
  const parts = [];
  if (d.added.length) parts.push(`added ${d.added.join(', ')}`);
  if (d.removed.length) parts.push(`removed ${d.removed.join(', ')}`);
  if (d.changed.length) parts.push(`changed ${d.changed.join(', ')}`);
  if (d.other.length) parts.push(`fields ${d.other.join(', ')}`);
  return parts.join('; ') || 'no change in effect';
}

// Calls onChange() once the file has been quiet for `debounceMs` after a change, whether the
// change was seen by fs.watch or by the stat every `pollMs`. The caller decides whether the
// content really changed (a rewrite with the same bytes is a no-op there).
export function watchConfig(file, onChange, { pollMs = 2000, debounceMs = 500, log = () => {} } = {}) {
  const dir = path.dirname(file), base = path.basename(file);
  let timer = null, stamp = null, closed = false, watcher = null;
  const kick = () => {
    if (closed) return;
    clearTimeout(timer);
    timer = setTimeout(() => { timer = null; if (!closed) onChange(); }, debounceMs);
    timer.unref?.();
  };
  const look = async () => {
    let s;
    try { const st = await fs.promises.stat(file); s = `${st.ino}:${st.mtimeMs}:${st.size}`; } catch (e) { s = `missing:${e.code}`; }
    if (stamp !== null && s !== stamp) kick();
    stamp = s;
  };
  look();
  try {
    watcher = fs.watch(dir, (_ev, name) => { if (!name || name === base) kick(); });
    watcher.on('error', (e) => { log(`config: watching ${dir} stopped (${e.code || e.message}); the ${pollMs} ms check goes on`); watcher?.close(); watcher = null; });
  } catch (e) { log(`config: cannot watch ${dir} (${e.code || e.message}); checking every ${pollMs} ms`); }
  const poll = setInterval(look, pollMs);
  poll.unref?.();
  return { close() { closed = true; clearTimeout(timer); clearInterval(poll); watcher?.close(); } };
}
