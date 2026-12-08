// Everything the gateway keeps: in a data folder outside the repo
// (%LOCALAPPDATA%\sphere-auth by default, SPHERE_AUTH_DATA to override).
//
//   github.json   { client_id, client_secret }   the GitHub OAuth app (you create it)
//   shared.key    hex HMAC key for v1 X-Sphere-Auth (made on first start while any site uses v1)
//   signing.pub   Ed25519 public key for v2 X-Sphere-Auth (rewritten on every start)
//   state.json    registered security keys and session hashes (never raw tokens)
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const DATA_DIR = process.env.SPHERE_AUTH_DATA
  || path.join(process.env.LOCALAPPDATA || path.join(process.env.HOME || '.', '.local', 'share'), 'sphere-auth');

const file = (name) => path.join(DATA_DIR, name);
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

function writeAtomic(name, text) {
  const tmp = file(name + '.tmp');
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, file(name));
}

export function sharedKey() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(file('shared.key'))) writeAtomic('shared.key', crypto.randomBytes(32).toString('hex') + '\n');
  return Buffer.from(fs.readFileSync(file('shared.key'), 'utf8').trim(), 'hex');
}

// The v2 signing key: made fresh on every start and never written down, so a site that
// can read files here still can't mint assertions. Only the public half goes to disk
// (signing.pub), where the sites read it on every check.
export function signingKeys() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  writeAtomic('signing.pub', publicKey.export({ type: 'spki', format: 'pem' }));
  return { privateKey, publicKey };
}

export function github() {
  try {
    const g = JSON.parse(fs.readFileSync(file('github.json'), 'utf8').replace(/^﻿/, ''));
    return g.client_id && g.client_secret ? g : null;
  } catch { return null; }
}

export class State {
  constructor() {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    try { this.d = JSON.parse(fs.readFileSync(file('state.json'), 'utf8')); } catch { this.d = {}; }
    this.d.credentials ||= [];   // { id, publicKey, counter, transports, userId, login, name, createdAt, lastUsedAt }
    this.d.sessions ||= {};      // sha256(token) -> { userId, login, amr, createdAt, expiresAt, seenAt, ua }
    this.d.users ||= {};         // github id -> { login, webauthnId }
    this.d.passes ||= {};        // sha256(token) -> { id, hosts, label, userId, createdAt, expiresAt, uses, seenAt }
    this.d.members ||= {};       // id -> { id, name, hosts, owner, webauthnId, createdAt, expiresAt|null, seenAt }
    this.d.invites ||= {};       // sha256(token) -> { member, createdAt, expiresAt }
    this.d.apikeys ||= {};       // sha256(token) -> { id, name, scopes, owner, hint, createdAt, expiresAt|null, lastUsedAt, uses }
    // Guest links made before they could cover several sites named one host.
    for (const p of Object.values(this.d.passes)) if (!Array.isArray(p.hosts)) { p.hosts = [p.host]; delete p.host; }
  }
  save() { writeAtomic('state.json', JSON.stringify(this.d, null, 2)); }

  user(id, login) {
    const u = this.d.users[id] ||= { login, webauthnId: crypto.randomBytes(16).toString('base64url') };
    if (login && u.login !== login) { u.login = login; this.save(); }
    return u;
  }
  credentialsOf(userId) { return this.d.credentials.filter((c) => c.userId === String(userId)); }
  credential(id) { return this.d.credentials.find((c) => c.id === id); }
  addCredential(c) { this.d.credentials.push(c); this.save(); }
  removeCredential(userId, id) {
    const before = this.d.credentials.length;
    this.d.credentials = this.d.credentials.filter((c) => !(c.id === id && c.userId === String(userId)));
    this.save();
    return this.d.credentials.length !== before;
  }

  newSession(userId, login, amr, days, ua) {
    const token = crypto.randomBytes(32).toString('base64url');
    const now = Date.now();
    this.prune();
    this.d.sessions[sha(token)] = { userId: String(userId), login, amr, createdAt: now, seenAt: now,
      expiresAt: now + days * 86400e3, ua: String(ua || '').slice(0, 160) };
    this.save();
    return token;
  }
  session(token) {
    if (!token) return null;
    const s = this.d.sessions[sha(token)];
    if (!s || s.expiresAt < Date.now()) return null;
    if (Date.now() - s.seenAt > 3600e3) { s.seenAt = Date.now(); this.save(); }
    return s;
  }
  // Sessions as the portal lists them: keyed by the first 16 hex of the token's hash.
  sessionsOf(userId) {
    const now = Date.now();
    return Object.entries(this.d.sessions).filter(([, s]) => s.userId === String(userId) && s.expiresAt > now)
      .map(([k, s]) => ({ ...s, key: k.slice(0, 16), hash: k }));
  }
  endSessionByKey(userId, key) {
    const hit = Object.entries(this.d.sessions).find(([k, s]) => k.slice(0, 16) === key && s.userId === String(userId));
    if (hit) { delete this.d.sessions[hit[0]]; this.save(); }
    return !!hit;
  }
  hashOf(token) { return sha(token); }
  renameCredential(userId, id, name) {
    const c = this.d.credentials.find((x) => x.id === id && x.userId === String(userId));
    if (c) { c.name = name; this.save(); }
    return !!c;
  }
  endSession(token) { if (token && delete this.d.sessions[sha(token)]) this.save(); }
  endAllSessions(userId) {
    for (const [k, s] of Object.entries(this.d.sessions)) if (s.userId === String(userId)) delete this.d.sessions[k];
    this.save();
  }
  prune() {
    const now = Date.now();
    for (const [k, s] of Object.entries(this.d.sessions)) if (s.expiresAt < now) delete this.d.sessions[k];
    for (const [k, p] of Object.entries(this.d.passes)) if (p.expiresAt < now) delete this.d.passes[k];
    for (const [k, i] of Object.entries(this.d.invites)) if (i.expiresAt < now || !this.d.members[i.member]) delete this.d.invites[k];
    for (const [k, a] of Object.entries(this.d.apikeys)) if (a.expiresAt && a.expiresAt < now) delete this.d.apikeys[k];
  }

  // Guest links: one site, until they expire or are turned off. Only the token's hash is kept,
  // so a link can be copied when it is made and never again.
  newPass(userId, hosts, label, ms) {
    const token = crypto.randomBytes(32).toString('base64url');
    const now = Date.now();
    this.prune();
    this.d.passes[sha(token)] = { id: crypto.randomBytes(8).toString('hex'), hosts, label, userId: String(userId),
      createdAt: now, expiresAt: now + ms, uses: 0, seenAt: null };
    this.save();
    return token;
  }
  pass(token) {
    if (!token) return null;
    const p = this.d.passes[sha(token)];
    return p && p.expiresAt > Date.now() ? p : null;
  }
  // Last seen, saved at most every ten minutes (a guest watching something makes many requests).
  touchPass(p, opened) {
    const now = Date.now(), stale = !p.seenAt || now - p.seenAt > 600e3;
    if (opened) p.uses = (p.uses || 0) + 1;
    if (opened || stale) { p.seenAt = now; this.save(); }
  }
  passesOf(userId) {
    const now = Date.now();
    return Object.values(this.d.passes).filter((p) => p.userId === String(userId) && p.expiresAt > now);
  }
  endPass(userId, id) {
    const hit = Object.entries(this.d.passes).find(([, p]) => p.id === id && p.userId === String(userId));
    if (hit) { delete this.d.passes[hit[0]]; this.save(); }
    return !!hit;
  }

  // People: someone you let into a chosen set of sites for good (or until a date), with a
  // passkey of their own. Their sessions and credentials use the user id "m:<member id>",
  // which no owner check ever accepts, so they can't reach the portal's account pages.
  newMember(owner, name, hosts, ms) {
    const id = crypto.randomBytes(6).toString('hex');
    const now = Date.now();
    this.d.members[id] = { id, name, hosts, owner: String(owner), webauthnId: crypto.randomBytes(16).toString('base64url'),
      createdAt: now, expiresAt: ms ? now + ms : null, seenAt: null };
    this.save();
    return this.d.members[id];
  }
  // A member who may still sign in (not removed, not past their end date).
  member(id) {
    const m = this.d.members[id];
    return m && (!m.expiresAt || m.expiresAt > Date.now()) ? m : null;
  }
  membersOf(owner) { return Object.values(this.d.members).filter((m) => m.owner === String(owner)); }
  updateMember(owner, id, { name, hosts, ms }) {
    const m = this.d.members[id];
    if (!m || m.owner !== String(owner)) return null;
    if (name !== undefined) m.name = name;
    if (hosts !== undefined) m.hosts = hosts;
    if (ms !== undefined) m.expiresAt = ms ? Date.now() + ms : null;
    this.save();
    return m;
  }
  removeMember(owner, id) {
    const m = this.d.members[id];
    if (!m || m.owner !== String(owner)) return false;
    const uid = `m:${id}`;
    delete this.d.members[id];
    this.d.credentials = this.d.credentials.filter((c) => c.userId !== uid);
    for (const [k, s] of Object.entries(this.d.sessions)) if (s.userId === uid) delete this.d.sessions[k];
    for (const [k, i] of Object.entries(this.d.invites)) if (i.member === id) delete this.d.invites[k];
    this.save();
    return true;
  }
  touchMember(m) {
    if (!m.seenAt || Date.now() - m.seenAt > 600e3) { m.seenAt = Date.now(); this.save(); }
  }
  // One live invite per member: a new one replaces the last.
  newInvite(memberId, ms) {
    const token = crypto.randomBytes(32).toString('base64url');
    for (const [k, i] of Object.entries(this.d.invites)) if (i.member === memberId) delete this.d.invites[k];
    this.d.invites[sha(token)] = { member: memberId, createdAt: Date.now(), expiresAt: Date.now() + ms };
    this.save();
    return token;
  }
  invite(token) {
    if (!token) return null;
    const hash = sha(token), i = this.d.invites[hash];
    const m = i && i.expiresAt > Date.now() && this.member(i.member);
    return m ? { hash, member: m } : null;
  }
  inviteByHash(hash) {
    const i = this.d.invites[hash];
    const m = i && i.expiresAt > Date.now() && this.member(i.member);
    return m ? { hash, member: m } : null;
  }
  inviteOf(memberId) {
    return Object.values(this.d.invites).find((i) => i.member === memberId && i.expiresAt > Date.now()) || null;
  }
  endInvite(hash) { if (delete this.d.invites[hash]) this.save(); }

  // API keys for api.<domain>. Only the hash is kept; `hint` is the last four characters,
  // enough to tell keys apart in a list.
  newApiKey(owner, name, scopes, ms) {
    const token = 'sph_' + crypto.randomBytes(32).toString('base64url');
    const now = Date.now();
    this.prune();
    this.d.apikeys[sha(token)] = { id: crypto.randomBytes(8).toString('hex'), name, scopes, owner: String(owner),
      hint: token.slice(-4), createdAt: now, expiresAt: ms ? now + ms : null, lastUsedAt: null, uses: 0 };
    this.save();
    return token;
  }
  apiKey(token) {
    if (typeof token !== 'string' || !/^sph_[A-Za-z0-9_-]{43}$/.test(token)) return null;
    const k = this.d.apikeys[sha(token)];
    return k && (!k.expiresAt || k.expiresAt > Date.now()) ? k : null;
  }
  // Use count is kept in memory and written with "last used" at most once a minute.
  touchApiKey(k) {
    k.uses = (k.uses || 0) + 1;
    if (!k.lastUsedAt || Date.now() - k.lastUsedAt > 60e3) { k.lastUsedAt = Date.now(); this.save(); }
  }
  apiKeysOf(owner) {
    const now = Date.now();
    return Object.values(this.d.apikeys).filter((k) => k.owner === String(owner) && (!k.expiresAt || k.expiresAt > now));
  }
  endApiKey(owner, id) {
    const hit = Object.entries(this.d.apikeys).find(([, k]) => k.id === id && k.owner === String(owner));
    if (hit) { delete this.d.apikeys[hit[0]]; this.save(); }
    return !!hit;
  }
}
