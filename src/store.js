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
    this.d.passes ||= {};        // sha256(token) -> { id, host, label, userId, createdAt, expiresAt, uses, seenAt }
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
  }

  // Guest links: one site, until they expire or are turned off. Only the token's hash is kept,
  // so a link can be copied when it is made and never again.
  newPass(userId, host, label, ms) {
    const token = crypto.randomBytes(32).toString('base64url');
    const now = Date.now();
    this.prune();
    this.d.passes[sha(token)] = { id: crypto.randomBytes(8).toString('hex'), host, label, userId: String(userId),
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
}
