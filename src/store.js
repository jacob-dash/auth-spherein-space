// Everything the gateway keeps: in a data folder outside the repo
// (%LOCALAPPDATA%\sphere-auth by default, SPHERE_AUTH_DATA to override).
//
//   github.json   { client_id, client_secret }   the GitHub OAuth app (you create it)
//   discord.json  { client_id, client_secret }   the Discord app (NovaUtils), optional
//   signing.pub   Ed25519 public key for v2 X-Sphere-Auth (rewritten on every start)
//   state.db      registered security keys, sessions (hashes, never raw tokens), guest links,
//                 people, invites, API keys: one row per record (SQLite, WAL)
//
// The records live in memory (every lookup is a Map read) and each change is written as its
// own row, so a sign-in costs one small write however many sessions there are. Before
// 2026-12-09 all of it was one state.json, rewritten whole on every change; a state.json
// found next to an empty state.db is imported once and renamed state.before-sqlite.json.
//
// On a server with several gateway instances, SPHERE_AUTH_DATABASE_URL moves the records
// to PostgreSQL (src/store-pg.js): every instance writes through to it and hears the
// others' changes, so they all hold the same records.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { writeAtomic as kitWriteAtomic } from './sphere-kit.js';

export const DATA_DIR = process.env.SPHERE_AUTH_DATA
  || path.join(process.env.LOCALAPPDATA || path.join(process.env.HOME || '.', '.local', 'share'), 'sphere-auth');

const file = (name) => path.join(DATA_DIR, name);
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

// sphere-kit's writeAtomic (unique temp file, fsync, rename retried while a site holds the file
// on Windows), then owner-only permissions where the OS has them.
function writeAtomic(name, text) {
  kitWriteAtomic(file(name), text);
  try { fs.chmodSync(file(name), 0o600); } catch { /* Windows: ACLs, not modes */ }
}

// A secret from the environment: NAME itself, or NAME_FILE naming a file that holds it
// (how container secrets are mounted). Empty: not set.
export function secret(name) {
  const direct = process.env[name];
  if (direct) return direct.trim();
  const f = process.env[`${name}_FILE`];
  return f ? fs.readFileSync(f, 'utf8').trim() : '';
}

// The v2 signing key: made fresh on every start and never written down, so a site that
// can read files here still can't mint assertions. Only the public half goes to disk
// (signing.pub), where the sites read it on every check.
//
// Several instances must sign with one key (a site verifies with one public key), so
// SPHERE_AUTH_SIGNING_KEY_FILE may name an Ed25519 private key (PEM, PKCS#8) they all load.
// Keep that file readable by the gateway only; without it nothing changes.
//
// Replacing that key (scripts/rotate-key.mjs): SPHERE_AUTH_ACCEPT_PUBLIC_KEYS_FILE may name PEM
// public keys the sites must go on accepting besides the one the gateway signs with (the old key
// while the change settles). They are written after it in signing.pub; the verifiers in clients/
// accept a signature by any key listed there.
//
// `kid`: a short fingerprint of the signing key (the first 16 hex of the SHA-256 of its SPKI DER),
// shown in /healthz so two instances can be seen to sign with the same key.
export const keyId = (publicKey) => crypto.createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
export function signingKeys() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const keyFile = process.env.SPHERE_AUTH_SIGNING_KEY_FILE;
  let privateKey, publicKey;
  if (keyFile) {
    privateKey = crypto.createPrivateKey(fs.readFileSync(keyFile));
    if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('SPHERE_AUTH_SIGNING_KEY_FILE must hold an Ed25519 private key');
    publicKey = crypto.createPublicKey(privateKey);
  } else {
    ({ privateKey, publicKey } = crypto.generateKeyPairSync('ed25519'));
  }
  const kid = keyId(publicKey);
  const accepted = [];
  const acceptFile = process.env.SPHERE_AUTH_ACCEPT_PUBLIC_KEYS_FILE;
  if (acceptFile) {
    const text = fs.readFileSync(acceptFile, 'utf8');
    for (const block of text.match(/-----BEGIN PUBLIC KEY-----[\s\S]*?-----END PUBLIC KEY-----/g) || []) {
      const k = crypto.createPublicKey(block);
      if (k.asymmetricKeyType !== 'ed25519') throw new Error('SPHERE_AUTH_ACCEPT_PUBLIC_KEYS_FILE may hold only Ed25519 public keys');
      if (keyId(k) !== kid && !accepted.some((a) => keyId(a) === keyId(k))) accepted.push(k);
    }
    // The verifiers read at most 8 keys, the signing key first.
    if (accepted.length > 7) throw new Error('SPHERE_AUTH_ACCEPT_PUBLIC_KEYS_FILE lists more than 7 keys');
  }
  writeAtomic('signing.pub', [publicKey, ...accepted].map((k) => k.export({ type: 'spki', format: 'pem' })).join(''));
  return { privateKey, publicKey, kid, accepted: accepted.map(keyId) };
}

function oauthApp(name) {
  try {
    const g = JSON.parse(fs.readFileSync(file(name), 'utf8').replace(/^﻿/, ''));
    return g.client_id && g.client_secret ? g : null;
  } catch { return null; }
}
export const github = () => oauthApp('github.json');
// The NovaUtils Discord application: an owner may start a sign-in with Discord instead of GitHub.
export const discord = () => oauthApp('discord.json');

// ---------- where the records are kept ----------
// A backend: load() -> [[kind, key, value]], put(kind, key, value), del(kind, key),
// batch([[kind, key, value|null]]), close(). put/del/batch may return a promise (a database
// on another machine); it settles when the change is safely written. A backend shared by
// several instances also takes `onChange(kind, key, value|null)` and `onReload(rows)`.
// update(kind, key, fields) sets just those fields, only if the record is still there, and says
// whether it was (true/false, or a promise of that): a "last seen" must never bring back a record
// that was removed meanwhile, nor undo a change to another field of it.
// A shared backend also has delWhere(kind, field, value): removes every such record and resolves
// their keys.
// A backend shared by several instances may also offer insert(kind, key, value) (only if no
// such record exists) and take(kind, key) (remove it), each resolving true only for the one
// call that did it: the database, not each instance's memory, decides who gets a new
// credential id or uses an invite.
export const KINDS = ['credentials', 'sessions', 'users', 'passes', 'members', 'invites', 'apikeys', 'enrolls', 'signins'];
// The sign-in log (kind "signins"): how long an entry is kept, and how many at most.
export const SIGNIN_DAYS = 90;
export const SIGNINS_MAX = 2000;
// Addresses remembered per owner or member, to tell a sign-in from a new one.
const ADDRESSES_MAX = 50;
// How long an ended guest link's record stays (it lets nobody in): another instance may have extended the link and
// this one not heard yet, and removing it at once would end it for everyone.
const PASS_KEEP = 86400e3;
// Address and browser pairs remembered per guest link.
export const VISITORS_MAX = 50;

export async function openSqlite(dbFile) {
  let DatabaseSync;
  try { ({ DatabaseSync } = await import('node:sqlite')); } catch {
    throw new Error('node:sqlite is not available: start node with --experimental-sqlite (Node 22.5 to 22.12) or use Node 22.13 or newer');
  }
  fs.mkdirSync(path.dirname(dbFile), { recursive: true });
  fs.closeSync(fs.openSync(dbFile, 'a', 0o600));   // made owner-only before SQLite opens it
  const db = new DatabaseSync(dbFile);
  // FULL: a registered key or a revoked session must survive a power cut. Writes are rare.
  db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;');
  db.exec('CREATE TABLE IF NOT EXISTS records (kind TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (kind, key)) WITHOUT ROWID');
  const put = db.prepare('INSERT INTO records (kind, key, value) VALUES (?, ?, ?) ON CONFLICT (kind, key) DO UPDATE SET value = excluded.value');
  const del = db.prepare('DELETE FROM records WHERE kind = ? AND key = ?');
  const get = db.prepare('SELECT value FROM records WHERE kind = ? AND key = ?');
  const upd = db.prepare('UPDATE records SET value = ? WHERE kind = ? AND key = ?');
  const all = db.prepare('SELECT kind, key, value FROM records');
  return {
    name: 'sqlite',
    load: () => all.all().map((r) => [r.kind, r.key, JSON.parse(r.value)]),
    put(kind, key, value) { put.run(kind, key, JSON.stringify(value)); },
    del(kind, key) { del.run(kind, key); },
    update(kind, key, fields) {
      const r = get.get(kind, key);
      return !!r && Number(upd.run(JSON.stringify({ ...JSON.parse(r.value), ...fields }), kind, key).changes) > 0;
    },
    batch(ops) {
      db.exec('BEGIN IMMEDIATE');
      try {
        for (const [kind, key, value] of ops) value == null ? del.run(kind, key) : put.run(kind, key, JSON.stringify(value));
        db.exec('COMMIT');
      } catch (e) { db.exec('ROLLBACK'); throw e; }
    },
    close() { db.close(); },
  };
}

// The rows of a state.json from before state.db. Null: no such file, or not readable.
export function legacyRows(jsonFile) {
  let d;
  try { d = JSON.parse(fs.readFileSync(jsonFile, 'utf8').replace(/^﻿/, '')); } catch { return null; }
  if (!d || typeof d !== 'object') return null;
  const rows = [];
  for (const c of Array.isArray(d.credentials) ? d.credentials : []) if (c && typeof c.id === 'string') rows.push(['credentials', c.id, c]);
  for (const kind of KINDS) {
    if (kind === 'credentials' || !d[kind] || typeof d[kind] !== 'object') continue;
    for (const [key, value] of Object.entries(d[kind])) if (value && typeof value === 'object') rows.push([kind, key, value]);
  }
  return rows;
}

// A promise, or an error once `ms` have passed without it.
function within(p, ms, what) {
  let t;
  const late = new Promise((_, reject) => { t = setTimeout(() => reject(new Error(`${what}: the database did not confirm in time`)), ms); });
  return Promise.race([p, late]).finally(() => clearTimeout(t));
}

// Records as plain data, with the key each one is stored under.
const KEY = new WeakMap();

// The kinds that let someone in, and the fields of them that say how far.
const ACCESS = new Set(['credentials', 'sessions', 'passes', 'members', 'invites', 'apikeys', 'enrolls']);
const REACH = { members: ['hosts', 'expiresAt'], apikeys: ['scopes'] };
// Every change of reach carries when it was decided (`reachAt`, always later than the one it replaces), so one that
// arrives late (it waited in a queue, or in Redis) is known to be old and does not undo a newer decision.
const isReach = (kind, fields) => (REACH[kind] || []).some((f) => f in fields);
const older = (fields, value) => (Number(fields.reachAt) || 0) < (Number(value.reachAt) || 0);
const withoutReach = (kind, fields) => Object.fromEntries(Object.entries(fields).filter(([f]) => f !== 'reachAt' && !REACH[kind].includes(f)));
// A record with no more reach than `fields` allow (never more than it had). null: removed.
function narrowed(value, fields) {
  if (!value || !fields) return null;
  if (older(fields, value)) return value;
  const v = { ...value };
  if (fields.reachAt) v.reachAt = fields.reachAt;
  for (const f of ['hosts', 'scopes']) if (Array.isArray(fields[f]) && Array.isArray(v[f])) v[f] = v[f].filter((x) => fields[f].includes(x));
  if (Number(fields.expiresAt) > 0) v.expiresAt = v.expiresAt ? Math.min(v.expiresAt, fields.expiresAt) : fields.expiresAt;
  return v;
}

const TOKEN = /^[A-Za-z0-9_-]{40,60}$/;
const UNHEARD_MAX = 1000;   // writes waiting, or unknown sessions in a minute, past which one more is not taken on

export class State {
  // The store for this process: PostgreSQL when SPHERE_AUTH_DATABASE_URL is set, else state.db.
  // `backend`, `dataDir`: for tests.
  static async open({ log = () => {}, backend = null, dataDir = DATA_DIR } = {}) {
    const file = (name) => path.join(dataDir, name);
    fs.mkdirSync(dataDir, { recursive: true });
    const url = backend ? '' : secret('SPHERE_AUTH_DATABASE_URL');
    const st = new State(backend, log);
    if (backend) {
      // given
    } else if (url) {
      const { openPostgres } = await import('./store-pg.js');
      st.backend = await openPostgres(url, { log, onChange: (kind, key, value) => st.heard(kind, key, value), onReload: (rows) => st.reloaded(rows) });
    } else {
      st.backend = await openSqlite(file('state.db'));
    }
    let rows = await st.backend.load();
    if (!rows.length && st.backend.name === 'sqlite') {
      const old = legacyRows(file('state.json'));
      if (old?.length) {
        st.backend.batch(old);
        try { fs.renameSync(file('state.json'), file('state.before-sqlite.json')); } catch (e) { log(`state.json imported but not renamed: ${e.message}`); }
        log(`imported ${old.length} records from state.json into state.db`);
        rows = st.backend.load();
      }
    }
    st.reloaded(rows);
    st.pruner = setInterval(() => st.prune(), 3600e3);
    st.pruner.unref();
    return st;
  }

  constructor(backend, log = () => {}) {
    this.backend = backend;
    this.log = log;
    this.pending = new Set();
    this.marks = new Map();     // "kind key" -> this instance's changes the database has not confirmed yet, oldest first
    this.foreign = new Map();   // "kind key" -> { kind, key, fields|null }: another instance's (src/access-share.js)
    this.unheard = { minute: 0, n: 0 };   // unknown sessions ended this minute (#removeUnheard)
    this.onTaken = null;        // set by src/access-share.js: something was added to `taken`
    this.taken = new Map();     // "kind key" -> { kind, key, fields|null }: access taken away here, for the other instances
    this.onAccess = () => {};   // called after any change to who may do what (src/live.js looks at open connections again)
    this.d = Object.fromEntries(KINDS.map((k) => [k, new Map()]));
    // credentials: id -> { id, publicKey, counter, transports, userId, login, name, createdAt, lastUsedAt }
    // sessions:    sha256(token) -> { userId, login, amr, createdAt, expiresAt, seenAt, ua, authAt? }
    //              (authAt: when a security key was last presented in this session; see keyCheckedAt)
    // users:       github id -> { login, webauthnId }
    // passes:      sha256(token) -> { id, hosts, label, userId, createdAt, expiresAt, uses, seenAt, visitors?: [{ ip, country, ua, firstAt, at }] }
    // members:     id -> { id, name, hosts, owner, webauthnId, createdAt, expiresAt|null, seenAt }
    // invites:     sha256(token) -> { member, createdAt, expiresAt }
    // enrolls:     sha256(token) -> { userId, login, expiresAt }   (npm run enroll; used once)
    // apikeys:     sha256(token) -> { id, name, scopes, owner, hint, createdAt, expiresAt|null, lastUsedAt, uses, usage: { endpoint: calls } }
    // signins:     "<ms, 13 digits>-<counter><8 hex>" -> { at, outcome, method, reason?, user?, userId?, ip, country?, ua?, device?, site?, rid?, flags? }
    //              (src/security.js writes them). users and members also carry `ips`: { address: last sign-in from it }.
  }

  // ---------- memory <-> backend ----------
  #apply(kind, key, value) {
    if (!KINDS.includes(kind) || typeof key !== 'string') return;
    const m = this.d[kind];
    if (value == null || typeof value !== 'object') { m.delete(key); return; }
    // Guest links made before they could cover several sites named one host.
    if (kind === 'passes' && !Array.isArray(value.hosts)) { value.hosts = [value.host]; delete value.host; }
    KEY.set(value, key);
    m.set(key, value);
  }
  // Whatever is read or heard is the database's view, which does not have this instance's changes that are
  // still on their way. A mark is one of those: { op, kind, key, value|fields, at, low }
  //   put    a new record (the live object): it lands later, so it stays whatever is read meanwhile
  //   del    a removal: the same, it stays removed
  //   patch  some fields of a record that exists: laid over what is read; nothing if it was removed
  // Another instance's unconfirmed removals (`foreign`) come on top: they only ever take away.
  #overlay(kind, key, value) {
    const id = `${kind} ${key}`;
    let v = value !== null && typeof value === 'object' ? value : null;
    for (const m of this.marks.get(id) || []) {
      if (m.op === 'put') v = m.value;
      else if (m.op === 'del') v = null;
      else if (v) Object.assign(v, isReach(kind, m.fields) && older(m.fields, v) ? withoutReach(kind, m.fields) : m.fields);
    }
    const f = this.foreign.get(id);
    return f && v ? narrowed(v, f.fields) : v;
  }
  // The whole table, read again.
  reloaded(rows) {
    for (const m of Object.values(this.d)) m.clear();
    for (const [kind, key, value] of rows) this.#apply(kind, key, value);
    const own = [...this.marks.values()].map((l) => l[0]);
    for (const { kind, key } of [...own, ...this.foreign.values()]) this.#apply(kind, key, this.#overlay(kind, key, this.d[kind].get(key) ?? null));
    this.onAccess();
  }
  // Another instance changed a record.
  heard(kind, key, value) {
    if (!KINDS.includes(kind) || typeof key !== 'string') return;
    this.#apply(kind, key, this.#overlay(kind, key, value));
    if (ACCESS.has(kind)) this.onAccess();
  }
  #pend(p) { this.pending.add(p); p.finally(() => this.pending.delete(p)); }
  // A write on its way to a database on another machine is remembered until it lands.
  // `gone`: what to do when a patch found the record removed.
  #track(r, mark, gone) {
    if (!r || typeof r.then !== 'function') { if (r === false) gone?.(); return; }
    const id = `${mark.kind} ${mark.key}`, list = this.marks.get(id) || [];
    mark.at = Date.now();
    list.push(mark);
    this.marks.set(id, list);
    const drop = () => { const i = list.indexOf(mark); if (i >= 0) list.splice(i, 1); if (!list.length && this.marks.get(id) === list) this.marks.delete(id); };
    this.#pend(r.then((found) => { drop(); if (found === false) gone?.(); return true; }, (e) => {
      this.log(`store write failed (${mark.kind}): ${e?.message || e}`);
      // A removal that failed stays one here, and durable() sends it again: asked a second time, the
      // record is no longer in memory, and nothing else would ever remove it from the database.
      // The same for a change of reach (a full queue refuses one).
      if (mark.op === 'del' || (mark.op === 'patch' && isReach(mark.kind, mark.fields))) mark.failed = true; else drop();
      return false;
    }));
  }
  // The backend is asked first: when a local database refuses (disk full, locked), memory
  // is left as it was and the caller hears of it, instead of a change that a restart undoes.
  #put(kind, key, value) {
    const r = this.backend.put(kind, key, value);
    this.#apply(kind, key, value);
    this.#track(r, { op: 'put', kind, key, value });
  }
  #del(kind, key) {
    if (!this.d[kind].has(key)) return false;
    this.#remove(kind, key);
    return true;
  }
  // ended: it was over anyway (past its date), so nobody needs telling.
  #remove(kind, key, { ended = false } = {}) {
    const r = this.backend.del(kind, key);
    this.d[kind].delete(key);
    this.#track(r, { op: 'del', kind, key });
    if (!ACCESS.has(kind)) return;
    if (!ended) this.#took(kind, key, null);
    this.onAccess();
  }
  // Ends a record this instance does not know: it may only not have heard of it yet. Nobody is told unless there was
  // one, or the database does not say soon (then the others hear it through Redis at once, and it is written later).
  // False when too much is waiting already: anyone can send made-up tokens, and each one waits in memory.
  #removeUnheard(kind, key) {
    if (!this.backend.shared || !this.backend.take) return true;
    const minute = Math.floor(Date.now() / 60e3);
    if (this.unheard.minute !== minute) this.unheard = { minute, n: 0 };
    if ((this.backend.queue?.().waiting || 0) >= UNHEARD_MAX || ++this.unheard.n > UNHEARD_MAX) return false;
    let told = false;
    const tell = () => { if (!told) { told = true; this.#took(kind, key, null); } };
    const late = setTimeout(tell, 1000);
    late.unref();
    if (this.staleMs()) tell();
    this.#track(this.backend.take(kind, key).then((found) => { if (found) tell(); return true; }).finally(() => clearTimeout(late)), { op: 'del', kind, key });
    return true;
  }
  #took(kind, key, fields) {
    if (!this.onTaken) return;
    this.taken.set(`${kind} ${key}`, { kind, key, fields });
    this.onTaken();
  }
  // Every record of a kind whose field has this value. The ones known here go one by one (they stay
  // removed whatever is read meanwhile); the database then finds those this instance has not heard of.
  // until: only the ones made until then, for a removal that new ones may follow while it waits.
  #delWhere(kind, field, value, until) {
    for (const [k, v] of [...this.d[kind]]) if (v[field] === value) this.#del(kind, k);
    if (!this.backend.delWhere) return;
    this.#pend(this.backend.delWhere(kind, field, value, until).then((keys) => {
      for (const k of keys) { this.d[kind].delete(k); this.#took(kind, k, null); }
      if (keys.length) this.onAccess();
      return true;
    }, (e) => { this.log(`store write failed (${kind}): ${e?.message || e}`); return false; }));
  }
  // A change to some fields of a record already stored; only those are written, so a copy that is behind
  // cannot undo what another instance changed in the others. If the record was removed meanwhile (by
  // another instance), it is dropped here too. low: only a last-seen time or a usage count changed, which
  // the PostgreSQL backend may drop while the database is failing (src/write-queue.js); never for anything
  // that grants or takes away access.
  #save(kind, value, fields, low = false) {
    const key = KEY.get(value), cur = key === undefined ? undefined : this.d[kind].get(key);
    if (!cur) return;
    if (isReach(kind, fields) && !fields.reachAt) fields = { ...fields, reachAt: Math.max(Date.now(), (Number(cur.reachAt) || 0) + 1) };
    const r = this.backend.update(kind, key, fields, low ? { low } : undefined);
    Object.assign(cur, fields);
    if (value !== cur) Object.assign(value, fields);   // the caller's copy, if the record was read again since
    const gone = () => { if (this.d[kind].get(key) === cur) { this.d[kind].delete(key); this.onAccess(); } };
    this.#track(r, { op: 'patch', kind, key, fields, low }, gone);
    if (!isReach(kind, fields)) return;
    this.#took(kind, key, Object.fromEntries([...REACH[kind], 'reachAt'].map((f) => [f, cur[f]])));
    this.onAccess();
  }

  // ---------- access taken away, told to the other instances (src/access-share.js) ----------
  // What was taken away here since the last call.
  takeTaken() { const t = this.taken; this.taken = new Map(); return t; }
  // Whether the database still has to confirm a removal or a change of reach of this record.
  waiting(id) {
    return (this.marks.get(id) || []).some((m) => m.op === 'del' || (m.op === 'patch' && isReach(m.kind, m.fields)));
  }
  // What the other instances took away, all of it each time. pending: not in the database yet, so it is laid
  // over whatever is read there until it is. done: the database has it, and this instance hears of it from
  // there, unless it is deaf.
  setForeign(pending, done = []) {
    const valid = (e) => ACCESS.has(e.kind) && typeof e.key === 'string';
    const old = this.foreign;
    this.foreign = new Map([...pending].filter(([, e]) => valid(e)));
    const same = (id, e) => JSON.stringify(old.get(id)?.fields) === JSON.stringify(e.fields);
    let changed = false;
    const apply = ({ kind, key, fields }) => {
      const cur = this.d[kind].get(key), v = cur && narrowed(cur, fields);
      if (!cur || JSON.stringify(v) === JSON.stringify(cur)) return;
      this.#apply(kind, key, v);
      changed = true;
    };
    for (const [id, e] of this.foreign) if (!old.has(id) || !same(id, e)) apply(e);
    for (const e of done) if (valid(e) && (!e.fields || this.staleMs())) apply(e);
    // No longer laid over, or not the same: what the database says now counts (it may allow more again).
    for (const [id, e] of old) if (e.fields && !(this.foreign.has(id) && same(id, this.foreign.get(id)))) this.backend.refresh?.(e.kind, e.key);
    if (changed) this.onAccess();
  }
  // Writes another instance's removal from here (it died, or its database connection did). True: it is this
  // instance's own change from now on (told and written like one); false: there is nothing left to do.
  adopt({ kind, key, fields }) {
    if (!ACCESS.has(kind)) return false;
    if (!fields) { this.#remove(kind, key); return true; }
    const cur = this.d[kind].get(key);
    if (!cur || !REACH[kind] || older(fields, cur)) return false;
    const v = narrowed(cur, fields);
    this.#save(kind, cur, { ...Object.fromEntries(REACH[kind].filter((f) => f in fields).map((f) => [f, v[f]])), reachAt: Number(fields.reachAt) || Date.now() });
    return true;
  }
  // What the database refused, asked again.
  retryFailed() {
    for (const list of [...this.marks.values()]) {
      for (const m of list.filter((x) => x.failed)) {
        list.splice(list.indexOf(m), 1);
        const { op, kind, key, fields } = m;
        this.#track(op === 'del' ? this.backend.del(kind, key) : this.backend.update(kind, key, fields), op === 'del' ? { op, kind, key } : { op, kind, key, fields });
      }
    }
  }

  // How long the feed of other instances' changes has been down, in ms (0: fine, or one instance).
  staleMs() { return this.backend.staleMs?.() || 0; }
  // Whether the database answers, as last seen (always true for SQLite). See src/readiness.js.
  dbReachable() { return this.backend.reachable?.() ?? true; }
  // True once every change made so far is safely written (always, for state.db). False when
  // the database has not confirmed within `ms`: the caller should not promise the visitor
  // anything that depends on it.
  async durable(ms = 5000) {
    this.retryFailed();
    if (!this.pending.size) return true;
    const all = Promise.all([...this.pending]).then((oks) => oks.every(Boolean));
    let t;
    const late = new Promise((resolve) => { t = setTimeout(() => resolve(false), ms); });
    try { return await Promise.race([all, late]); } finally { clearTimeout(t); }
  }
  counts() { return Object.fromEntries(KINDS.map((k) => [k, this.d[k].size])); }
  async close() { clearInterval(this.pruner); await this.durable(); await this.backend.close(); }

  // ---------- owners and their keys ----------
  user(id, login) {
    id = String(id);
    let u = this.d.users.get(id);
    if (!u) { u = { login, webauthnId: crypto.randomBytes(16).toString('base64url') }; this.#put('users', id, u); }
    else if (login && u.login !== login) this.#save('users', u, { login });
    return u;
  }
  credentialsOf(userId) { const id = String(userId); return [...this.d.credentials.values()].filter((c) => c.userId === id); }
  credential(id) { return typeof id === 'string' ? this.d.credentials.get(id) : undefined; }
  // Never over an id that exists: the id comes from the visitor's device, and replacing a
  // record would hand someone else's key slot to whoever chose the same id.
  addCredential(c) {
    if (typeof c?.id !== 'string' || !c.id || this.d.credentials.has(c.id)) return false;
    this.#put('credentials', c.id, c);
    return true;
  }
  // After a sign-in with it: the authenticator's new counter.
  usedCredential(c, counter) { this.#save('credentials', c, { counter, lastUsedAt: Date.now() }); }
  removeCredential(userId, id) {
    const c = this.credential(id);
    return !!c && c.userId === String(userId) && this.#del('credentials', id);
  }
  renameCredential(userId, id, name) {
    const c = this.credential(id);
    if (!c || c.userId !== String(userId)) return false;
    this.#save('credentials', c, { name });
    return true;
  }

  // ---------- sessions ----------
  newSession(userId, login, amr, days, ua) {
    const token = crypto.randomBytes(32).toString('base64url');
    const now = Date.now();
    this.prune();
    this.#put('sessions', sha(token), { userId: String(userId), login, amr, createdAt: now, seenAt: now,
      expiresAt: now + days * 86400e3, ua: String(ua || '').slice(0, 160), ...(amr.includes('hwk') ? { authAt: now } : {}) });
    return token;
  }
  // A security key was just presented in this session again (the portal's key check before a
  // sensitive change, or a bootstrap session registering its first key).
  keyChecked(token) {
    const s = this.session(token);
    if (s) this.#save('sessions', s, { authAt: Date.now() });
    return !!s;
  }
  session(token) {
    if (!token || typeof token !== 'string') return null;
    const s = this.sessionByHash(sha(token));
    if (s && Date.now() - s.seenAt > 3600e3) this.#save('sessions', s, { seenAt: Date.now() }, true);
    return s;
  }
  // The same by the token's hash, without counting as a visit.
  sessionByHash(hash) {
    const s = this.d.sessions.get(hash);
    return s && s.expiresAt >= Date.now() ? s : null;
  }
  // A bootstrap (GitHub-only) session that has just registered a key.
  addAmr(token, method) {
    const s = this.session(token);
    if (s && !s.amr.includes(method)) this.#save('sessions', s, { amr: [...s.amr, method] });
  }
  // Sessions as the portal lists them: keyed by the first 16 hex of the token's hash.
  sessionsOf(userId) {
    const now = Date.now(), id = String(userId), out = [];
    for (const [k, s] of this.d.sessions) if (s.userId === id && s.expiresAt > now) out.push({ ...s, key: k.slice(0, 16), hash: k });
    return out;
  }
  endSessionByKey(userId, key) {
    const id = String(userId);
    if (!/^[0-9a-f]{16}$/.test(key)) return false;
    for (const [k, s] of this.d.sessions) if (s.userId === id && k.slice(0, 16) === key) return this.#del('sessions', k);
    return false;
  }
  hashOf(token) { return sha(token); }
  // unheard: also one this instance does not know; then false means only "could not be taken on".
  endSession(token, { unheard = false } = {}) {
    if (unheard && !(typeof token === 'string' && TOKEN.test(token))) return true;   // never one of ours
    if (!token) return false;
    const key = sha(token);
    return this.#del('sessions', key) || (unheard && this.#removeUnheard('sessions', key));
  }
  endAllSessions(userId) { this.#delWhere('sessions', 'userId', String(userId), Date.now()); }
  prune() {
    const now = Date.now();
    for (const [k, s] of [...this.d.sessions]) if (s.expiresAt < now) this.#remove('sessions', k, { ended: true });
    for (const [k, p] of [...this.d.passes]) if (p.expiresAt < now - PASS_KEEP) this.#remove('passes', k, { ended: true });
    for (const [k, i] of [...this.d.invites]) if (i.expiresAt < now || !this.d.members.has(i.member)) this.#remove('invites', k, { ended: true });
    for (const [k, a] of [...this.d.apikeys]) if (a.expiresAt && a.expiresAt < now) this.#remove('apikeys', k, { ended: true });
    for (const [k, e] of [...this.d.enrolls]) if (!(e.expiresAt > now)) this.#remove('enrolls', k, { ended: true });
    for (const [k, e] of [...this.d.signins]) if (!(e.at > now - SIGNIN_DAYS * 86400e3)) this.#del('signins', k);
  }

  // ---------- the sign-in log ----------
  // One record per sign-in attempt, newest SIGNINS_MAX kept for SIGNIN_DAYS. The key starts with
  // the time, so sorting the keys sorts the log.
  addSignin(ev) {
    // Two in one millisecond keep the order they were written in (a counter), and two instances
    // never pick the same key (random).
    this.signinSeq = ((this.signinSeq || 0) + 1) % 10000;
    const key = `${String(ev.at).padStart(13, '0')}-${String(this.signinSeq).padStart(4, '0')}${crypto.randomBytes(4).toString('hex')}`;
    this.#put('signins', key, ev);
    const over = this.d.signins.size - SIGNINS_MAX;
    if (over > 0) for (const k of [...this.d.signins.keys()].sort().slice(0, over)) this.#del('signins', k);
    return ev;
  }
  // Newest first.
  signins() { return [...this.d.signins.keys()].sort().reverse().map((k) => this.d.signins.get(k)); }
  // Notes that an owner ("users") or a member ("members") signed in from this address. True
  // when they have signed in before, but never from here. The first address ever is learned
  // without saying so: there is nothing to compare it with.
  signedInFrom(kind, id, address, now = Date.now()) {
    const rec = this.d[kind]?.get(String(id));
    if (!rec || !address) return false;
    let ips = { ...(rec.ips && typeof rec.ips === 'object' ? rec.ips : {}) };
    const fresh = !(address in ips) && Object.keys(ips).length > 0;
    ips[address] = now;
    const all = Object.entries(ips);
    if (all.length > ADDRESSES_MAX) ips = Object.fromEntries(all.sort((a, b) => b[1] - a[1]).slice(0, ADDRESSES_MAX));
    this.#save(kind, rec, { ips });
    return fresh;
  }
  // When they last signed in from this address (0: never).
  lastSignInFrom(kind, id, address) { return Number(this.d[kind]?.get(String(id))?.ips?.[address]) || 0; }

  // ---------- guest links ----------
  // One or more sites, until they expire or are turned off. Only the token's hash is kept,
  // so a link can be copied when it is made and never again.
  newPass(userId, hosts, label, ms) {
    const token = crypto.randomBytes(32).toString('base64url');
    const now = Date.now();
    this.prune();
    this.#put('passes', sha(token), { id: crypto.randomBytes(8).toString('hex'), hosts, label, userId: String(userId),
      createdAt: now, expiresAt: now + ms, uses: 0, seenAt: null });
    return token;
  }
  pass(token) {
    if (!token || typeof token !== 'string') return null;
    return this.passByHash(sha(token));
  }
  passByHash(hash) {
    const p = this.d.passes.get(hash);
    return p && p.expiresAt > Date.now() ? p : null;
  }
  // Last seen, saved at most every ten minutes (a guest watching something makes many requests).
  // `from`: { ip, country, ua } of the visitor, kept with the link (the newest VISITORS_MAX of them).
  touchPass(p, opened, from = null) {
    const now = Date.now(), stale = !p.seenAt || now - p.seenAt > 600e3;
    const visitors = from && this.#visitors(p, from, now);
    const seen = { seenAt: now, ...(visitors ? { visitors } : {}) };
    // A use is counted (a pass may be limited by it); a last-seen alone is low.
    if (opened) this.#save('passes', p, { uses: (p.uses || 0) + 1, ...seen });
    else if (stale || visitors) this.#save('passes', p, seen, true);
  }
  // The link's visitors with this one in it, or null when there is nothing to write. Once the list is full a
  // newcomer waits up to a minute for a place, so a guest who changes their browser's name on every request
  // neither costs a write each time nor pushes everyone else off the list.
  #visitors(p, { ip = '', country = '', ua = '' }, now) {
    const list = Array.isArray(p.visitors) ? p.visitors : [];
    const known = list.find((v) => v.ip === ip && v.ua === ua);
    if (known ? now - known.at <= 600e3
      : list.length >= VISITORS_MAX && now - Math.max(...list.map((v) => v.at)) < 60e3) return null;
    return [{ ip, country, ua, firstAt: known?.firstAt || now, at: now }, ...list.filter((v) => v !== known)]
      .sort((a, b) => b.at - a.at).slice(0, VISITORS_MAX);
  }
  passesOf(userId) {
    const now = Date.now(), id = String(userId);
    return [...this.d.passes.values()].filter((p) => p.userId === id && p.expiresAt > now);
  }
  // More time on a link that still works, up to `maxMs` from now. `from`: the end date the caller saw, so asking
  // twice adds the time once. Null: no such link; 'max': past the maximum; 'changed': it ends at another time by now.
  extendPass(userId, id, from, ms, maxMs) {
    const p = this.passesOf(userId).find((x) => x.id === id);
    if (!p) return null;
    const expiresAt = from + ms;
    if (p.expiresAt === expiresAt) return p;
    if (p.expiresAt !== from) return 'changed';
    if (expiresAt > Date.now() + maxMs) return 'max';
    this.#save('passes', p, { expiresAt });
    return p;
  }
  endPass(userId, id) {
    const uid = String(userId);
    for (const [k, p] of this.d.passes) if (p.id === id && p.userId === uid) return this.#del('passes', k);
    return false;
  }

  // ---------- people ----------
  // Someone you let into a chosen set of sites for good (or until a date), with a passkey of
  // their own. Their sessions and credentials use the user id "m:<member id>", which no owner
  // check ever accepts, so they can't reach the portal's account pages.
  newMember(owner, name, hosts, ms) {
    const id = crypto.randomBytes(6).toString('hex');
    const now = Date.now();
    const m = { id, name, hosts, owner: String(owner), webauthnId: crypto.randomBytes(16).toString('base64url'),
      createdAt: now, expiresAt: ms ? now + ms : null, seenAt: null };
    this.#put('members', id, m);
    return m;
  }
  // A member who may still sign in (not removed, not past their end date).
  member(id) {
    const m = typeof id === 'string' ? this.d.members.get(id) : undefined;
    return m && (!m.expiresAt || m.expiresAt > Date.now()) ? m : null;
  }
  membersOf(owner) { const id = String(owner); return [...this.d.members.values()].filter((m) => m.owner === id); }
  updateMember(owner, id, { name, hosts, ms }) {
    const m = this.d.members.get(id);
    if (!m || m.owner !== String(owner)) return null;
    this.#save('members', m, { ...(name !== undefined ? { name } : {}), ...(hosts !== undefined ? { hosts } : {}),
      ...(ms !== undefined ? { expiresAt: ms ? Date.now() + ms : null } : {}) });
    return m;
  }
  removeMember(owner, id) {
    const m = this.d.members.get(id);
    if (!m || m.owner !== String(owner)) return false;
    const uid = `m:${id}`;
    this.#del('members', id);
    this.#delWhere('credentials', 'userId', uid);
    this.#delWhere('sessions', 'userId', uid);
    this.#delWhere('invites', 'member', id);
    return true;
  }
  touchMember(m) {
    if (!m.seenAt || Date.now() - m.seenAt > 600e3) this.#save('members', m, { seenAt: Date.now() }, true);
  }
  // One live invite per member: a new one replaces the last.
  newInvite(memberId, ms) {
    const token = crypto.randomBytes(32).toString('base64url');
    for (const [k, i] of [...this.d.invites]) if (i.member === memberId) this.#del('invites', k);
    this.#put('invites', sha(token), { member: memberId, createdAt: Date.now(), expiresAt: Date.now() + ms });
    return token;
  }
  invite(token) { return token && typeof token === 'string' ? this.inviteByHash(sha(token)) : null; }
  inviteByHash(hash) {
    const i = typeof hash === 'string' ? this.d.invites.get(hash) : undefined;
    const m = i && i.expiresAt > Date.now() && this.member(i.member);
    return m ? { hash, member: m } : null;
  }
  inviteOf(memberId) {
    const now = Date.now();
    for (const i of this.d.invites.values()) if (i.member === memberId && i.expiresAt > now) return i;
    return null;
  }
  endInvite(hash) { return this.#del('invites', hash); }

  // ---------- once across instances ----------
  // A new credential, or an invite used up, decided by the database when several instances
  // share one (backend insert/take). True only for the one call that made or took it; with
  // state.db one process holds everything, so the check in memory already is the whole story.
  // Rejects when the database does not answer within `ms` (the change may still land: it is
  // then applied here too).
  async insertCredential(c, ms = 5000) {
    if (typeof c?.id !== 'string' || !c.id || this.d.credentials.has(c.id)) return false;
    if (!this.backend.insert) return this.addCredential(c);
    const p = Promise.resolve(this.backend.insert('credentials', c.id, c)).then((ok) => {
      if (ok && !this.d.credentials.has(c.id)) this.#apply('credentials', c.id, c);
      return !!ok;
    });
    return within(p, ms, 'adding a credential');
  }
  async takeInvite(hash, ms = 5000) {
    if (!this.inviteByHash(hash)) return false;
    if (!this.backend.take) return this.#del('invites', hash);
    const p = Promise.resolve(this.backend.take('invites', hash)).then((ok) => { this.d.invites.delete(hash); return !!ok; });
    return within(p, ms, 'using an invite');
  }
  // An enrolment link. scripts/enroll.mjs writes it straight into the shared database and
  // every instance hears of it; it is used once, by whichever instance is asked first.
  enrollment(hash) {
    const e = typeof hash === 'string' ? this.d.enrolls.get(hash) : undefined;
    return e && e.expiresAt > Date.now() ? e : null;
  }
  async takeEnrollment(hash, ms = 5000) {
    if (!this.enrollment(hash)) return false;
    if (!this.backend.take) return this.#del('enrolls', hash);
    const p = Promise.resolve(this.backend.take('enrolls', hash)).then((ok) => { this.d.enrolls.delete(hash); return !!ok; });
    return within(p, ms, 'using an enrolment link');
  }

  // ---------- API keys ----------
  // For api.<domain>. Only the hash is kept; `hint` is the last four characters, enough to
  // tell keys apart in a list.
  newApiKey(owner, name, scopes, ms) {
    const token = 'sph_' + crypto.randomBytes(32).toString('base64url');
    const now = Date.now();
    this.prune();
    this.#put('apikeys', sha(token), { id: crypto.randomBytes(8).toString('hex'), name, scopes, owner: String(owner),
      hint: token.slice(-4), createdAt: now, expiresAt: ms ? now + ms : null, lastUsedAt: null, uses: 0 });
    return token;
  }
  apiKey(token) {
    if (typeof token !== 'string' || !/^sph_[A-Za-z0-9_-]{43}$/.test(token)) return null;
    return this.apiKeyByHash(sha(token));
  }
  apiKeyByHash(hash) {
    const k = this.d.apikeys.get(hash);
    return k && (!k.expiresAt || k.expiresAt > Date.now()) ? k : null;
  }
  // Use counts (all calls, and per endpoint template such as /v1/music/playlists/{id}) are kept in
  // memory and written with "last used" at most once a minute.
  touchApiKey(k, endpoint) {
    k.uses = (k.uses || 0) + 1;
    if (endpoint) {
      const u = k.usage || (k.usage = {});
      if (u[endpoint] || Object.keys(u).length < 100) u[endpoint] = (u[endpoint] || 0) + 1;
    }
    if (!k.lastUsedAt || Date.now() - k.lastUsedAt > 60e3) this.#save('apikeys', k, { lastUsedAt: Date.now(), uses: k.uses, ...(k.usage ? { usage: k.usage } : {}) }, true);
  }
  apiKeysOf(owner) {
    const now = Date.now(), id = String(owner);
    return [...this.d.apikeys.values()].filter((k) => k.owner === id && (!k.expiresAt || k.expiresAt > now));
  }
  // Name and scopes can change without a new token (anything using the key keeps working).
  editApiKey(owner, id, { name, scopes }) {
    const uid = String(owner), now = Date.now();
    const k = [...this.d.apikeys.values()].find((a) => a.id === id && a.owner === uid && (!a.expiresAt || a.expiresAt > now));
    if (!k) return null;
    this.#save('apikeys', k, { ...(name !== undefined ? { name } : {}), ...(scopes !== undefined ? { scopes } : {}) });
    return k;
  }
  endApiKey(owner, id) {
    const uid = String(owner);
    for (const [k, a] of this.d.apikeys) if (a.id === id && a.owner === uid) return this.#del('apikeys', k);
    return false;
  }
}

// When a session last showed a security key: its own record, or for sessions made before that
// was recorded, the sign-in itself when it was made with a key. 0: never.
export function keyCheckedAt(s) {
  if (!s) return 0;
  if (Number(s.authAt) > 0) return Number(s.authAt);
  return Array.isArray(s.amr) && s.amr.includes('hwk') ? Number(s.createdAt) || 0 : 0;
}
