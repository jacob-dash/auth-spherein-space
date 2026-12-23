// Generated from auth-spherein-space/clients/sphere-errors.mjs. Do not edit in place: change the canonical file and run npm run clients:sync there.
// sphere-errors: records an app's unhandled errors, one row per distinct problem (see docs/errors.md).
// One canonical copy per language (sphere-errors.mjs, sphere_errors.py, rust/sphere_errors.rs), vendored by
// clients:sync. No dependencies; the app hands in its own database.
//
//   const errors = createErrors({ app, store, build, messages, spool, root })
//       store      pgStore((text, params) => pool.query(text, params)) or sqliteStore(DatabaseSync); null: nothing
//                  is recorded
//       build      the commit running; messages: false keeps no error text; spool: file for a crash's last rows;
//       root       the app's folder (frames outside it are left out when there are others)
//   errors.start()      makes the table when it is missing (in the background) and picks up a crash's spool file
//   errors.report(err, { method, route, traceparent })
//                       never throws, never waits. `route` is the template, not the path that was asked for.
//   errors.install()    also records what ends the process (an observer: the crash happens as before)
//   errors.stats()      { waiting, dropped, written, failing }
//   await errors.close()   one last write, 2 s at most
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const LIMITS = {
  waiting: 50,        // distinct problems held in memory
  perMinute: 60,      // reports looked at; the rest are dropped
  firstWaitMs: 2000,  // from a report to its write, so a burst is one statement
  retryMs: 5000,      // after a failed write, doubling to retryMaxMs
  retryMaxMs: 300_000,
  writeMs: 10_000,    // a write that takes longer counts as failed
  keepDays: 90,
};
const SPOOL_MAX = 256 * 1024;

const COLUMNS = `
  fingerprint text primary key,
  app text not null,
  kind text not null,
  message text not null default '',
  frames text not null default '',
  route text not null default '',
  count bigint not null default 0,
  first_seen_ms bigint not null,
  last_seen_ms bigint not null,
  first_build text,
  last_build text,
  trace_id text,
  resolved_ms bigint,
  reopened_ms bigint,
  reopens integer not null default 0`;
const SCHEMA = `create table if not exists sphere_errors (${COLUMNS}\n)`;
const GRANT = `
do $$ begin
  if current_user <> 'nova' and exists (select 1 from pg_roles where rolname = 'nova') then
    if not has_table_privilege('nova', 'sphere_errors', 'select') then
      grant select on sphere_errors to nova;
    end if;
    if not has_column_privilege('nova', 'sphere_errors', 'resolved_ms', 'update') then
      grant update (resolved_ms) on sphere_errors to nova;
    end if;
  end if;
end $$`;
const MERGE = (e, greatest) => `
on conflict (fingerprint) do update set
  count = ${e}.count + excluded.count,
  message = excluded.message,
  frames = excluded.frames,
  route = excluded.route,
  last_seen_ms = ${greatest}(${e}.last_seen_ms, excluded.last_seen_ms),
  last_build = coalesce(excluded.last_build, ${e}.last_build),
  trace_id = coalesce(excluded.trace_id, ${e}.trace_id),
  reopened_ms = case when excluded.last_seen_ms > ${e}.resolved_ms then excluded.last_seen_ms else ${e}.reopened_ms end,
  reopens = ${e}.reopens + case when excluded.last_seen_ms > ${e}.resolved_ms then 1 else 0 end,
  resolved_ms = case when excluded.last_seen_ms > ${e}.resolved_ms then null else ${e}.resolved_ms end`;
const UPSERT = `
insert into sphere_errors as e (fingerprint, app, kind, message, frames, route, count, first_seen_ms, last_seen_ms,
                                first_build, last_build, trace_id)
select r.fingerprint, r.app, r.kind, r.message, r.frames, r.route, r.count, r.first_seen_ms, r.last_seen_ms,
       r.build, r.build, r.trace_id
from jsonb_to_recordset($1::text::jsonb) as r(fingerprint text, app text, kind text, message text, frames text,
     route text, count bigint, first_seen_ms bigint, last_seen_ms bigint, build text, trace_id text)
where exists (select 1 from sphere_errors x where x.fingerprint = r.fingerprint)
   or (select count(*) from sphere_errors) < 1000
order by r.fingerprint${MERGE('e', 'greatest')}`;
const PRUNE = `
delete from sphere_errors where last_seen_ms < $1::text::bigint
   or fingerprint in (select fingerprint from sphere_errors order by last_seen_ms desc offset 500)`;

// query(text, params) runs one statement through the app's pool and commits.
export const pgStore = (query) => ({
  async setup() { await query(SCHEMA, []); await query(GRANT, []); },
  async write(rows) { await query(UPSERT, [JSON.stringify(rows)]); },
  async prune(beforeMs) { await query(PRUNE, [String(beforeMs)]); },
});

// An app without PostgreSQL: the same table in its own SQLite file (never the app's data file: Nova opens this one).
export const sqliteStore = (db) => ({
  async setup() { db.exec(`pragma journal_mode = wal; pragma busy_timeout = 1000; ${SCHEMA}`); },
  async write(rows) {
    const known = db.prepare('select 1 from sphere_errors where fingerprint = ?');
    const put = db.prepare(`insert into sphere_errors (fingerprint, app, kind, message, frames, route, count,
      first_seen_ms, last_seen_ms, first_build, last_build, trace_id) values (?,?,?,?,?,?,?,?,?,?,?,?)${MERGE('sphere_errors', 'max')}`);
    db.exec('begin immediate');
    try {
      for (const r of rows) {
        if (!known.get(r.fingerprint) && db.prepare('select count(*) n from sphere_errors').get().n >= 1000) continue;
        put.run(r.fingerprint, r.app, r.kind, r.message, r.frames, r.route, r.count, r.first_seen_ms, r.last_seen_ms, r.build, r.build, r.trace_id);
      }
      db.exec('commit');
    } catch (e) { db.exec('rollback'); throw e; }
  },
  async prune(beforeMs) {
    db.prepare(`delete from sphere_errors where last_seen_ms < ?
      or fingerprint in (select fingerprint from sphere_errors order by last_seen_ms desc limit -1 offset 500)`).run(beforeMs);
  },
});

// ---- scrubbing (the same steps in all three languages; clients/errors-vectors.json) ----
const AFTER_COLON = new Set(['bearer', 'basic', 'token', 'password', 'passwd', 'pwd', 'secret', 'key', 'apikey', 'api_key', 'api-key',
  'cookie', 'cookies', 'authorization', 'session', 'user', 'username', 'login', 'name', 'email', 'phone', 'address']);
const NEXT_WORD = new Set(['bearer', 'basic', 'password', 'passwd', 'pwd', 'secret', 'cookie', 'authorization', 'user', 'username', 'login']);
const CODE = /^(?:[A-Za-z_]+::[A-Za-z_]+\(\)|None|Some|Ok|Err)$/;
const PIECES = /[:,;()|[\]{}<>&]/;
const TOKEN = /^[A-Za-z0-9_\-+/=.~]+$/;
const SIX = /^[0-9A-Fa-f:.[\]]+$/;
const NAME = /^[A-Za-z_.()[\]-]{1,40}$/;
const CLOSER = { '"': '"', "'": "'", '`': '`', '\u201c': '\u201d', '\u2018': '\u2019' };
const word = (c) => c !== undefined && /[A-Za-z0-9]/.test(c);
function strip(s, chars) {
  let a = 0; let b = s.length;
  while (a < b && chars.includes(s[a])) a++;
  while (b > a && chars.includes(s[b - 1])) b--;
  return s.slice(a, b);
}
const coreOf = (w) => strip(w, '()[]{}<>,;:.!?');

function unquote(s) {
  let out = '';
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    const close = Object.hasOwn(CLOSER, c) ? CLOSER[c] : null;
    if (!close || (c === "'" && i > 0 && word(s[i - 1]))) { out += c; i++; continue; }
    let j = i + 1;
    while (j < s.length) {
      if (s[j] === '\\') { j += 2; continue; }
      if (s[j] === close && !(c === "'" && word(s[j + 1]))) break;
      j++;
    }
    const inside = s.slice(i + 1, j);
    out += c === '`' && j < s.length && CODE.test(inside) ? `\`${inside}\`` : ' <str> ';
    i = j + 1;
  }
  return out;
}

function tokenLike(piece) {
  if (!TOKEN.test(piece)) return false;
  const runs = (piece.match(/[0-9]+/g) || []).length;
  return piece.length >= 40 || (/[A-Za-z]/.test(piece) && ((piece.length >= 20 && runs >= 1) || (piece.length >= 8 && runs >= 2)));
}

/** The first line of an error message without what it may quote. At most 200 characters. */
export function scrub(text) {
  const line = String(text ?? '').slice(0, 1000).split(/[\r\n]/, 1)[0];
  const out = [];
  let inParen = false;
  let hide = false;
  for (const w of unquote(line).split(/[ \t]+/)) {
    if (!w) continue;
    if (inParen) { inParen = !w.includes(')'); continue; }
    const label = coreOf(w).toLowerCase();
    if (hide) { hide = NEXT_WORD.has(label); out.push('<v>'); continue; }
    if (w === '<str>' || !/[A-Za-z0-9]/.test(w)) {
      if (![',', ';', '.', ':'].includes(w)) out.push(w);
      continue;
    }
    if (w.includes('://')) out.push('<url>');
    else if (w.includes('@')) out.push('<addr>');
    else if (w.includes('=')) {
      const at = w.indexOf('=');
      const rest = w.slice(at + 1);
      out.push(`${NAME.test(w.slice(0, at)) ? w.slice(0, at) : '<v>'}=<v>`);
      inParen = rest.startsWith('(') && !rest.includes(')');
      hide = !rest;
      continue;
    } else if (w.endsWith(':') && AFTER_COLON.has(label)) { out.push(w, '<v>'); break; }
    else if (w.split(':').length > 2 && SIX.test(strip(w, '(){}<>,;.!?').split('%')[0])) out.push('<ip>');
    else if (strip(w, '.').split(PIECES).some(tokenLike)) out.push('<token>');
    else if (/[\\/]/.test(w)) out.push('<path>');
    else if (w.includes(':') && AFTER_COLON.has(coreOf(w.slice(0, w.indexOf(':'))).toLowerCase())) out.push(`${w.slice(0, w.indexOf(':'))}:<v>`);
    else out.push(w.replace(/[0-9]+/g, 'N'));
    hide = NEXT_WORD.has(label);
  }
  return out.join(' ').slice(0, 200);
}

const SEGMENT = /^(?:[a-z][a-z._-]{0,23}|:[A-Za-z_]{1,24}|\{\*?[A-Za-z_]{1,24}\}|\*)$/;
export function routeOf(method, route) {
  const p = String(route ?? '').split(/[?#]/, 1)[0];
  if (!p) return '';
  const segments = p.split('/').slice(0, 9).map((s) => (!s || SEGMENT.test(s) ? s : ':x'));
  return ((/^[A-Z]{3,7}$/.test(String(method ?? '')) ? `${method} ` : '') + segments.join('/')).slice(0, 160);
}

export function traceOf(traceparent) {
  const m = /^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$/.exec(String(traceparent ?? ''));
  return m && /[^0]/.test(m[1]) ? m[1] : null;
}

const clean = (text, limit) => String(text).replace(/[^A-Za-z0-9_.:<>$[\]-]/g, '').slice(0, limit);

function kindOf(err) {
  const name = clean(err instanceof Error ? (err.constructor?.name && err.name === 'Error' ? err.constructor.name : err.name) : typeof err, 80);
  const code = err?.code;
  return name + (typeof code === 'string' && /^[A-Z0-9_]{2,40}$/.test(code) ? `[${code}]` : '');
}

// [[file, function, line]], the throwing frame first; the app's own code when there is any.
function framesOf(err, root) {
  const lines = typeof err?.stack === 'string' ? err.stack.slice(0, 20_000).split('\n') : [];
  const found = [];
  for (const l of lines) {
    const m = /^\s+at (?:(.{1,200}?) \()?(?:async )?((?:file:\/\/|node:|[A-Za-z]:[\\/]|\/)[^()]{1,500}?):(\d+):\d+\)?$/.exec(l);
    if (!m) continue;
    let file = m[2];
    if (file.startsWith('file://')) { try { file = fileURLToPath(file); } catch { continue; } }
    found.push([file, (m[1] || '').replace(/^async /, '').replace(/ \[as .*$/, ''), Number(m[3])]);
  }
  const base = root ? path.resolve(root) + path.sep : '';
  const own = found.filter(([f]) => !f.startsWith('node:') && !f.includes('node_modules') && (!base || path.resolve(f).startsWith(base)));
  return (own.length ? own : found).slice(0, 5).map(([f, fn, n]) => [clean(path.basename(f), 60), clean(fn, 60), n]);
}

export function createErrors({ app, store = null, build = null, messages = true, spool = null, root = null, now = Date.now, limits = {} } = {}) {
  const L = { ...LIMITS, ...limits };
  const commit = build ? clean(build, 12) : null;
  let waiting = new Map();
  const count = { dropped: 0, written: 0 };
  let failing = false;
  let ready = false;
  let timer = null;
  let running = null;
  let next = null;
  let wait = L.retryMs;
  let minute = 0;
  let seen = 0;
  let pruned = 0;

  function admit() {
    const at = Math.floor(now() / 60_000);
    seen = at === minute ? seen + 1 : 1;
    minute = at;
    if (seen > L.perMinute) { count.dropped++; return false; }
    return true;
  }

  function rowOf(err, { method, route, traceparent } = {}) {
    const kind = kindOf(err);
    const frames = framesOf(err, root);
    const where = routeOf(method, route);
    let message = '';
    if (messages) { try { message = scrub(err instanceof Error ? err.message : err); } catch { /* an error that cannot be printed */ } }
    let place = frames.map(([f, fn]) => `${f}:${fn}`).join('|');
    if (!frames.length) place = `${where}|${message}`;
    else if (!frames[0][1]) place += `|${where}`;
    const t = now();
    return {
      fingerprint: crypto.createHash('sha256').update(`${app}\n${kind}\n${place}`).digest('hex').slice(0, 32),
      app, kind, message, frames: frames.map((f) => f.join(':')).join('\n'), route: where, count: 1,
      first_seen_ms: t, last_seen_ms: t, build: commit, trace_id: traceOf(traceparent),
    };
  }

  function add(row) {
    const old = waiting.get(row.fingerprint);
    if (!old && waiting.size >= L.waiting) { count.dropped += row.count; return; }
    waiting.set(row.fingerprint, !old ? row : {
      ...old, ...row, count: old.count + row.count,
      first_seen_ms: Math.min(old.first_seen_ms, row.first_seen_ms),
      last_seen_ms: Math.max(old.last_seen_ms, row.last_seen_ms),
      trace_id: row.trace_id || old.trace_id,
    });
  }

  function schedule(ms) {
    if (timer || running) return;
    timer = setTimeout(async () => {
      timer = null;
      const ok = await flush();
      wait = ok ? L.retryMs : Math.min(wait * 2, L.retryMaxMs);
      if (!ok) schedule(wait / 2);
      else if (waiting.size) schedule(L.firstWaitMs);
    }, ms);
    timer.unref?.();
  }

  const inTime = (promise) => {
    let t;
    return Promise.race([promise, new Promise((_, no) => { t = setTimeout(() => no(new Error('slow')), L.writeMs); t.unref?.(); })])
      .finally(() => clearTimeout(t));
  };

  // One write of everything waiting; false when it failed (the rows stay). One at a time: a write under way took its
  // rows before this call, so another follows it.
  function flush() {
    if (!store) return Promise.resolve(true);
    if (!running) return write();
    next ??= running.then(() => { next = null; return write(); });
    return next;
  }

  function write() {
    running ??= (async () => {
      const batch = waiting;
      waiting = new Map();
      try {
        if (!ready) { await inTime(store.setup()); ready = true; }
        if (batch.size) { await inTime(store.write([...batch.values()])); count.written += batch.size; }
        failing = false;
      } catch {   // silent: the database is away, and the app says so itself
        failing = true;
        for (const row of batch.values()) add(row);
        return false;
      }
      if (now() - pruned >= 3_600_000) {
        pruned = now();
        try { await inTime(store.prune(now() - L.keepDays * 86_400_000)); } catch { /* next hour */ }
      }
      return true;
    })().finally(() => { running = null; });
    return running;
  }

  function writeSpool() {
    if (!spool || !waiting.size) return;
    try { fs.writeFileSync(spool, JSON.stringify([...waiting.values()]), { mode: 0o600 }); } catch { /* nothing more to do */ }
  }

  function readSpool() {
    if (!spool || !fs.existsSync(spool)) return;
    let text = '';
    try { if (fs.statSync(spool).size <= SPOOL_MAX) text = fs.readFileSync(spool, 'utf8'); } finally { fs.unlinkSync(spool); }
    const blank = { fingerprint: '', app, kind: '', message: '', frames: '', route: '', count: 1, first_seen_ms: 0, last_seen_ms: 0, build: null, trace_id: null };
    for (const r of JSON.parse(text).slice(0, L.waiting)) {
      if (r?.fingerprint && r.app === app) add(Object.fromEntries(Object.entries(blank).map(([k, v]) => [k, r[k] ?? v])));
    }
  }

  const self = {
    report(err, about) {
      if (!store) return;
      try {
        if (!admit()) return;
        add(rowOf(err, about));
        schedule(L.firstWaitMs);
      } catch { count.dropped++; }
    },
    start() {
      if (!store) return self;
      try { readSpool(); } catch { /* a broken spool file is gone now */ }
      schedule(0);
      return self;
    },
    install() {
      if (store) process.on('uncaughtExceptionMonitor', (err) => { self.report(err); writeSpool(); });
      return self;
    },
    flush,
    stats: () => ({ waiting: waiting.size, ...count, failing }),
    rows: () => [...waiting.values()],
    async close() {
      clearTimeout(timer);
      timer = null;
      let t;
      await Promise.race([(async () => { await running; if (waiting.size) await flush(); })(), new Promise((r) => { t = setTimeout(r, 2000); })]);
      clearTimeout(t);
    },
  };
  return self;
}
