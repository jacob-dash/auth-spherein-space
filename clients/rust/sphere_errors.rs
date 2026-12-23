//! sphere-errors: records an app's unhandled errors, one row per distinct problem (see docs/errors.md).
//!
//! One canonical copy per language (sphere-errors.mjs, sphere_errors.py, rust/sphere_errors.rs), vendored by
//! clients:sync. Needs `ring`, `serde_json` and `tokio` (rt, time, sync); the app hands in its own database.
//!
//!   init("app", Options { build, messages, spool })   once at start
//!   install_panic_hook()   after the app's own hook is set; that one still runs
//!   start(run)             in the runtime. run(sql, param) executes one statement through the app's pool (param: the
//!                          text for $1, if any) and says whether it worked
//!   report(kind, message, method, route, traceparent)
//!                          never panics, never waits. `route` is the template, not the path that was asked for
//!   Note                   what an error handler leaves in the response's extensions for the layer that reports
//!   stats()                {"waiting", "dropped", "written", "failing"}
#![allow(dead_code)]

use serde_json::{json, Value};
use std::cell::Cell;
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

pub const MAX_WAITING: usize = 50; // distinct problems held in memory
pub const MAX_PER_MINUTE: u32 = 60; // reports looked at; the rest are dropped
const FIRST_WAIT: Duration = Duration::from_secs(2); // from a report to its write, so a burst is one statement
const RETRY_WAIT: Duration = Duration::from_secs(5); // after a failed write, doubling to RETRY_MAX
const RETRY_MAX: Duration = Duration::from_secs(300);
const WRITE_LIMIT: Duration = Duration::from_secs(10);
const KEEP_MS: i64 = 90 * 86_400_000;
const SPOOL_MAX: u64 = 256 * 1024;

pub const SCHEMA: &str = "create table if not exists sphere_errors (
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
  reopens integer not null default 0
)";
pub const GRANT: &str = "
do $$ begin
  if current_user <> 'nova' and exists (select 1 from pg_roles where rolname = 'nova') then
    if not has_table_privilege('nova', 'sphere_errors', 'select') then
      grant select on sphere_errors to nova;
    end if;
    if not has_column_privilege('nova', 'sphere_errors', 'resolved_ms', 'update') then
      grant update (resolved_ms) on sphere_errors to nova;
    end if;
  end if;
end $$";
pub const UPSERT: &str = "
insert into sphere_errors as e (fingerprint, app, kind, message, frames, route, count, first_seen_ms, last_seen_ms,
                                first_build, last_build, trace_id)
select r.fingerprint, r.app, r.kind, r.message, r.frames, r.route, r.count, r.first_seen_ms, r.last_seen_ms,
       r.build, r.build, r.trace_id
from jsonb_to_recordset($1::text::jsonb) as r(fingerprint text, app text, kind text, message text, frames text,
     route text, count bigint, first_seen_ms bigint, last_seen_ms bigint, build text, trace_id text)
where exists (select 1 from sphere_errors x where x.fingerprint = r.fingerprint)
   or (select count(*) from sphere_errors) < 1000
order by r.fingerprint
on conflict (fingerprint) do update set
  count = e.count + excluded.count,
  message = excluded.message,
  frames = excluded.frames,
  route = excluded.route,
  last_seen_ms = greatest(e.last_seen_ms, excluded.last_seen_ms),
  last_build = coalesce(excluded.last_build, e.last_build),
  trace_id = coalesce(excluded.trace_id, e.trace_id),
  reopened_ms = case when excluded.last_seen_ms > e.resolved_ms then excluded.last_seen_ms else e.reopened_ms end,
  reopens = e.reopens + case when excluded.last_seen_ms > e.resolved_ms then 1 else 0 end,
  resolved_ms = case when excluded.last_seen_ms > e.resolved_ms then null else e.resolved_ms end";
pub const PRUNE: &str = "
delete from sphere_errors where last_seen_ms < $1::text::bigint
   or fingerprint in (select fingerprint from sphere_errors order by last_seen_ms desc offset 500)";

// ---- scrubbing (the same steps in all three languages; clients/errors-vectors.json) ----
const AFTER_COLON: &[&str] = &[
    "bearer", "basic", "token", "password", "passwd", "pwd", "secret", "key", "apikey", "api_key", "api-key", "cookie",
    "cookies", "authorization", "session", "user", "username", "login", "name", "email", "phone", "address",
];
const NEXT_WORD: &[&str] =
    &["bearer", "basic", "password", "passwd", "pwd", "secret", "cookie", "authorization", "user", "username", "login"];

fn edge(c: char) -> bool {
    "()[]{}<>,;:.!?".contains(c)
}

fn is_code(s: &str) -> bool {
    let name = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphabetic() || c == '_');
    matches!(s, "None" | "Some" | "Ok" | "Err")
        || s.strip_suffix("()").and_then(|s| s.split_once("::")).is_some_and(|(a, b)| name(a) && name(b))
}

fn unquote(s: &[char]) -> String {
    let word = |i: usize| s.get(i).is_some_and(|c| c.is_ascii_alphanumeric());
    let mut out = String::new();
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let close = match c {
            '"' | '\'' | '`' => c,
            '\u{201c}' => '\u{201d}',
            '\u{2018}' => '\u{2019}',
            _ => '\0',
        };
        if close == '\0' || (c == '\'' && i > 0 && word(i - 1)) {
            out.push(c);
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < s.len() {
            if s[j] == '\\' {
                j += 2;
                continue;
            }
            if s[j] == close && !(c == '\'' && word(j + 1)) {
                break;
            }
            j += 1;
        }
        let inside: String = s[i + 1..j.min(s.len())].iter().collect();
        if c == '`' && j < s.len() && is_code(&inside) {
            out.push_str(&format!("`{inside}`"));
        } else {
            out.push_str(" <str> ");
        }
        i = j + 1;
    }
    out
}

fn token_like(p: &str) -> bool {
    if p.is_empty() || !p.chars().all(|c| c.is_ascii_alphanumeric() || "_-+/=.~".contains(c)) {
        return false;
    }
    let runs = p.split(|c: char| !c.is_ascii_digit()).filter(|r| !r.is_empty()).count();
    let letters = p.contains(|c: char| c.is_ascii_alphabetic());
    p.len() >= 40 || (letters && ((p.len() >= 20 && runs >= 1) || (p.len() >= 8 && runs >= 2)))
}

fn digits(w: &str) -> String {
    let mut out = String::new();
    let mut in_run = false;
    for c in w.chars() {
        let digit = c.is_ascii_digit();
        if !digit {
            out.push(c);
        } else if !in_run {
            out.push('N');
        }
        in_run = digit;
    }
    out
}

fn six(w: &str) -> bool {
    let s = w.trim_matches(|c: char| "(){}<>,;.!?".contains(c)).split('%').next().unwrap_or("");
    w.matches(':').count() >= 2 && !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit() || ":.[]".contains(c))
}

/// The first line of an error message without what it may quote. At most 200 characters.
pub fn scrub(text: &str) -> String {
    let line: Vec<char> = text.chars().take(1000).take_while(|c| *c != '\r' && *c != '\n').collect();
    let text = unquote(&line);
    let after_colon = |s: &str| AFTER_COLON.contains(&s.trim_matches(edge).to_lowercase().as_str());
    let mut out: Vec<String> = Vec::new();
    let (mut in_paren, mut hide) = (false, false);
    for w in text.split([' ', '\t']).filter(|w| !w.is_empty()) {
        if in_paren {
            in_paren = !w.contains(')');
            continue;
        }
        let next = NEXT_WORD.contains(&w.trim_matches(edge).to_lowercase().as_str());
        if hide {
            hide = next;
            out.push("<v>".into());
            continue;
        }
        if w == "<str>" || !w.contains(|c: char| c.is_ascii_alphanumeric()) {
            if ![",", ";", ".", ":"].contains(&w) {
                out.push(w.into());
            }
            continue;
        }
        if w.contains("://") {
            out.push("<url>".into());
        } else if w.contains('@') {
            out.push("<addr>".into());
        } else if let Some((name, rest)) = w.split_once('=') {
            let plain = (1..=40).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphabetic() || "_.()[]-".contains(c));
            out.push(format!("{}=<v>", if plain { name } else { "<v>" }));
            in_paren = rest.starts_with('(') && !rest.contains(')');
            hide = rest.is_empty();
            continue;
        } else if w.ends_with(':') && after_colon(w) {
            out.push(w.into());
            out.push("<v>".into());
            break;
        } else if six(w) {
            out.push("<ip>".into());
        } else if w.trim_matches('.').split(|c: char| ":,;()|[]{}<>&".contains(c)).any(token_like) {
            out.push("<token>".into());
        } else if w.contains(['/', '\\']) {
            out.push("<path>".into());
        } else if let Some((name, _)) = w.split_once(':').filter(|(n, _)| after_colon(n)) {
            out.push(format!("{name}:<v>"));
        } else {
            out.push(digits(w));
        }
        hide = next;
    }
    out.join(" ").chars().take(200).collect()
}

fn fixed_segment(s: &str) -> bool {
    let name = |s: &str| (1..=24).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphabetic() || c == '_');
    if let Some(n) = s.strip_prefix(':') {
        return name(n);
    }
    if let Some(n) = s.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        return name(n.strip_prefix('*').unwrap_or(n));
    }
    let plain = s.chars().all(|c| c.is_ascii_lowercase() || "._-".contains(c));
    s.is_empty() || s == "*" || (s.len() <= 24 && plain && s.starts_with(|c: char| c.is_ascii_lowercase()))
}

pub fn route_of(method: &str, route: &str) -> String {
    let path = route.split(['?', '#']).next().unwrap_or("");
    if path.is_empty() {
        return String::new();
    }
    let segments: Vec<&str> = path.split('/').take(9).map(|s| if fixed_segment(s) { s } else { ":x" }).collect();
    let good = (3..=7).contains(&method.len()) && method.chars().all(|c| c.is_ascii_uppercase());
    let method = if good { format!("{method} ") } else { String::new() };
    format!("{method}{}", segments.join("/")).chars().take(160).collect()
}

pub fn trace_of(traceparent: &str) -> Option<String> {
    let p: Vec<&str> = traceparent.split('-').collect();
    let hex = |i: usize, n: usize| p[i].len() == n && p[i].chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    let good = p.len() == 4 && hex(0, 2) && hex(1, 32) && hex(2, 16) && hex(3, 2) && p[1].contains(|c| c != '0');
    good.then(|| p[1].to_string())
}

fn clean(s: &str, limit: usize) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || "_.:<>$[]-".contains(*c)).take(limit).collect()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// What an error handler puts in the response's extensions, for the layer that knows the route and reports it.
#[derive(Clone, Debug)]
pub struct Note {
    pub kind: &'static str,
    pub message: String,
}

#[derive(Default)]
pub struct Options {
    pub build: Option<String>,
    /// false: no error text is kept (an app whose errors could quote people's data)
    pub messages: bool,
    /// where a crash leaves its last rows for the next start
    pub spool: Option<PathBuf>,
}

pub type Writing = Pin<Box<dyn Future<Output = bool> + Send>>;
type RunDyn = dyn Fn(&'static str, Option<String>) -> Writing + Send + Sync;

struct Row {
    kind: String,
    message: String,
    frames: String,
    route: String,
    count: i64,
    first_ms: i64,
    last_ms: i64,
    build: Option<String>,
    trace: Option<String>,
}

pub struct Errors {
    app: &'static str,
    opts: Options,
    waiting: Mutex<HashMap<String, Row>>,
    window: Mutex<(i64, u32)>,
    wake: tokio::sync::Notify,
    started: AtomicBool,
    ready: AtomicBool,
    failing: AtomicBool,
    dropped: AtomicU64,
    written: AtomicU64,
    pruned: AtomicI64,
}

// A panic while one of these is held must not take the helper (or the panic hook) down with it.
fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// Set while this thread is inside the helper, so a panic in it (through the hook) is not reported by itself.
thread_local!(static INSIDE: Cell<bool> = const { Cell::new(false) });

fn hash(text: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    d.as_ref()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

async fn go(run: &RunDyn, sql: &'static str, param: Option<String>) -> bool {
    tokio::time::timeout(WRITE_LIMIT, run(sql, param)).await.unwrap_or(false)
}

impl Errors {
    pub fn new(app: &'static str, mut opts: Options) -> Self {
        opts.build = opts.build.map(|b| clean(&b, 12)).filter(|b| !b.is_empty());
        Errors {
            app,
            opts,
            waiting: Mutex::default(),
            window: Mutex::new((0, 0)),
            wake: tokio::sync::Notify::new(),
            started: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            failing: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
            written: AtomicU64::new(0),
            pruned: AtomicI64::new(0),
        }
    }

    /// `place`: "file:line" for a panic, "" when only the route is known.
    #[allow(clippy::too_many_arguments)]
    pub fn report_at(&self, now: i64, kind: &str, message: &str, place: &str, method: &str, route: &str, traceparent: &str) {
        if INSIDE.with(|i| i.replace(true)) {
            return;
        }
        if self.admit(now) {
            let route = route_of(method, route);
            let kind = clean(kind, 80);
            let message = if self.opts.messages { scrub(message) } else { String::new() };
            let frames = clean(place.rsplit(['/', '\\']).next().unwrap_or(""), 80);
            let key = hash(&format!("{}\n{kind}\n{frames}|{route}|{message}", self.app));
            let (build, trace) = (self.opts.build.clone(), trace_of(traceparent));
            self.add(key, Row { kind, message, frames, route, count: 1, first_ms: now, last_ms: now, build, trace });
            self.wake.notify_one();
        }
        INSIDE.with(|i| i.set(false));
    }

    fn admit(&self, now: i64) -> bool {
        let mut w = held(&self.window);
        let minute = now / 60_000;
        *w = if w.0 == minute { (minute, w.1.saturating_add(1)) } else { (minute, 1) };
        let ok = w.1 <= MAX_PER_MINUTE;
        if !ok {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    fn add(&self, fingerprint: String, mut row: Row) {
        let mut waiting = held(&self.waiting);
        if let Some(old) = waiting.get(&fingerprint) {
            row.count += old.count;
            row.first_ms = row.first_ms.min(old.first_ms);
            row.last_ms = row.last_ms.max(old.last_ms);
            row.trace = row.trace.or_else(|| old.trace.clone());
        } else if waiting.len() >= MAX_WAITING {
            self.dropped.fetch_add(row.count as u64, Ordering::Relaxed);
            return;
        }
        waiting.insert(fingerprint, row);
    }

    fn json(&self, rows: &HashMap<String, Row>) -> String {
        let one = |(f, r): (&String, &Row)| {
            json!({"fingerprint": f, "app": self.app, "kind": r.kind, "message": r.message, "frames": r.frames,
                "route": r.route, "count": r.count, "first_seen_ms": r.first_ms, "last_seen_ms": r.last_ms,
                "build": r.build, "trace_id": r.trace})
        };
        Value::Array(rows.iter().map(one).collect()).to_string()
    }

    /// One write of everything waiting; false when it failed (the rows stay).
    pub async fn flush(&self, run: &RunDyn, now: i64) -> bool {
        let batch = std::mem::take(&mut *held(&self.waiting));
        let mut ok = self.ready.load(Ordering::Relaxed);
        if !ok {
            ok = go(run, SCHEMA, None).await && go(run, GRANT, None).await;
            self.ready.store(ok, Ordering::Relaxed);
        }
        if ok && !batch.is_empty() {
            ok = go(run, UPSERT, Some(self.json(&batch))).await;
        }
        self.failing.store(!ok, Ordering::Relaxed);
        if !ok {
            for (f, row) in batch {
                self.add(f, row);
            }
            return false;
        }
        self.written.fetch_add(batch.len() as u64, Ordering::Relaxed);
        if now - self.pruned.load(Ordering::Relaxed) >= 3_600_000 {
            self.pruned.store(now, Ordering::Relaxed);
            go(run, PRUNE, Some((now - KEEP_MS).to_string())).await;
        }
        true
    }

    async fn run_loop(&self, run: Box<RunDyn>, first: Duration, retry: Duration) {
        let mut wait = retry;
        loop {
            if self.flush(&*run, now_ms()).await {
                wait = retry;
                while held(&self.waiting).is_empty() {
                    self.wake.notified().await;
                }
                tokio::time::sleep(first).await;
            } else {
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(RETRY_MAX);
            }
        }
    }

    /// The process is ending: leaves what waits in the spool file for the next start.
    pub fn write_spool(&self) {
        let Some(file) = &self.opts.spool else { return };
        // try_lock: the panicking thread may hold it.
        let Ok(rows) = self.waiting.try_lock() else { return };
        if !rows.is_empty() {
            let _ = std::fs::write(file, self.json(&rows));
        }
    }

    pub fn read_spool(&self) {
        let Some(file) = &self.opts.spool else { return };
        let small = std::fs::metadata(file).is_ok_and(|m| m.len() <= SPOOL_MAX);
        let text = if small { std::fs::read_to_string(file).unwrap_or_default() } else { String::new() };
        let _ = std::fs::remove_file(file);
        let Ok(Value::Array(rows)) = serde_json::from_str(&text) else { return };
        for r in rows.iter().take(MAX_WAITING) {
            let some = |k: &str| r[k].as_str().map(str::to_string);
            let s = |k: &str| some(k).unwrap_or_default();
            let n = |k: &str| r[k].as_i64().unwrap_or(0);
            if r["app"].as_str() != Some(self.app) || s("fingerprint").is_empty() {
                continue;
            }
            let row = Row {
                kind: s("kind"),
                message: s("message"),
                frames: s("frames"),
                route: s("route"),
                count: n("count").max(1),
                first_ms: n("first_seen_ms"),
                last_ms: n("last_seen_ms"),
                build: some("build"),
                trace: some("trace_id"),
            };
            self.add(s("fingerprint"), row);
        }
    }

    pub fn stats(&self) -> Value {
        json!({"waiting": held(&self.waiting).len(), "dropped": self.dropped.load(Ordering::Relaxed),
            "written": self.written.load(Ordering::Relaxed), "failing": self.failing.load(Ordering::Relaxed)})
    }
}

static ERRORS: OnceLock<Arc<Errors>> = OnceLock::new();

pub fn init(app: &'static str, opts: Options) {
    let _ = ERRORS.set(Arc::new(Errors::new(app, opts)));
}

/// Without init() nothing is recorded.
pub fn report(kind: &str, message: &str, method: &str, route: &str, traceparent: &str) {
    if let Some(e) = ERRORS.get() {
        e.report_at(now_ms(), kind, message, "", method, route, traceparent);
    }
}

/// Records panics, then runs the hook that was there. With panic = "abort" the process ends right after, so the
/// rows go to the spool file.
pub fn install_panic_hook() {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(e) = ERRORS.get() {
            let p = info.payload();
            let text = p.downcast_ref::<&str>().copied().or_else(|| p.downcast_ref::<String>().map(String::as_str));
            let at = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
            e.report_at(now_ms(), "panic", text.unwrap_or(""), &at, "", "", "");
            if cfg!(panic = "abort") {
                e.write_spool();
            }
        }
        before(info);
    }));
}

/// Starts the writer (inside the runtime; only the first call counts) and picks up a crash's spool file.
pub fn start(run: impl Fn(&'static str, Option<String>) -> Writing + Send + Sync + 'static) {
    let Some(e) = ERRORS.get().cloned() else { return };
    if e.started.swap(true, Ordering::Relaxed) {
        return;
    }
    e.read_spool();
    tokio::spawn(async move { e.run_loop(Box::new(run), FIRST_WAIT, RETRY_WAIT).await });
}

pub fn stats() -> Value {
    ERRORS.get().map(|e| e.stats()).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(messages: bool) -> Errors {
        Errors::new("app", Options { build: Some("abcdef0123456789".into()), messages, spool: None })
    }
    fn rows(e: &Errors) -> Vec<Value> {
        let text = e.json(&held(&e.waiting));
        serde_json::from_str(&text).unwrap()
    }
    type Seen = Arc<Mutex<Vec<(&'static str, Option<String>)>>>;
    fn store(down: Arc<AtomicBool>) -> (Seen, Box<RunDyn>) {
        let seen: Seen = Arc::default();
        let s = seen.clone();
        let run = move |sql: &'static str, p: Option<String>| -> Writing {
            let ok = !down.load(Ordering::Relaxed);
            if ok {
                held(&s).push((sql, p));
            }
            Box::pin(async move { ok })
        };
        (seen, Box::new(run))
    }
    fn written(seen: &Seen) -> i64 {
        let mut n = 0;
        for (sql, p) in held(seen).iter() {
            if *sql == UPSERT {
                let rows: Vec<Value> = serde_json::from_str(p.as_deref().unwrap()).unwrap();
                n += rows.iter().map(|r| r["count"].as_i64().unwrap()).sum::<i64>();
            }
        }
        n
    }

    // The vector file is only in the auth repo; a vendored copy runs the other tests.
    #[test]
    fn vectors() {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../errors-vectors.json");
        let Ok(text) = std::fs::read_to_string(file) else { return };
        let v: Value = serde_json::from_str(&text).unwrap();
        for c in v["scrub"].as_array().unwrap() {
            assert_eq!(scrub(c[0].as_str().unwrap()), c[1].as_str().unwrap(), "{}", c[0]);
        }
        for c in v["route"].as_array().unwrap() {
            assert_eq!(route_of(c[0].as_str().unwrap(), c[1].as_str().unwrap()), c[2].as_str().unwrap());
        }
        for c in v["trace"].as_array().unwrap() {
            assert_eq!(trace_of(c[0].as_str().unwrap()).as_deref(), c[1].as_str());
        }
    }

    #[test]
    fn odd_input_is_quick_and_safe() {
        let t = std::time::Instant::now();
        for s in ["'", "a=", "(", "\\", "1a", ":", "\u{e9}'\u{201c}", "=", "`"] {
            assert!(scrub(&s.repeat(100_000)).chars().count() <= 200);
            route_of(s, &s.repeat(1000));
            trace_of(&s.repeat(1000));
        }
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn nothing_private_in_a_row() {
        let e = make(true);
        let text = "user 'Jane' at jane@example.test from 192.0.2.7 token=abc";
        e.report_at(1, "error", text, "/home/jane/src/main.rs:5", "GET", "/x?q=jane", "");
        let text = e.json(&held(&e.waiting));
        for p in ["Jane", "jane", "192.0", "=abc", "home"] {
            assert!(!text.contains(p), "{p} in {text}");
        }
        assert_eq!(rows(&e)[0]["frames"], "main.rs:5");
        let off = make(false);
        off.report_at(1, "error", "Smith was not found", "", "", "/x", "");
        assert_eq!(rows(&off)[0]["message"], "");
    }

    #[test]
    fn grouped_bounded_and_rate_limited() {
        let e = make(true);
        e.report_at(1, "error", "row 5 broke", "", "GET", "/a", "");
        e.report_at(2, "error", "row 17 broke", "", "GET", "/a", "");
        e.report_at(3, "error", "row 17 broke", "", "GET", "/b", "");
        let mut counts: Vec<i64> = rows(&e).iter().map(|r| r["count"].as_i64().unwrap()).collect();
        counts.sort();
        assert_eq!(counts, [1, 2]);

        let e = make(true);
        for i in 0..200i64 {
            let kind: String = [b'a' + (i % 20) as u8, b'a' + (i / 20) as u8].iter().map(|b| *b as char).collect();
            e.report_at(i * 60_000, &kind, "", "", "", "", "");
        }
        assert_eq!(e.stats()["waiting"], MAX_WAITING);
        assert_eq!(e.stats()["dropped"], 200 - MAX_WAITING);

        let e = make(true);
        for _ in 0..500 {
            e.report_at(5, "error", "x", "", "", "", "");
        }
        assert_eq!(rows(&e)[0]["count"], MAX_PER_MINUTE);
        assert_eq!(e.stats()["dropped"], 500 - MAX_PER_MINUTE);
    }

    #[tokio::test]
    async fn kept_while_the_database_is_down_then_written_once() {
        let down = Arc::new(AtomicBool::new(true));
        let (seen, run) = store(down.clone());
        let e = Arc::new(make(true));
        let l = e.clone();
        let task = tokio::spawn(async move { l.run_loop(run, Duration::from_millis(1), Duration::from_millis(2)).await });
        e.report_at(1, "error", "x", "", "", "", "");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(e.stats()["failing"], true);
        e.report_at(2, "error", "x", "", "", "", "");
        down.store(false, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(written(&seen), 2);
        assert_eq!(e.stats()["waiting"], 0);
        e.report_at(3, "error", "y", "", "", "", "");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(written(&seen), 3, "wakes for a later one");
        task.abort();
    }

    #[tokio::test]
    async fn a_write_that_hangs_gives_up() {
        tokio::time::pause();
        let e = make(true);
        e.report_at(1, "error", "x", "", "", "", "");
        let hang = |_: &'static str, _: Option<String>| -> Writing { Box::pin(std::future::pending()) };
        assert!(!e.flush(&hang, 1).await);
        e.report_at(1, "error", "x", "", "", "", "");
        assert_eq!(rows(&e)[0]["count"], 2);
    }

    #[test]
    fn a_report_inside_a_report_is_ignored() {
        let e = make(true);
        INSIDE.with(|i| i.set(true));
        e.report_at(1, "error", "x", "", "", "", "");
        INSIDE.with(|i| i.set(false));
        assert_eq!(e.stats()["waiting"], 0);
        e.report_at(1, "error", "x", "", "", "", "");
        e.report_at(1, "error", "x", "", "", "", "");
        assert_eq!(rows(&e)[0]["count"], 2, "and the mark is cleared after a normal one");
    }

    #[test]
    fn spool_round_trip_and_a_broken_one() {
        let file = std::env::temp_dir().join(format!("sphere-errors-{}.spool", std::process::id()));
        let with = || Errors::new("app", Options { build: None, messages: true, spool: Some(file.clone()) });
        let a = with();
        a.report_at(7, "panic", "x", "src/a.rs:1", "", "", "");
        a.write_spool();
        let b = with();
        b.read_spool();
        assert_eq!(rows(&a), rows(&b));
        assert!(!file.exists());
        std::fs::write(&file, "{nope").unwrap();
        let c = with();
        c.read_spool();
        assert_eq!(c.stats()["waiting"], 0);
        assert!(!file.exists());
    }

    // The only test that uses the global one.
    #[test]
    fn panics_are_recorded_and_the_old_hook_still_runs() {
        static RAN: AtomicBool = AtomicBool::new(false);
        let real = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| RAN.store(true, Ordering::Relaxed)));
        report("error", "before init", "", "", "");
        init("app", Options { messages: true, ..Options::default() });
        install_panic_hook();
        let _ = std::thread::spawn(|| panic!("odd row {} of 'Jane'", 5)).join();
        std::panic::set_hook(real);
        assert!(RAN.load(Ordering::Relaxed));
        // Another test failing at the same moment would be in here too: look for this one.
        let rows = rows(ERRORS.get().unwrap());
        assert!(rows.iter().any(|r| r["kind"] == "panic" && r["message"] == "odd row N of <str>"), "{rows:?}");
    }
}
