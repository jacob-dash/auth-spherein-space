//! sphere_pg: PostgreSQL for the spherein.space Rust apps (the Windows-bound ones and any pod).
//! Canonical copy: auth-spherein-space/clients/rust/sphere_pg.rs, vendored by `npm run clients:sync`
//! (clients/consumers.json). Never edit a vendored copy in place.
//!
//! What it gives an app:
//! - `Pg::open(app, migrations, held)`: never blocks and never fails because the database is down.
//!   The connection string comes from `<APP>_DATABASE_URL`, else `DATABASE_URL=` in
//!   `Infrastructure\data\sphere-k8s\secrets\<app>.env` (folder: `SPHERE_PG_SECRETS`), else
//!   `DATABASE_URL` (pods). `sslmode=verify-full&sslrootcert=<file>` is honoured with rustls
//!   (`PGSSLROOTCERT` names the CA when the URL does not).
//! - Writes go through a queue (`exec`, `group`): a background task applies them in order, in
//!   transactions, retrying with backoff (1 to 30 s) while PostgreSQL is away. The caller never
//!   waits on the database.
//! - The queue is a spool file (write-ahead): every write is appended to it before `exec` /
//!   `group` return, and read back from it by the writer, so a process ended any way at all
//!   (`taskkill /F` too) loses nothing; the next start in the same folder writes what was left.
//!   The file: `<SPHERE_PG_SPOOL_DIR or %LOCALAPPDATA%\sphere-pg or ~/.local/state/sphere-pg>/
//!   <app>-<working folder>-<hash>.jsonl`, emptied whenever everything in it is written.
//!   `SPHERE_PG_SPOOL_DIR=off` (and unit tests) keep the queue in memory instead: then past
//!   `SPHERE_PG_MAX_QUEUE` operations (200k) the oldest are dropped (`dropped()`). The file is
//!   capped at `SPHERE_PG_MAX_SPOOL_MB` (512); writes past it are dropped and counted.
//! - Exactly once: each write carries (stream, seq); the transaction that applies it also moves
//!   `sphere_pg_applied(stream, seq)` on, so a write sent again after a commit whose answer was
//!   lost (connection cut at COMMIT, process killed) is skipped, not applied twice. Additive
//!   updates (`kill_count = kill_count + 1`) stay safe that way.
//! - Errors: only a statement PostgreSQL refuses for what it is (SQLSTATE class 22 data, 23
//!   constraint, 42 syntax or access, or a parameter of the wrong type) is taken off the queue,
//!   into `<spool>.rejected.jsonl` (counted in `rejected()`). Connection trouble (no SQLSTATE,
//!   08, 53, 57P0x, 25006 read-only) waits for the database; 40001/40P01 are retried at once;
//!   any other SQLSTATE is retried with backoff and rejected after 10 tries, so one write can't
//!   hold the rest back for ever.
//! - Reads (`query`, `query_blocking`) fail fast with an error while the database is known to be
//!   down, so a game session or page never stalls on it.
//! - Migrations: numbered `Migration`s applied at start under a per-database advisory lock and
//!   recorded in `schema_migrations(name)`. Several programs may share a database and a list.
//! - `held = true`: queued writes wait until `release()`, so a one-shot legacy import
//!   (`run_once`) lands before anything written since start.
//! - Parameters are `Value`s (`p(42i64)`, `p(name)`, `p(None::<String>)`), so a write can wait in
//!   the file: bool, i16, i32, i64, f32, f64, String / &str, Vec<u8>, Vec<String>, Vec<i64>,
//!   each also as an Option.
//!
//! All database work runs on one private thread with its own Tokio runtime, so it works from
//! sync code and from any async runtime alike.
//!
//! Cargo.toml:
//!   tokio = { version = "1", features = ["rt", "sync", "time", "macros"] }
//!   tokio-postgres = "0.7"
//!   deadpool-postgres = "0.14"
//!   tokio-postgres-rustls = "0.13"
//!   rustls = { version = "0.23", default-features = false, features = ["ring", "std", "tls12"] }
//!   serde_json = "1"
#![allow(dead_code)]

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use serde_json::{json, Value as Json};
pub use tokio_postgres::types::ToSql;
pub use tokio_postgres::Row;

/// A query parameter: a plain value, so a queued write can wait in the spool file.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Bool(Option<bool>),
    I16(Option<i16>),
    I32(Option<i32>),
    I64(Option<i64>),
    F32(Option<f32>),
    F64(Option<f64>),
    Text(Option<String>),
    Bytes(Option<Vec<u8>>),
    TextArray(Option<Vec<String>>),
    I64Array(Option<Vec<i64>>),
}

/// A query parameter (see `Value`).
pub type Param = Value;
/// `p(42i64)`, `p(name.to_string())`, `p(None::<String>)`.
pub fn p<T: Into<Value>>(v: T) -> Param {
    v.into()
}

macro_rules! value_from {
    ($($t:ty => $v:ident),* $(,)?) => {$(
        impl From<$t> for Value {
            fn from(x: $t) -> Value { Value::$v(Some(x)) }
        }
        impl From<Option<$t>> for Value {
            fn from(x: Option<$t>) -> Value { Value::$v(x) }
        }
    )*};
}
value_from!(bool => Bool, i16 => I16, i32 => I32, i64 => I64, f32 => F32, f64 => F64, String => Text,
    Vec<u8> => Bytes, Vec<String> => TextArray, Vec<i64> => I64Array);

impl From<&str> for Value {
    fn from(x: &str) -> Value {
        Value::Text(Some(x.to_string()))
    }
}
impl From<Option<&str>> for Value {
    fn from(x: Option<&str>) -> Value {
        Value::Text(x.map(str::to_string))
    }
}

impl Value {
    /// The value as tokio-postgres takes it (a None keeps its type, so it checks like before).
    pub fn sql(&self) -> &(dyn ToSql + Sync) {
        match self {
            Value::Bool(v) => v,
            Value::I16(v) => v,
            Value::I32(v) => v,
            Value::I64(v) => v,
            Value::F32(v) => v,
            Value::F64(v) => v,
            Value::Text(v) => v,
            Value::Bytes(v) => v,
            Value::TextArray(v) => v,
            Value::I64Array(v) => v,
        }
    }

    fn to_json(&self) -> Json {
        fn float(f: f64) -> Json {
            serde_json::Number::from_f64(f).map(Json::Number).unwrap_or_else(|| Json::String(f.to_string()))
        }
        let (tag, v) = match self {
            Value::Bool(v) => ("b", json!(v)),
            Value::I16(v) => ("i2", json!(v)),
            Value::I32(v) => ("i4", json!(v)),
            Value::I64(v) => ("i8", json!(v)),
            Value::F32(v) => ("f4", v.map_or(Json::Null, |f| float(f as f64))),
            Value::F64(v) => ("f8", v.map_or(Json::Null, float)),
            Value::Text(v) => ("t", json!(v)),
            Value::Bytes(v) => ("x", v.as_ref().map_or(Json::Null, |b| Json::String(b.iter().map(|x| format!("{x:02x}")).collect()))),
            Value::TextArray(v) => ("at", json!(v)),
            Value::I64Array(v) => ("ai", json!(v)),
        };
        json!([tag, v])
    }

    fn from_json(j: &Json) -> Option<Value> {
        let tag = j.get(0)?.as_str()?;
        let v = j.get(1)?;
        let null = v.is_null();
        fn float(v: &Json) -> Option<f64> {
            v.as_f64().or_else(|| v.as_str()?.parse().ok())
        }
        Some(match tag {
            "b" => Value::Bool(if null { None } else { Some(v.as_bool()?) }),
            "i2" => Value::I16(if null { None } else { Some(i16::try_from(v.as_i64()?).ok()?) }),
            "i4" => Value::I32(if null { None } else { Some(i32::try_from(v.as_i64()?).ok()?) }),
            "i8" => Value::I64(if null { None } else { Some(v.as_i64()?) }),
            "f4" => Value::F32(if null { None } else { Some(float(v)? as f32) }),
            "f8" => Value::F64(if null { None } else { Some(float(v)?) }),
            "t" => Value::Text(if null { None } else { Some(v.as_str()?.to_string()) }),
            "x" => Value::Bytes(if null {
                None
            } else {
                let s = v.as_str()?;
                if s.len() % 2 != 0 {
                    return None;
                }
                Some((0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect::<Option<_>>()?)
            }),
            "at" => Value::TextArray(if null {
                None
            } else {
                Some(v.as_array()?.iter().map(|x| x.as_str().map(str::to_string)).collect::<Option<_>>()?)
            }),
            "ai" => Value::I64Array(if null { None } else { Some(v.as_array()?.iter().map(Json::as_i64).collect::<Option<_>>()?) }),
            _ => return None,
        })
    }
}

/// One schema step: applied once per database, in list order, inside a transaction.
#[derive(Clone, Copy)]
pub struct Migration {
    pub name: &'static str,
    pub sql: &'static str,
}

/// One statement with its parameters.
#[derive(Clone, Debug)]
pub struct Op {
    pub sql: Cow<'static, str>,
    pub params: Vec<Param>,
}

impl Op {
    pub fn new(sql: impl Into<Cow<'static, str>>, params: Vec<Param>) -> Op {
        Op { sql: sql.into(), params }
    }
}

/// Statements applied together or not at all, with the (stream, seq) that makes them apply once.
#[derive(Clone, Debug)]
struct Entry {
    stream: Arc<str>,
    seq: i64,
    ops: Vec<Op>,
    /// Spool offset just past this entry's line (0: the entry is in memory, not in the file).
    end: u64,
}

impl Entry {
    fn n(&self) -> usize {
        self.ops.len()
    }

    fn to_json(&self) -> Json {
        let ops: Vec<Json> = self
            .ops
            .iter()
            .map(|o| json!([o.sql.as_ref(), o.params.iter().map(Value::to_json).collect::<Vec<_>>()]))
            .collect();
        json!({ "s": self.stream.as_ref(), "q": self.seq, "o": ops })
    }

    fn line(&self) -> Vec<u8> {
        let mut b = serde_json::to_vec(&self.to_json()).unwrap_or_default();
        b.push(b'\n');
        b
    }

    fn parse(line: &[u8]) -> Option<Entry> {
        let j: Json = serde_json::from_slice(line).ok()?;
        let stream: Arc<str> = j.get("s")?.as_str()?.into();
        let seq = j.get("q")?.as_i64()?;
        let mut ops = Vec::new();
        for o in j.get("o")?.as_array()? {
            let sql = o.get(0)?.as_str()?.to_string();
            let params = o.get(1)?.as_array()?.iter().map(Value::from_json).collect::<Option<Vec<_>>>()?;
            ops.push(Op::new(sql, params));
        }
        if stream.is_empty() || seq <= 0 || ops.is_empty() {
            return None;
        }
        Some(Entry { stream, seq, ops, end: 0 })
    }
}

const MAX_BATCH: usize = 500;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const PING_EVERY: Duration = Duration::from_secs(15);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A deadlock or serialization failure is tried again after this.
const RETRY_PAUSE: Duration = Duration::from_millis(250);
/// An error of no known kind: tries before the write is rejected.
const MAX_TRIES: u32 = 10;
/// The spool is read this much at a time (more for a longer line).
const READ_CHUNK: usize = 1 << 20;
/// How long `sphere_pg_applied` remembers a stream nobody has written with.
const APPLIED_KEEP_DAYS: i32 = 90;

static LOGGER: OnceLock<fn(&str)> = OnceLock::new();
/// Where sphere_pg's own messages go (default: stderr). Set once, before `open`.
pub fn set_logger(f: fn(&str)) {
    let _ = LOGGER.set(f);
}
fn log(msg: &str) {
    match LOGGER.get() {
        Some(f) => f(msg),
        None => eprintln!("{msg}"),
    }
}

/// The spool file: entries from `read` to `len` are waiting; the rest was written.
struct Spool {
    path: PathBuf,
    file: File,
    len: u64,
    read: u64,
    /// Lines before this offset that could not be read were already put in the rejected file.
    bad_upto: u64,
    max: u64,
    /// An append failed: new writes stay in memory; the file is only drained.
    broken: bool,
}

impl Spool {
    /// Opens (or makes) the file. On Windows no other process may write it while it is open.
    fn open(path: &Path, max: u64) -> std::io::Result<(Spool, usize)> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut o = OpenOptions::new();
        o.read(true).write(true).create(true).truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_SHARE_READ | FILE_SHARE_DELETE: a second copy of the app in the same folder
            // can't open it and keeps its queue in memory instead of mixing two streams.
            o.share_mode(0x1 | 0x4);
        }
        let mut file = o.open(path)?;
        let mut len = file.metadata()?.len();
        if len > 0 {
            // A line cut short by a kill mid-write: end it, so the next line starts clean.
            let mut last = [0u8];
            file.seek(SeekFrom::Start(len - 1))?;
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                file.seek(SeekFrom::Start(len))?;
                file.write_all(b"\n")?;
                len += 1;
            }
        }
        let mut ops = 0;
        if len > 0 {
            file.seek(SeekFrom::Start(0))?;
            for line in std::io::BufReader::new(&mut file).split(b'\n') {
                ops += Entry::parse(&line?).map_or(0, |e| e.n());
            }
        }
        Ok((
            Spool {
                path: path.to_path_buf(),
                file,
                len,
                read: 0,
                bad_upto: 0,
                max,
                broken: false,
            },
            ops,
        ))
    }

    fn append(&mut self, line: &[u8]) -> std::io::Result<()> {
        let r = self.file.seek(SeekFrom::Start(self.len)).and_then(|_| self.file.write_all(line));
        match r {
            Ok(()) => {
                self.len += line.len() as u64;
                Ok(())
            }
            Err(e) => {
                let _ = self.file.set_len(self.len);
                Err(e)
            }
        }
    }

    /// The next waiting entries (at most `max_ops` operations, at least one entry). Lines that
    /// can't be read come back as empty entries, so the offset moves past them.
    fn read_batch(&mut self, max_ops: usize, bad: &mut Vec<Vec<u8>>) -> std::io::Result<Vec<Entry>> {
        let mut out = Vec::new();
        let mut ops = 0;
        let mut pos = self.read;
        let mut chunk = READ_CHUNK;
        let mut buf = Vec::new();
        while pos < self.len && ops < max_ops {
            let want = (self.len - pos).min(chunk as u64) as usize;
            buf.resize(want, 0);
            self.file.seek(SeekFrom::Start(pos))?;
            self.file.read_exact(&mut buf)?;
            let mut start = 0;
            while ops < max_ops {
                let Some(i) = buf[start..].iter().position(|&b| b == b'\n') else { break };
                let line = &buf[start..start + i];
                let end = pos + (start + i + 1) as u64;
                start += i + 1;
                match Entry::parse(line) {
                    Some(mut e) => {
                        e.end = end;
                        ops += e.n();
                        out.push(e);
                    }
                    None => {
                        if end > self.bad_upto {
                            if !line.is_empty() {
                                bad.push(line.to_vec());
                            }
                            self.bad_upto = end;
                        }
                        out.push(Entry {
                            stream: Arc::from(""),
                            seq: 0,
                            ops: Vec::new(),
                            end,
                        });
                    }
                }
            }
            if start == 0 {
                if want as u64 == self.len - pos {
                    break; // no newline before the end: never happens, lines are written whole
                }
                chunk *= 2; // a line longer than the chunk
                continue;
            }
            pos += start as u64;
        }
        Ok(out)
    }

    /// Everything in the file is written: start it again from empty.
    fn reset(&mut self) {
        if self.file.set_len(0).is_ok() {
            self.len = 0;
            self.read = 0;
            self.bad_upto = 0;
        }
    }
}

struct Queue {
    /// Waiting entries that are not in the spool (no spool, or it broke).
    mem: VecDeque<Entry>,
    spool: Option<Spool>,
    seq: i64,
}

struct Inner {
    app: String,
    pool: Pool,
    migrations: Vec<Migration>,
    stream: Arc<str>,
    queue: Mutex<Queue>,
    queued_ops: AtomicUsize,
    max_queue: usize,
    rejected_path: Option<PathBuf>,
    wake: tokio::sync::Notify,
    up: AtomicBool,
    ready: AtomicBool,
    held: AtomicBool,
    dropped: AtomicU64,
    rejected: AtomicU64,
    written: AtomicU64,
    last_error: Mutex<Option<String>>,
    handle: tokio::runtime::Handle,
}

/// A handle to one database; cheap to clone.
#[derive(Clone)]
pub struct Pg(Arc<Inner>);

/// The connection string for `app` (see the module notes).
pub fn database_url(app: &str) -> Result<String, String> {
    let key = format!("{}_DATABASE_URL", app.to_uppercase());
    if let Ok(v) = std::env::var(&key) {
        if !v.trim().is_empty() {
            return Ok(v.trim().to_string());
        }
    }
    let dir = std::env::var("SPHERE_PG_SECRETS").map(PathBuf::from).unwrap_or_else(|_| {
        let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).unwrap_or_default();
        PathBuf::from(home)
            .join("Desktop")
            .join("Infrastructure")
            .join("data")
            .join("sphere-k8s")
            .join("secrets")
    });
    let file = dir.join(format!("{app}.env"));
    if let Ok(text) = std::fs::read_to_string(&file) {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix("DATABASE_URL=") {
                return Ok(v.trim().trim_matches('"').to_string());
            }
        }
    }
    match std::env::var("DATABASE_URL") {
        Ok(v) if !v.trim().is_empty() => Ok(v.trim().to_string()),
        _ => Err(format!("no database for {app}: set {key} or write {}", file.display())),
    }
}

/// Where spool files go by default (see the module notes). None: keep the queue in memory.
pub fn spool_dir() -> Option<PathBuf> {
    match std::env::var("SPHERE_PG_SPOOL_DIR") {
        Ok(v) if matches!(v.trim().to_ascii_lowercase().as_str(), "off" | "0" | "none" | "false") => return None,
        Ok(v) if !v.trim().is_empty() => return Some(PathBuf::from(v.trim())),
        _ => {}
    }
    if cfg!(test) {
        return None; // an app's unit tests never leave spool files behind
    }
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        var("LOCALAPPDATA").map(|d| d.join("sphere-pg"))
    } else {
        var("XDG_STATE_HOME")
            .or_else(|| var("HOME").map(|h| h.join(".local").join("state")))
            .map(|d| d.join("sphere-pg"))
    }
}

/// FNV-1a: a name that stays the same across builds (std's hashers don't promise that).
fn fnv(s: &str) -> u32 {
    s.bytes().fold(0x811c9dc5u32, |h, b| (h ^ b as u32).wrapping_mul(0x01000193))
}

fn clean_name(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).take(40).collect()
}

/// The spool file of `app` run from the current folder, in `dir`.
pub fn spool_path(dir: &Path, app: &str) -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_default();
    let full = cwd.to_string_lossy().to_lowercase().replace('\\', "/");
    let base = cwd.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    dir.join(format!("{}-{}-{:08x}.jsonl", clean_name(app), clean_name(&base), fnv(&full)))
}

/// A process-unique stream name (std's RandomState is seeded from the OS).
fn new_stream() -> String {
    use std::hash::{BuildHasher, Hasher};
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut out = String::new();
    for i in 0..2u8 {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(nanos);
        h.write_u32(std::process::id());
        h.write_u8(i);
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out
}

/// Splits libpq's `sslmode` / `sslrootcert` (which tokio-postgres does not take) off a URL.
fn split_tls(url: &str) -> (String, Option<String>, Option<String>) {
    let Some((base, query)) = url.split_once('?') else {
        return (url.to_string(), None, None);
    };
    let (mut mode, mut root, mut keep) = (None, None, Vec::new());
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k {
            "sslmode" => mode = Some(v.to_string()),
            "sslrootcert" => root = Some(v.replace("%3A", ":").replace("%3a", ":").replace("%2F", "/").replace("%2f", "/")),
            _ => keep.push(kv),
        }
    }
    let url = if keep.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", keep.join("&"))
    };
    (url, mode, root)
}

fn tls_config(root: &str) -> Result<rustls::ClientConfig, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(root).map_err(|e| format!("{root}: {e}"))? {
        roots.add(cert.map_err(|e| format!("{root}: {e}"))?).map_err(|e| format!("{root}: {e}"))?;
    }
    if roots.is_empty() {
        return Err(format!("{root}: no certificate"));
    }
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())
        .map(|b| b.with_root_certificates(roots).with_no_client_auth())
}

fn make_pool(url: &str) -> Result<Pool, String> {
    let (url, mode, root) = split_tls(url);
    let mut cfg: tokio_postgres::Config = url.parse().map_err(|e: tokio_postgres::Error| format!("database URL: {e}"))?;
    cfg.connect_timeout(Duration::from_secs(5));
    cfg.keepalives_idle(Duration::from_secs(30));
    let mgr_cfg = ManagerConfig {
        recycling_method: RecyclingMethod::Fast,
    };
    let mode = mode.unwrap_or_else(|| "prefer".into());
    let mgr = if mode == "disable" {
        Manager::from_config(cfg, tokio_postgres::NoTls, mgr_cfg)
    } else {
        let root = root
            .or_else(|| std::env::var("PGSSLROOTCERT").ok())
            .ok_or("sslmode needs sslrootcert (or PGSSLROOTCERT)")?;
        cfg.ssl_mode(tokio_postgres::config::SslMode::Require);
        Manager::from_config(cfg, tokio_postgres_rustls::MakeRustlsConnect::new(tls_config(&root)?), mgr_cfg)
    };
    Pool::builder(mgr)
        .max_size(3)
        .runtime(deadpool_postgres::Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_secs(5)))
        .create_timeout(Some(Duration::from_secs(6)))
        .recycle_timeout(Some(Duration::from_secs(3)))
        .build()
        .map_err(|e| e.to_string())
}

/// What a failed statement means for the write that holds it.
#[derive(Debug, PartialEq)]
enum Fail {
    /// The database is away or can't take writes now: keep the write, wait for it.
    Conn(String),
    /// Deadlock or serialization failure: try again shortly.
    Retry(String),
    /// Refused for what it is: trying again can't help.
    Bad(String),
    /// Some other refusal: tried again with backoff, rejected after `MAX_TRIES`.
    Other(String),
}

/// The kind of a SQLSTATE (see `Fail`).
fn kind_of(state: &str) -> fn(String) -> Fail {
    let class = state.get(..2).unwrap_or("");
    match (class, state) {
        ("08" | "53", _) | (_, "25006") => Fail::Conn,
        ("57", s) if s.starts_with("57P") => Fail::Conn,
        (_, "40001" | "40P01" | "40003") => Fail::Retry,
        ("22" | "23" | "42", _) => Fail::Bad,
        _ => Fail::Other,
    }
}

fn classify(e: tokio_postgres::Error) -> Fail {
    match e.code() {
        Some(code) => {
            let msg = match e.as_db_error() {
                Some(d) => format!("{}: {}", code.code(), d.message()),
                None => e.to_string(),
            };
            kind_of(code.code())(msg)
        }
        None => {
            // No SQLSTATE: the connection, unless the client refused the statement itself (a
            // parameter of the wrong type, the wrong number of them), which no retry mends.
            let msg = e.to_string();
            if msg.starts_with("error serializing parameter") || msg.contains("parameters but got") || msg.starts_with("error encoding message") {
                let detail = std::error::Error::source(&e).map(|s| format!(": {s}")).unwrap_or_default();
                Fail::Bad(format!("{msg}{detail}"))
            } else {
                Fail::Conn(msg)
            }
        }
    }
}

impl Pg {
    /// Opens `app`'s database (`held`: see the module notes). Fails only on a bad configuration.
    pub fn open(app: &str, migrations: &[Migration], held: bool) -> Result<Pg, String> {
        Pg::open_url(app, &database_url(app)?, migrations, held)
    }

    pub fn open_url(app: &str, url: &str, migrations: &[Migration], held: bool) -> Result<Pg, String> {
        let spool = spool_dir().map(|d| spool_path(&d, app));
        Pg::open_with(app, url, migrations, held, spool)
    }

    /// `open_url` with the spool file named (None: the queue stays in memory).
    pub fn open_with(app: &str, url: &str, migrations: &[Migration], held: bool, spool: Option<PathBuf>) -> Result<Pg, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name(format!("pg-{app}"))
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                        return;
                    }
                };
                let _ = tx.send(Ok(rt.handle().clone()));
                rt.block_on(std::future::pending::<()>());
            })
            .map_err(|e| e.to_string())?;
        let handle = rx.recv().map_err(|e| e.to_string())??;
        let pool = {
            let _guard = handle.enter();
            make_pool(url)?
        };
        let env_num = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(d);
        let max_queue = env_num("SPHERE_PG_MAX_QUEUE", 200_000) as usize;
        let max_spool = env_num("SPHERE_PG_MAX_SPOOL_MB", 512).saturating_mul(1 << 20);
        let (spool, waiting) = match &spool {
            Some(path) => match Spool::open(path, max_spool) {
                Ok((s, n)) => {
                    if n > 0 {
                        log(&format!("pg {app}: {n} writes left from before wait in {}", path.display()));
                    }
                    (Some(s), n)
                }
                Err(e) => {
                    log(&format!("pg {app}: no spool file ({}: {e}), writes wait in memory", path.display()));
                    (None, 0)
                }
            },
            None => (None, 0),
        };
        let rejected_path = spool.as_ref().map(|s| s.path.with_extension("rejected.jsonl"));
        let inner = Arc::new(Inner {
            app: app.to_string(),
            pool,
            migrations: migrations.to_vec(),
            stream: new_stream().into(),
            queue: Mutex::new(Queue {
                mem: VecDeque::new(),
                spool,
                seq: 0,
            }),
            queued_ops: AtomicUsize::new(waiting),
            max_queue,
            rejected_path,
            wake: tokio::sync::Notify::new(),
            up: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            held: AtomicBool::new(held),
            dropped: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            written: AtomicU64::new(0),
            last_error: Mutex::new(None),
            handle: handle.clone(),
        });
        handle.spawn(writer(inner.clone()));
        Ok(Pg(inner))
    }

    pub fn app(&self) -> &str {
        &self.0.app
    }
    /// Migrations applied and the last contact worked.
    pub fn is_up(&self) -> bool {
        self.0.ready.load(Ordering::Relaxed) && self.0.up.load(Ordering::Relaxed)
    }
    /// Operations waiting to be written.
    pub fn pending(&self) -> usize {
        self.0.queued_ops.load(Ordering::Relaxed)
    }
    /// Operations dropped because the queue (or the spool file) was full.
    pub fn dropped(&self) -> u64 {
        self.0.dropped.load(Ordering::Relaxed)
    }
    /// Operations PostgreSQL refused (kept in the rejected file when there is a spool).
    pub fn rejected(&self) -> u64 {
        self.0.rejected.load(Ordering::Relaxed)
    }
    pub fn written(&self) -> u64 {
        self.0.written.load(Ordering::Relaxed)
    }
    pub fn last_error(&self) -> Option<String> {
        self.0.last_error.lock().unwrap().clone()
    }
    /// The spool file in use (None: the queue is in memory).
    pub fn spool_file(&self) -> Option<PathBuf> {
        let q = self.0.queue.lock().unwrap();
        q.spool.as_ref().filter(|s| !s.broken).map(|s| s.path.clone())
    }
    /// For `/healthz`: `{"up", "pending", "dropped", "rejected", "spool", "error"}`.
    pub fn status_json(&self) -> String {
        json!({
            "up": self.is_up(),
            "pending": self.pending(),
            "dropped": self.dropped(),
            "rejected": self.rejected(),
            "spool": self.spool_file().is_some(),
            "error": self.last_error().map(|e| e.replace('"', "'")),
        })
        .to_string()
    }

    /// Waits (at most `timeout`) until the migrations are applied.
    pub fn wait_ready(&self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        while !self.0.ready.load(Ordering::Relaxed) {
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        true
    }

    /// Lets queued writes through (after `open(.., held = true)`).
    pub fn release(&self) {
        self.0.held.store(false, Ordering::Relaxed);
        self.0.wake.notify_one();
    }

    /// Queues one statement.
    pub fn exec(&self, sql: impl Into<Cow<'static, str>>, params: Vec<Param>) {
        self.push(vec![Op::new(sql, params)]);
    }
    /// Queues statements that are applied together or not at all.
    pub fn group(&self, ops: Vec<Op>) {
        if !ops.is_empty() {
            self.push(ops);
        }
    }
    fn push(&self, ops: Vec<Op>) {
        let inner = &self.0;
        let n = ops.len();
        {
            let mut guard = inner.queue.lock().unwrap();
            let q = &mut *guard;
            q.seq += 1;
            let entry = Entry {
                stream: inner.stream.clone(),
                seq: q.seq,
                ops,
                end: 0,
            };
            if let Some(sp) = q.spool.as_mut().filter(|s| !s.broken) {
                let line = entry.line();
                if sp.len + line.len() as u64 > sp.max {
                    let d = inner.dropped.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
                    if d % 1000 < n as u64 {
                        log(&format!("pg {}: spool file full, {d} writes dropped so far", inner.app));
                    }
                    return;
                }
                match sp.append(&line) {
                    Ok(()) => {
                        inner.queued_ops.fetch_add(n, Ordering::Relaxed);
                        drop(guard);
                        inner.wake.notify_one();
                        return;
                    }
                    Err(e) => {
                        sp.broken = true;
                        log(&format!(
                            "pg {}: spool file {} failed ({e}), writes wait in memory from now on",
                            inner.app,
                            sp.path.display()
                        ));
                    }
                }
            }
            q.mem.push_back(entry);
            let mut total = inner.queued_ops.fetch_add(n, Ordering::Relaxed) + n;
            while total > inner.max_queue && q.mem.len() > 1 {
                let gone = q.mem.pop_front().map_or(0, |i| i.n());
                total = inner.queued_ops.fetch_sub(gone, Ordering::Relaxed) - gone;
                let d = inner.dropped.fetch_add(gone as u64, Ordering::Relaxed) + gone as u64;
                if d % 1000 < gone as u64 {
                    log(&format!(
                        "pg {}: queue full while the database is away, {d} writes dropped so far",
                        inner.app
                    ));
                }
            }
        }
        inner.wake.notify_one();
    }

    /// Waits (at most `timeout`) until every queued write is in the database.
    pub fn flush_blocking(&self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        while self.pending() > 0 {
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }

    /// Runs a read on the database thread. Fails at once while the database is known to be down.
    pub async fn query(&self, sql: impl Into<Cow<'static, str>>, params: Vec<Param>) -> Result<Vec<Row>, String> {
        if !self.is_up() {
            return Err(self.down_reason());
        }
        let inner = self.0.clone();
        let sql = sql.into();
        self.0
            .handle
            .spawn(async move { run_query(&inner, &sql, &params).await })
            .await
            .map_err(|e| e.to_string())?
    }

    /// `query` for sync code: waits at most `timeout`.
    pub fn query_blocking(&self, sql: impl Into<Cow<'static, str>>, params: Vec<Param>, timeout: Duration) -> Result<Vec<Row>, String> {
        if !self.is_up() {
            return Err(self.down_reason());
        }
        let inner = self.0.clone();
        let sql = sql.into();
        let (tx, rx) = std::sync::mpsc::channel();
        self.0.handle.spawn(async move {
            let _ = tx.send(run_query(&inner, &sql, &params).await);
        });
        rx.recv_timeout(timeout).map_err(|_| "database read timed out".to_string())?
    }

    /// Runs `ops` in one transaction unless `source` is already recorded in `legacy_imports`
    /// (which a migration of the app's must create: `source text PRIMARY KEY, rows bigint,
    /// imported_at timestamptz`). Ok(true) = imported now, Ok(false) = done before. Ignores
    /// `held`; waits for the migrations.
    pub fn run_once(&self, source: &str, rows: i64, ops: Vec<Op>, timeout: Duration) -> Result<bool, String> {
        let inner = self.0.clone();
        let source = source.to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        self.0.handle.spawn(async move {
            let r = async {
                if !inner.ready.load(Ordering::Relaxed) {
                    return Err("database not ready".to_string());
                }
                let mut client = inner.pool.get().await.map_err(|e| e.to_string())?;
                let t = client.transaction().await.map_err(|e| e.to_string())?;
                let n = t
                    .execute(
                        "INSERT INTO legacy_imports (source, rows) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                        &[&source, &rows],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                if n == 0 {
                    return Ok(false);
                }
                for op in &ops {
                    let refs: Vec<&(dyn ToSql + Sync)> = op.params.iter().map(Value::sql).collect();
                    let st = t.prepare_cached(&op.sql).await.map_err(|e| format!("{e} in {}", op.sql))?;
                    t.execute(&st, &refs).await.map_err(|e| format!("{e} in {}", op.sql))?;
                }
                t.commit().await.map_err(|e| e.to_string())?;
                Ok(true)
            }
            .await;
            let _ = tx.send(r);
        });
        rx.recv_timeout(timeout).map_err(|_| "import timed out".to_string())?
    }

    fn down_reason(&self) -> String {
        match self.last_error() {
            Some(e) => format!("database unavailable: {e}"),
            None => "database unavailable".into(),
        }
    }
}

async fn run_query(inner: &Inner, sql: &str, params: &[Param]) -> Result<Vec<Row>, String> {
    let fut = async {
        let client = inner.pool.get().await.map_err(|e| Fail::Conn(e.to_string()))?;
        let st = client.prepare_cached(sql).await.map_err(classify)?;
        let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(Value::sql).collect();
        client.query(&st, &refs).await.map_err(classify)
    };
    match tokio::time::timeout(QUERY_TIMEOUT, fut).await {
        Ok(Ok(rows)) => Ok(rows),
        Ok(Err(Fail::Conn(e))) => {
            mark_down(inner, &e);
            Err(e)
        }
        Ok(Err(Fail::Retry(e) | Fail::Bad(e) | Fail::Other(e))) => Err(e),
        Err(_) => Err("database read timed out".into()),
    }
}

fn mark_down(inner: &Inner, e: &str) {
    if inner.up.swap(false, Ordering::Relaxed) {
        log(&format!("pg {}: database unreachable, writes are kept and retried: {e}", inner.app));
    }
    *inner.last_error.lock().unwrap() = Some(e.to_string());
}

fn mark_up(inner: &Inner) {
    if !inner.up.swap(true, Ordering::Relaxed) {
        log(&format!(
            "pg {}: database reachable ({} writes waiting)",
            inner.app,
            inner.queued_ops.load(Ordering::Relaxed)
        ));
    }
    *inner.last_error.lock().unwrap() = None;
}

async fn migrate(inner: &Inner) -> Result<(), Fail> {
    let mut client = inner.pool.get().await.map_err(|e| Fail::Conn(e.to_string()))?;
    // The role's lock_timeout (5 s) and statement_timeout (15 s) would end the wait for another copy that is
    // migrating, or cancel a long migration on every retry: raised for this session, reset below before the
    // connection goes back to the pool.
    client
        .batch_execute("SET lock_timeout = '120s'; SET statement_timeout = 0")
        .await
        .map_err(classify)?;
    client
        .batch_execute("SELECT pg_advisory_lock(hashtext('sphere-migrations:' || current_database()))")
        .await
        .map_err(classify)?;
    let r = async {
        client
            .batch_execute(&format!(
                "CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
                 CREATE TABLE IF NOT EXISTS sphere_pg_applied (stream text PRIMARY KEY, seq bigint NOT NULL, at timestamptz NOT NULL DEFAULT now());
                 DELETE FROM sphere_pg_applied WHERE at < now() - interval '{APPLIED_KEEP_DAYS} days';"
            ))
            .await
            .map_err(classify)?;
        for m in &inner.migrations {
            let done = client
                .query_opt("SELECT 1 FROM schema_migrations WHERE name = $1", &[&m.name])
                .await
                .map_err(classify)?;
            if done.is_some() {
                continue;
            }
            let t = client.transaction().await.map_err(classify)?;
            t.batch_execute(m.sql).await.map_err(|e| match classify(e) {
                Fail::Conn(s) => Fail::Conn(s),
                Fail::Retry(s) | Fail::Bad(s) | Fail::Other(s) => Fail::Bad(format!("migration {}: {s}", m.name)),
            })?;
            t.execute("INSERT INTO schema_migrations (name) VALUES ($1)", &[&m.name])
                .await
                .map_err(classify)?;
            t.commit().await.map_err(classify)?;
            log(&format!("pg {}: applied migration {}", inner.app, m.name));
        }
        Ok(())
    }
    .await;
    let unlocked = client
        .batch_execute("SELECT pg_advisory_unlock(hashtext('sphere-migrations:' || current_database()))")
        .await
        .is_ok();
    // A connection still holding the lock or without its timeouts is closed rather than pooled.
    if !unlocked || client.batch_execute("RESET lock_timeout; RESET statement_timeout").await.is_err() {
        drop(deadpool_postgres::Object::take(client));
    }
    r
}

/// Test hook: the next N commits of app A "lose their answer" (committed, but reported as a
/// cut connection), the way a connection dropped at COMMIT looks to the client.
#[cfg(test)]
pub(crate) static LOSE_COMMIT_ANSWERS: Mutex<Option<(&'static str, usize)>> = Mutex::new(None);

/// Applies `items` in one transaction, skipping the ones `sphere_pg_applied` says are in.
async fn apply(inner: &Inner, items: &[Entry]) -> Result<(), Fail> {
    let mut client = inner.pool.get().await.map_err(|e| Fail::Conn(e.to_string()))?;
    let t = client.transaction().await.map_err(classify)?;
    // (stream, seq already applied, highest seq applied now)
    let mut marks: Vec<(&str, i64, i64)> = Vec::new();
    for e in items.iter().filter(|e| !e.ops.is_empty()) {
        if marks.iter().any(|m| m.0 == &*e.stream) {
            continue;
        }
        let row = t
            .query_one(
                "INSERT INTO sphere_pg_applied (stream, seq) VALUES ($1, 0)
                 ON CONFLICT (stream) DO UPDATE SET at = now() RETURNING seq",
                &[&&*e.stream],
            )
            .await
            .map_err(classify)?;
        let seq: i64 = row.get(0);
        marks.push((e.stream.as_ref(), seq, seq));
    }
    for e in items.iter().filter(|e| !e.ops.is_empty()) {
        let m = marks.iter_mut().find(|m| m.0 == &*e.stream).expect("marked above");
        if e.seq <= m.1 {
            continue; // in already: sent again after a commit whose answer was lost
        }
        for op in &e.ops {
            let st = t.prepare_cached(&op.sql).await.map_err(|e| with_sql(classify(e), &op.sql))?;
            let refs: Vec<&(dyn ToSql + Sync)> = op.params.iter().map(Value::sql).collect();
            t.execute(&st, &refs).await.map_err(|e| with_sql(classify(e), &op.sql))?;
        }
        m.2 = m.2.max(e.seq);
    }
    for (stream, before, now) in &marks {
        if now > before {
            t.execute("UPDATE sphere_pg_applied SET seq = $2 WHERE stream = $1", &[stream as &(dyn ToSql + Sync), now])
                .await
                .map_err(classify)?;
        }
    }
    t.commit().await.map_err(classify)?;
    #[cfg(test)]
    {
        let lost = match &mut *LOSE_COMMIT_ANSWERS.lock().unwrap() {
            Some((app, n)) if *app == inner.app && *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        };
        if lost {
            return Err(Fail::Conn("test: the answer to COMMIT was lost".into()));
        }
    }
    Ok(())
}

fn with_sql(f: Fail, sql: &str) -> Fail {
    let short: String = sql.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200).collect();
    match f {
        Fail::Bad(s) => Fail::Bad(format!("{s} in {short}")),
        Fail::Other(s) => Fail::Other(format!("{s} in {short}")),
        f => f,
    }
}

/// The next waiting entries: from the spool file first (it is older), then from memory.
fn take(inner: &Inner) -> Vec<Entry> {
    let mut guard = inner.queue.lock().unwrap();
    let q = &mut *guard;
    if let Some(sp) = q.spool.as_mut() {
        if sp.read < sp.len {
            let mut bad = Vec::new();
            let r = sp.read_batch(MAX_BATCH, &mut bad);
            for line in bad {
                let text = String::from_utf8_lossy(&line).into_owned();
                reject_raw(inner, json!({ "line": text }), "a spool line that can't be read");
            }
            match r {
                Ok(items) if !items.is_empty() => return items,
                Ok(_) => {}
                Err(e) => {
                    log(&format!("pg {}: reading {} failed: {e}", inner.app, sp.path.display()));
                    return Vec::new();
                }
            }
        } else if sp.broken {
            q.spool = None;
        }
    }
    let mut out = Vec::new();
    let mut n = 0;
    while let Some(item) = q.mem.front() {
        if n > 0 && n + item.n() > MAX_BATCH {
            break;
        }
        n += item.n();
        out.push(q.mem.pop_front().unwrap());
    }
    out
}

/// Puts entries that were not written back at the front (spool entries are still in the file).
fn unread(inner: &Inner, items: Vec<Entry>) {
    let mut q = inner.queue.lock().unwrap();
    for item in items.into_iter().rev().filter(|e| e.end == 0) {
        q.mem.push_front(item);
    }
}

/// `items` (a prefix of a batch) are done with: written (`ok`) or rejected.
fn finish(inner: &Inner, items: &[Entry], ok: bool) {
    let n: usize = items.iter().map(Entry::n).sum();
    inner.queued_ops.fetch_sub(n, Ordering::Relaxed);
    if ok {
        inner.written.fetch_add(n as u64, Ordering::Relaxed);
    }
    let Some(end) = items.iter().rev().map(|e| e.end).find(|&e| e > 0) else { return };
    let mut guard = inner.queue.lock().unwrap();
    let q = &mut *guard;
    if let Some(sp) = q.spool.as_mut() {
        sp.read = sp.read.max(end);
        if sp.read >= sp.len {
            sp.reset();
            if sp.broken {
                q.spool = None;
            }
        }
    }
}

fn reject_raw(inner: &Inner, mut record: Json, error: &str) {
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    record["at"] = json!(at);
    record["app"] = json!(inner.app);
    record["error"] = json!(error);
    let kept = inner.rejected_path.as_ref().and_then(|path| {
        let mut f = OpenOptions::new().create(true).append(true).open(path).ok()?;
        let mut line = serde_json::to_vec(&record).ok()?;
        line.push(b'\n');
        f.write_all(&line).ok()?;
        Some(path.display().to_string())
    });
    match kept {
        Some(path) => log(&format!("pg {}: write refused, kept in {path}: {error}", inner.app)),
        None => log(&format!("pg {}: write refused and dropped: {error}", inner.app)),
    }
}

fn reject(inner: &Inner, e: &Entry, error: &str) {
    inner.rejected.fetch_add(e.n() as u64, Ordering::Relaxed);
    reject_raw(inner, e.to_json(), error);
}

/// How many times in a row this entry failed with an error of no known kind.
fn strike(strikes: &mut (Arc<str>, i64, u32), e: &Entry) -> u32 {
    if strikes.0 == e.stream && strikes.1 == e.seq {
        strikes.2 += 1;
    } else {
        *strikes = (e.stream.clone(), e.seq, 1);
    }
    strikes.2
}

async fn writer(inner: Arc<Inner>) {
    let mut backoff = Duration::from_secs(1);
    let mut last_contact = Instant::now();
    let mut strikes: (Arc<str>, i64, u32) = (Arc::from(""), 0, 0);
    loop {
        if !inner.ready.load(Ordering::Relaxed) {
            match migrate(&inner).await {
                Ok(()) => {
                    inner.ready.store(true, Ordering::Relaxed);
                    mark_up(&inner);
                    backoff = Duration::from_secs(1);
                    last_contact = Instant::now();
                }
                Err(Fail::Conn(e) | Fail::Retry(e) | Fail::Bad(e) | Fail::Other(e)) => {
                    mark_down(&inner, &e);
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            }
        }
        let items = if inner.held.load(Ordering::Relaxed) { Vec::new() } else { take(&inner) };
        if items.is_empty() {
            // Idle: wait for work; now and then check the database is still there, so health
            // and reads know when it went away.
            let wait = if inner.up.load(Ordering::Relaxed) { PING_EVERY } else { backoff };
            if tokio::time::timeout(wait, inner.wake.notified()).await.is_err() && last_contact.elapsed() >= wait {
                let ping = async {
                    let c = inner.pool.get().await.map_err(|e| e.to_string())?;
                    c.simple_query("SELECT 1").await.map_err(|e| e.to_string())
                };
                match tokio::time::timeout(QUERY_TIMEOUT, ping).await {
                    Ok(Ok(_)) => {
                        mark_up(&inner);
                        backoff = Duration::from_secs(1);
                    }
                    Ok(Err(e)) => {
                        mark_down(&inner, &e);
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                    }
                    Err(_) => {
                        mark_down(&inner, "ping timed out");
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                    }
                }
                last_contact = Instant::now();
            }
            continue;
        }
        let r = tokio::time::timeout(WRITE_TIMEOUT, apply(&inner, &items)).await;
        let failed = match r {
            Ok(Ok(())) => {
                finish(&inner, &items, true);
                mark_up(&inner);
                backoff = Duration::from_secs(1);
                last_contact = Instant::now();
                continue;
            }
            Ok(Err(Fail::Bad(_) | Fail::Other(_))) if items.len() > 1 => {
                // One refused write must not hold the rest back: apply them one at a time.
                let mut rest = items.into_iter();
                let mut stop = None;
                while let Some(item) = rest.next() {
                    let one = [item];
                    match tokio::time::timeout(WRITE_TIMEOUT, apply(&inner, &one)).await {
                        Ok(Ok(())) => finish(&inner, &one, true),
                        Ok(Err(Fail::Bad(e))) => {
                            reject(&inner, &one[0], &e);
                            finish(&inner, &one, false);
                        }
                        Ok(Err(Fail::Other(e))) if strike(&mut strikes, &one[0]) >= MAX_TRIES => {
                            reject(&inner, &one[0], &format!("{e} (after {MAX_TRIES} tries)"));
                            finish(&inner, &one, false);
                        }
                        other => {
                            let [item] = one;
                            let mut back = vec![item];
                            back.extend(rest);
                            unread(&inner, back);
                            stop = Some(other);
                            break;
                        }
                    }
                }
                match stop {
                    None => {
                        last_contact = Instant::now();
                        continue;
                    }
                    Some(r) => r,
                }
            }
            Ok(Err(Fail::Bad(e))) => {
                reject(&inner, &items[0], &e);
                finish(&inner, &items, false);
                continue;
            }
            Ok(Err(Fail::Other(e))) if strike(&mut strikes, &items[0]) >= MAX_TRIES => {
                reject(&inner, &items[0], &format!("{e} (after {MAX_TRIES} tries)"));
                finish(&inner, &items, false);
                continue;
            }
            other => {
                unread(&inner, items);
                other
            }
        };
        // The write is back in the queue: wait as the failure asks.
        match failed {
            Ok(Err(Fail::Retry(e))) => {
                log(&format!("pg {}: write will be retried: {e}", inner.app));
                tokio::time::sleep(RETRY_PAUSE).await;
            }
            Ok(Err(Fail::Other(e))) => {
                log(&format!("pg {}: write failed (try {} of {MAX_TRIES}), retried: {e}", inner.app, strikes.2));
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            Ok(Err(Fail::Conn(e))) => {
                mark_down(&inner, &e);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            Err(_) => {
                mark_down(&inner, "write timed out");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            Ok(Ok(())) | Ok(Err(Fail::Bad(_))) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sphere-pg-{name}-{}-{}", std::process::id(), new_stream()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn tls_params_are_split_off() {
        let (u, m, r) = split_tls("postgresql://a:b@localhost:5432/noo?sslmode=verify-full&sslrootcert=C:/x/pg-ca.crt&application_name=z");
        assert_eq!(u, "postgresql://a:b@localhost:5432/noo?application_name=z");
        assert_eq!(m.as_deref(), Some("verify-full"));
        assert_eq!(r.as_deref(), Some("C:/x/pg-ca.crt"));
        assert_eq!(split_tls("postgres://h/db").0, "postgres://h/db");
    }

    #[test]
    fn sqlstates_are_sorted_into_wait_retry_reject() {
        let k = |s: &str| kind_of(s)(String::new());
        for s in ["08006", "08001", "57P01", "57P02", "57P03", "57P05", "53300", "53100", "25006"] {
            assert_eq!(k(s), Fail::Conn(String::new()), "{s} waits for the database");
        }
        for s in ["40001", "40P01"] {
            assert_eq!(k(s), Fail::Retry(String::new()), "{s} is retried");
        }
        for s in ["22001", "22P02", "23505", "23503", "42601", "42P01", "42501"] {
            assert_eq!(k(s), Fail::Bad(String::new()), "{s} is rejected");
        }
        for s in ["57014", "55P03", "XX000", "0A000", "25P02"] {
            assert_eq!(k(s), Fail::Other(String::new()), "{s} is retried a few times");
        }
    }

    #[test]
    fn values_survive_the_spool_line() {
        let ops = vec![
            Op::new("A", vec![p(1i64), p(None::<i64>), p("x"), p(None::<String>), p(true), p(2i32), p(3i16)]),
            Op::new(
                "B",
                vec![
                    p(1.5f64),
                    p(f64::NAN),
                    p(f64::INFINITY),
                    p(0.25f32),
                    p(vec![0u8, 255, 16]),
                    p(vec!["a".to_string(), "b\n\"c".to_string()]),
                    p(vec![1i64, -2]),
                    p(None::<Vec<String>>),
                ],
            ),
        ];
        let e = Entry {
            stream: Arc::from("s1"),
            seq: 7,
            ops,
            end: 0,
        };
        let line = e.line();
        assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1, "one line, newline in text escaped");
        let back = Entry::parse(&line[..line.len() - 1]).unwrap();
        assert_eq!((&*back.stream, back.seq), ("s1", 7));
        for (a, b) in e.ops.iter().zip(&back.ops) {
            assert_eq!(a.sql, b.sql);
            for (x, y) in a.params.iter().zip(&b.params) {
                match (x, y) {
                    (Value::F64(Some(x)), Value::F64(Some(y))) if x.is_nan() => assert!(y.is_nan()),
                    _ => assert_eq!(x, y),
                }
            }
        }
        assert!(Entry::parse(b"{\"s\":\"a\",\"q\":1,\"o\":[[\"X\",[[\"zz\",1]]]]}").is_none(), "unknown type");
        assert!(Entry::parse(b"{\"s\":\"a\",\"q\":1,\"o\":[[\"X\",[[\"i8\"").is_none(), "cut short");
    }

    #[test]
    fn spool_names_are_stable_and_safe() {
        let d = Path::new("/spool");
        let a = spool_path(d, "noo");
        assert_eq!(a, spool_path(d, "noo"));
        let name = a.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("noo-") && name.ends_with(".jsonl"), "{name}");
        assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)), "{name}");
        assert_eq!(fnv("a"), 0xe40c292c);
    }

    #[test]
    fn writes_wait_and_are_bounded_in_memory_while_the_database_is_away() {
        // unsafe from edition 2024 on; tests here run before any other thread reads the variable
        #[allow(unused_unsafe)]
        unsafe {
            std::env::set_var("SPHERE_PG_MAX_QUEUE", "5");
        }
        // Nothing listens on port 1: writes queue up, reads fail fast.
        let pg = Pg::open_with("t", "postgresql://u:p@127.0.0.1:1/db?sslmode=disable", &[], false, None).unwrap();
        for i in 0..8i64 {
            pg.exec("INSERT INTO x VALUES ($1)", vec![p(i)]);
        }
        assert_eq!(pg.pending(), 5);
        assert_eq!(pg.dropped(), 3);
        let t = Instant::now();
        assert!(pg.query_blocking("SELECT 1", vec![], Duration::from_secs(2)).is_err());
        assert!(t.elapsed() < Duration::from_millis(500));
        assert!(!pg.is_up());
    }

    #[test]
    fn spooled_writes_outlive_the_process_and_a_torn_line() {
        let dir = temp_dir("spool");
        let file = dir.join("t.jsonl");
        let url = "postgresql://u:p@127.0.0.1:1/db?sslmode=disable";
        {
            let pg = Pg::open_with("t", url, &[], false, Some(file.clone())).unwrap();
            assert_eq!(pg.spool_file().as_deref(), Some(file.as_path()));
            for i in 0..3i64 {
                pg.exec("INSERT INTO x VALUES ($1)", vec![p(i)]);
            }
            pg.group(vec![Op::new("A", vec![]), Op::new("B", vec![p("t")])]);
            assert_eq!(pg.pending(), 5);
            // "killed" here: nothing is flushed, the handle just goes away
        }
        // The first "process" (its writer thread) still holds the file: on Windows a second
        // copy of the app can't open it for writing and keeps its queue in memory.
        #[cfg(windows)]
        assert!(Spool::open(&file, u64::MAX).is_err(), "one writer per spool file");
        // The next start reads what was left, here from a copy; a kill in the middle of a write
        // left half a line at the end.
        let copy = dir.join("t2.jsonl");
        let mut bytes = std::fs::read(&file).unwrap();
        bytes.extend_from_slice(b"{\"s\":\"x\",\"q\":9,\"o\":[[\"C\"");
        std::fs::write(&copy, bytes).unwrap();
        let (mut sp, ops) = Spool::open(&copy, u64::MAX).unwrap();
        assert_eq!(ops, 5, "every write is still there");
        let mut bad = Vec::new();
        let got = sp.read_batch(MAX_BATCH, &mut bad).unwrap();
        let real: Vec<_> = got.iter().filter(|e| !e.ops.is_empty()).collect();
        assert_eq!(real.len(), 4);
        assert_eq!(real.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2, 3, 4]);
        assert_eq!(bad.len(), 1, "the torn line is set aside, not retried");
        assert_eq!(got.last().unwrap().end, sp.len);
        // a line longer than the read chunk
        let big = Entry {
            stream: Arc::from("s"),
            seq: 1,
            ops: vec![Op::new("X", vec![p("y".repeat(READ_CHUNK * 2))])],
            end: 0,
        };
        sp.append(&big.line()).unwrap();
        sp.read = got.last().unwrap().end;
        let got = sp.read_batch(MAX_BATCH, &mut bad).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].end, sp.len);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
