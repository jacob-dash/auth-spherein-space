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
//!   transactions, and keeps them while PostgreSQL is unreachable, retrying with backoff (1 to
//!   30 s). The caller never waits on the database. Past `max_queue` operations the oldest are
//!   dropped (counted in `dropped()`), so memory stays bounded through a long outage.
//! - Reads (`query`, `query_blocking`) fail fast with an error while the database is known to be
//!   down, so a game session or page never stalls on it.
//! - Migrations: numbered `Migration`s applied at start under a per-database advisory lock and
//!   recorded in `schema_migrations(name)`. Several programs may share a database and a list.
//! - `held = true`: queued writes wait until `release()`, so a one-shot legacy import
//!   (`run_once`) lands before anything written since start.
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
#![allow(dead_code)]

use std::borrow::Cow;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
pub use tokio_postgres::types::ToSql;
pub use tokio_postgres::Row;

/// A query parameter that can travel to the database thread.
pub type Param = Box<dyn ToSql + Send + Sync>;
/// `p(42i64)`, `p(name.to_string())`, `p(None::<String>)`.
pub fn p<T: ToSql + Send + Sync + 'static>(v: T) -> Param {
    Box::new(v)
}

/// One schema step: applied once per database, in list order, inside a transaction.
#[derive(Clone, Copy)]
pub struct Migration {
    pub name: &'static str,
    pub sql: &'static str,
}

/// One statement with its parameters.
pub struct Op {
    pub sql: Cow<'static, str>,
    pub params: Vec<Param>,
}

impl Op {
    pub fn new(sql: impl Into<Cow<'static, str>>, params: Vec<Param>) -> Op {
        Op { sql: sql.into(), params }
    }
}

/// Statements applied together or not at all.
type Item = Vec<Op>;

const MAX_BATCH: usize = 500;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const PING_EVERY: Duration = Duration::from_secs(15);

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

struct Inner {
    app: String,
    pool: Pool,
    migrations: Vec<Migration>,
    queue: Mutex<VecDeque<Item>>,
    queued_ops: AtomicUsize,
    max_queue: usize,
    wake: tokio::sync::Notify,
    up: AtomicBool,
    ready: AtomicBool,
    held: AtomicBool,
    dropped: AtomicU64,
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

/// A database error that means "not reachable" (no SQLSTATE), as opposed to a bad statement.
fn is_conn_error(e: &tokio_postgres::Error) -> bool {
    e.code().is_none()
}

enum Fail {
    Conn(String),
    Sql(String),
}

impl Pg {
    /// Opens `app`'s database (`held`: see the module notes). Fails only on a bad configuration.
    pub fn open(app: &str, migrations: &[Migration], held: bool) -> Result<Pg, String> {
        Pg::open_url(app, &database_url(app)?, migrations, held)
    }

    pub fn open_url(app: &str, url: &str, migrations: &[Migration], held: bool) -> Result<Pg, String> {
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
        let max_queue = std::env::var("SPHERE_PG_MAX_QUEUE").ok().and_then(|v| v.parse().ok()).unwrap_or(200_000);
        let inner = Arc::new(Inner {
            app: app.to_string(),
            pool,
            migrations: migrations.to_vec(),
            queue: Mutex::new(VecDeque::new()),
            queued_ops: AtomicUsize::new(0),
            max_queue,
            wake: tokio::sync::Notify::new(),
            up: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            held: AtomicBool::new(held),
            dropped: AtomicU64::new(0),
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
    /// Operations dropped because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.0.dropped.load(Ordering::Relaxed)
    }
    pub fn written(&self) -> u64 {
        self.0.written.load(Ordering::Relaxed)
    }
    pub fn last_error(&self) -> Option<String> {
        self.0.last_error.lock().unwrap().clone()
    }
    /// For `/healthz`: `{"up", "pending", "dropped", "error"}`.
    pub fn status_json(&self) -> String {
        let err = self
            .last_error()
            .map(|e| format!("\"{}\"", e.replace('\\', "\\\\").replace('"', "'")))
            .unwrap_or_else(|| "null".into());
        format!(
            "{{\"up\":{},\"pending\":{},\"dropped\":{},\"error\":{}}}",
            self.is_up(),
            self.pending(),
            self.dropped(),
            err
        )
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
    fn push(&self, item: Item) {
        let n = item.len();
        {
            let mut q = self.0.queue.lock().unwrap();
            q.push_back(item);
            let mut total = self.0.queued_ops.fetch_add(n, Ordering::Relaxed) + n;
            while total > self.0.max_queue && q.len() > 1 {
                let gone = q.pop_front().map_or(0, |i| i.len());
                total = self.0.queued_ops.fetch_sub(gone, Ordering::Relaxed) - gone;
                let d = self.0.dropped.fetch_add(gone as u64, Ordering::Relaxed) + gone as u64;
                if d % 1000 < gone as u64 {
                    log(&format!(
                        "pg {}: queue full while the database is away, {d} writes dropped so far",
                        self.0.app
                    ));
                }
            }
        }
        self.0.wake.notify_one();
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
                    let refs: Vec<&(dyn ToSql + Sync)> = op.params.iter().map(|b| b.as_ref() as &(dyn ToSql + Sync)).collect();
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
        let st = client.prepare_cached(sql).await.map_err(|e| classify(e))?;
        let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|b| b.as_ref() as &(dyn ToSql + Sync)).collect();
        client.query(&st, &refs).await.map_err(|e| classify(e))
    };
    match tokio::time::timeout(QUERY_TIMEOUT, fut).await {
        Ok(Ok(rows)) => Ok(rows),
        Ok(Err(Fail::Sql(e))) => Err(e),
        Ok(Err(Fail::Conn(e))) => {
            mark_down(inner, &e);
            Err(e)
        }
        Err(_) => Err("database read timed out".into()),
    }
}

fn classify(e: tokio_postgres::Error) -> Fail {
    if is_conn_error(&e) {
        Fail::Conn(e.to_string())
    } else {
        Fail::Sql(match e.as_db_error() {
            Some(d) => format!("{}: {}", d.code().code(), d.message()),
            None => e.to_string(),
        })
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
    client
        .batch_execute("SELECT pg_advisory_lock(hashtext('sphere-migrations:' || current_database()))")
        .await
        .map_err(classify)?;
    let r = async {
        client
            .batch_execute("CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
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
                Fail::Sql(s) => Fail::Sql(format!("migration {}: {s}", m.name)),
                c => c,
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
    let _ = client
        .batch_execute("SELECT pg_advisory_unlock(hashtext('sphere-migrations:' || current_database()))")
        .await;
    r
}

async fn apply(inner: &Inner, items: &[Item]) -> Result<(), Fail> {
    let mut client = inner.pool.get().await.map_err(|e| Fail::Conn(e.to_string()))?;
    let t = client.transaction().await.map_err(classify)?;
    for op in items.iter().flatten() {
        let st = t.prepare_cached(&op.sql).await.map_err(classify)?;
        let refs: Vec<&(dyn ToSql + Sync)> = op.params.iter().map(|b| b.as_ref() as &(dyn ToSql + Sync)).collect();
        t.execute(&st, &refs).await.map_err(|e| match classify(e) {
            Fail::Sql(s) => Fail::Sql(format!("{s} in {}", op.sql)),
            c => c,
        })?;
    }
    t.commit().await.map_err(classify)
}

fn take(inner: &Inner) -> Vec<Item> {
    let mut q = inner.queue.lock().unwrap();
    let mut out = Vec::new();
    let mut n = 0;
    while let Some(item) = q.front() {
        if n > 0 && n + item.len() > MAX_BATCH {
            break;
        }
        n += item.len();
        out.push(q.pop_front().unwrap());
    }
    out
}

fn put_back(inner: &Inner, items: Vec<Item>) {
    let mut q = inner.queue.lock().unwrap();
    for item in items.into_iter().rev() {
        q.push_front(item);
    }
}

fn done(inner: &Inner, items: &[Item]) {
    let n: usize = items.iter().map(Vec::len).sum();
    inner.queued_ops.fetch_sub(n, Ordering::Relaxed);
    inner.written.fetch_add(n as u64, Ordering::Relaxed);
}

async fn writer(inner: Arc<Inner>) {
    let mut backoff = Duration::from_secs(1);
    let mut last_contact = Instant::now();
    loop {
        if !inner.ready.load(Ordering::Relaxed) {
            match migrate(&inner).await {
                Ok(()) => {
                    inner.ready.store(true, Ordering::Relaxed);
                    mark_up(&inner);
                    backoff = Duration::from_secs(1);
                    last_contact = Instant::now();
                }
                Err(Fail::Conn(e)) | Err(Fail::Sql(e)) => {
                    mark_down(&inner, &e);
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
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
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                    }
                    Err(_) => {
                        mark_down(&inner, "ping timed out");
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                    }
                }
                last_contact = Instant::now();
            }
            continue;
        }
        match tokio::time::timeout(Duration::from_secs(30), apply(&inner, &items)).await {
            Ok(Ok(())) => {
                done(&inner, &items);
                mark_up(&inner);
                backoff = Duration::from_secs(1);
                last_contact = Instant::now();
            }
            Ok(Err(Fail::Sql(_))) if items.len() > 1 => {
                // One bad item must not hold the rest back: apply them one at a time.
                for item in items {
                    let one = [item];
                    match apply(&inner, &one).await {
                        Ok(()) => done(&inner, &one),
                        Err(Fail::Sql(e)) => {
                            log(&format!("pg {}: write dropped: {e}", inner.app));
                            done(&inner, &one);
                        }
                        Err(Fail::Conn(e)) => {
                            let [item] = one;
                            put_back(&inner, vec![item]);
                            mark_down(&inner, &e);
                            break;
                        }
                    }
                }
            }
            Ok(Err(Fail::Sql(e))) => {
                log(&format!("pg {}: write dropped: {e}", inner.app));
                done(&inner, &items);
            }
            Ok(Err(Fail::Conn(e))) => {
                put_back(&inner, items);
                mark_down(&inner, &e);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
            Err(_) => {
                put_back(&inner, items);
                mark_down(&inner, "write timed out");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_params_are_split_off() {
        let (u, m, r) = split_tls("postgresql://a:b@localhost:5432/noo?sslmode=verify-full&sslrootcert=C:/x/pg-ca.crt&application_name=z");
        assert_eq!(u, "postgresql://a:b@localhost:5432/noo?application_name=z");
        assert_eq!(m.as_deref(), Some("verify-full"));
        assert_eq!(r.as_deref(), Some("C:/x/pg-ca.crt"));
        assert_eq!(split_tls("postgres://h/db").0, "postgres://h/db");
    }

    #[test]
    fn writes_wait_and_are_bounded_while_the_database_is_away() {
        // unsafe from edition 2024 on; tests here run before any other thread reads the variable
        #[allow(unused_unsafe)]
        unsafe {
            std::env::set_var("SPHERE_PG_MAX_QUEUE", "5");
        }
        // Nothing listens on port 1: writes queue up, reads fail fast.
        let pg = Pg::open_url("t", "postgresql://u:p@127.0.0.1:1/db?sslmode=disable", &[], false).unwrap();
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
}
