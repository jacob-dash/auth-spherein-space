//! Keeping supervised bots on their servers and on the current build, and telling the owner when that fails.
//! Shared by the panels that supervise bots (the noo panel and Orbi). What differs between them is behind
//! [`Bot`]. Needs sphere_proc.rs and sphere_supervisor.rs next to it, tokio, tokio-util and serde_json. Written
//! for edition 2021.
//!
//! - **What was seen** ([`on_step`], [`observe`]): crashes, since when a bot is down, since when it is off its
//!   server without being asked to.
//! - **Which build** ([`Exe`], [`Bin`], [`stale`]): a running bot is behind when its program file was renamed
//!   away for a newer one, was written after the bot started, or is a debug build beside a release one.
//! - **Rejoin after a restart** ([`rejoin`]): `connect` once a fresh process has stayed disconnected for a few
//!   seconds, three times at most, never for a bot a person took off its server.
//! - **Rollout** ([`rollout_start`]): bots on an old build are restarted one at a time, each back where it was
//!   before the next; the first that does not come back ends it, so a bad build reaches one bot.
//! - **Alerts** ([`trouble`], [`Episodes`]): one message per episode, one line when it is over.
#![allow(dead_code)]

use crate::sphere_proc;
use crate::sphere_supervisor::Step;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

/// A process older than the build by less than this is taken to run it (file times are coarse).
const STALE_SLACK_SECS: u64 = 5;
/// How long a fresh process must report "disconnected" before the panel sends `connect`.
const SETTLE_MS: u64 = 4_000;
/// How long a rejoin waits for the bot to answer before it gives up.
const REJOIN_WAIT_MS: u64 = 180_000;
/// A disconnect sent from the panel this recently was asked for.
const MANUAL_WINDOW_MS: u64 = 30_000;
/// Stopped for no longer than this is a restart: a spell off its server goes on through it.
const RESTART_MS: u64 = 120_000;
/// The states in which a bot is on its server or on its way there.
pub const ON_SERVER: [&str; 4] = ["online", "queue", "connecting", "reconnecting"];

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a panel knows of a bot right now.
#[derive(Clone, Default)]
pub struct Look {
    pub running: bool,
    /// The process is down and the supervisor is done with it.
    pub stopped: bool,
    pub reachable: bool,
    /// When this process started (or was attached to): tells one process from the next.
    pub since: Option<u64>,
    /// How the last process ended, or why it does not start.
    pub exit: String,
    /// The connection state the bot reports; empty before the first answer.
    pub state: String,
    pub needs_login: bool,
    pub exe: Option<Exe>,
    /// It should be on its server: a restart puts it back.
    pub wanted_on: bool,
}

pub trait Bot: Send + Sync + 'static {
    fn id(&self) -> String;
    fn name(&self) -> String;
    fn look(&self) -> Look;
    /// Whether the process should be running (the supervisor follows this).
    fn desired(&self) -> &watch::Sender<bool>;
    fn removed(&self) -> bool;
    /// A line for the bot's console.
    fn log(&self, src: &'static str, text: String);
    /// An event for the bot's history: see sphere_history.rs for the kinds.
    fn record(&self, kind: &str, state: &str, detail: &str);
    /// A line for the action log about this bot.
    fn audit(&self, by: &str, action: &str, detail: &str);
    /// Tells the bot to join its server.
    fn connect(&self) -> impl Future<Output = Result<(), String>> + Send;
    /// Why the bot must not join right now although it should be on its server (somebody plays on the same
    /// account); the rejoin then leaves it.
    fn hands_off(&self) -> Option<String> {
        None
    }
    /// Why a rollout should leave this bot unless told otherwise (it waits in a queue, somebody plays through it).
    fn busy(&self) -> Option<String> {
        None
    }
}

// ---- which build -----------------------------------------------------------------------------

/// The program a running bot was started from, and when.
#[derive(Clone, Debug, PartialEq)]
pub struct Exe {
    pub path: PathBuf,
    /// Unix seconds.
    pub started: u64,
    pub debug: bool,
}

/// Whether a program file is a debug build: it sits in a `debug` folder.
pub fn is_debug_build(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str().eq_ignore_ascii_case("debug"))
}

impl Exe {
    pub fn of(path: PathBuf, started: u64) -> Exe {
        let debug = is_debug_build(&path);
        Exe { path, started, debug }
    }

    /// For the page: no folders (storage paths stay off the page), the file name, the start time and whether it
    /// is behind the current build.
    pub fn view(&self) -> Value {
        json!({
            "file": self.path.file_name().map(|f| f.to_string_lossy().to_string()),
            "started": self.started,
            "debug": self.debug,
            "stale": stale(self, &bin()),
        })
    }
}

/// The configured program, looked at every few seconds.
#[derive(Clone, Default, Debug)]
pub struct Bin {
    pub path: PathBuf,
    pub exists: bool,
    /// When the file was last written (built or copied), Unix seconds.
    pub built: Option<u64>,
    /// The configured program is a debug build itself (a development setup): debug is then current.
    pub debug: bool,
}

static BIN: LazyLock<Mutex<Bin>> = LazyLock::new(|| Mutex::new(Bin::default()));

pub fn bin() -> Bin {
    lock(&BIN).clone()
}

/// Looks at the configured program again (None, or a bare name found on PATH: nothing to compare with).
pub fn look_at_bin(path: Option<&Path>) {
    let looked = match path {
        Some(p) if p.components().count() > 1 => {
            let built = std::fs::metadata(p).ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs());
            Bin { path: p.to_path_buf(), exists: p.exists(), built, debug: is_debug_build(p) }
        }
        _ => Bin::default(),
    };
    *lock(&BIN) = looked;
}

/// Whether a bot runs something older than the current build. A running program can only be replaced by renaming
/// it, and the system then reports the new name for the process, so another name means an old build even when the
/// new file's time is older than the process (copying a file keeps its time).
pub fn stale(exe: &Exe, bin: &Bin) -> bool {
    if !bin.exists {
        return false;
    }
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().to_lowercase());
    name(&exe.path) != name(&bin.path) || (exe.debug && !bin.debug) || bin.built.is_some_and(|b| b > exe.started + STALE_SLACK_SECS)
}

/// A running bot's memory and program, asked from the system. `pid` None: found by its management port. The
/// program is asked every time, because a deploy renames it under the running process. Blocks shortly.
pub fn measure(pid: Option<u32>, port: u16, known: Option<&Exe>) -> Option<(Option<u64>, Option<Exe>)> {
    let pid = pid.or_else(|| sphere_proc::pid_listening_on(port))?;
    let started = known.map(|e| e.started).filter(|s| *s > 0).or_else(|| sphere_proc::started(pid)).unwrap_or(0);
    let exe = sphere_proc::exe_path(pid).map(|p| Exe::of(p, started));
    Some((sphere_proc::memory(pid), exe.or_else(|| known.cloned())))
}

// ---- what was seen ---------------------------------------------------------------------------

#[derive(Default)]
struct Track {
    /// The connection state last seen (`online`, `queue`, ...), or "" before the first.
    state: String,
    /// Off its server without being asked to, and not back yet: since when (ms) and why.
    off_since: Option<u64>,
    off_reason: String,
    /// The last disconnect the owner asked for (ms).
    manual_at: u64,
    /// When the panel last asked the process to shut down (ms): the disconnect that comes with it is not the
    /// owner asking for the bot to be off.
    stop_at: u64,
    /// When the process was last stopped on purpose (ms), until it is up again.
    stopped_at: Option<u64>,
    /// A rejoin is under way for the process started at this time ([`Look::since`]).
    rejoin_for: Option<u64>,
    /// Crashes, newest last (ms).
    crashes: VecDeque<u64>,
    /// Wanted running but not running, since (ms).
    down_since: Option<u64>,
    /// Waiting for a missing program.
    missing: bool,
    /// Why it does not start, as last recorded: once per reason.
    waiting: String,
    /// Not started and not tried again: needs a person.
    failed: Option<String>,
}

static TRACK: LazyLock<Mutex<HashMap<String, Track>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn track<R>(id: &str, f: impl FnOnce(&mut Track) -> R) -> R {
    f(lock(&TRACK).entry(id.to_string()).or_default())
}

/// A removed bot is forgotten.
pub fn forget(id: &str) {
    lock(&TRACK).remove(id);
}

/// What the supervisor said, after the panel has taken it into its own state.
pub fn on_step<B: Bot>(bot: &Arc<B>, step: &Step) {
    let (id, look, now) = (bot.id(), bot.look(), now_ms());
    match step {
        Step::Starting => {}
        Step::Started { program, .. } => {
            track(&id, |t| {
                up(t, look.wanted_on, now);
                t.rejoin_for = look.since.filter(|_| look.wanted_on);
            });
            bot.record("process", "started", &program.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default());
            if let Some(since) = look.since.filter(|_| look.wanted_on) {
                tokio::spawn(rejoin(bot.clone(), since));
            }
        }
        Step::Attached => {
            track(&id, |t| up(t, look.wanted_on, now));
            bot.record("process", "attached", "");
        }
        Step::Stopping => track(&id, |t| t.stop_at = now),
        Step::Stopped { how } => {
            track(&id, |t| {
                ended(t);
                // `off_since` stays: a restart does not put the bot back on its server
                (t.down_since, t.failed, t.stopped_at) = (None, None, Some(now));
            });
            bot.record("process", "stopped", how);
        }
        Step::Crashed { how, .. } => {
            track(&id, |t| {
                ended(t);
                t.crashes.push_back(now);
                while t.crashes.len() > 20 {
                    t.crashes.pop_front();
                }
                t.down_since.get_or_insert(now);
            });
            bot.record("process", "crashed", how);
        }
        Step::Again => {
            track(&id, |t| {
                ended(t);
                t.down_since.get_or_insert(now);
            });
            bot.record("process", "stopped", "it asked to be started again");
        }
        Step::Waiting { why, missing } => {
            let first = track(&id, |t| {
                t.down_since.get_or_insert(now);
                t.missing = *missing;
                std::mem::replace(&mut t.waiting, why.clone()) != *why
            });
            if first {
                bot.record("process", "waiting", why);
            }
        }
        Step::Failed { why } => {
            track(&id, |t| {
                t.down_since = None;
                t.failed = Some(why.clone());
            });
            bot.record("process", "failed", why);
        }
    }
}

fn up(t: &mut Track, wanted_on: bool, now: u64) {
    t.state.clear();
    t.waiting.clear();
    (t.down_since, t.missing, t.failed) = (None, false, None);
    if t.stopped_at.take().is_some_and(|at| now.saturating_sub(at) > RESTART_MS) {
        t.off_since = None;
    }
    // off its server until it says otherwise: a bot that never gets in is told of too
    t.off_since = if wanted_on { t.off_since.or(Some(now)) } else { None };
}

fn ended(t: &mut Track) {
    t.state.clear();
    t.rejoin_for = None;
}

/// Since when the bot has been off its server without being asked to (ms), after a change of state. It drops
/// off from online or the queue; trying to reconnect does not end the spell, only being on the server again.
pub fn off_since_next(prev: &str, state: &str, manual: bool, cur: Option<u64>, now: u64) -> Option<u64> {
    match state {
        "online" | "queue" => None,
        _ if manual => None,
        _ if matches!(prev, "online" | "queue") => Some(cur.unwrap_or(now)),
        _ => cur,
    }
}

/// What a new state means for "should this bot be on its server": `manual`, the owner just asked for the
/// disconnect; `rejoining`, a rejoin is under way (a fresh process reports "disconnected" before the panel
/// connects it). None: no change (dropped off unasked: it should still be on, so a restart rejoins it).
pub fn wants_online(state: &str, manual: bool, rejoining: bool) -> Option<bool> {
    if ON_SERVER.contains(&state) {
        return Some(true);
    }
    (state == "disconnected" && manual && !rejoining).then_some(false)
}

/// Called with every state a bot reports (polled or pushed). A change is recorded; the answer is whether the bot
/// should be on its server from now on (None: no change).
pub fn observe<B: Bot>(bot: &B, state: &str, detail: &str) -> Option<bool> {
    let (id, now) = (bot.id(), now_ms());
    let since = bot.look().since;
    let (manual, rejoining) = track(&id, |t| {
        if t.state == state {
            return None;
        }
        let prev = std::mem::replace(&mut t.state, state.to_string());
        let manual = now.saturating_sub(t.manual_at) < MANUAL_WINDOW_MS;
        t.off_since = off_since_next(&prev, state, manual, t.off_since, now);
        Some((manual, t.rejoin_for.is_some() && t.rejoin_for == since))
    })?;
    bot.record("state", state, detail);
    wants_online(state, manual, rejoining)
}

/// A bot said why it left its server. `manual`: it says it was asked to; the answer is whether that was the owner
/// (a shutdown the panel asked for disconnects "manually" too: that is no wish to be off).
pub fn observe_disconnect<B: Bot>(bot: &B, reason: &str, origin: &str, manual: bool) -> bool {
    let now = now_ms();
    let manual = track(&bot.id(), |t| {
        let manual = manual && now.saturating_sub(t.stop_at) > 60_000;
        if manual {
            t.manual_at = now;
            t.off_since = None;
        }
        t.off_reason = reason.to_string();
        manual
    });
    bot.record("disconnect", if manual { "manual" } else { origin }, reason);
    manual
}

/// The owner sent `disconnect`: the bot is meant to be off.
pub fn manual_disconnect(id: &str) {
    track(id, |t| {
        t.manual_at = now_ms();
        t.off_since = None;
    });
}

/// How long ago the owner last asked for the bot to be off (ms).
pub fn asked_off_ago(id: &str) -> u64 {
    now_ms().saturating_sub(track(id, |t| t.manual_at))
}

/// The owner sent `connect`: off its server from now until it is in.
pub fn manual_connect(id: &str) {
    track(id, |t| {
        t.manual_at = 0;
        if !matches!(t.state.as_str(), "online" | "queue") {
            t.off_since.get_or_insert_with(now_ms);
        }
    });
}

/// Somebody plays on the bot's account: the time it is off its server starts counting when they stop.
pub fn excused(id: &str) {
    track(id, |t| {
        if t.off_since.is_some() {
            t.off_since = Some(now_ms());
        }
    });
}

/// What the alerts look at for one bot.
#[derive(Default, Clone, Debug)]
pub struct Seen {
    pub crashes_10min: usize,
    pub down_for_ms: Option<u64>,
    pub off_for_ms: Option<u64>,
    pub off_reason: String,
    pub missing: bool,
    pub failed: Option<String>,
}

pub fn seen(id: &str) -> Seen {
    let now = now_ms();
    track(id, |t| Seen {
        crashes_10min: t.crashes.iter().filter(|c| now.saturating_sub(**c) < 600_000).count(),
        down_for_ms: t.down_since.map(|d| now.saturating_sub(d)),
        off_for_ms: t.off_since.map(|d| now.saturating_sub(d)),
        off_reason: t.off_reason.clone(),
        missing: t.missing,
        failed: t.failed.clone(),
    })
}

// ---- rejoin ----------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Not answering yet, or disconnected for too short a time.
    Wait,
    /// It is connecting or on the server by itself.
    Already,
    NeedsLogin,
    Connect,
}

/// What to do now about a fresh process, from its state and how long it has been disconnected.
pub fn rejoin_next(state: &str, needs_login: bool, disconnected_for_ms: u64) -> Next {
    if needs_login {
        return Next::NeedsLogin;
    }
    match state {
        s if ON_SERVER.contains(&s) => Next::Already,
        "disconnected" if disconnected_for_ms >= SETTLE_MS => Next::Connect,
        _ => Next::Wait,
    }
}

/// Failed rejoins, for the panel's alerts: (id, why). Taken with [`failed_rejoins`].
static NOT_REJOINED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

pub fn failed_rejoins() -> Vec<(String, String)> {
    std::mem::take(&mut *lock(&NOT_REJOINED))
}

async fn rejoin<B: Bot>(bot: Arc<B>, since: u64) {
    let started = now_ms();
    let mut disconnected_at: Option<u64> = None;
    let (mut sent, mut sent_at) = (0u32, 0u64);
    let outcome: Result<&str, String> = loop {
        sleep(Duration::from_secs(2)).await;
        let look = bot.look();
        if !look.running || look.since != Some(since) || bot.removed() || !look.wanted_on {
            // stopped, started again (that start has its own rejoin), or taken off its server by a person
            break Ok("");
        }
        let now = now_ms();
        let disconnected = look.state == "disconnected";
        if disconnected {
            disconnected_at.get_or_insert(now);
        } else {
            disconnected_at = None;
        }
        // after a connect: give it a minute to leave "disconnected" before asking again
        if sent > 0 && now - sent_at < 60_000 {
            if !disconnected && !look.state.is_empty() {
                break Ok("joined");
            }
            continue;
        }
        match rejoin_next(&look.state, look.needs_login, disconnected_at.map_or(0, |d| now - d)) {
            Next::Wait if now - started > REJOIN_WAIT_MS => break Err("it did not answer in time".into()),
            Next::Wait => {}
            Next::Already => break Ok(if sent > 0 { "joined" } else { "already" }),
            Next::NeedsLogin => break Err("it needs a login first".into()),
            Next::Connect if bot.hands_off().is_some() => break Ok(""),
            Next::Connect if sent >= 3 => break Err("it stayed disconnected after three tries".into()),
            Next::Connect => {
                bot.log("panel", "rejoining its server after the restart: connect".into());
                if let Err(e) = bot.connect().await {
                    bot.log("err", format!("connect: {e}"));
                }
                bot.record("rejoin", "sent", "");
                sent += 1;
                sent_at = now_ms();
            }
        }
    };
    track(&bot.id(), |t| {
        if t.rejoin_for == Some(since) {
            t.rejoin_for = None;
        }
    });
    match outcome {
        Ok("joined") => {
            bot.log("panel", "connecting to its server again after the restart".into());
            bot.record("rejoin", "joined", "");
        }
        Ok(_) => {}
        Err(why) => {
            bot.log("panel", format!("could not rejoin its server after the restart: {why}"));
            bot.record("rejoin", "failed", &why);
            lock(&NOT_REJOINED).push((bot.id(), why));
        }
    }
}

// ---- rollout ---------------------------------------------------------------------------------

/// One bot in a rollout. `state`: `waiting`, `restarting`, `rejoining`, `done`, `skipped`, `failed`.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: String,
    pub name: String,
    pub state: &'static str,
    pub note: String,
}

#[derive(Default)]
struct Rollout {
    running: bool,
    by: String,
    started: u64,
    ended: u64,
    plan: Vec<Row>,
    cancel: Option<CancellationToken>,
}

static ROLLOUT: LazyLock<Mutex<Rollout>> = LazyLock::new(|| Mutex::new(Rollout::default()));

fn set_row(id: &str, state: &'static str, note: impl Into<String>) {
    let mut r = lock(&ROLLOUT);
    if let Some(row) = r.plan.iter_mut().find(|row| row.id == id) {
        row.state = state;
        row.note = note.into();
    }
}

/// The rollout for the page: null when there has been none since the panel started.
pub fn rollout_view() -> Value {
    let r = lock(&ROLLOUT);
    if r.started == 0 {
        return Value::Null;
    }
    json!({
        "running": r.running, "by": r.by, "started": r.started, "ended": r.ended,
        "plan": r.plan.iter().map(|w| json!({ "id": w.id, "name": w.name, "state": w.state, "note": w.note })).collect::<Vec<_>>(),
    })
}

/// How many running bots are behind the current build, and the names of those waiting for a missing one.
pub fn behind<B: Bot>(bots: &[Arc<B>]) -> (usize, Vec<String>) {
    let bin = bin();
    let old = bots.iter().filter(|b| b.look().exe.is_some_and(|e| stale(&e, &bin))).count();
    let waiting = bots.iter().filter(|b| track(&b.id(), |t| t.missing)).map(|b| b.name()).collect();
    (old, waiting)
}

/// Which bots a rollout restarts, and which it leaves (with why), in name order. `ids`: only these, on whatever
/// build; else every running one that is behind.
pub fn rollout_plan<B: Bot>(bots: &[Arc<B>], ids: Option<&[String]>, include_busy: bool) -> Vec<Row> {
    let bin = bin();
    let mut plan: Vec<Row> = bots
        .iter()
        .filter_map(|bot| {
            let (id, look) = (bot.id(), bot.look());
            let picked = match ids {
                Some(ids) => ids.contains(&id),
                None => look.exe.as_ref().is_some_and(|e| stale(e, &bin)),
            };
            if !look.running || !picked {
                return None;
            }
            let (state, note) = match bot.busy() {
                Some(why) if !include_busy => ("skipped", why),
                _ => ("waiting", String::new()),
            };
            Some(Row { id, name: bot.name(), state, note })
        })
        .collect();
    plan.sort_by_key(|r| r.name.to_lowercase());
    plan
}

/// Starts a rollout; `done` gets its result (the text, and whether it failed). Refused while one runs, with no
/// build to roll out, or with nothing to restart. Answers with the number of bots to restart.
pub fn rollout_start<B: Bot>(bots: &[Arc<B>], by: &str, ids: Option<&[String]>, include_busy: bool, done: impl FnOnce(String, bool) + Send + 'static) -> Result<usize, String> {
    if !bin().exists {
        return Err("the program the bots run is missing: put the new build in place first".into());
    }
    let plan = rollout_plan(bots, ids, include_busy);
    let todo: Vec<Arc<B>> = plan.iter().filter(|r| r.state == "waiting").filter_map(|r| bots.iter().find(|b| b.id() == r.id).cloned()).collect();
    if todo.is_empty() {
        let left: Vec<String> = plan.iter().map(|r| format!("{}: {}", r.name, r.note)).collect();
        return Err(if left.is_empty() { "no running bot is on an older build".into() } else { format!("nothing to restart. {}", left.join("; ")) });
    }
    let token = CancellationToken::new();
    {
        let mut r = lock(&ROLLOUT);
        if r.running {
            return Err("a rollout is already running".into());
        }
        *r = Rollout { running: true, by: by.to_string(), started: now_ms(), ended: 0, plan, cancel: Some(token.clone()) };
    }
    let n = todo.len();
    tokio::spawn(rollout_run(todo, by.to_string(), token, done));
    Ok(n)
}

/// The bot being restarted finishes; no other is started. False: none is running.
pub fn rollout_stop() -> bool {
    let r = lock(&ROLLOUT);
    match r.cancel.as_ref().filter(|_| r.running) {
        Some(t) => {
            t.cancel();
            true
        }
        None => false,
    }
}

/// Waits until `f` holds, looking every half second, for at most `limit`. False on timeout.
async fn wait_for(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + limit;
    loop {
        if f() {
            return true;
        }
        if tokio::time::Instant::now() >= end {
            return false;
        }
        sleep(Duration::from_millis(500)).await;
    }
}

async fn rollout_run<B: Bot>(todo: Vec<Arc<B>>, by: String, token: CancellationToken, done: impl FnOnce(String, bool)) {
    let mut failed: Option<String> = None;
    for (n, bot) in todo.iter().enumerate() {
        if n > 0 {
            // a breath between two restarts, so two never reconnect in the same second
            tokio::select! {
                _ = token.cancelled() => {}
                _ = sleep(Duration::from_secs(5)) => {}
            }
        }
        if token.is_cancelled() {
            break;
        }
        let id = bot.id();
        if bot.removed() || !bot.look().running {
            set_row(&id, "skipped", "not running any more");
            continue;
        }
        match restart_one(&**bot, &by).await {
            Ok(Ended::Done(note)) => set_row(&id, "done", note),
            Ok(Ended::Left(note)) => set_row(&id, "skipped", note),
            Err(why) => {
                failed = Some(format!("{}: {why}", bot.name()));
                set_row(&id, "failed", why);
                break;
            }
        }
    }
    let (restarted, left) = {
        let mut r = lock(&ROLLOUT);
        (r.running, r.ended, r.cancel) = (false, now_ms(), None);
        let stopped = token.is_cancelled();
        for row in r.plan.iter_mut().filter(|row| row.state == "waiting") {
            row.state = "skipped";
            row.note = if stopped { "the rollout was stopped".into() } else { "the rollout ended early".into() };
        }
        let count = |s: &str| r.plan.iter().filter(|row| row.state == s).count();
        (count("done"), count("skipped"))
    };
    let left = if left > 0 { format!(", {left} left as they were") } else { String::new() };
    match failed {
        Some(f) => done(format!("stopped after {restarted} restarted{left}: {f}"), true),
        None => done(format!("done: {restarted} restarted on the new build{left}"), false),
    }
}

enum Ended {
    Done(String),
    /// A person stopped or removed it meanwhile: their choice wins, and says nothing about the build.
    Left(&'static str),
}

/// Restarts one bot on the current build and waits until it is back where it was.
async fn restart_one<B: Bot>(bot: &B, by: &str) -> Result<Ended, String> {
    let id = bot.id();
    let before = bot.look();
    let on = |state: &str| matches!(state, "online" | "queue");
    set_row(&id, "restarting", "");
    bot.log("panel", format!("restart for the new build (rollout by {by})"));
    bot.audit(by, "rollout restart", "");
    bot.desired().send_replace(false);
    let asked = bot.desired().subscribe();
    let someone = || asked.has_changed().unwrap_or(true);
    let stopped = wait_for(Duration::from_secs(45), || someone() || bot.look().stopped).await;
    if bot.removed() {
        return Ok(Ended::Left("removed meanwhile"));
    }
    if !someone() {
        // started again even when it did not stop in time: a rollout must not leave a bot stopped
        bot.desired().send_replace(true);
    } else if !*bot.desired().borrow() {
        return Ok(Ended::Left("stopped by hand meanwhile"));
    }
    if !stopped {
        return Err("did not stop within 45 seconds".into());
    }
    let begun = now_ms();
    let given_up = || bot.removed() || !*bot.desired().borrow();
    let came_up = wait_for(Duration::from_secs(120), || given_up() || matches!(bot.look(), Look { running: true, reachable: true, .. })).await;
    if let Some(why) = left_by_hand(bot, begun).await {
        return Ok(Ended::Left(why));
    }
    let look = bot.look();
    if !came_up || !(look.running && look.reachable) {
        return Err(if look.exit.is_empty() { "did not come back within two minutes".into() } else { format!("did not come back: {}", look.exit) });
    }
    // the process's own file says which build it is; the panel looks every few seconds
    let new_build = wait_for(Duration::from_secs(15), || bot.look().exe.is_some_and(|e| !stale(&e, &bin()))).await;
    let but = if new_build { "" } else { ", but still on an older build" };
    if !look.wanted_on {
        return Ok(Ended::Done(format!("restarted; it is meant to be off its server{but}")));
    }
    if !on(&before.state) {
        return Ok(Ended::Done(format!("restarted; it was off its server before too{but}")));
    }
    set_row(&id, "rejoining", "");
    let back = wait_for(Duration::from_secs(240), || given_up() || !bot.look().wanted_on || on(&bot.look().state)).await;
    if let Some(why) = left_by_hand(bot, begun).await {
        return Ok(Ended::Left(why));
    }
    let look = bot.look();
    if !look.wanted_on {
        return Ok(Ended::Done(format!("restarted; taken off its server by hand meanwhile{but}")));
    }
    if !back || !on(&look.state) {
        return Err("restarted, but not back on its server within four minutes".into());
    }
    Ok(Ended::Done(format!("back on its server{but}")))
}

/// Whether a person removed or stopped the bot since `begun`. One that ended by itself, or could not start, is not
/// wanted any more either, but the panel never asked it to stop.
async fn left_by_hand<B: Bot>(bot: &B, begun: u64) -> Option<&'static str> {
    if bot.removed() {
        return Some("removed meanwhile");
    }
    if *bot.desired().borrow() {
        return None;
    }
    wait_for(Duration::from_secs(45), || bot.look().stopped).await;
    (track(&bot.id(), |t| t.stop_at) >= begun).then_some("stopped by hand meanwhile")
}

// ---- alerts ----------------------------------------------------------------------------------

/// One bot's facts, as the alert rules see them.
#[derive(Default, Clone)]
pub struct Facts {
    /// "name (account)" or the name.
    pub who: String,
    pub server: String,
    /// The panel wants the process running.
    pub desired: bool,
    pub running: bool,
    /// On its server or in its queue.
    pub online: bool,
    pub exit: String,
    pub seen: Seen,
}

pub fn mins(ms: u64) -> String {
    let m = ms / 60_000;
    if m >= 120 { format!("{} h", m / 60) } else { format!("{m} min") }
}

/// What is wrong with a bot, each with the alert text to send when it starts. `tag` is the panel's name in the
/// message, `offline_ms` how long a bot may be down or off its server before it is told.
pub fn trouble(tag: &str, f: &Facts, offline_ms: u64) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let s = &f.seen;
    if s.crashes_10min >= 3 {
        out.push(("crashloop", format!("**{tag}: crash loop** {} crashed {} times in 10 min. Last exit: {}.", f.who, s.crashes_10min, if f.exit.is_empty() { "unknown" } else { &f.exit })));
    }
    if let Some(why) = &s.failed {
        out.push(("failed", format!("**{tag}: needs you** {} could not start and is not tried again: {}.", f.who, why.trim_end_matches('.'))));
    }
    if f.desired && !f.running && s.down_for_ms.is_some_and(|d| d >= offline_ms) {
        let why = if s.missing { "its program is missing (a build in progress?)".to_string() } else if f.exit.is_empty() { "it does not start".to_string() } else { f.exit.clone() };
        out.push(("down", format!("**{tag}: not running** {} has been down for {}: {why}.", f.who, mins(s.down_for_ms.unwrap_or(0)))));
    }
    if f.running && s.off_for_ms.is_some_and(|d| d >= offline_ms) {
        let on = if f.server.is_empty() { String::new() } else { format!(" {}", f.server) };
        let reason = if s.off_reason.is_empty() { String::new() } else { format!(" Last disconnect: {}.", s.off_reason.trim_end_matches('.')) };
        out.push(("offline", format!("**{tag}: offline** {} has been off{on} for {}.{reason}", f.who, mins(s.off_for_ms.unwrap_or(0)))));
    }
    out
}

/// A condition that comes and goes alerts at most this often.
const REPEAT_MS: u64 = 30 * 60_000;

struct Episode {
    alerted: bool,
    /// Not seen since (ms), and not over in a way that can be told either: the bot is being restarted, or its
    /// owner took it off.
    gone: Option<u64>,
}

/// The conditions going on, per bot: one message when one starts, one line when it is over.
#[derive(Default)]
pub struct Episodes {
    active: HashMap<String, HashMap<&'static str, Episode>>,
    /// When a condition was last alerted, and with which text.
    last: HashMap<(String, &'static str), (u64, String)>,
}

impl Episodes {
    /// Whether to tell of a failed rejoin now: a bot that is restarted again and again fails each time.
    pub fn tell_rejoin(&mut self, id: &str, now: u64) -> bool {
        let last = self.last.entry((id.to_string(), "rejoin")).or_default();
        let tell = last.0 == 0 || now.saturating_sub(last.0) >= REPEAT_MS;
        if tell {
            last.0 = now;
        }
        tell
    }

    /// One look at the conditions of one bot: the messages to send now.
    pub fn step(&mut self, tag: &str, id: &str, conds: Vec<(&'static str, String)>, f: &Facts, now: u64) -> Vec<String> {
        let mine = self.active.entry(id.to_string()).or_default();
        let mut send = Vec::new();
        let now_set: HashSet<&'static str> = conds.iter().map(|c| c.0).collect();
        for (cond, text) in conds {
            let e = mine.entry(cond).or_insert(Episode { alerted: false, gone: None });
            e.gone = None;
            let key = (id.to_string(), cond);
            let last = self.last.get(&key);
            // another reason why it cannot start is news, however soon it comes
            let news = cond == "failed" && last.is_some_and(|(_, t)| *t != text);
            // one that began within the quiet time is told when that is over, if it still goes on
            let quiet = last.is_some_and(|(at, _)| now.saturating_sub(*at) < REPEAT_MS);
            if news || !(e.alerted || quiet) {
                e.alerted = true;
                self.last.insert(key, (now, text.clone()));
                send.push(text);
            }
        }
        mine.retain(|cond, e| {
            if now_set.contains(cond) {
                return true;
            }
            // "back" only for what was alerted, and only when it is true
            let back = match *cond {
                "offline" => f.online.then(|| format!("**{tag}: back online** {} is on its server again.", f.who)),
                "down" => f.running.then(|| format!("**{tag}: running again** {} is up again.", f.who)),
                _ => return false,
            };
            if !e.alerted {
                return false;
            }
            match back {
                Some(text) => {
                    send.push(text);
                    false
                }
                None => now.saturating_sub(*e.gone.get_or_insert(now)) < REPEAT_MS,
            }
        });
        send
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_process_is_connected_only_after_it_settles_disconnected() {
        assert_eq!(rejoin_next("", false, 0), Next::Wait);
        assert_eq!(rejoin_next("disconnected", false, 1000), Next::Wait);
        assert_eq!(rejoin_next("disconnected", false, SETTLE_MS), Next::Connect);
        for s in ON_SERVER {
            assert_eq!(rejoin_next(s, false, 99_999), Next::Already, "{s}");
        }
        assert_eq!(rejoin_next("disconnected", true, 99_999), Next::NeedsLogin);
    }

    #[test]
    fn an_offline_spell_lasts_through_failed_reconnects() {
        // kicked while online: off from now, whether it says disconnected or is trying again at once
        assert_eq!(off_since_next("online", "disconnected", false, None, 100), Some(100));
        assert_eq!(off_since_next("online", "reconnecting", false, None, 100), Some(100));
        // trying and failing (the server is down): the spell goes on
        assert_eq!(off_since_next("disconnected", "connecting", false, Some(100), 200), Some(100));
        assert_eq!(off_since_next("connecting", "disconnected", false, Some(100), 300), Some(100));
        assert_eq!(off_since_next("disconnected", "reconnecting", false, Some(100), 350), Some(100));
        // only being on the server again ends it
        assert_eq!(off_since_next("connecting", "queue", false, Some(100), 400), None);
        assert_eq!(off_since_next("queue", "online", false, None, 500), None);
        // asked for: no spell
        assert_eq!(off_since_next("online", "disconnected", true, None, 600), None);
        // never connected since it started: no change
        assert_eq!(off_since_next("", "disconnected", false, None, 700), None);
    }

    #[test]
    fn only_an_asked_for_disconnect_means_stay_off() {
        assert_eq!(wants_online("online", false, false), Some(true));
        assert_eq!(wants_online("queue", false, false), Some(true));
        assert_eq!(wants_online("disconnected", false, false), None, "kicked: still meant to be on");
        assert_eq!(wants_online("disconnected", true, false), Some(false));
        assert_eq!(wants_online("disconnected", true, true), None, "a fresh process before the panel rejoined it");
    }

    #[test]
    fn stale_means_older_than_the_build_or_a_debug_build() {
        let bin = Bin { path: "t/release/bot.exe".into(), exists: true, built: Some(1000), debug: false };
        let exe = |p: &str, at| Exe::of(PathBuf::from(p), at);
        assert!(stale(&exe("t/release/bot.exe", 900), &bin));
        assert!(!stale(&exe("t/release/bot.exe", 998), &bin));
        assert!(!stale(&exe("t/release/BOT.EXE", 1200), &bin));
        assert!(stale(&exe("t/debug/bot.exe", 1200), &bin));
        // renamed away for a build whose file is older than this process: copying keeps a file's time
        assert!(stale(&exe("t/release/bot.before-x.exe", 1200), &bin));
        // mid-build (the release exe renamed away): nothing to move to yet
        assert!(!stale(&exe("t/debug/bot.exe", 1200), &Bin { exists: false, built: None, ..bin.clone() }));
        // the configured program is a debug build itself: a debug process is current
        assert!(!stale(&exe("t/debug/bot.exe", 1200), &Bin { path: "t/debug/bot.exe".into(), debug: true, ..bin }));
    }

    #[test]
    fn the_page_sees_no_folders() {
        let v = Exe::of(PathBuf::from("C:/somewhere/private/target/release/bot.exe"), 5).view();
        assert_eq!(v["file"], "bot.exe");
        assert!(!v.to_string().contains("private"));
    }

    /// A bot in memory: it stops and starts when wanted, and is on its server after a start.
    struct Fake {
        id: String,
        desired: watch::Sender<bool>,
        look: Mutex<Look>,
        busy: Option<String>,
        comes_back: bool,
        records: Mutex<Vec<String>>,
    }

    impl Bot for Fake {
        fn id(&self) -> String {
            self.id.clone()
        }
        fn name(&self) -> String {
            self.id.clone()
        }
        fn look(&self) -> Look {
            lock(&self.look).clone()
        }
        fn desired(&self) -> &watch::Sender<bool> {
            &self.desired
        }
        fn removed(&self) -> bool {
            false
        }
        fn log(&self, _: &'static str, _: String) {}
        fn record(&self, kind: &str, state: &str, _: &str) {
            lock(&self.records).push(format!("{kind} {state}"));
        }
        fn audit(&self, _: &str, action: &str, _: &str) {
            lock(&self.records).push(action.to_string());
        }
        async fn connect(&self) -> Result<(), String> {
            lock(&self.look).state = "online".into();
            Ok(())
        }
        fn busy(&self) -> Option<String> {
            self.busy.clone()
        }
    }

    fn fake(id: &str, path: &str, busy: Option<&str>, comes_back: bool) -> Arc<Fake> {
        let look = Look { running: true, reachable: true, since: Some(1), state: "online".into(), wanted_on: true, exe: Some(Exe::of(path.into(), 5000)), ..Look::default() };
        let bot = Arc::new(Fake { id: id.into(), desired: watch::channel(true).0, look: Mutex::new(look), busy: busy.map(Into::into), comes_back, records: Mutex::default() });
        let (b, mut rx) = (bot.clone(), bot.desired.subscribe());
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                let on = *rx.borrow_and_update();
                let mut l = lock(&b.look);
                (l.running, l.reachable, l.stopped) = (on, on, !on);
                l.state = if on && b.comes_back { "online".into() } else { String::new() };
                l.exe = on.then(|| Exe::of("t/release/bot.exe".into(), 6000));
            }
        });
        bot
    }

    /// The build on disk is the module's too: one of these tests at a time.
    static ONE_ROLLOUT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Both rollouts in one test: there is one rollout at a time in a panel, and the state is the module's.
    #[tokio::test(start_paused = true)]
    async fn a_rollout_goes_bot_by_bot_and_ends_at_the_first_that_stays_away() {
        let _one = ONE_ROLLOUT.lock().await;
        *lock(&BIN) = Bin { path: "t/release/bot.exe".into(), exists: true, built: Some(1000), debug: false };
        let old = "t/release/bot.before-x.exe";
        let bots = [fake("ro-b", old, None, true), fake("ro-a", old, None, true), fake("ro-c", old, Some("somebody plays through it"), true), fake("ro-new", "t/release/bot.exe", None, true)];
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert_eq!(rollout_start(&bots, "ann", None, false, |text, bad| tx.send((text, bad)).unwrap()), Ok(2));
        assert_eq!(rollout_start(&bots, "ann", None, false, |_, _| {}).unwrap_err(), "a rollout is already running");
        assert_eq!(rx.await.unwrap(), ("done: 2 restarted on the new build, 1 left as they were".to_string(), false));
        let v = rollout_view();
        let rows: Vec<_> = v["plan"].as_array().unwrap().iter().map(|r| format!("{} {} {}", r["id"], r["state"], r["note"]).replace('"', "")).collect();
        assert_eq!(rows, ["ro-a done back on its server", "ro-b done back on its server", "ro-c skipped somebody plays through it"]);
        assert!(lock(&bots[3].records).is_empty(), "the one on the new build was left alone");

        let bots = [fake("ro-1", old, None, false), fake("ro-2", old, None, true)];
        let (tx, rx) = tokio::sync::oneshot::channel();
        rollout_start(&bots, "ann", None, false, |text, bad| tx.send((text, bad)).unwrap()).unwrap();
        let (text, bad) = rx.await.unwrap();
        assert!(bad && text.contains("ro-1: restarted, but not back"), "{text}");
        assert!(lock(&bots[1].records).is_empty(), "a bad build reaches one bot");
        assert!(*bots[0].desired.borrow(), "never left stopped");
    }

    /// The owner presses stop on a bot the rollout is just restarting: it stays stopped, and the next one goes on.
    #[tokio::test(start_paused = true)]
    async fn a_bot_stopped_by_hand_during_its_restart_stays_stopped() {
        let _one = ONE_ROLLOUT.lock().await;
        *lock(&BIN) = Bin { path: "t/release/bot.exe".into(), exists: true, built: Some(1000), debug: false };
        let old = "t/release/bot.before-x.exe";
        // while it is stopping
        let bot = fake("hand-1", old, None, true);
        let (b, mut rx) = (bot.clone(), bot.desired.subscribe());
        tokio::spawn(async move {
            rx.changed().await.unwrap();
            b.desired.send_replace(false);
        });
        assert!(matches!(restart_one(&*bot, "ann").await, Ok(Ended::Left("stopped by hand meanwhile"))));
        assert!(!*bot.desired.borrow());
        // while it is getting back on its server
        let bot = fake("hand-2", old, None, false);
        let b = bot.clone();
        tokio::spawn(async move {
            sleep(Duration::from_secs(60)).await;
            on_step(&b, &Step::Stopping);
            b.desired.send_replace(false);
        });
        assert!(matches!(restart_one(&*bot, "ann").await, Ok(Ended::Left("stopped by hand meanwhile"))));
        // taken off its server, not stopped
        let bot = fake("hand-3", old, None, false);
        let b = bot.clone();
        tokio::spawn(async move {
            sleep(Duration::from_secs(60)).await;
            lock(&b.look).wanted_on = false;
        });
        assert!(matches!(restart_one(&*bot, "ann").await, Ok(Ended::Done(note)) if note.contains("by hand")));
        // ended by itself: that is the build's doing
        let bot = fake("hand-4", old, None, false);
        let b = bot.clone();
        tokio::spawn(async move {
            sleep(Duration::from_secs(60)).await;
            b.desired.send_replace(false);
        });
        assert!(restart_one(&*bot, "ann").await.is_err());
    }

    #[tokio::test]
    async fn off_its_server_is_counted_from_the_start_and_never_against_a_wish() {
        let bot = fake("track-1", "x", None, true);
        on_step(&bot, &Step::Attached);
        assert!(seen("track-1").off_for_ms.is_some(), "wanted on its server, not seen there yet");
        assert_eq!(observe(&*bot, "online", ""), Some(true));
        assert!(seen("track-1").off_for_ms.is_none());
        assert_eq!(observe(&*bot, "online", ""), None);
        observe(&*bot, "reconnecting", "");
        assert!(seen("track-1").off_for_ms.is_some());
        manual_disconnect("track-1");
        assert_eq!(observe(&*bot, "disconnected", ""), Some(false));
        assert!(seen("track-1").off_for_ms.is_none());
        assert_eq!(*lock(&bot.records), ["process attached", "state online", "state reconnecting", "state disconnected"]);
    }

    /// Orbi's triage restarts a bot that is stuck off its server every few minutes: that must not start the
    /// count again, or the owner never hears of it.
    #[tokio::test]
    async fn a_restart_does_not_end_the_time_off_the_server() {
        let bot = fake("track-3", "x", None, true);
        on_step(&bot, &Step::Attached);
        track("track-3", |t| t.off_since = Some(now_ms() - 300_000));
        let started = Step::Started { pid: None, program: "a/bot.exe".into() };
        on_step(&bot, &Step::Stopped { how: String::new() });
        on_step(&bot, &started);
        assert!(seen("track-3").off_for_ms.unwrap() >= 300_000);
        // stopped for the night and started again: counted from now
        on_step(&bot, &Step::Stopped { how: String::new() });
        track("track-3", |t| t.stopped_at = Some(now_ms() - 8 * 3_600_000));
        on_step(&bot, &started);
        assert!(seen("track-3").off_for_ms.unwrap() < 60_000);
    }

    #[tokio::test]
    async fn waiting_is_recorded_once_and_a_start_clears_it() {
        let bot = fake("track-2", "x", None, true);
        let wait = Step::Waiting { why: "bot.exe is not there".into(), missing: true };
        on_step(&bot, &wait);
        on_step(&bot, &wait);
        assert!(seen("track-2").missing && seen("track-2").down_for_ms.is_some());
        on_step(&bot, &Step::Started { pid: None, program: "a/bot.exe".into() });
        assert!(!seen("track-2").missing && seen("track-2").down_for_ms.is_none());
        assert_eq!(*lock(&bot.records), ["process waiting", "process started"]);
    }

    const LIMIT: u64 = 600_000;

    fn up_facts() -> Facts {
        Facts { who: "main (Steve)".into(), server: "play.example.net".into(), desired: true, running: true, online: true, ..Facts::default() }
    }

    #[test]
    fn each_rule_fires_past_its_limit_only() {
        assert!(trouble("Bots", &up_facts(), LIMIT).is_empty());
        let mut f = up_facts();
        f.seen.off_for_ms = Some(599_000);
        assert!(trouble("Bots", &f, LIMIT).is_empty());
        f.seen.off_for_ms = Some(720_000);
        f.seen.off_reason = "You have lost connection to the server.".into();
        let c = trouble("Bots", &f, LIMIT);
        assert_eq!(c[0], ("offline", "**Bots: offline** main (Steve) has been off play.example.net for 12 min. Last disconnect: You have lost connection to the server.".to_string()));

        let mut f = up_facts();
        f.running = false;
        f.seen.down_for_ms = Some(900_000);
        f.seen.missing = true;
        assert!(trouble("Bots", &f, LIMIT)[0].1.contains("its program is missing"));
        f.desired = false;
        assert!(trouble("Bots", &f, LIMIT).is_empty(), "stopped on purpose is no alert");
        f.seen.failed = Some("no account chosen".into());
        assert_eq!(trouble("Bots", &f, LIMIT)[0].0, "failed", "told at once, though it is not wanted any more");

        let mut f = up_facts();
        f.seen.crashes_10min = 3;
        f.exit = "exit code 101".into();
        let c = trouble("Bots", &f, LIMIT);
        assert_eq!(c[0].0, "crashloop");
        assert!(c.iter().all(|(_, t)| t.chars().all(|c| (c as u32) < 0x2000)), "no emoji");
    }

    #[test]
    fn an_episode_goes_on_through_a_restart() {
        let mut e = Episodes::default();
        let up = up_facts();
        let away = Facts { online: false, ..up_facts() };
        let off = vec![("offline", "off".to_string())];
        assert_eq!(e.step("Bots", "a", off.clone(), &away, 1_000), ["off"]);
        // being restarted: nothing to say yet, and it is the same spell afterwards
        assert!(e.step("Bots", "a", vec![], &Facts { running: false, ..away.clone() }, 16_000).is_empty());
        assert!(e.step("Bots", "a", off.clone(), &away, 31_000).is_empty());
        assert_eq!(e.step("Bots", "a", vec![], &up, 46_000), ["**Bots: back online** main (Steve) is on its server again."]);
    }

    #[test]
    fn an_episode_that_began_in_the_quiet_time_is_still_told() {
        let mut e = Episodes::default();
        let (up, away) = (up_facts(), Facts { online: false, ..up_facts() });
        let off = vec![("offline", "off".to_string())];
        assert_eq!(e.step("Bots", "a", off.clone(), &away, 1_000), ["off"]);
        assert_eq!(e.step("Bots", "a", vec![], &up, 300_000).len(), 1);
        assert!(e.step("Bots", "a", off.clone(), &away, 1_200_000).is_empty());
        assert!(e.step("Bots", "a", off.clone(), &away, REPEAT_MS).is_empty());
        assert_eq!(e.step("Bots", "a", off.clone(), &away, 1_000 + REPEAT_MS), ["off"], "still off when the quiet time is over");
        assert!(e.step("Bots", "a", off, &away, 9 * REPEAT_MS).is_empty(), "once");
        // cannot start for another reason: told at once
        let failed = |why: &str| vec![("failed", why.to_string())];
        assert_eq!(e.step("Bots", "c", failed("no server"), &away, 1_000), ["no server"]);
        assert!(e.step("Bots", "c", vec![], &up, 2_000).is_empty());
        assert!(e.step("Bots", "c", failed("no server"), &away, 3_000).is_empty());
        assert_eq!(e.step("Bots", "c", failed("no account"), &away, 4_000), ["no account"]);
        assert!(e.step("Bots", "c", failed("no account"), &away, 5_000).is_empty());
        // rejoins that fail one after the other
        assert!(e.tell_rejoin("a", 1_000) && !e.tell_rejoin("a", 2_000) && e.tell_rejoin("b", 2_000) && e.tell_rejoin("a", 1_000 + REPEAT_MS));
    }

    #[test]
    fn one_alert_per_episode_and_a_line_when_it_is_over() {
        let mut e = Episodes::default();
        let up = up_facts();
        let off = vec![("offline", "off".to_string())];
        assert_eq!(e.step("Bots", "a", off.clone(), &up, 1_000), ["off"]);
        assert!(e.step("Bots", "a", off.clone(), &up, 20_000).is_empty());
        assert_eq!(e.step("Bots", "a", vec![], &up, 40_000), ["**Bots: back online** main (Steve) is on its server again."]);
        // off again soon after: not alerted again within the repeat time, nor its end
        assert!(e.step("Bots", "a", off.clone(), &up, 60_000).is_empty());
        assert!(e.step("Bots", "a", vec![], &up, 70_000).is_empty());
        assert_eq!(e.step("Bots", "a", off.clone(), &up, 1_000 + REPEAT_MS + 1), ["off"]);
        // the owner stops it: the episode is over, but it is not back
        let down = Facts { running: false, online: false, ..up };
        assert!(e.step("Bots", "a", vec![], &down, 2_000 + REPEAT_MS).is_empty());
    }
}
