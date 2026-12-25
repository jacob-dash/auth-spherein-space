//! Runs bots as child processes and keeps them running: one [`run`] task per bot, for its whole life.
//! Shared by the panels that supervise bots (the noo panel and Orbi). What differs between them (how a bot's
//! command line is made, what the page and the history are told) is behind [`Unit`]. Needs sphere_proc.rs next
//! to it, tokio, tokio-util and reqwest. Written for edition 2021.
//!
//! - It follows `desired`: start when it turns true, stop when it turns false.
//! - A bot that already answers on its management port (started by an earlier panel) is attached to, not started
//!   twice, so a panel restart costs no bot its place.
//! - Only a refusal that needs a person ([`Refused::Never`]: no account chosen, a setting missing) ends the
//!   trying. A program file that is not there (a deploy has renamed it away) is looked for every
//!   [`LOOK_AGAIN`]; everything else (a half-copied file, a locked folder, the network) is tried again with the
//!   same growing wait as a crash.
//! - Stopping: asked over the API, then by closing stdin, then ended.
#![allow(dead_code)]

use crate::sphere_proc::{self as proc, Port};
use std::future::Future;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::Child;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

/// A bot's exit code for "shut down on purpose, do not start me again" (ZenithProxy's; meridian-proxy keeps it).
pub const EXIT_STOPPED: i32 = 69;
/// How often a missing program is looked for.
pub const LOOK_AGAIN: Duration = Duration::from_secs(5);
/// How long an attached bot may give no answer while its process still holds the port. On a PC at 100% CPU a
/// healthy bot can miss several polls in a row; ending it would cost its place for nothing.
const SILENT_LIMIT: Duration = Duration::from_secs(90);

/// Where a bot's management API is, and the program it runs.
#[derive(Clone)]
pub struct Target {
    pub port: u16,
    pub base_url: String,
    pub token: String,
    /// The configured program; None: the panel has none to run.
    pub program: Option<PathBuf>,
}

impl Target {
    fn status_url(&self) -> String {
        format!("{}/api/v1/status", self.base_url)
    }
}

/// Why a bot was not started.
#[derive(Debug)]
pub enum Refused {
    /// The program file is not there: started as soon as it is.
    NotThere(String),
    /// May pass by itself (the network, a file in use): tried again after a growing wait.
    Later(String),
    /// Needs a person: the bot stays stopped until it is started by hand.
    Never(String),
}

/// What the supervisor says about a bot as it goes, for the page, the history and the alerts.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Starting,
    Started { pid: Option<u32>, program: PathBuf },
    /// Running already, started by an earlier panel: no child handle, no stdout.
    Attached,
    Stopping,
    /// Asked to stop, or it shut itself down on purpose.
    Stopped { how: String },
    /// Gone by itself; started again in `wait` seconds.
    Crashed { how: String, wait: u64 },
    /// It asked to be started again (exit 0 after a proper run).
    Again,
    /// Could not be started, and is tried again: `missing` when the program file is not there.
    Waiting { why: String, missing: bool },
    /// Could not be started and is not tried again.
    Failed { why: String },
}

/// One bot, as its panel holds it.
pub trait Unit: Send + Sync + 'static {
    fn target(&self) -> Target;
    fn http(&self) -> &reqwest::Client;
    /// Whether the bot should be running. The supervisor sets it to false when the bot stopped on purpose.
    fn desired(&self) -> &watch::Sender<bool>;
    /// Cancelled when the bot is removed from the panel.
    fn cancel(&self) -> &CancellationToken;
    /// Where lines for the bot's stdin go while the panel holds it.
    fn stdin(&self) -> &Mutex<Option<mpsc::UnboundedSender<String>>>;
    /// A line for the bot's console: `src` is `panel`, `out` or `err`.
    fn log(&self, src: &'static str, text: String);
    /// Starts the process, all three pipes open; also the program that was started.
    fn spawn(&self) -> impl Future<Output = Result<(Child, PathBuf), Refused>> + Send;
    fn step(&self, step: Step);
}

/// What an error of the system's own spawn call means: only a missing program is waited for, the rest is retried.
pub fn spawn_error(program: &std::path::Path, e: &std::io::Error) -> Refused {
    let name = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // a bare name is looked up on PATH, so only a path can be said to be missing
    if program.components().count() > 1 && !program.exists() {
        Refused::NotThere(format!("{name} is not there (a new build being put in place?)"))
    } else {
        Refused::Later(format!("{name}: {e}"))
    }
}

async fn wait_desired(rx: &mut watch::Receiver<bool>, want: bool) {
    if rx.wait_for(|d| *d == want).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// The bot is not wanted running any more. Told only when it changes: a restart waiting for the stop would take
/// a second `false` for somebody pressing stop.
fn not_wanted<U: Unit>(unit: &U) {
    unit.desired().send_if_modified(|d| std::mem::replace(d, false));
}

/// Waits before the next try. False: the bot was removed.
async fn pause<U: Unit>(unit: &U, rx: &mut watch::Receiver<bool>, wait: Duration) -> bool {
    tokio::select! {
        _ = unit.cancel().cancelled() => return false,
        _ = wait_desired(rx, false) => unit.step(Step::Stopped { how: String::new() }),
        _ = sleep(wait) => {}
    }
    true
}

/// One task per managed bot, for its whole life.
pub async fn run<U: Unit>(unit: Arc<U>) {
    let mut rx = unit.desired().subscribe();
    let mut backoff = 2u64;
    // the last reason for waiting that was logged: said once, not at every look
    let mut said = String::new();
    loop {
        tokio::select! {
            _ = unit.cancel().cancelled() => return,
            _ = wait_desired(&mut rx, true) => {}
        }
        let target = unit.target();
        if answers(unit.http(), &target).await {
            attached(&*unit, &target, &mut rx).await;
            continue;
        }
        // a hung copy still holding the management port would make this start fail (or run twice)
        if let Some(program) = &target.program {
            let url = target.status_url();
            let found = tokio::select! {
                _ = unit.cancel().cancelled() => return,
                _ = wait_desired(&mut rx, false) => {
                    unit.step(Step::Stopped { how: String::new() });
                    continue;
                }
                found = proc::clear_port(unit.http(), target.port, &url, program) => found,
            };
            match found {
                Port::Free => {}
                Port::Cleared(pid) => unit.log("panel", format!("a hung copy (pid {pid}) held the management port and gave no answer: ended it")),
                Port::Held(_, why) => {
                    let wait = proc::delay(false, Duration::ZERO, &mut backoff);
                    unit.log("panel", format!("management port {} is taken: {why}; trying again in {wait}s", target.port));
                    unit.step(Step::Waiting { why: format!("port {} taken", target.port), missing: false });
                    if !pause(&*unit, &mut rx, Duration::from_secs(wait)).await {
                        return;
                    }
                    continue;
                }
            }
        }
        unit.step(Step::Starting);
        let (mut child, program) = match unit.spawn().await {
            Ok(c) => c,
            Err(Refused::Never(why)) => {
                unit.log("panel", format!("could not start: {why}"));
                not_wanted(&*unit);
                unit.step(Step::Failed { why });
                continue;
            }
            Err(refused) => {
                let (why, missing, wait) = match refused {
                    Refused::NotThere(why) => (why, true, LOOK_AGAIN),
                    Refused::Later(why) | Refused::Never(why) => (why, false, Duration::from_secs(proc::delay(false, Duration::ZERO, &mut backoff))),
                };
                if missing && said != why {
                    unit.log("panel", format!("could not start: {why}; starting once it is there"));
                } else if !missing {
                    unit.log("panel", format!("could not start: {why}; trying again in {}s", wait.as_secs()));
                }
                said = why.clone();
                unit.step(Step::Waiting { why, missing });
                if !pause(&*unit, &mut rx, wait).await {
                    return;
                }
                continue;
            }
        };
        said.clear();
        let started = Instant::now();

        let (tx, mut lines) = mpsc::unbounded_channel::<String>();
        *unit.stdin().lock().unwrap_or_else(PoisonError::into_inner) = Some(tx);
        if let Some(mut stdin) = child.stdin.take() {
            // Ends, and so closes the child's stdin, when the sender is dropped.
            tokio::spawn(async move {
                while let Some(line) = lines.recv().await {
                    if stdin.write_all(format!("{line}\n").as_bytes()).await.is_err() || stdin.flush().await.is_err() {
                        break;
                    }
                }
            });
        }
        pump(unit.clone(), child.stdout.take(), "out");
        pump(unit.clone(), child.stderr.take(), "err");
        unit.log("panel", format!("started (pid {})", child.id().unwrap_or(0)));
        unit.step(Step::Started { pid: child.id(), program });

        let exited = tokio::select! {
            s = child.wait() => Some(s),
            _ = unit.cancel().cancelled() => None,
            _ = wait_desired(&mut rx, false) => None,
        };
        let asked_to_stop = exited.is_none();
        let status = match exited {
            Some(s) => s,
            None => stop(&*unit, &target, &mut child).await,
        };
        *unit.stdin().lock().unwrap_or_else(PoisonError::into_inner) = None;

        let code = status.as_ref().ok().and_then(ExitStatus::code);
        let how = match (&status, code) {
            (Err(e), _) => format!("wait failed: {e}"),
            (_, Some(c)) => format!("exit code {c}"),
            (_, None) => "killed".to_string(),
        };
        if asked_to_stop || code == Some(EXIT_STOPPED) {
            // Shut down from inside (the `shutdown` command) without being asked: respect
            // that instead of fighting it.
            unit.log("panel", format!("stopped ({how})"));
            // before the step: whoever restarts the bot waits for it to be stopped, then wants it again
            if !asked_to_stop {
                not_wanted(&*unit);
            }
            unit.step(Step::Stopped { how });
            continue;
        }
        // Exit 0 asks to be started again. After a short run that is a loop: it waits like a crash.
        let asked_again = code == Some(0);
        let ran = started.elapsed();
        let wait = proc::delay(asked_again, ran, &mut backoff);
        if asked_again && ran >= proc::SHORT_RUN {
            unit.log("panel", "exited asking to be restarted, starting again".into());
            unit.step(Step::Again);
        } else {
            if asked_again {
                unit.log("panel", format!("exited asking to be restarted after only {}s, starting again in {wait}s", ran.as_secs()));
            } else {
                unit.log("panel", format!("crashed ({how}), restarting in {wait}s"));
            }
            unit.step(Step::Crashed { how, wait });
        }
        if !pause(&*unit, &mut rx, Duration::from_secs(wait)).await {
            return;
        }
    }
}

/// Whether something answers on this bot's management port with this bot's token.
pub async fn answers(http: &reqwest::Client, target: &Target) -> bool {
    let req = http.get(target.status_url()).bearer_auth(&target.token).timeout(Duration::from_secs(3)).send();
    req.await.is_ok_and(|r| r.status().is_success())
}

async fn ask_to_shut_down<U: Unit>(unit: &U, target: &Target) {
    let req = unit.http().post(format!("{}/api/v1/shutdown", target.base_url)).bearer_auth(&target.token).timeout(Duration::from_secs(3)).send();
    let _ = req.await;
}

/// When the panel stops without stopping its bots (killed, crashed, updated), they keep running, and the next
/// panel attaches to them. An attached bot has no stdout to read: its console comes from `/events`, and it is
/// stopped over the API. Returns when it has been stopped or has gone away.
async fn attached<U: Unit>(unit: &U, target: &Target, rx: &mut watch::Receiver<bool>) {
    unit.log("panel", "already running (started by an earlier panel process): attached to it".into());
    unit.step(Step::Attached);
    let mut misses = 0;
    let mut silent_since: Option<Instant> = None;
    let asked_to_stop = loop {
        tokio::select! {
            _ = unit.cancel().cancelled() => break true,
            _ = wait_desired(rx, false) => break true,
            _ = sleep(Duration::from_secs(3)) => {
                if answers(unit.http(), target).await {
                    (misses, silent_since) = (0, None);
                    continue;
                }
                misses += 1;
                let since = *silent_since.get_or_insert_with(Instant::now);
                let port = target.port;
                let alive = || tokio::task::spawn_blocking(move || proc::pid_listening_on(port).is_some());
                if misses >= 3 && (since.elapsed() >= SILENT_LIMIT || !alive().await.unwrap_or(false)) {
                    break false;
                }
            }
        }
    };
    if !asked_to_stop {
        unit.log("panel", "stopped answering; it has exited".into());
        unit.step(Step::Crashed { how: "stopped answering".into(), wait: 0 });
        return;
    }
    unit.step(Step::Stopping);
    ask_to_shut_down(unit, target).await;
    let mut gone = false;
    for _ in 0..40 {
        sleep(Duration::from_millis(500)).await;
        if tokio::net::TcpStream::connect(("127.0.0.1", target.port)).await.is_err() {
            gone = true;
            break;
        }
    }
    if !gone {
        end_leftover(unit, target).await;
    }
    unit.log("panel", "stopped".into());
    unit.step(Step::Stopped { how: String::new() });
}

/// An attached bot that did not go when asked: ended, when it is the bot's own program.
async fn end_leftover<U: Unit>(unit: &U, target: &Target) {
    let (port, program) = (target.port, target.program.clone());
    let ended = tokio::task::spawn_blocking(move || {
        let pid = proc::pid_listening_on(port)?;
        let own = proc::exe_path(pid).zip(program).is_some_and(|(exe, bin)| proc::same_program(&exe, &bin));
        (own && proc::kill(pid)).then_some(pid)
    });
    if let Ok(Some(pid)) = ended.await {
        unit.log("panel", format!("did not exit within 20s, ended it (pid {pid})"));
    }
}

/// Ask nicely over the API, then by closing stdin, then end it.
async fn stop<U: Unit>(unit: &U, target: &Target, child: &mut Child) -> std::io::Result<ExitStatus> {
    unit.step(Step::Stopping);
    ask_to_shut_down(unit, target).await;
    *unit.stdin().lock().unwrap_or_else(PoisonError::into_inner) = None;
    match timeout(Duration::from_secs(10), child.wait()).await {
        Ok(s) => s,
        Err(_) => {
            unit.log("panel", "did not exit within 10s, killing".into());
            child.kill().await?;
            child.wait().await
        }
    }
}

fn pump<U: Unit, R: AsyncRead + Unpin + Send + 'static>(unit: Arc<U>, r: Option<R>, src: &'static str) {
    let Some(r) = r else { return };
    tokio::spawn(async move {
        let mut r = BufReader::new(r);
        let mut buf = Vec::new();
        // Bytes, not `lines()`: one invalid UTF-8 sequence must not end the log.
        while let Ok(n) = r.read_until(b'\n', &mut buf).await {
            if n == 0 {
                break;
            }
            let text = strip_ansi(String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']));
            if !text.is_empty() {
                unit.log(src, text);
            }
            buf.clear();
        }
    });
}

/// Drop terminal escape sequences (colors, cursor moves) so the web console shows plain text.
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        if chars.peek() == Some(&'[') {
            chars.next();
            // CSI: parameters, then one final byte in @..~
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else {
            chars.next();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::process::Stdio;

    /// A bot whose spawns are scripted: each start takes the next answer (then `Never`).
    struct Fake {
        port: u16,
        http: reqwest::Client,
        desired: watch::Sender<bool>,
        cancel: CancellationToken,
        stdin: Mutex<Option<mpsc::UnboundedSender<String>>>,
        answers: Mutex<VecDeque<Result<i32, Refused>>>,
        steps: mpsc::UnboundedSender<Step>,
    }

    impl Unit for Fake {
        fn target(&self) -> Target {
            Target { port: self.port, base_url: format!("http://127.0.0.1:{}", self.port), token: "t".into(), program: None }
        }
        fn http(&self) -> &reqwest::Client {
            &self.http
        }
        fn desired(&self) -> &watch::Sender<bool> {
            &self.desired
        }
        fn cancel(&self) -> &CancellationToken {
            &self.cancel
        }
        fn stdin(&self) -> &Mutex<Option<mpsc::UnboundedSender<String>>> {
            &self.stdin
        }
        fn log(&self, _: &'static str, _: String) {}
        async fn spawn(&self) -> Result<(Child, PathBuf), Refused> {
            let next = self.answers.lock().unwrap().pop_front().unwrap_or(Err(Refused::Never("the script is over".into())));
            let code = next?;
            // a program that exits with `code` (negative: one that waits for its stdin to close)
            let mut cmd = if cfg!(windows) {
                let mut c = tokio::process::Command::new("cmd");
                if code < 0 { c.args(["/d", "/c", "findstr x"]) } else { c.args(["/d", "/c", &format!("exit {code}")]) };
                c
            } else {
                let mut c = tokio::process::Command::new("sh");
                if code < 0 { c.args(["-c", "cat >/dev/null"]) } else { c.args(["-c", &format!("exit {code}")]) };
                c
            };
            let child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn();
            child.map(|c| (c, PathBuf::from("bot"))).map_err(|e| Refused::Never(e.to_string()))
        }
        fn step(&self, step: Step) {
            let _ = self.steps.send(step);
        }
    }

    fn start(answers: Vec<Result<i32, Refused>>) -> (Arc<Fake>, mpsc::UnboundedReceiver<Step>) {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (tx, rx) = mpsc::unbounded_channel();
        let unit = Arc::new(Fake {
            port,
            http: reqwest::Client::new(),
            desired: watch::channel(true).0,
            cancel: CancellationToken::new(),
            stdin: Mutex::new(None),
            answers: Mutex::new(answers.into()),
            steps: tx,
        });
        tokio::spawn(run(unit.clone()));
        (unit, rx)
    }

    /// The next step that is not just "starting".
    async fn next(rx: &mut mpsc::UnboundedReceiver<Step>) -> Step {
        loop {
            match timeout(Duration::from_secs(30), rx.recv()).await.expect("a step in time").expect("the supervisor is running") {
                Step::Starting => {}
                s => return s,
            }
        }
    }

    #[tokio::test]
    async fn it_goes_on_trying_until_the_bot_starts() {
        let (unit, mut rx) = start(vec![Err(Refused::Later("the file is in use".into())), Err(Refused::NotThere("bot is not there".into())), Ok(-1)]);
        assert_eq!(next(&mut rx).await, Step::Waiting { why: "the file is in use".into(), missing: false });
        assert!(*unit.desired.borrow(), "still wanted");
        assert_eq!(next(&mut rx).await, Step::Waiting { why: "bot is not there".into(), missing: true });
        assert!(matches!(next(&mut rx).await, Step::Started { .. }));
        assert!(*unit.desired.borrow());
        unit.cancel.cancel();
    }

    #[tokio::test]
    async fn only_what_needs_a_person_ends_the_trying() {
        let (unit, mut rx) = start(vec![Err(Refused::Never("no account chosen".into())), Ok(-1)]);
        assert_eq!(next(&mut rx).await, Step::Failed { why: "no account chosen".into() });
        assert!(!*unit.desired.borrow());
        // started by hand after the person has fixed it
        unit.desired.send_replace(true);
        assert!(matches!(next(&mut rx).await, Step::Started { .. }));
        unit.cancel.cancel();
    }

    #[tokio::test]
    async fn a_crash_is_started_again_and_a_stop_on_purpose_is_not() {
        let (unit, mut rx) = start(vec![Ok(3), Ok(EXIT_STOPPED)]);
        assert!(matches!(next(&mut rx).await, Step::Started { .. }));
        assert_eq!(next(&mut rx).await, Step::Crashed { how: "exit code 3".into(), wait: 2 });
        assert!(matches!(next(&mut rx).await, Step::Started { .. }));
        assert_eq!(next(&mut rx).await, Step::Stopped { how: "exit code 69".into() });
        assert!(!*unit.desired.borrow());
        unit.cancel.cancel();
    }

    /// A restart is "stop", then "start" once it is stopped. The supervisor must not say "not wanted" again
    /// in between: the panels take that for somebody pressing stop, and the bot stayed down.
    #[tokio::test]
    async fn a_stop_that_was_asked_for_is_not_announced_again() {
        let (unit, mut rx) = start(vec![Ok(-1), Ok(-1)]);
        assert!(matches!(next(&mut rx).await, Step::Started { .. }));
        unit.desired.send_replace(false);
        let seen = unit.desired.subscribe();
        assert_eq!(next(&mut rx).await, Step::Stopping);
        assert!(matches!(next(&mut rx).await, Step::Stopped { .. }));
        assert!(!seen.has_changed().unwrap());
        unit.desired.send_replace(true);
        assert!(matches!(next(&mut rx).await, Step::Started { .. }), "wanted again right after the stop: started");
        unit.cancel.cancel();
    }

    #[test]
    fn a_missing_program_is_told_from_a_broken_one() {
        let e = std::io::Error::from(std::io::ErrorKind::NotFound);
        let dir = std::env::temp_dir();
        assert!(matches!(spawn_error(&dir.join("no-such-bot-program.exe"), &e), Refused::NotThere(_)));
        let here = std::env::current_exe().unwrap();
        assert!(matches!(spawn_error(&here, &std::io::Error::from(std::io::ErrorKind::PermissionDenied)), Refused::Later(_)));
        // no folders in what the page shows
        let Refused::NotThere(text) = spawn_error(&dir.join("x").join("bot.exe"), &e) else { panic!() };
        assert!(text.starts_with("bot.exe "), "{text}");
    }

    #[test]
    fn strips_colors_and_keeps_text() {
        assert_eq!(strip_ansi("\u{1b}[31;1mred\u{1b}[0m plain"), "red plain");
        assert_eq!(strip_ansi("no escapes [x]"), "no escapes [x]");
        assert_eq!(strip_ansi("\u{1b}[2K\u{1b}[1Gprompt"), "prompt");
    }
}
