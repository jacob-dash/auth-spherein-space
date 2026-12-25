//! What the operating system knows about a bot's process, and clearing a bot's management port before a start.
//! Shared by the panels that supervise bots (the noo panel and Orbi); used by sphere_supervisor.rs and
//! sphere_fleet.rs. Needs tokio, reqwest and, on Windows, windows-sys (Foundation, IpHelper, WinSock,
//! ProcessStatus, Threading). Written for edition 2021.
//!
//! - Which process listens on a loopback port, its memory, program file and start time: read-only.
//! - An exit 0 ("start me again") after a short run is a loop, not a request: it backs off like a crash. Only a
//!   run of [`SHORT_RUN`] or more starts again after 1 s (and resets the backoff).
//! - Before a start, the bot's management port must be free. A copy that holds it but gives no HTTP answer at all
//!   (hung; an attached one that "stopped answering" may be that) is ended when it is the bot's own program
//!   (`x.exe`, or a renamed `x.before-*.exe`). Anything else on the port (another program, or a copy that answers,
//!   if only with 401) is left alone and the start waits like a crash.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

/// The process listening on this loopback TCP port, if any.
pub fn pid_listening_on(port: u16) -> Option<u32> {
    imp::pid_listening_on(port)
}

/// The process's resident memory (its working set on Windows, VmRSS on Linux), in bytes.
pub fn memory(pid: u32) -> Option<u64> {
    imp::memory(pid)
}

/// The program file the process runs.
pub fn exe_path(pid: u32) -> Option<PathBuf> {
    imp::exe_path(pid)
}

/// When the process started, in Unix seconds.
pub fn started(pid: u32) -> Option<u64> {
    imp::started(pid)
}

/// A run shorter than this counts as a failed start, whatever the exit code.
pub const SHORT_RUN: Duration = Duration::from_secs(60);
pub const MAX_BACKOFF: u64 = 60;

/// Seconds to wait before the next start, moving `backoff` on (it starts at 2).
pub fn delay(asked_again: bool, ran: Duration, backoff: &mut u64) -> u64 {
    if ran >= SHORT_RUN {
        *backoff = 2;
        if asked_again {
            return 1;
        }
    }
    let wait = *backoff;
    *backoff = (*backoff * 2).min(MAX_BACKOFF);
    wait
}

/// Whether `holder` runs the same program as `bin`: same file name, or a renamed rollback copy of it
/// (`<stem>.before-<change>.exe`), case-insensitive.
pub fn same_program(holder: &Path, bin: &Path) -> bool {
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase());
    let (Some(h), Some(b)) = (name(holder), name(bin)) else { return false };
    if h == b {
        return true;
    }
    let stem = b.strip_suffix(".exe").unwrap_or(&b);
    h.strip_prefix(stem).is_some_and(|rest| rest.starts_with(".before-"))
}

/// Whether anything gives an HTTP answer (any status) at `url` within `wait`. A hung process still has its port
/// accept connections (the OS does that) but never answers.
pub async fn answers_http(http: &reqwest::Client, url: &str, wait: Duration) -> bool {
    http.get(url).timeout(wait).send().await.is_ok()
}

/// Ends a process. True when it was ended (or was already gone).
pub fn kill(pid: u32) -> bool {
    imp::kill(pid)
}

/// What [`clear_port`] found.
#[derive(Debug, PartialEq)]
pub enum Port {
    /// Nothing listens: start.
    Free,
    /// A hung copy of the instance's program held it and was killed: start.
    Cleared(u32),
    /// Held by something that answers, or by another program: do not start a second copy now.
    Held(u32, String),
}

/// How long the bot's own program must give no answer before it is taken for hung: on a PC at full load a healthy
/// one misses an answer or two.
const HUNG: Duration = Duration::from_secs(30);

/// Makes sure nothing hung holds `port` before an instance is started on it (see the module notes). Takes up to
/// [`HUNG`] and a little when something silent does.
pub async fn clear_port(http: &reqwest::Client, port: u16, url: &str, bin: &Path) -> Port {
    let Some(pid) = pid_listening_on(port) else { return Port::Free };
    if answers_http(http, url, Duration::from_secs(3)).await {
        return Port::Held(pid, format!("pid {pid} answers on it (another copy or another instance)"));
    }
    let exe = exe_path(pid);
    if !exe.as_deref().is_some_and(|e| same_program(e, bin)) {
        let what = exe.as_deref().and_then(Path::file_name).map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "?".into());
        return Port::Held(pid, format!("pid {pid} ({what}) holds it and is not this instance's program"));
    }
    let silent = tokio::time::Instant::now();
    while silent.elapsed() < HUNG {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if pid_listening_on(port) != Some(pid) {
            return Port::Held(pid, format!("pid {pid} just left it"));
        }
        if answers_http(http, url, Duration::from_secs(3)).await {
            return Port::Held(pid, format!("pid {pid} answers on it, slowly"));
        }
    }
    if !kill(pid) {
        return Port::Held(pid, format!("pid {pid} is hung and could not be ended"));
    }
    for _ in 0..20 {
        if pid_listening_on(port).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Port::Cleared(pid)
}

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, MIB_TCP_STATE_LISTEN, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER};
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};

    /// A process handle that is closed when dropped.
    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from OpenProcess and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn open(pid: u32) -> Option<Handle> {
        // SAFETY: plain call; a null handle means it failed.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        (!h.is_null()).then_some(Handle(h))
    }

    pub fn pid_listening_on(port: u16) -> Option<u32> {
        let mut size: u32 = 0;
        // SAFETY: a null buffer asks for the size needed.
        unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, u32::from(AF_INET), TCP_TABLE_OWNER_PID_LISTENER, 0) };
        // the table can grow between the two calls
        for _ in 0..3 {
            let mut buf = vec![0u64; (size as usize).div_ceil(8) + 64];
            let mut len = (buf.len() * 8) as u32;
            // SAFETY: buf is len bytes, 8-aligned (MIB_TCPTABLE_OWNER_PID needs 4).
            let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut len, 0, u32::from(AF_INET), TCP_TABLE_OWNER_PID_LISTENER, 0) };
            if rc == 122 {
                // ERROR_INSUFFICIENT_BUFFER
                size = len;
                continue;
            }
            if rc != 0 {
                return None;
            }
            let base = buf.as_ptr().cast::<u8>();
            // SAFETY: the table starts with its row count, then that many rows (which the call
            // wrote within len bytes).
            let n = unsafe { base.cast::<u32>().read() } as usize;
            let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            if 4 + n * row_size > len as usize {
                return None;
            }
            for i in 0..n {
                // SAFETY: in bounds by the check above; rows follow the 4-byte count.
                let row = unsafe { base.add(4 + i * row_size).cast::<MIB_TCPROW_OWNER_PID>().read_unaligned() };
                let local = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                if local == port && row.dwState == MIB_TCP_STATE_LISTEN as u32 {
                    return Some(row.dwOwningPid);
                }
            }
            return None;
        }
        None
    }

    pub fn memory(pid: u32) -> Option<u64> {
        let h = open(pid)?;
        // SAFETY: zeroed is a valid PROCESS_MEMORY_COUNTERS; cb says how big it is.
        let mut c: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
        c.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        // SAFETY: h is an open process handle; c is cb bytes.
        let ok = unsafe { K32GetProcessMemoryInfo(h.0, &mut c, c.cb) };
        (ok != 0).then_some(c.WorkingSetSize as u64)
    }

    pub fn exe_path(pid: u32) -> Option<PathBuf> {
        let h = open(pid)?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: buf holds len UTF-16 units; len is updated to what was written.
        let ok = unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
        (ok != 0).then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize])))
    }

    pub fn started(pid: u32) -> Option<u64> {
        let h = open(pid)?;
        let zero = || FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut created, mut exited, mut kernel, mut user) = (zero(), zero(), zero(), zero());
        // SAFETY: h is an open process handle; the four out-parameters are valid FILETIMEs.
        let ok = unsafe { GetProcessTimes(h.0, &mut created, &mut exited, &mut kernel, &mut user) };
        if ok == 0 {
            return None;
        }
        // 100 ns ticks since 1601-01-01
        let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        (ticks / 10_000_000).checked_sub(11_644_473_600)
    }

    pub fn kill(pid: u32) -> bool {
        // SAFETY: plain calls on a handle we opened and close once.
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
            if h.is_null() {
                return false;
            }
            let ok = TerminateProcess(h, 1) != 0;
            if ok {
                WaitForSingleObject(h, 5000);
            }
            CloseHandle(h);
            ok
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::PathBuf;

    pub fn pid_listening_on(port: u16) -> Option<u32> {
        // /proc/net/tcp: the listening socket's inode, then the process holding it
        let hex = format!(":{port:04X}");
        let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
        let inode = table.lines().skip(1).find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() > 9 && f[1].ends_with(&hex) && f[3] == "0A").then(|| f[9].to_string())
        })?;
        let want = format!("socket:[{inode}]");
        for entry in std::fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else { continue };
            if fds.flatten().any(|fd| std::fs::read_link(fd.path()).is_ok_and(|t| t.to_string_lossy() == want)) {
                return Some(pid);
            }
        }
        None
    }

    pub fn memory(pid: u32) -> Option<u64> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let kb: u64 = status.lines().find_map(|l| l.strip_prefix("VmRSS:"))?.trim().trim_end_matches("kB").trim().parse().ok()?;
        Some(kb * 1024)
    }

    pub fn exe_path(pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }

    pub fn started(pid: u32) -> Option<u64> {
        let t = std::fs::metadata(format!("/proc/{pid}")).ok()?.modified().ok()?;
        t.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
    }

    pub fn kill(pid: u32) -> bool {
        std::process::Command::new("kill").args(["-9", &pid.to_string()]).status().is_ok_and(|s| s.success())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_zero_after_a_long_run_restarts_at_once() {
        let mut b = 16;
        assert_eq!(delay(true, Duration::from_secs(600), &mut b), 1);
        assert_eq!(b, 2);
    }

    #[test]
    fn exit_zero_in_a_loop_backs_off_like_a_crash() {
        // the old loop restarted every 1 s forever
        let mut b = 2;
        let waits: Vec<u64> = (0..7).map(|_| delay(true, Duration::from_secs(3), &mut b)).collect();
        assert_eq!(waits, [2, 4, 8, 16, 32, 60, 60]);
    }

    #[test]
    fn crashes_back_off_and_a_long_run_resets() {
        let mut b = 2;
        assert_eq!(delay(false, Duration::from_secs(5), &mut b), 2);
        assert_eq!(delay(false, Duration::from_secs(5), &mut b), 4);
        assert_eq!(delay(false, Duration::from_secs(120), &mut b), 2);
        assert_eq!(b, 4);
    }

    #[test]
    fn same_program_by_name_and_rollback_copies() {
        let bin = PathBuf::from(r"C:\x\target\release\zenith.exe");
        assert!(same_program(Path::new(r"C:\x\target\release\ZENITH.EXE"), &bin));
        assert!(same_program(Path::new(r"D:\old\zenith.before-ops.exe"), &bin));
        assert!(!same_program(Path::new(r"C:\x\zenith-panel.exe"), &bin));
        assert!(!same_program(Path::new(r"C:\x\zenithbefore-x.exe"), &bin));
        assert!(!same_program(Path::new(r"C:\Windows\system32\svchost.exe"), &bin));
    }

    fn client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    #[tokio::test]
    async fn a_port_that_accepts_but_never_answers_is_hung() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/api/v1/status", l.local_addr().unwrap().port());
        let t = std::time::Instant::now();
        assert!(!answers_http(&client(), &url, Duration::from_millis(500)).await);
        assert!(t.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn any_status_is_an_answer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}/api/v1/status", l.local_addr().unwrap().port());
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            }
        });
        assert!(answers_http(&client(), &url, Duration::from_secs(2)).await);
    }

    #[tokio::test]
    async fn a_slow_copy_of_the_bots_own_program_is_not_ended() {
        // this test process holds the port and leaves the first request without an answer
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let _first = l.accept().await;
            while let Ok((mut s, _)) = l.accept().await {
                let _ = s.read(&mut [0u8; 1024]).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            }
        });
        let me = std::env::current_exe().unwrap();
        let got = clear_port(&client(), port, &format!("http://127.0.0.1:{port}/api/v1/status"), &me).await;
        assert!(matches!(&got, Port::Held(pid, why) if *pid == std::process::id() && why.contains("slowly")), "{got:?}");
    }

    #[tokio::test]
    async fn clear_port_leaves_a_free_port_and_other_programs_alone() {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let url = |p: u16| format!("http://127.0.0.1:{p}/api/v1/status");
        assert_eq!(clear_port(&client(), free, &url(free), Path::new("zenith.exe")).await, Port::Free);
        // held by this test process (not zenith.exe) and hung: left alone
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = clear_port(&client(), port, &url(port), Path::new("zenith.exe")).await;
        assert!(matches!(got, Port::Held(pid, _) if pid == std::process::id()), "{got:?}");
    }

    #[cfg(windows)]
    #[test]
    fn kill_ends_a_process() {
        let mut c = std::process::Command::new("ping").args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        assert!(kill(c.id()));
        let st = c.wait().unwrap();
        assert_eq!(st.code(), Some(1));
    }

    #[test]
    fn finds_this_process_by_its_listening_port() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert_eq!(pid_listening_on(port), Some(std::process::id()));
        drop(l);
        assert_eq!(pid_listening_on(port), None);
    }

    #[test]
    fn reads_this_process_memory_and_program() {
        let me = std::process::id();
        let mem = memory(me).unwrap();
        assert!(mem > 1 << 20, "{mem}");
        assert_eq!(exe_path(me).unwrap().canonicalize().unwrap(), std::env::current_exe().unwrap().canonicalize().unwrap());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let at = started(me).unwrap();
        assert!(at <= now && now - at < 3600, "started {at}, now {now}");
    }
}
