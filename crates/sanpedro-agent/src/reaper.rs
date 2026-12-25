//! Process-wide child reaper.
//!
//! `waitpid(-1)` collects every child of this process, so it must not run
//! beside `Child::wait` or `Child::try_wait` (those return `ECHILD` when the
//! reaper wins). This module is the only `waitpid(-1)` caller.
//!
//! `spawn_registered` holds the reaper lock across `Command::spawn` and waiter
//! registration. The reaper thread takes the same lock before `waitpid`, so a
//! child cannot exit into an unclaimed reap between spawn and register.

use std::collections::HashMap;
use std::io;
use std::process::{Child, Command};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, Once, OnceLock};
use std::thread;
use std::time::Duration;

struct ReaperInner {
    waiters: HashMap<u32, Sender<i32>>,
}

pub struct ChildReaper {
    inner: Mutex<ReaperInner>,
}

static REAPER: OnceLock<ChildReaper> = OnceLock::new();

/// The process-wide reaper. Starts the reaper thread on first use.
pub fn child_reaper() -> &'static ChildReaper {
    let reaper = REAPER.get_or_init(|| ChildReaper {
        inner: Mutex::new(ReaperInner {
            waiters: HashMap::new(),
        }),
    });
    ensure_reaper_thread();
    reaper
}

fn ensure_reaper_thread() {
    static STARTED: Once = Once::new();
    STARTED.call_once(|| {
        thread::Builder::new()
            .name("child-reaper".into())
            .spawn(|| {
                loop {
                    if let Some(reaper) = REAPER.get() {
                        reaper.reap_once();
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            })
            .expect("failed to spawn child reaper");
    });
}

impl ChildReaper {
    /// Spawn `cmd` and register its pid before any `waitpid(-1)` can observe it.
    ///
    /// Do not call `wait` or `try_wait` on the returned [`Child`]. Take its
    /// stdio handles, then drop it — dropping `Child` does not signal or reap.
    /// The exit code arrives on the receiver: `WIFEXITED` status, or `128 + signal`.
    pub fn spawn_registered(&self, cmd: &mut Command) -> io::Result<(Child, Receiver<i32>)> {
        let mut guard = self.inner.lock().unwrap();
        let child = cmd.spawn()?;
        let (tx, rx) = mpsc::channel();
        guard.waiters.insert(child.id(), tx);
        Ok((child, rx))
    }

    /// Collect zombies. Registered pids get their exit code; everyone else
    /// (grandchildren reparented onto us, detached jobs) is discarded.
    pub fn reap_once(&self) {
        let mut guard = self.inner.lock().unwrap();
        loop {
            let mut status: libc::c_int = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid == 0 {
                break;
            }
            if pid < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            let code = exit_code_from_status(status);
            if let Some(tx) = guard.waiters.remove(&(pid as u32)) {
                let _ = tx.send(code);
            }
        }
    }
}

fn exit_code_from_status(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    #[test]
    fn reaper_collects_repeated_spawns_without_echild() {
        let reaper = child_reaper();
        for _ in 0..6 {
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c")
                .arg("exit 4")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let (child, rx) = reaper.spawn_registered(&mut cmd).unwrap();
            drop(child);
            assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), 4);
        }

        let mut pending = Vec::new();
        for code in [2_i32, 5, 9] {
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c")
                .arg(format!("exit {code}"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let (child, rx) = reaper.spawn_registered(&mut cmd).unwrap();
            drop(child);
            pending.push((code, rx));
        }
        for (code, rx) in pending {
            assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), code);
        }

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("kill -9 $$")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let (child, rx) = reaper.spawn_registered(&mut cmd).unwrap();
        drop(child);
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), 128 + 9);
    }
}
