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
use std::os::fd::RawFd;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, Once, OnceLock};
use std::thread;

struct ReaperInner {
    waiters: HashMap<u32, Sender<i32>>,
}

pub struct ChildReaper {
    inner: Mutex<ReaperInner>,
}

static REAPER: OnceLock<ChildReaper> = OnceLock::new();
static SIGCHLD_PIPE_W: AtomicI32 = AtomicI32::new(-1);

extern "C" fn sigchld_handler(_sig: libc::c_int) {
    let fd = SIGCHLD_PIPE_W.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = 1u8;
        // Async-signal-safe non-blocking write to wake the reaper thread.
        unsafe {
            let _ = libc::write(fd, (&raw const byte).cast::<libc::c_void>(), 1);
        }
    }
}

fn create_wakeup_pipe() -> io::Result<(RawFd, RawFd)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

fn install_sigchld_wakeup(write_fd: RawFd) -> io::Result<()> {
    SIGCHLD_PIPE_W.store(write_fd, Ordering::Release);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = sigchld_handler as *const () as libc::sighandler_t;
        libc::sigemptyset(&raw mut sa.sa_mask);
        sa.sa_flags = libc::SA_RESTART | libc::SA_NOCLDSTOP;
        if libc::sigaction(libc::SIGCHLD, &raw const sa, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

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
        let pipe = create_wakeup_pipe().and_then(|(r, w)| {
            install_sigchld_wakeup(w)?;
            Ok(r)
        });
        thread::Builder::new()
            .name("child-reaper".into())
            .spawn(move || match pipe {
                Ok(read_fd) => {
                    let mut drain = [0u8; 64];
                    loop {
                        if let Some(reaper) = REAPER.get() {
                            reaper.reap_once();
                        }
                        let mut pfd = libc::pollfd {
                            fd: read_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        let rc = unsafe { libc::poll(&raw mut pfd, 1, -1) };
                        if rc > 0 {
                            loop {
                                let n = unsafe {
                                    libc::read(
                                        read_fd,
                                        drain.as_mut_ptr().cast::<libc::c_void>(),
                                        drain.len(),
                                    )
                                };
                                if n <= 0 {
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    // Fallback if pipe/sigaction failed.
                    loop {
                        if let Some(reaper) = REAPER.get() {
                            reaper.reap_once();
                        }
                        thread::sleep(std::time::Duration::from_millis(50));
                    }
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
    use std::time::Duration;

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
