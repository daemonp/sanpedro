use anyhow::{Context, Result, anyhow, bail};
use std::ffi::CStr;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::Duration;

const CHILD_FAILED: u8 = 0;
const CHILD_UNSHARED: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdRange {
    pub inner_start: u32,
    pub outer_start: u32,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernsMap {
    pub uid_map: Vec<IdRange>,
    pub gid_map: Vec<IdRange>,
}

/// Parse one `<user>:<start>:<count>` line from `/etc/subuid` or `/etc/subgid`.
pub fn parse_subid_line(contents: &str, user: &str) -> Result<(u32, u32)> {
    parse_subid_entry(contents, user, None)
}

/// Parse one subordinate ID line matching either `user` or the numeric `id`,
/// as permitted by `subuid(5)` / `subgid(5)`.
pub fn parse_subid_for_user(contents: &str, user: &str, id: u32) -> Result<(u32, u32)> {
    parse_subid_entry(contents, user, Some(id))
}

fn parse_subid_entry(contents: &str, user: &str, numeric_id: Option<u32>) -> Result<(u32, u32)> {
    if user.is_empty() {
        bail!("cannot look up a subordinate ID range for an empty username");
    }

    let numeric_id_str = numeric_id.map(|id| id.to_string());

    for (index, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut parts = line.splitn(3, ':');
        let name = parts.next().unwrap_or_default();
        let Some(start_str) = parts.next() else {
            continue;
        };
        let Some(count_str) = parts.next() else {
            continue;
        };

        if name != user && numeric_id_str.as_deref() != Some(name) {
            continue;
        }

        let line_no = index + 1;
        let start = start_str.trim().parse::<u32>().with_context(|| {
            format!(
                "invalid subordinate ID start {start_str:?} on line {line_no} for user {user:?}"
            )
        })?;
        let count = count_str.trim().parse::<u32>().with_context(|| {
            format!(
                "invalid subordinate ID count {count_str:?} on line {line_no} for user {user:?}"
            )
        })?;

        if count == 0 {
            bail!("subordinate ID range for user {user:?} on line {line_no} has zero count");
        }

        let end = u64::from(start) + u64::from(count);
        if end > u64::from(u32::MAX) {
            bail!(
                "subordinate ID range {start}+{count} for user {user:?} on line {line_no} exceeds u32"
            );
        }

        return Ok((start, count));
    }

    bail!("no subordinate ID entry found for user {user:?}")
}

/// Build a single-axis passthrough map:
///
/// * inner `0..host_id`       -> outer `sub_start..sub_start + host_id`
/// * inner `host_id`          -> outer `host_id`
/// * inner `host_id+1..`      -> outer `sub_start + host_id..`
///
/// The returned ranges never overlap and every outer ID is either an ID in
/// `[sub_start, sub_start + sub_count)` or the caller's own `host_id`.
pub fn build_passthrough_map(host_id: u32, sub_start: u32, sub_count: u32) -> Result<Vec<IdRange>> {
    if host_id == 0 {
        bail!("refusing to wrap host root (id 0) in a user namespace");
    }
    if sub_count <= host_id {
        bail!("subordinate ID allocation of {sub_count} IDs is too small for host ID {host_id}");
    }

    let sub_end = u64::from(sub_start) + u64::from(sub_count);
    if sub_end > u64::from(u32::MAX) {
        bail!("subordinate ID range {sub_start}+{sub_count} exceeds u32");
    }
    if (u64::from(sub_start)..sub_end).contains(&u64::from(host_id)) {
        bail!("host ID {host_id} overlaps the subordinate ID allocation [{sub_start}, {sub_end})");
    }

    let remaining = sub_count - host_id;
    let tail_inner_start = host_id + 1;
    let tail_outer_start = sub_start + host_id;

    Ok(vec![
        IdRange {
            inner_start: 0,
            outer_start: sub_start,
            count: host_id,
        },
        IdRange {
            inner_start: host_id,
            outer_start: host_id,
            count: 1,
        },
        IdRange {
            inner_start: tail_inner_start,
            outer_start: tail_outer_start,
            count: remaining,
        },
    ])
}

/// Look up the current host UID/GID and subordinate ID allocations and build
/// both axes of the user-namespace map independently.
pub fn load_host_userns_map() -> Result<UsernsMap> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let username = current_username(uid)?;

    let subuid = fs::read_to_string("/etc/subuid").context("reading /etc/subuid")?;
    let subgid = fs::read_to_string("/etc/subgid").context("reading /etc/subgid")?;

    let (uid_start, uid_count) = parse_subid_for_user(&subuid, &username, uid)
        .with_context(|| format!("finding /etc/subuid entry for user {username:?}"))?;
    let (gid_start, gid_count) = parse_subid_for_user(&subgid, &username, gid)
        .with_context(|| format!("finding /etc/subgid entry for user {username:?}"))?;

    let uid_map =
        build_passthrough_map(uid, uid_start, uid_count).context("building passthrough UID map")?;
    let gid_map =
        build_passthrough_map(gid, gid_start, gid_count).context("building passthrough GID map")?;

    Ok(UsernsMap { uid_map, gid_map })
}

/// Format arguments for `newuidmap`/`newgidmap`:
/// `<pid> <inside_start> <outside_start> <count> ...`.
pub fn format_newidmap_args(pid: u32, ranges: &[IdRange]) -> Vec<String> {
    let mut args = Vec::with_capacity(1 + ranges.len() * 3);
    args.push(pid.to_string());
    for range in ranges {
        args.push(range.inner_start.to_string());
        args.push(range.outer_start.to_string());
        args.push(range.count.to_string());
    }
    args
}

fn current_username(uid: libc::uid_t) -> Result<String> {
    let initial = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let mut buf_len = if initial > 0 {
        initial as usize
    } else {
        16 * 1024
    }
    .max(1024);

    loop {
        let mut buf = vec![0u8; buf_len];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();

        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };

        if rc == libc::ERANGE {
            if buf_len >= 1024 * 1024 {
                bail!("passwd entry for uid {uid} is unexpectedly large");
            }
            buf_len = buf_len.saturating_mul(2);
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc))
                .with_context(|| format!("getpwuid_r failed for uid {uid}"));
        }
        if result.is_null() || pwd.pw_name.is_null() {
            bail!("no passwd entry found for uid {uid}");
        }

        let name = unsafe { CStr::from_ptr(pwd.pw_name) }
            .to_str()
            .context("current username is not valid UTF-8")?
            .to_owned();
        if name.is_empty() {
            bail!("passwd entry for uid {uid} has an empty username");
        }
        return Ok(name);
    }
}

fn create_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // Keep our handshake descriptors away from stdio (0/1/2) so a caller that
    // spawns with piped/inherited stdio never has a handshake fd shadowed by a
    // dup2 to stdin/stdout/stderr before pre_exec runs.
    for i in 0..2 {
        if fds[i] < 3 {
            let new_fd = unsafe { libc::fcntl(fds[i], libc::F_DUPFD_CLOEXEC, 3) };
            if new_fd < 0 {
                let err = io::Error::last_os_error();
                close_fd(fds[0]);
                close_fd(fds[1]);
                return Err(err);
            }
            close_fd(fds[i]);
            fds[i] = new_fd;
        }
    }

    // SAFETY: both descriptors were just created by pipe2/dup above and are
    // owned exclusively by the returned values.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn close_fd(fd: i32) {
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
    }
}

fn read_exact_fd(fd: i32, mut buf: &mut [u8]) -> io::Result<bool> {
    while !buf.is_empty() {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Ok(false);
        }
        buf = &mut buf[n as usize..];
    }
    Ok(true)
}

fn write_all_fd(fd: i32, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to handshake pipe",
            ));
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

unsafe fn raw_write_all(fd: i32, mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        let n = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let errno = unsafe { *libc::__errno_location() };
            if errno == libc::EINTR {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        buf = &buf[n as usize..];
    }
    true
}

unsafe fn raw_read_one(fd: i32, out: &mut u8) -> isize {
    loop {
        let n = unsafe {
            libc::read(
                fd,
                (out as *mut u8).cast::<libc::c_void>(),
                std::mem::size_of::<u8>(),
            )
        };
        if n < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
            continue;
        }
        return n;
    }
}

fn run_id_map_helper(tool: &str, pid: u32, ranges: &[IdRange]) -> Result<()> {
    if ranges.is_empty() {
        bail!("refusing to invoke {tool} with an empty ID range list");
    }

    let args = format_newidmap_args(pid, ranges);
    let mut candidates = vec![std::path::PathBuf::from(tool)];
    for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        candidates.push(std::path::Path::new(dir).join(tool));
    }

    let mut last_not_found: Option<io::Error> = None;
    for candidate in candidates {
        let mut cmd = Command::new(&candidate);
        cmd.args(&args);
        cmd.stdin(Stdio::null());
        match cmd.output() {
            Ok(output) => {
                if output.status.success() {
                    return Ok(());
                }
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                let mut detail = stderr.trim().to_owned();
                if !stdout.trim().is_empty() {
                    if !detail.is_empty() {
                        detail.push_str("; ");
                    }
                    detail.push_str("stdout: ");
                    detail.push_str(stdout.trim());
                }
                if detail.is_empty() {
                    bail!(
                        "{tool} failed with {} for pid {pid} (args: {})",
                        output.status,
                        args.join(" ")
                    );
                }
                bail!(
                    "{tool} failed with {} for pid {pid} (args: {}): {detail}",
                    output.status,
                    args.join(" ")
                );
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                last_not_found = Some(err);
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("running {tool} at {}", candidate.display()));
            }
        }
    }

    Err(last_not_found.unwrap_or_else(|| io::Error::from(io::ErrorKind::NotFound)))
        .with_context(|| format!("{tool} not found in PATH or standard system directories"))
}

/// Spawn `cmd` inside a new user namespace with the supplied UID/GID maps.
///
/// The child enters `CLONE_NEWUSER`, reports its PID to a helper thread over a
/// pipe, waits for the helper to run `newuidmap` and `newgidmap`, then switches
/// to namespace `uid/gid 0` and execs the configured command. The returned
/// [`std::process::Child`] is the actual namespaced process, so callers can
/// wait on it or forward signals while keeping `Command`'s environment, working
/// directory, arguments, and stdio configuration intact.
// Serialize concurrent in-process userns spawns so one child's fork() cannot
// inherit another thread's handshake/ack pipe write ends and deadlock on EOF.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

pub fn spawn_in_userns(cmd: &mut Command, map: &UsernsMap) -> Result<Child> {
    if map.uid_map.is_empty() || map.gid_map.is_empty() {
        bail!("user namespace map must contain both UID and GID ranges");
    }

    let _spawn_guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let (notify_r, notify_w) = create_pipe().context("creating userns handshake pipe")?;
    let (ack_r, ack_w) = create_pipe().context("creating userns ack pipe")?;

    let notify_r_fd = notify_r.as_raw_fd();
    let notify_w_fd = notify_w.as_raw_fd();
    let ack_r_fd = ack_r.as_raw_fd();
    let ack_w_fd = ack_w.as_raw_fd();
    let parent_pid = unsafe { libc::getpid() };

    let helper_map = map.clone();
    let helper = match thread::Builder::new()
        .name("sanpedro-userns-idmap".to_owned())
        .spawn(move || -> Result<()> {
            let result: Result<()> = (|| {
                let mut header = [0u8; 5];
                let complete = read_exact_fd(notify_r.as_raw_fd(), &mut header)
                    .context("reading handshake from userns child")?;
                if !complete {
                    bail!("userns child closed the handshake pipe before reporting readiness");
                }

                let pid = i32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
                let status = header[4];
                if pid <= 0 {
                    bail!("userns child reported invalid pid {pid}");
                }
                if status != CHILD_UNSHARED {
                    bail!("userns child failed to enter a new user namespace (pid {pid})");
                }

                let pid = pid as u32;
                run_id_map_helper("newuidmap", pid, &helper_map.uid_map)
                    .context("mapping UIDs with newuidmap")?;
                run_id_map_helper("newgidmap", pid, &helper_map.gid_map)
                    .context("mapping GIDs with newgidmap")?;
                Ok(())
            })();

            let mut ack_result: Result<()> = Ok(());
            if result.is_ok()
                && let Err(err) = write_all_fd(ack_w.as_raw_fd(), &[1u8])
            {
                ack_result = Err(err).context("acknowledging userns mapping to child");
            }

            // `notify_r` and `ack_w` are OwnedFds and close automatically when
            // this helper closure returns on every path.
            match (result, ack_result) {
                (Err(err), _) => Err(err),
                (Ok(()), Err(err)) => Err(err),
                (Ok(()), Ok(())) => Ok(()),
            }
        }) {
        Ok(helper) => helper,
        Err(err) => {
            // notify_r and ack_w were moved into the closure and are dropped
            // when spawning the thread fails; drop the remaining ends too.
            drop(notify_w);
            drop(ack_r);
            return Err(err).context("spawning userns mapping helper thread");
        }
    };

    // SAFETY: the pre-exec callback runs in the forked child before exec. It
    // only performs async-signal-safe raw syscalls (close/unshare/getpid/write/
    // read/setgroups/setresgid/setresuid/prctl/getppid/_exit) and constructs an
    // io::Error from an errno without allocating. The parent thread remains the
    // only one calling `cmd.spawn`; the helper thread above services the
    // handshake.
    unsafe {
        cmd.pre_exec(move || {
            // These are the child's inherited copies of the helper's ends of
            // the pipes. Closing them here is essential so that the helper
            // closing its ack write end delivers EOF to this child rather than
            // this child holding the write end open itself.
            libc::close(notify_r_fd);
            libc::close(ack_w_fd);

            let unshare_rc = libc::unshare(libc::CLONE_NEWUSER);
            let unshare_errno = if unshare_rc != 0 {
                Some(*libc::__errno_location())
            } else {
                None
            };

            let pid = libc::getpid();
            let mut header = [0u8; 5];
            header[..4].copy_from_slice(&(pid as i32).to_ne_bytes());
            header[4] = if unshare_rc == 0 {
                CHILD_UNSHARED
            } else {
                CHILD_FAILED
            };

            let wrote = raw_write_all(notify_w_fd, &header);
            libc::close(notify_w_fd);

            if unshare_rc != 0 {
                return Err(io::Error::from_raw_os_error(
                    unshare_errno.unwrap_or(libc::EPERM),
                ));
            }
            if !wrote {
                libc::close(ack_r_fd);
                return Err(io::Error::from_raw_os_error(libc::EPIPE));
            }

            let mut ack = 0u8;
            let read_rc = raw_read_one(ack_r_fd, &mut ack);
            let read_errno = if read_rc < 0 {
                Some(*libc::__errno_location())
            } else {
                None
            };
            libc::close(ack_r_fd);

            if read_rc != 1 || ack != 1 {
                return Err(io::Error::from_raw_os_error(
                    read_errno.unwrap_or(libc::EPERM),
                ));
            }

            // Drop inherited host supplementary groups when permitted, then
            // become namespace root (host uid/gid sub_start).
            let _ = libc::setgroups(0, std::ptr::null());
            if libc::setresgid(0, 0, 0) != 0 {
                return Err(io::Error::from_raw_os_error(*libc::__errno_location()));
            }
            if libc::setresuid(0, 0, 0) != 0 {
                return Err(io::Error::from_raw_os_error(*libc::__errno_location()));
            }

            // Terminate this child if the spawning process dies. The death
            // signal is cleared by credential changes, so install it after
            // setresuid/setresgid and before exec, then check whether the
            // parent already died in the meantime.
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) != 0 {
                return Err(io::Error::from_raw_os_error(*libc::__errno_location()));
            }
            if libc::getppid() != parent_pid {
                libc::_exit(128 + libc::SIGTERM);
            }

            Ok(())
        });
    }

    let spawn_result = cmd.spawn();

    // The helper owns notify_r and ack_w via OwnedFd. Close the parent copies
    // of the other two ends once fork/exec has either happened or failed.
    drop(notify_w);
    drop(ack_r);

    let helper_result = match helper.join() {
        Ok(result) => result,
        Err(_) => Err(anyhow!("userns mapping helper thread panicked")),
    };

    match (spawn_result, helper_result) {
        (Ok(child), Ok(())) => Ok(child),
        (Ok(mut child), Err(map_err)) => {
            // Reap the failed child so it cannot become a zombie.
            let _ = child.kill();
            let _ = child.wait();
            Err(map_err).context("setting up user namespace mapping")
        }
        (Err(spawn_err), Ok(())) => {
            Err(spawn_err).context("spawning process inside user namespace")
        }
        (Err(spawn_err), Err(map_err)) => Err(anyhow!(
            "failed to spawn process inside user namespace: mapping failed: {map_err:#}; spawn failed: {spawn_err:#}"
        )),
    }
}

/// Run `cmd` inside a new user namespace and wait for it to exit.
pub fn run_in_userns(cmd: &mut Command, map: &UsernsMap) -> Result<ExitStatus> {
    let mut child = spawn_in_userns(cmd, map)?;
    child.wait().context("waiting for userns child")
}

fn exit_status_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(signal) = status.signal() {
        128 + signal
    } else {
        1
    }
}

static USERS_EXEC_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn userns_exec_signal_handler(signal: libc::c_int) {
    USERS_EXEC_SIGNAL.store(signal, Ordering::SeqCst);
}

struct SignalForwardingGuard {
    old_term: libc::sigaction,
    old_int: libc::sigaction,
}

impl SignalForwardingGuard {
    fn install() -> io::Result<Self> {
        USERS_EXEC_SIGNAL.store(0, Ordering::SeqCst);
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = userns_exec_signal_handler as *const () as usize;
            libc::sigemptyset(&mut action.sa_mask);
            action.sa_flags = 0;

            let mut old_term: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGTERM, &action, &mut old_term) != 0 {
                return Err(io::Error::last_os_error());
            }

            let mut old_int: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, &action, &mut old_int) != 0 {
                let err = io::Error::last_os_error();
                libc::sigaction(libc::SIGTERM, &old_term, std::ptr::null_mut());
                return Err(err);
            }

            Ok(Self { old_term, old_int })
        }
    }
}

impl Drop for SignalForwardingGuard {
    fn drop(&mut self) {
        unsafe {
            libc::sigaction(libc::SIGTERM, &self.old_term, std::ptr::null_mut());
            libc::sigaction(libc::SIGINT, &self.old_int, std::ptr::null_mut());
        }
    }
}

/// Implementation of `sanpedro __userns-exec -- <cmd> [args...]`.
///
/// The command runs in the caller's passthrough user namespace with the same
/// environment, current directory, and inherited stdio. Returns the command's
/// exit code (or `128 + signal` when terminated by a signal).
pub fn userns_exec_main(args: &[String]) -> Result<i32> {
    let args = match args.first() {
        Some(first) if first == "--" => &args[1..],
        _ => args,
    };

    let (program, rest) = match args.split_first() {
        Some(parts) => parts,
        None => bail!("usage: sanpedro __userns-exec -- <command> [args...]"),
    };
    if program.is_empty() {
        bail!("usage: sanpedro __userns-exec -- <command> [args...]");
    }

    let map = load_host_userns_map().context("preparing host user namespace map")?;
    let mut cmd = Command::new(program);
    cmd.args(rest);
    cmd.stdin(Stdio::inherit());
    cmd.stdout(Stdio::inherit());
    cmd.stderr(Stdio::inherit());

    // Install handlers before spawning so a signal arriving during namespace
    // setup is not lost; the guard restores the previous dispositions on every
    // return path.
    let signal_guard = SignalForwardingGuard::install().context("installing signal handlers")?;

    let mut child = spawn_in_userns(&mut cmd, &map)
        .with_context(|| format!("running {program:?} inside user namespace"))?;
    let child_pid = child.id() as libc::pid_t;

    let status = loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("waiting for {program:?} inside user namespace"))?
        {
            break status;
        }

        let signal = USERS_EXEC_SIGNAL.swap(0, Ordering::SeqCst);
        if signal != 0 {
            // Forward to the namespaced child; ESRCH is harmless if it exited.
            unsafe {
                libc::kill(child_pid, signal);
            }
        }

        thread::sleep(Duration::from_millis(10));
    };

    drop(signal_guard);
    Ok(exit_status_code(status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::io::Write;
    use std::path::Path;

    #[test]
    fn parses_subuid_and_builds_non_overlapping_map() {
        let sample = "alice:200000:65536\nbob:100000:65536\n";
        let (start, count) = parse_subid_line(sample, "bob").unwrap();
        assert_eq!((start, count), (100000, 65536));

        let ranges = build_passthrough_map(1000, start, count).unwrap();
        assert_eq!(
            ranges,
            vec![
                IdRange {
                    inner_start: 0,
                    outer_start: 100000,
                    count: 1000,
                },
                IdRange {
                    inner_start: 1000,
                    outer_start: 1000,
                    count: 1,
                },
                IdRange {
                    inner_start: 1001,
                    outer_start: 101000,
                    count: 64536,
                },
            ]
        );
        let args = format_newidmap_args(42, &ranges);
        assert_eq!(
            args,
            vec![
                "42", "0", "100000", "1000", "1000", "1000", "1", "1001", "101000", "64536"
            ]
        );
    }

    #[test]
    fn handles_distinct_uid_and_gid_axes() {
        let uid_ranges = build_passthrough_map(1000, 100000, 65536).unwrap();
        let gid_ranges = build_passthrough_map(1001, 200000, 65536).unwrap();
        assert_eq!(
            uid_ranges[1],
            IdRange {
                inner_start: 1000,
                outer_start: 1000,
                count: 1,
            }
        );
        assert_eq!(
            gid_ranges[1],
            IdRange {
                inner_start: 1001,
                outer_start: 1001,
                count: 1,
            }
        );
        assert_eq!(
            gid_ranges[2],
            IdRange {
                inner_start: 1002,
                outer_start: 201001,
                count: 64535,
            }
        );
    }

    #[test]
    fn rejects_insufficient_overlap_or_root_host_id() {
        assert!(build_passthrough_map(0, 100000, 65536).is_err());
        assert!(build_passthrough_map(1000, 100000, 500).is_err());
        assert!(build_passthrough_map(1000, 500, 65536).is_err()); // overlaps [500, 66036)
        assert!(build_passthrough_map(1000, 1000, 65536).is_err());
        assert!(build_passthrough_map(1000, 999, 1001).is_err());
        assert!(parse_subid_line("other:100000:65536\n", "bob").is_err());
        assert!(parse_subid_line("bob:100000:0\n", "bob").is_err());
        assert!(parse_subid_line("bob:notanumber:65536\n", "bob").is_err());
    }

    #[test]
    fn matches_numeric_uid_in_subid_files() {
        let sample = "1000:200000:65536\n";
        assert_eq!(
            parse_subid_for_user(sample, "bob", 1000).unwrap(),
            (200000, 65536)
        );
        assert!(parse_subid_for_user(sample, "bob", 1001).is_err());
        // Numeric names still work with the username-based public parser.
        assert_eq!(parse_subid_line(sample, "1000").unwrap(), (200000, 65536));
    }

    #[test]
    fn rejects_subid_ranges_containing_u32_max() {
        // end == u32::MAX is allowed because the half-open range excludes it.
        assert_eq!(
            parse_subid_line("bob:4294967294:1\n", "bob").unwrap(),
            (u32::MAX - 1, 1)
        );
        assert!(parse_subid_line("bob:4294967295:1\n", "bob").is_err());
        assert!(parse_subid_line("bob:1:4294967295\n", "bob").is_err());
        assert!(build_passthrough_map(1000, u32::MAX - 500, 501).is_err());
        assert!(build_passthrough_map(1000, 100_000, u32::MAX - 100_000).is_ok());
    }

    fn helper_available(name: &str) -> bool {
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Some(path) = env::var_os("PATH") {
            candidates.extend(env::split_paths(&path).map(|dir| dir.join(name)));
        }
        for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            candidates.push(Path::new(dir).join(name));
        }
        candidates.into_iter().any(|path| path.is_file())
    }

    fn host_userns_map_for_test() -> Option<UsernsMap> {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping host userns test: running as host root");
            return None;
        }
        if !helper_available("newuidmap") || !helper_available("newgidmap") {
            eprintln!("skipping host userns test: newuidmap/newgidmap not installed");
            return None;
        }
        match load_host_userns_map() {
            Ok(map) => Some(map),
            Err(err) => {
                eprintln!("skipping host userns test: {err:#}");
                None
            }
        }
    }

    #[test]
    fn userns_exec_main_requires_a_command() {
        assert!(userns_exec_main(&[]).is_err());
        assert!(userns_exec_main(&["--".to_owned()]).is_err());
        assert!(userns_exec_main(&[String::new()]).is_err());
    }

    #[test]
    fn host_userns_mapping_failure_is_reported_and_reaped() {
        let Some(map) = host_userns_map_for_test() else {
            return;
        };

        let bad_map = UsernsMap {
            uid_map: vec![IdRange {
                inner_start: 0,
                outer_start: 4_000_000_000,
                count: 1,
            }],
            gid_map: map.gid_map,
        };
        let mut cmd = Command::new("true");
        let err = match spawn_in_userns(&mut cmd, &bad_map) {
            Ok(mut child) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("spawn with an out-of-allocation uid map unexpectedly succeeded");
            }
            Err(err) => err,
        };
        let message = format!("{err:#}");
        assert!(
            message.contains("newuidmap")
                || message.contains("mapping")
                || message.contains("user namespace"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn host_userns_exec_main_accepts_separator_and_returns_exit_code() {
        if host_userns_map_for_test().is_none() {
            return;
        }

        let args = vec![
            "--".to_owned(),
            "sh".to_owned(),
            "-c".to_owned(),
            "exit 9".to_owned(),
        ];
        assert_eq!(userns_exec_main(&args).unwrap(), 9);
    }

    #[test]
    fn host_userns_maps_ids_preserves_env_and_pipes() {
        let Some(map) = host_userns_map_for_test() else {
            return;
        };

        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(
            "printf '%s:%s:%s' \"$(id -u)\" \"$(id -g)\" \"${SANPEDRO_USERNS_TEST:-missing}\"",
        );
        cmd.env("SANPEDRO_USERNS_TEST", "env-ok");
        cmd.stdout(Stdio::piped());
        let child = spawn_in_userns(&mut cmd, &map).expect("spawn sh in userns");
        let output = child.wait_with_output().expect("wait for id command");
        assert!(
            output.status.success(),
            "id command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout), "0:0:env-ok");

        // Verify a piped stdin/stdout command works, mirroring
        // `podman export | sanpedro __userns-exec -- tar ...`.
        let mut cmd = Command::new("cat");
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        let mut child = spawn_in_userns(&mut cmd, &map).expect("spawn cat in userns");
        {
            let mut stdin = child.stdin.take().expect("cat stdin pipe");
            stdin.write_all(b"pipe-data\n").expect("write cat stdin");
        }
        let output = child.wait_with_output().expect("wait for cat");
        assert!(output.status.success());
        assert_eq!(output.stdout, b"pipe-data\n");

        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("exit 7");
        let status = run_in_userns(&mut cmd, &map).expect("run exit 7 in userns");
        assert_eq!(status.code(), Some(7));
    }
}
