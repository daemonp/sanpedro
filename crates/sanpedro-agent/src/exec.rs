use crate::boot::{detach_session, drop_privileges_and_chdir};
use crate::reaper::child_reaper;
use sanpedro_proto::boot::BootConfig;
use sanpedro_proto::codec::{decode_b64, encode_b64, read_frame, write_frame};
use sanpedro_proto::rpc::{ClientMessage, PtySize, ServerMessage};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

pub fn build_child_env(
    boot: &BootConfig,
    runtime_dir: &Path,
    extra: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("HOME".into(), "/home/sanpedro".into());
    env.insert("USER".into(), "sanpedro".into());
    env.insert("LOGNAME".into(), "sanpedro".into());
    env.insert("SHELL".into(), "/bin/bash".into());
    env.insert(
        "PATH".into(),
        "/home/sanpedro/.local/bin:/home/sanpedro/.cargo/bin:/usr/local/bin:/usr/bin:/bin".into(),
    );
    env.insert(
        "XDG_RUNTIME_DIR".into(),
        runtime_dir.to_string_lossy().into_owned(),
    );
    env.insert(
        "DBUS_SESSION_BUS_ADDRESS".into(),
        format!("unix:path={}/bus", runtime_dir.display()),
    );
    if boot.display != sanpedro_proto::boot::DisplayMode::None {
        env.insert("WAYLAND_DISPLAY".into(), "wayland-0".into());
    }
    env.insert("TERM".into(), "xterm-256color".into());
    for (k, v) in &boot.env {
        env.insert(k.clone(), v.clone());
    }
    for (k, v) in extra {
        env.insert(k.clone(), v.clone());
    }
    env
}

fn write_error<W: Write>(writer: &Mutex<W>, message: impl Into<String>) {
    let mut w = writer.lock().unwrap();
    let _ = write_frame(
        &mut *w,
        &ServerMessage::Error {
            message: message.into(),
        },
    );
}

fn relay_output<R, W>(mut reader: R, writer: Arc<Mutex<W>>, stderr: bool)
where
    R: Read,
    W: Write,
{
    let mut buf = [0u8; 8192];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let data_b64 = encode_b64(&buf[..n]);
        let msg = if stderr {
            ServerMessage::Stderr { data_b64 }
        } else {
            ServerMessage::Stdout { data_b64 }
        };
        let mut w = writer.lock().unwrap();
        if write_frame(&mut *w, &msg).is_err() {
            break;
        }
    }
}

fn prepare_command(
    argv: &[String],
    boot: &BootConfig,
    runtime_dir: &Path,
    extra_env: &BTreeMap<String, String>,
) -> Command {
    let env = build_child_env(boot, runtime_dir, extra_env);
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]).env_clear().envs(&env);
    cmd
}

pub fn handle_exec_piped<R, W>(
    boot: &BootConfig,
    runtime_dir: &Path,
    argv: &[String],
    cwd: Option<&str>,
    extra_env: &BTreeMap<String, String>,
    reader: R,
    writer: Arc<Mutex<W>>,
) -> io::Result<()>
where
    R: BufRead + Send + 'static,
    W: Write + Send + 'static,
{
    if argv.is_empty() {
        write_error(&writer, "empty argv");
        return Ok(());
    }

    let mut cmd = prepare_command(argv, boot, runtime_dir, extra_env);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    detach_session(&mut cmd);
    drop_privileges_and_chdir(
        &mut cmd,
        boot.uid,
        boot.gid,
        Some(cwd.unwrap_or("/workspace")),
    );

    let (mut child, exit_rx) = match child_reaper().spawn_registered(&mut cmd) {
        Ok(spawned) => spawned,
        Err(e) => {
            write_error(&writer, format!("failed to spawn '{}': {e}", argv[0]));
            return Ok(());
        }
    };

    let child_pid = child.id() as libc::pid_t;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    // Dropping Child does not wait or kill. The reaper owns the exit status.
    drop(child);

    let w_out = Arc::clone(&writer);
    let t_out = thread::spawn(move || relay_output(stdout, w_out, false));
    let w_err = Arc::clone(&writer);
    let t_err = thread::spawn(move || relay_output(stderr, w_err, true));

    // Set once the reaper reports exit so a late Signal cannot hit a reused pid.
    let exited = Arc::new(AtomicBool::new(false));
    let exited_input = Arc::clone(&exited);
    // Detach the stdin relay so child exit does not wait for host StdinEof.
    thread::spawn(move || {
        relay_piped_input(reader, stdin, child_pid, &exited_input);
    });

    let code = match exit_rx.recv() {
        Ok(code) => code,
        Err(_) => {
            exited.store(true, Ordering::SeqCst);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "child reaper dropped before reporting exit",
            ));
        }
    };
    exited.store(true, Ordering::SeqCst);
    let _ = t_out.join();
    let _ = t_err.join();

    let mut w = writer.lock().unwrap();
    let _ = write_frame(&mut *w, &ServerMessage::Exit { code });
    Ok(())
}

fn relay_piped_input<R: BufRead>(
    mut reader: R,
    mut stdin: Option<ChildStdin>,
    child_pid: libc::pid_t,
    exited: &AtomicBool,
) {
    while let Ok(Some(msg)) = read_frame::<_, ClientMessage>(&mut reader) {
        match msg {
            ClientMessage::Stdin { data_b64 } => {
                if let (Some(stdin), Ok(bytes)) = (&mut stdin, decode_b64(&data_b64)) {
                    let _ = stdin.write_all(&bytes);
                    let _ = stdin.flush();
                }
            }
            ClientMessage::StdinEof => {
                // Close stdin pipe without exiting the loop so late Signal frames
                // still reach long-running commands with closed stdin.
                stdin.take();
            }
            // Skip once the child has exited so a reused pid is not signaled.
            ClientMessage::Signal { signum } if child_pid > 1 && !exited.load(Ordering::SeqCst) => unsafe {
                if libc::kill(-child_pid, signum) != 0
                    && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                {
                    let _ = libc::kill(child_pid, signum);
                }
            },
            _ => {}
        }
    }
    drop(stdin);
}

fn open_pty_pair(size: PtySize, uid: u32, gid: u32) -> io::Result<(File, File)> {
    let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let master = unsafe { File::from_raw_fd(master_fd) };

    if unsafe { libc::grantpt(master_fd) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::unlockpt(master_fd) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut ptn: libc::c_uint = 0;
    if unsafe { libc::ioctl(master_fd, libc::TIOCGPTN as _, &mut ptn) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let slave_path = format!("/dev/pts/{ptn}");
    let c_slave = std::ffi::CString::new(slave_path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // CLOEXEC so a concurrent fork cannot leak the slave; dup2 onto 0/1/2 clears it.
    let slave_fd = unsafe {
        libc::open(
            c_slave.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let slave = unsafe { File::from_raw_fd(slave_fd) };
    // Own the slave so the guest user can reopen ttyname(0) (tmux, screen).
    if unsafe { libc::fchown(slave_fd, uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }

    set_winsize(master_fd, size);
    Ok((master, slave))
}

fn set_winsize(fd: RawFd, size: PtySize) {
    let ws = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws);
    }
}

/// Become the session leader and attach `slave_fd` as the controlling terminal.
/// Only async-signal-safe calls. Privilege drop is a separate `pre_exec` so it
/// reuses `drop_privileges_pre_exec` (`setgroups` + `setgid` + `setuid`).
fn claim_controlling_tty(slave_fd: RawFd) -> io::Result<()> {
    if unsafe { libc::setsid() } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::dup2(slave_fd, 0) } < 0
        || unsafe { libc::dup2(slave_fd, 1) } < 0
        || unsafe { libc::dup2(slave_fd, 2) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if slave_fd > 2 {
        unsafe { libc::close(slave_fd) };
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)] // caller-facing exec session: argv, cwd, env, pty size, and the stream
pub fn handle_exec_pty<R, W>(
    boot: &BootConfig,
    runtime_dir: &Path,
    argv: &[String],
    cwd: Option<&str>,
    extra_env: &BTreeMap<String, String>,
    size: PtySize,
    reader: R,
    writer: Arc<Mutex<W>>,
) -> io::Result<()>
where
    R: BufRead + Send + 'static,
    W: Write + Send + 'static,
{
    if argv.is_empty() {
        write_error(&writer, "empty argv");
        return Ok(());
    }

    let uid = boot.uid;
    let gid = boot.gid;
    let (master, slave) = open_pty_pair(size, uid, gid)?;
    let slave_raw = slave.into_raw_fd();

    let mut cmd = prepare_command(argv, boot, runtime_dir, extra_env);
    unsafe {
        cmd.pre_exec(move || claim_controlling_tty(slave_raw));
    }
    drop_privileges_and_chdir(&mut cmd, uid, gid, Some(cwd.unwrap_or("/workspace")));

    let (child, exit_rx) = match child_reaper().spawn_registered(&mut cmd) {
        Ok(spawned) => spawned,
        Err(e) => {
            unsafe { libc::close(slave_raw) };
            write_error(&writer, format!("failed to spawn '{}': {e}", argv[0]));
            return Ok(());
        }
    };
    unsafe { libc::close(slave_raw) };

    let child_pid = child.id() as libc::pid_t;
    // Dropping Child does not wait or kill. The reaper owns the exit status.
    drop(child);
    let master_read = master.try_clone()?;
    let mut master_write = master;

    let w_out = Arc::clone(&writer);
    let t_out = thread::spawn(move || relay_output(master_read, w_out, false));

    // Set once the reaper reports exit so a late Signal cannot hit a reused pid.
    let exited = Arc::new(AtomicBool::new(false));
    let exited_input = Arc::clone(&exited);
    // Detach the input relay so child exit does not block on host EOF.
    thread::spawn(move || {
        relay_pty_input(reader, &mut master_write, child_pid, &exited_input);
    });

    let code = match exit_rx.recv() {
        Ok(code) => code,
        Err(err) => {
            exited.store(true, Ordering::SeqCst);
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, err));
        }
    };
    exited.store(true, Ordering::SeqCst);
    let _ = t_out.join();

    let mut w = writer.lock().unwrap();
    let _ = write_frame(&mut *w, &ServerMessage::Exit { code });
    Ok(())
}

fn relay_pty_input<R: BufRead>(
    mut reader: R,
    master_write: &mut File,
    child_pid: libc::pid_t,
    exited: &AtomicBool,
) {
    let master_fd = master_write.as_raw_fd();
    while let Ok(Some(msg)) = read_frame::<_, ClientMessage>(&mut reader) {
        match msg {
            ClientMessage::Stdin { data_b64 } => {
                if let Ok(bytes) = decode_b64(&data_b64) {
                    if master_write.write_all(&bytes).is_err() {
                        break;
                    }
                    let _ = master_write.flush();
                }
            }
            ClientMessage::Resize { cols, rows } => {
                set_winsize(master_fd, PtySize { cols, rows });
            }
            ClientMessage::Signal { signum } => {
                // Negative pid signals the session created by setsid. Skip once
                // the child has exited so a reused pid is not signaled.
                if child_pid > 1 && !exited.load(Ordering::SeqCst) {
                    unsafe {
                        let _ = libc::kill(-child_pid, signum);
                    }
                }
            }
            // Keep looping on StdinEof so Resize and Signal frames still apply.
            ClientMessage::StdinEof => {}
            _ => {}
        }
    }
}
