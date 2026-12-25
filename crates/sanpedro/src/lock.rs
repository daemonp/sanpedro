use anyhow::{Context, Result, anyhow};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

fn flock_retry(fd: i32, op: libc::c_int) -> io::Result<()> {
    loop {
        let rc = unsafe { libc::flock(fd, op) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Advisory exclusive lock on a project's `run/vm.lock`.
///
/// The lock is released when this guard is dropped, including on panic.
#[must_use = "dropping the guard releases the VM lock"]
pub struct VmLock {
    file: File,
}

impl VmLock {
    pub fn try_acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create lock directory {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("failed to open lockfile {}", path.display()))?;

        // SAFETY: `file` is an open descriptor. `flock` is an advisory lock on
        // that descriptor; `LOCK_NB` makes a contended lock return EWOULDBLOCK
        // instead of blocking. The descriptor stays open until the guard drops.
        if let Err(err) = flock_retry(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) {
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Err(anyhow!(
                    "VM lock {} is already held by a running instance",
                    path.display()
                ));
            }
            return Err(err).with_context(|| format!("flock failed on {}", path.display()));
        }
        Ok(Self { file })
    }
}

impl Drop for VmLock {
    fn drop(&mut self) {
        // SAFETY: same descriptor acquired above. Unlocking is idempotent; the
        // close that follows drop also releases the lock if this call fails.
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn is_vm_locked(path: &Path) -> bool {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        // A missing lock file means nobody holds it. Every other open failure
        // (permissions, a directory, an unreadable path) must not look idle:
        // callers use this to decide whether it is safe to mutate or signal.
        Err(err) if err.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return true;
    }
    // Probe with a non-blocking shared lock so read-only `list`/`status`
    // queries do not contend with one another, while an active `LOCK_EX` VM
    // holder still fails with EWOULDBLOCK.
    if flock_retry(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB).is_ok() {
        unsafe {
            let _ = libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        false
    } else {
        true
    }
}

pub fn write_pid(path: &Path, pid: u32) -> Result<()> {
    fs::write(path, format!("{pid}\n"))
        .with_context(|| format!("failed to write pid file {}", path.display()))
}

pub fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path)
        .ok()
        .and_then(|contents| contents.trim().parse::<u32>().ok())
        .filter(|pid| *pid > 0)
}

/// Remove crash leftovers from `run/` without touching the lock, console log,
/// or `passt.log` (kept so passt's error log survives a startup failure).
///
/// `vm.lock` must stay so a live `flock` remains attached to the same inode.
pub fn cleanup_stale_run_files(run_dir: &Path) {
    for name in [
        "agent.sock",
        "waypipe.sock",
        "fido.sock",
        "proxy.sock",
        "notify.sock",
        "passt.sock",
        "vm.pid",
    ] {
        let path = run_dir.join(name);
        // `exists()` follows symlinks, so a dangling socket or pid symlink
        // would be left behind. `remove_file` unlinks the directory entry
        // itself and does not follow it. NotFound means it was already gone.
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn flock_prevents_double_acquire_and_releases_on_drop() {
        let dir = tempdir().unwrap();
        let lock_path = dir.path().join("vm.lock");

        assert!(!is_vm_locked(&lock_path));
        {
            let _guard = VmLock::try_acquire(&lock_path).unwrap();
            assert!(is_vm_locked(&lock_path));
            assert!(VmLock::try_acquire(&lock_path).is_err());
        }
        assert!(!is_vm_locked(&lock_path));
        let _guard2 = VmLock::try_acquire(&lock_path).unwrap();
    }

    #[test]
    fn try_acquire_creates_run_dir_and_keeps_lock_file_after_release() {
        let dir = tempdir().unwrap();
        let lock_path = dir.path().join("run/vm.lock");

        let guard = VmLock::try_acquire(&lock_path).unwrap();
        assert!(lock_path.is_file());
        assert!(is_vm_locked(&lock_path));
        drop(guard);

        assert!(lock_path.is_file());
        assert!(!is_vm_locked(&lock_path));
    }

    #[test]
    fn pid_read_write_round_trip() {
        let dir = tempdir().unwrap();
        let pid_path = dir.path().join("vm.pid");
        assert_eq!(read_pid(&pid_path), None);
        write_pid(&pid_path, 42424).unwrap();
        assert_eq!(read_pid(&pid_path), Some(42424));
    }

    #[test]
    fn read_pid_trims_and_rejects_garbage() {
        let dir = tempdir().unwrap();
        let pid_path = dir.path().join("vm.pid");

        fs::write(&pid_path, "not-a-pid\n").unwrap();
        assert_eq!(read_pid(&pid_path), None);

        fs::write(&pid_path, "  99  \n").unwrap();
        assert_eq!(read_pid(&pid_path), Some(99));
    }

    #[test]
    fn read_pid_rejects_zero() {
        let dir = tempdir().unwrap();
        let pid_path = dir.path().join("vm.pid");

        fs::write(&pid_path, "0\n").unwrap();
        assert_eq!(read_pid(&pid_path), None);

        fs::write(&pid_path, "  0  \n").unwrap();
        assert_eq!(read_pid(&pid_path), None);

        fs::write(&pid_path, "00").unwrap();
        assert_eq!(read_pid(&pid_path), None);
    }

    #[test]
    fn is_vm_locked_is_false_only_when_lockfile_is_missing() {
        let dir = tempdir().unwrap();
        assert!(!is_vm_locked(&dir.path().join("missing.lock")));

        // A path that exists but cannot be flocked must not look idle.
        let as_dir = dir.path().join("vm.lock");
        fs::create_dir(&as_dir).unwrap();
        assert!(is_vm_locked(&as_dir));
    }

    #[test]
    fn cleanup_stale_run_files_removes_sockets_and_pid_but_keeps_lock() {
        let dir = tempdir().unwrap();
        let run = dir.path();
        for name in [
            "agent.sock",
            "waypipe.sock",
            "fido.sock",
            "proxy.sock",
            "passt.sock",
            "passt.log",
            "vm.pid",
            "vm.lock",
            "console.log",
        ] {
            fs::write(run.join(name), b"x").unwrap();
        }

        cleanup_stale_run_files(run);

        assert!(!run.join("agent.sock").exists());
        assert!(!run.join("waypipe.sock").exists());
        assert!(!run.join("fido.sock").exists());
        assert!(!run.join("proxy.sock").exists());
        assert!(!run.join("passt.sock").exists());
        assert!(!run.join("vm.pid").exists());
        assert!(run.join("vm.lock").is_file());
        assert!(run.join("console.log").is_file());
        assert!(run.join("passt.log").is_file());

        cleanup_stale_run_files(run);
        assert!(run.join("vm.lock").is_file());
    }

    #[test]
    fn cleanup_stale_run_files_removes_dangling_symlink() {
        let tmp = tempdir().unwrap();
        let run = tmp.path().join("run");
        fs::create_dir(&run).unwrap();

        let target = tmp.path().join("real-sock");
        fs::write(&target, b"keep").unwrap();
        let live_link = run.join("waypipe.sock");
        std::os::unix::fs::symlink(&target, &live_link).unwrap();

        let dangling = run.join("agent.sock");
        std::os::unix::fs::symlink(tmp.path().join("missing-sock"), &dangling).unwrap();
        assert!(
            !dangling.exists(),
            "exists() follows and hides a dangling symlink"
        );

        fs::write(run.join("vm.pid"), b"12").unwrap();
        fs::write(run.join("vm.lock"), b"lock").unwrap();
        fs::write(run.join("console.log"), b"log").unwrap();

        cleanup_stale_run_files(&run);

        assert!(fs::symlink_metadata(&dangling).is_err());
        assert!(fs::symlink_metadata(&live_link).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert!(!run.join("vm.pid").exists());
        assert!(run.join("vm.lock").is_file());
        assert!(run.join("console.log").is_file());
    }
}
