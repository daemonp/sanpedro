use sanpedro_proto::boot::GuestMount;
use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

const SHARED_ROOT: &str = "/mnt/sanpedro-shared";
const STAGE_ROOT: &str = "/mnt/sanpedro-mounts";
const OVERLAY_ROOT: &str = "/sanpedro-files";

pub(crate) fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Convert a path to a `CString` without lossy UTF-8 substitution.
/// Interior NUL bytes are rejected so a mount cannot be silently truncated.
pub(crate) fn cstr_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn refuse(kind: &str, path: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("refusing {kind} '{path}'"),
    )
}

fn refuse_path(kind: &str, path: &Path) -> io::Error {
    let shown = path.display();
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("refusing {kind} '{shown}'"),
    )
}

fn contains_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir))
}

fn is_lexical_root(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::CurDir))
}

fn has_interior_nul(path: &Path) -> bool {
    path.as_os_str().as_bytes().contains(&0)
}

fn validate_mount_target(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() || has_interior_nul(path) {
        return Err(refuse_path("guest mount target", path));
    }
    if !path.is_absolute() || contains_parent_dir(path) || is_lexical_root(path) {
        return Err(refuse_path("guest mount target", path));
    }
    if let Ok(canon) = fs::canonicalize(path)
        && is_lexical_root(&canon)
    {
        return Err(refuse_path("guest mount target", path));
    }
    Ok(())
}

/// Refuse if any existing component is a symlink. `symlink_metadata` does not
/// follow the final component, so a symlink planted under persistent
/// `/home/sanpedro/...` cannot be followed when creating, lchown-ing, or mounting.
pub(crate) fn ensure_no_symlink_components(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(refuse_path("symlink component", path));
    }
    let mut cur = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => {
                cur.push(component);
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir | Component::Prefix(_) => {
                return Err(refuse_path("symlink component", path));
            }
            Component::Normal(name) => cur.push(name),
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(refuse_path("symlink component", &cur));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Lexical containment of an already-resolved path. Pure: no syscalls, so the
/// symlink-escape check can be tested without root or a real mount.
fn resolved_source_within(resolved: &Path, allowed_root: &Path) -> bool {
    resolved.is_absolute()
        && allowed_root.is_absolute()
        && !contains_parent_dir(resolved)
        && !contains_parent_dir(allowed_root)
        && resolved.starts_with(allowed_root)
        && resolved != allowed_root
}

fn allowed_root_for_source(src: &Path) -> Option<&'static Path> {
    if !src.is_absolute() || contains_parent_dir(src) || has_interior_nul(src) {
        return None;
    }
    for root in [SHARED_ROOT, STAGE_ROOT, OVERLAY_ROOT] {
        let root = Path::new(root);
        if src.starts_with(root) && src != root {
            return Some(root);
        }
    }
    None
}

fn resolve_source_within_allowed_root(src: &Path) -> io::Result<PathBuf> {
    let Some(root) = allowed_root_for_source(src) else {
        return Err(refuse_path("mount source", src));
    };
    let resolved = fs::canonicalize(src)?;
    if !resolved_source_within(&resolved, root) {
        return Err(refuse_path("mount source", src));
    }
    Ok(resolved)
}

fn guest_target(raw: &str) -> io::Result<PathBuf> {
    if raw.is_empty() || raw.as_bytes().contains(&0) {
        return Err(refuse("guest mount target", raw));
    }
    let path = Path::new(raw);
    validate_mount_target(path)?;
    ensure_no_symlink_components(path)?;
    Ok(path.to_path_buf())
}

fn shared_rel_source(rel_path: &str) -> io::Result<PathBuf> {
    if rel_path.is_empty() || rel_path.as_bytes().contains(&0) {
        return Err(refuse("shared relative path", rel_path));
    }
    let rel = Path::new(rel_path);
    if rel.is_absolute() || contains_parent_dir(rel) {
        return Err(refuse("shared relative path", rel_path));
    }
    let joined = Path::new(SHARED_ROOT).join(rel);
    if contains_parent_dir(&joined)
        || !joined.starts_with(SHARED_ROOT)
        || joined == Path::new(SHARED_ROOT)
    {
        return Err(refuse("shared relative path", rel_path));
    }
    Ok(joined)
}

fn virtiofs_stage(tag: &str) -> io::Result<PathBuf> {
    if tag.is_empty() || tag.as_bytes().contains(&0) || tag.contains('/') {
        return Err(refuse("virtiofs tag", tag));
    }
    let path = Path::new(tag);
    let single_normal = matches!(path.components().next(), Some(Component::Normal(_)))
        && path.components().count() == 1;
    if !single_normal || contains_parent_dir(path) {
        return Err(refuse("virtiofs tag", tag));
    }
    Ok(Path::new(STAGE_ROOT).join(tag))
}

fn overlay_source(raw: &str) -> io::Result<PathBuf> {
    if raw.is_empty() || raw.as_bytes().contains(&0) {
        return Err(refuse("overlay path", raw));
    }
    let path = Path::new(raw);
    validate_mount_target(path).map_err(|_| refuse("overlay path", raw))?;
    if !resolved_source_within(path, Path::new(OVERLAY_ROOT)) {
        return Err(refuse("overlay path", raw));
    }
    Ok(path.to_path_buf())
}

const fn virtiofs_mount_flags(ro: bool) -> libc::c_ulong {
    if ro { libc::MS_RDONLY } else { 0 }
}

const fn bind_remount_flags() -> libc::c_ulong {
    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY
}

fn sys_mount(
    source: &CStr,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let c_tgt = cstr_path(target)?;
    let c_fs = fstype.map(cstr).transpose()?;
    let c_data = data.map(cstr).transpose()?;
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ref().map_or(std::ptr::null(), |fs| fs.as_ptr()),
            flags,
            c_data
                .as_ref()
                .map_or(std::ptr::null(), |s| s.as_ptr().cast::<libc::c_void>()),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn mount_if_needed(
    source: &str,
    target: &str,
    fstype: &str,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let path = Path::new(target);
    validate_mount_target(path)?;
    ensure_no_symlink_components(path)?;
    fs::create_dir_all(path)?;
    let c_src = cstr(source)?;
    match sys_mount(&c_src, path, Some(fstype), flags, data) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EBUSY) => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn mount_virtual_fs() -> io::Result<()> {
    let common = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    mount_if_needed("proc", "/proc", "proc", common, None)?;
    mount_if_needed("sysfs", "/sys", "sysfs", common, None)?;
    mount_if_needed("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID, None)?;
    mount_if_needed(
        "devpts",
        "/dev/pts",
        "devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("gid=5,mode=620,ptmxmode=0666"),
    )?;
    mount_if_needed(
        "tmpfs",
        "/dev/shm",
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=1777"),
    )?;
    mount_if_needed(
        "tmpfs",
        "/run",
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755"),
    )?;
    mount_if_needed(
        "tmpfs",
        "/tmp",
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=1777"),
    )?;
    Ok(())
}

pub fn mount_virtiofs(tag: &str, target: &Path, ro: bool) -> io::Result<()> {
    validate_mount_target(target)?;
    ensure_no_symlink_components(target)?;
    fs::create_dir_all(target)?;
    let c_tag = cstr(tag)?;
    match sys_mount(
        &c_tag,
        target,
        Some("virtiofs"),
        virtiofs_mount_flags(ro),
        None,
    ) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EBUSY) => Ok(()),
        Err(e) => Err(e),
    }
}

fn chown_path(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    ensure_no_symlink_components(path)?;
    let c_path = cstr_path(path)?;
    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn path_missing_nofollow(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(refuse_path("symlink component", path)),
        Ok(_) => Ok(false),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(err),
    }
}

fn ensure_parent_dirs_owned(target: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let Some(parent) = target.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    ensure_no_symlink_components(parent)?;
    let mut to_chown = Vec::new();
    let mut cur = parent.to_path_buf();
    while path_missing_nofollow(&cur)? {
        to_chown.push(cur.clone());
        match cur.parent() {
            Some(next) if next != cur => cur = next.to_path_buf(),
            _ => break,
        }
    }
    fs::create_dir_all(parent)?;
    for path in to_chown.into_iter().rev() {
        chown_path(&path, uid, gid)?;
    }
    Ok(())
}

fn umount_detach(target: &Path) -> io::Result<()> {
    let c_tgt = cstr_path(target)?;
    let rc = unsafe { libc::umount2(c_tgt.as_ptr(), libc::MNT_DETACH) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn bind_mount(src: &Path, dst: &Path, ro: bool, uid: u32, gid: u32) -> io::Result<()> {
    validate_mount_target(dst)?;
    if src.as_os_str().is_empty()
        || has_interior_nul(src)
        || contains_parent_dir(src)
        || is_lexical_root(src)
    {
        return Err(refuse_path("mount source", src));
    }
    ensure_no_symlink_components(dst)?;
    // Resolve before the bind so a symlink inside the shared, stage, or overlay
    // root cannot escape and be mounted into the guest.
    let resolved = resolve_source_within_allowed_root(src)?;

    ensure_parent_dirs_owned(dst, uid, gid)?;
    let meta = fs::metadata(&resolved)?;
    if meta.is_dir() {
        if path_missing_nofollow(dst)? {
            fs::create_dir_all(dst)?;
            chown_path(dst, uid, gid)?;
        }
    } else if path_missing_nofollow(dst)? {
        fs::File::create(dst)?;
        chown_path(dst, uid, gid)?;
    }

    let c_src = cstr_path(&resolved)?;
    sys_mount(&c_src, dst, None, libc::MS_BIND, None)?;
    if ro && let Err(err) = sys_mount(&c_src, dst, None, bind_remount_flags(), None) {
        // Never leave a requested read-only bind mounted read-write.
        if let Err(rollback) = umount_detach(dst) {
            return Err(io::Error::new(
                err.kind(),
                format!("read-only remount failed ({err}); rollback umount2 failed ({rollback})"),
            ));
        }
        return Err(err);
    }
    Ok(())
}

struct PlannedBind {
    source: PathBuf,
    target: PathBuf,
    read_only: bool,
    virtiofs_tag: Option<String>,
}

fn plan_guest_bind(mount: &GuestMount) -> io::Result<PlannedBind> {
    match mount {
        GuestMount::VirtioFs { tag, guest, ro } => Ok(PlannedBind {
            source: virtiofs_stage(tag)?,
            target: guest_target(guest)?,
            read_only: *ro,
            virtiofs_tag: Some(tag.clone()),
        }),
        GuestMount::SharedRel {
            rel_path,
            guest,
            ro,
        } => Ok(PlannedBind {
            source: shared_rel_source(rel_path)?,
            target: guest_target(guest)?,
            read_only: *ro,
            virtiofs_tag: None,
        }),
        GuestMount::OverlayFile {
            overlay_path,
            guest,
        } => Ok(PlannedBind {
            source: overlay_source(overlay_path)?,
            target: guest_target(guest)?,
            read_only: true,
            virtiofs_tag: None,
        }),
    }
}

pub fn apply_guest_mounts(mounts: &[GuestMount], uid: u32, gid: u32) -> io::Result<()> {
    // Refuse unsafe targets before any mount syscall so a bad config cannot
    // partially mount, or escape via `..` / `/`, before the error is returned.
    let mut planned = Vec::with_capacity(mounts.len());
    for mount in mounts {
        planned.push(plan_guest_bind(mount)?);
    }

    mount_virtiofs("home", Path::new("/home/sanpedro"), false)?;
    mount_virtiofs("workspace", Path::new("/workspace"), false)?;
    mount_virtiofs("shared", Path::new("/mnt/sanpedro-shared"), true)?;

    for plan in planned {
        if let Some(tag) = plan.virtiofs_tag {
            mount_virtiofs(&tag, &plan.source, plan.read_only)?;
        }
        bind_mount(&plan.source, &plan.target, plan.read_only, uid, gid)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanpedro_proto::boot::GuestMount;
    use std::ffi::OsStr;
    use std::fs;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    fn assert_refused(err: io::Error) {
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(
            err.to_string().contains("refusing"),
            "expected a path refusal, got {err}"
        );
    }

    #[test]
    fn mount_virtiofs_rejects_root_and_parent_dir_targets() {
        assert_refused(mount_virtiofs("shared", Path::new("/"), true).unwrap_err());
        assert_refused(mount_virtiofs("shared", Path::new("//"), true).unwrap_err());
        assert_refused(mount_virtiofs("shared", Path::new("/."), true).unwrap_err());
        assert_refused(mount_virtiofs("shared", Path::new("/mnt/../etc"), false).unwrap_err());
    }

    #[test]
    fn apply_guest_mounts_rejects_unsafe_targets_before_mounting() {
        let cases = [
            GuestMount::OverlayFile {
                overlay_path: "/sanpedro-files/m1".into(),
                guest: "/".into(),
            },
            GuestMount::OverlayFile {
                overlay_path: "/sanpedro-files/m1".into(),
                guest: "/.".into(),
            },
            GuestMount::SharedRel {
                rel_path: "opencode/AGENTS.md".into(),
                guest: "/home/sanpedro/../../etc/passwd".into(),
                ro: true,
            },
            GuestMount::VirtioFs {
                tag: "m0".into(),
                guest: "relative/path".into(),
                ro: true,
            },
            GuestMount::SharedRel {
                rel_path: "../etc/passwd".into(),
                guest: "/home/sanpedro/passwd".into(),
                ro: true,
            },
            GuestMount::SharedRel {
                rel_path: "/etc/passwd".into(),
                guest: "/home/sanpedro/passwd".into(),
                ro: false,
            },
            GuestMount::VirtioFs {
                tag: "../etc".into(),
                guest: "/home/sanpedro/etc".into(),
                ro: true,
            },
            GuestMount::VirtioFs {
                tag: "/etc".into(),
                guest: "/home/sanpedro/etc".into(),
                ro: true,
            },
            GuestMount::OverlayFile {
                overlay_path: "/../etc/passwd".into(),
                guest: "/home/sanpedro/.gitconfig".into(),
            },
            GuestMount::OverlayFile {
                overlay_path: "/".into(),
                guest: "/home/sanpedro/.gitconfig".into(),
            },
            GuestMount::SharedRel {
                rel_path: "ok".into(),
                guest: "/home/sanpedro/bad\0name".into(),
                ro: true,
            },
        ];

        for mount in cases {
            let err = apply_guest_mounts(std::slice::from_ref(&mount), 1000, 1000)
                .expect_err("unsafe mount was accepted");
            assert_refused(err);
        }
    }

    #[test]
    fn apply_guest_mounts_rejects_symlink_that_resolves_to_root() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("root");
        symlink("/", &link).unwrap();
        let mount = GuestMount::OverlayFile {
            overlay_path: "/sanpedro-files/m1".into(),
            guest: link.to_str().unwrap().to_string(),
        };
        assert_refused(
            apply_guest_mounts(std::slice::from_ref(&mount), 1000, 1000)
                .expect_err("symlink to / was accepted"),
        );
    }

    #[test]
    fn apply_guest_mounts_rejects_symlink_component_before_mounting() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();
        let mount = GuestMount::OverlayFile {
            overlay_path: "/sanpedro-files/m1".into(),
            guest: link.join("nested").to_str().unwrap().to_string(),
        };
        assert_refused(
            apply_guest_mounts(std::slice::from_ref(&mount), 1000, 1000)
                .expect_err("symlink component in target was accepted"),
        );
    }

    #[test]
    fn read_only_mounts_set_ms_rdonly() {
        assert_eq!(virtiofs_mount_flags(true), libc::MS_RDONLY);
        assert_eq!(virtiofs_mount_flags(false) & libc::MS_RDONLY, 0);

        let remount = bind_remount_flags();
        assert_eq!(remount & libc::MS_RDONLY, libc::MS_RDONLY);
        assert_eq!(remount & libc::MS_BIND, libc::MS_BIND);
        assert_eq!(remount & libc::MS_REMOUNT, libc::MS_REMOUNT);
    }

    #[test]
    fn ensure_no_symlink_components_rejects_planted_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        assert!(ensure_no_symlink_components(&real).is_ok());
        assert!(ensure_no_symlink_components(&real.join("new").join("target")).is_ok());

        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();
        assert_refused(ensure_no_symlink_components(&link).unwrap_err());
        assert_refused(ensure_no_symlink_components(&link.join("planted")).unwrap_err());
    }

    #[test]
    fn overlay_source_must_live_under_sanpedro_files() {
        assert!(overlay_source("/sanpedro-files/m1").is_ok());
        assert!(overlay_source("/sanpedro-files/nested/m2").is_ok());
        for raw in [
            "/etc/passwd",
            "/sanpedro-files",
            "/sanpedro-files-evil/m1",
            "sanpedro-files/m1",
            "/sanpedro-files/../etc/passwd",
            "/../etc/passwd",
        ] {
            assert_refused(overlay_source(raw).expect_err(raw));
        }
    }

    #[test]
    fn bind_source_rejects_symlink_that_resolves_outside_allowed_root() {
        let root = tempfile::tempdir().unwrap();
        let allowed = fs::canonicalize(root.path()).unwrap();
        let inside = allowed.join("secret");
        fs::write(&inside, b"ok").unwrap();
        let outside = tempfile::tempdir().unwrap();
        let leaked = outside.path().join("passwd");
        fs::write(&leaked, b"no").unwrap();

        let escape = allowed.join("escape");
        symlink(&leaked, &escape).unwrap();
        let stay = allowed.join("stay");
        symlink(&inside, &stay).unwrap();

        let escaped = fs::canonicalize(&escape).unwrap();
        assert!(
            !resolved_source_within(&escaped, &allowed),
            "escaped symlink resolved to {}",
            escaped.display()
        );
        let stayed = fs::canonicalize(&stay).unwrap();
        assert!(resolved_source_within(&stayed, &allowed));
        assert!(!resolved_source_within(&allowed, &allowed));
        assert!(!resolved_source_within(
            Path::new("/mnt/sanpedro-shared-evil/secret"),
            Path::new(SHARED_ROOT),
        ));
        assert!(!resolved_source_within(
            Path::new("/etc/passwd"),
            Path::new(SHARED_ROOT),
        ));

        assert_eq!(
            allowed_root_for_source(Path::new("/mnt/sanpedro-shared/opencode/AGENTS.md")),
            Some(Path::new(SHARED_ROOT))
        );
        assert_eq!(
            allowed_root_for_source(Path::new("/mnt/sanpedro-mounts/m0")),
            Some(Path::new(STAGE_ROOT))
        );
        assert_eq!(
            allowed_root_for_source(Path::new("/sanpedro-files/m1")),
            Some(Path::new(OVERLAY_ROOT))
        );
        assert_eq!(allowed_root_for_source(Path::new("/etc/passwd")), None);
        assert_eq!(
            allowed_root_for_source(Path::new("/mnt/sanpedro-shared")),
            None
        );
        assert_eq!(
            allowed_root_for_source(Path::new("/mnt/sanpedro-shared/../etc/passwd")),
            None
        );
        assert_eq!(
            allowed_root_for_source(Path::new("/mnt/sanpedro-shared-evil/secret")),
            None
        );
    }

    #[test]
    fn cstr_path_preserves_non_utf8_and_rejects_interior_nul() {
        let ok = Path::new(OsStr::from_bytes(b"/tmp/\xffname"));
        let c = cstr_path(ok).unwrap();
        assert_eq!(c.as_bytes(), b"/tmp/\xffname");

        let bad = Path::new(OsStr::from_bytes(b"/tmp/bad\0name"));
        let err = cstr_path(bad).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    }
}
