//! Dynamic bindings for libkrun 1.19.8 (`/usr/include/libkrun.h`, soname `libkrun.so.1`).
//!
//! Flag values match the installed header. `krun_add_net_unixstream`'s MAC argument is
//! `uint8_t *const` (mutable pointee), not `const uint8_t *`.

use anyhow::{Context, Result, anyhow, bail};
use libloading::Library;
use std::ffi::{CString, c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub const KRUN_LOG_TARGET_DEFAULT: c_int = -1;
pub const KRUN_LOG_LEVEL_OFF: u32 = 0;
pub const KRUN_LOG_LEVEL_ERROR: u32 = 1;
pub const KRUN_LOG_LEVEL_WARN: u32 = 2;
pub const KRUN_LOG_LEVEL_INFO: u32 = 3;
pub const KRUN_LOG_STYLE_AUTO: u32 = 0;

pub const KRUN_FS_ROOT_TAG: &str = "/dev/root";

pub const KRUN_TSI_HIJACK_INET: u32 = 1 << 0;
pub const KRUN_TSI_HIJACK_UNIX: u32 = 1 << 1;

pub const NET_FEATURE_CSUM: u32 = 1 << 0;
pub const NET_FEATURE_GUEST_CSUM: u32 = 1 << 1;
pub const NET_FEATURE_GUEST_TSO4: u32 = 1 << 7;
#[allow(dead_code)]
pub const NET_FEATURE_GUEST_TSO6: u32 = 1 << 8;
pub const NET_FEATURE_GUEST_UFO: u32 = 1 << 10;
pub const NET_FEATURE_HOST_TSO4: u32 = 1 << 11;
#[allow(dead_code)]
pub const NET_FEATURE_HOST_TSO6: u32 = 1 << 12;
pub const NET_FEATURE_HOST_UFO: u32 = 1 << 14;
pub const COMPAT_NET_FEATURES: u32 = NET_FEATURE_CSUM
    | NET_FEATURE_GUEST_CSUM
    | NET_FEATURE_GUEST_TSO4
    | NET_FEATURE_GUEST_UFO
    | NET_FEATURE_HOST_TSO4
    | NET_FEATURE_HOST_UFO;

pub const VIRGLRENDERER_USE_EGL: u32 = 1 << 0;
pub const VIRGLRENDERER_THREAD_SYNC: u32 = 1 << 1;
pub const VIRGLRENDERER_USE_SURFACELESS: u32 = 1 << 3;
pub const VIRGLRENDERER_USE_EXTERNAL_BLOB: u32 = 1 << 5;
pub const VIRGLRENDERER_VENUS: u32 = 1 << 6;
pub const VIRGLRENDERER_NO_VIRGL: u32 = 1 << 7;
pub const VIRGLRENDERER_USE_ASYNC_FENCE_CB: u32 = 1 << 8;
pub const VIRGLRENDERER_RENDER_SERVER: u32 = 1 << 9;
pub const VIRGLRENDERER_DRM: u32 = 1 << 10;

pub const KRUN_FEATURE_NET: u64 = 0;
pub const KRUN_FEATURE_BLK: u64 = 1;
pub const KRUN_FEATURE_GPU: u64 = 2;
pub const KRUN_FEATURE_SND: u64 = 3;

pub const KRUN_KERNEL_FORMAT_ELF: u32 = 1;

pub struct KrunLib {
    lib: Library,
}

fn check_rc(op: &str, rc: i32) -> Result<()> {
    if rc < 0 {
        let err = std::io::Error::from_raw_os_error(rc.unsigned_abs() as i32);
        Err(anyhow!("{op} failed: {err} (rc={rc})"))
    } else {
        Ok(())
    }
}

fn c_path(p: &Path) -> Result<CString> {
    CString::new(p.as_os_str().as_bytes())
        .with_context(|| format!("path contains NUL byte: {}", p.display()))
}

impl KrunLib {
    pub fn load() -> Result<Self> {
        let lib = unsafe {
            Library::new("libkrun.so.1")
                .or_else(|_| Library::new("libkrun.so"))
                .context("failed to load libkrun.so.1 (install via `sudo pacman -S libkrun`)")?
        };
        Ok(Self { lib })
    }

    pub fn has_feature(&self, feature: u64) -> Result<bool> {
        let f: libloading::Symbol<unsafe extern "C" fn(u64) -> i32> =
            unsafe { self.lib.get(b"krun_has_feature\0")? };
        let rc = unsafe { f(feature) };
        if rc < 0 {
            check_rc("krun_has_feature", rc)?;
        }
        Ok(rc > 0)
    }

    pub fn init_log(&self, target_fd: c_int, level: u32, style: u32, options: u32) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(c_int, u32, u32, u32) -> i32> =
            unsafe { self.lib.get(b"krun_init_log\0")? };
        check_rc("krun_init_log", unsafe {
            f(target_fd, level, style, options)
        })
    }

    pub fn create_ctx(&self) -> Result<u32> {
        let f: libloading::Symbol<unsafe extern "C" fn() -> i32> =
            unsafe { self.lib.get(b"krun_create_ctx\0")? };
        let rc = unsafe { f() };
        if rc < 0 {
            check_rc("krun_create_ctx", rc)?;
        }
        Ok(rc as u32)
    }

    pub fn set_vm_config(&self, ctx_id: u32, num_vcpus: u8, ram_mib: u32) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32, u8, u32) -> i32> =
            unsafe { self.lib.get(b"krun_set_vm_config\0")? };
        check_rc("krun_set_vm_config", unsafe {
            f(ctx_id, num_vcpus, ram_mib)
        })
    }

    pub fn set_root(&self, ctx_id: u32, root_path: &Path) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32, *const c_char) -> i32> =
            unsafe { self.lib.get(b"krun_set_root\0")? };
        let c = c_path(root_path)?;
        check_rc("krun_set_root", unsafe { f(ctx_id, c.as_ptr()) })
    }

    pub fn set_kernel(
        &self,
        ctx_id: u32,
        kernel_path: &Path,
        kernel_format: u32,
        initramfs: Option<&Path>,
        cmdline: Option<&str>,
    ) -> Result<()> {
        let f: libloading::Symbol<
            unsafe extern "C" fn(u32, *const c_char, u32, *const c_char, *const c_char) -> i32,
        > = unsafe { self.lib.get(b"krun_set_kernel\0")? };
        let c_kernel = c_path(kernel_path)?;
        let c_initramfs = match initramfs {
            Some(p) => Some(c_path(p)?),
            None => None,
        };
        let c_cmdline = match cmdline {
            Some(s) => Some(CString::new(s)?),
            None => None,
        };
        check_rc("krun_set_kernel", unsafe {
            f(
                ctx_id,
                c_kernel.as_ptr(),
                kernel_format,
                c_initramfs
                    .as_ref()
                    .map_or(std::ptr::null(), |s| s.as_ptr()),
                c_cmdline.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            )
        })
    }

    pub fn add_virtiofs3(
        &self,
        ctx_id: u32,
        tag: &str,
        host_path: &Path,
        shm_size: u64,
        read_only: bool,
    ) -> Result<()> {
        let f: libloading::Symbol<
            unsafe extern "C" fn(u32, *const c_char, *const c_char, u64, bool) -> i32,
        > = unsafe { self.lib.get(b"krun_add_virtiofs3\0")? };
        let c_tag = CString::new(tag)?;
        let c_dir = c_path(host_path)?;
        check_rc("krun_add_virtiofs3", unsafe {
            f(ctx_id, c_tag.as_ptr(), c_dir.as_ptr(), shm_size, read_only)
        })
    }

    pub fn disable_implicit_vsock(&self, ctx_id: u32) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32) -> i32> =
            unsafe { self.lib.get(b"krun_disable_implicit_vsock\0")? };
        check_rc("krun_disable_implicit_vsock", unsafe { f(ctx_id) })
    }

    pub fn add_vsock(&self, ctx_id: u32, tsi_features: u32) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32, u32) -> i32> =
            unsafe { self.lib.get(b"krun_add_vsock\0")? };
        check_rc("krun_add_vsock", unsafe { f(ctx_id, tsi_features) })
    }

    pub fn add_vsock_port2(
        &self,
        ctx_id: u32,
        port: u32,
        filepath: &Path,
        listen: bool,
    ) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32, u32, *const c_char, bool) -> i32> =
            unsafe { self.lib.get(b"krun_add_vsock_port2\0")? };
        let c = c_path(filepath)?;
        check_rc("krun_add_vsock_port2", unsafe {
            f(ctx_id, port, c.as_ptr(), listen)
        })
    }

    pub fn add_net_unixstream(
        &self,
        ctx_id: u32,
        sock_path: Option<&Path>,
        fd: c_int,
        mac: &[u8; 6],
        features: u32,
        flags: u32,
    ) -> Result<()> {
        // Header: `uint8_t *const c_mac` — pointer is const, pointee is not.
        let f: libloading::Symbol<
            unsafe extern "C" fn(u32, *const c_char, c_int, *mut u8, u32, u32) -> i32,
        > = unsafe { self.lib.get(b"krun_add_net_unixstream\0")? };
        let c_sock = match sock_path {
            Some(p) => Some(c_path(p)?),
            None => None,
        };
        // Copy so a write through `uint8_t *` cannot alias the caller's array.
        let mut mac = *mac;
        check_rc("krun_add_net_unixstream", unsafe {
            f(
                ctx_id,
                c_sock.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                fd,
                mac.as_mut_ptr(),
                features,
                flags,
            )
        })
    }

    pub fn set_gpu_options2(&self, ctx_id: u32, virgl_flags: u32, shm_size: u64) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32, u32, u64) -> i32> =
            unsafe { self.lib.get(b"krun_set_gpu_options2\0")? };
        check_rc("krun_set_gpu_options2", unsafe {
            f(ctx_id, virgl_flags, shm_size)
        })
    }

    pub fn set_snd_device(&self, ctx_id: u32, enable: bool) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32, bool) -> i32> =
            unsafe { self.lib.get(b"krun_set_snd_device\0")? };
        check_rc("krun_set_snd_device", unsafe { f(ctx_id, enable) })
    }

    pub fn set_rlimits(&self, ctx_id: u32, rlimits: &[String]) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32, *const *const c_char) -> i32> =
            unsafe { self.lib.get(b"krun_set_rlimits\0")? };
        let cstrings: Vec<CString> = rlimits
            .iter()
            .map(|s| CString::new(s.as_str()))
            .collect::<std::result::Result<_, _>>()?;
        let mut ptrs: Vec<*const c_char> = cstrings.iter().map(|s| s.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        check_rc("krun_set_rlimits", unsafe { f(ctx_id, ptrs.as_ptr()) })
    }

    pub fn set_workdir(&self, ctx_id: u32, workdir: &str) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32, *const c_char) -> i32> =
            unsafe { self.lib.get(b"krun_set_workdir\0")? };
        let c = CString::new(workdir)?;
        check_rc("krun_set_workdir", unsafe { f(ctx_id, c.as_ptr()) })
    }

    pub fn set_exec(
        &self,
        ctx_id: u32,
        exec_path: &str,
        argv: &[String],
        envp: &[String],
    ) -> Result<()> {
        let f: libloading::Symbol<
            unsafe extern "C" fn(
                u32,
                *const c_char,
                *const *const c_char,
                *const *const c_char,
            ) -> i32,
        > = unsafe { self.lib.get(b"krun_set_exec\0")? };
        let c_exec = CString::new(exec_path)?;
        let c_args: Vec<CString> = argv
            .iter()
            .map(|s| CString::new(s.as_str()))
            .collect::<std::result::Result<_, _>>()?;
        let mut arg_ptrs: Vec<*const c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
        arg_ptrs.push(std::ptr::null());

        let c_envs: Vec<CString> = envp
            .iter()
            .map(|s| CString::new(s.as_str()))
            .collect::<std::result::Result<_, _>>()?;
        let mut env_ptrs: Vec<*const c_char> = c_envs.iter().map(|s| s.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        check_rc("krun_set_exec", unsafe {
            f(
                ctx_id,
                c_exec.as_ptr(),
                arg_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
            )
        })
    }

    pub fn set_console_output(&self, ctx_id: u32, log_path: &Path) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32, *const c_char) -> i32> =
            unsafe { self.lib.get(b"krun_set_console_output\0")? };
        let c = c_path(log_path)?;
        check_rc("krun_set_console_output", unsafe { f(ctx_id, c.as_ptr()) })
    }

    pub fn fs_add_overlay_dir(
        &self,
        ctx_id: u32,
        fs_tag: &str,
        rel_path: &str,
        mode: u32,
    ) -> Result<()> {
        let f: libloading::Symbol<
            unsafe extern "C" fn(u32, *const c_char, *const c_char, u32) -> i32,
        > = unsafe { self.lib.get(b"krun_fs_add_overlay_dir\0")? };
        let c_tag = CString::new(fs_tag)?;
        let c_path = CString::new(rel_path)?;
        check_rc("krun_fs_add_overlay_dir", unsafe {
            f(ctx_id, c_tag.as_ptr(), c_path.as_ptr(), mode)
        })
    }

    /// Safety invariant: `data` must remain pinned in memory for the lifetime of `krun_start_enter`.
    ///
    /// # Safety
    ///
    /// `data` is not copied. It must stay valid and unchanged until `krun_start_enter` returns
    /// or the process exits inside the VM.
    pub unsafe fn fs_add_overlay_file(
        &self,
        ctx_id: u32,
        fs_tag: &str,
        rel_path: &str,
        data: &[u8],
        mode: u32,
        one_shot: bool,
    ) -> Result<()> {
        let f: libloading::Symbol<
            unsafe extern "C" fn(
                u32,
                *const c_char,
                *const c_char,
                *const u8,
                usize,
                u32,
                bool,
            ) -> i32,
        > = unsafe { self.lib.get(b"krun_fs_add_overlay_file\0")? };
        let c_tag = CString::new(fs_tag)?;
        let c_path = CString::new(rel_path)?;
        // Never pass Rust's dangling `0x1` slice pointer to C when `data` is empty.
        static EMPTY_OVERLAY: [u8; 1] = [0];
        let data_ptr = if data.is_empty() {
            EMPTY_OVERLAY.as_ptr()
        } else {
            data.as_ptr()
        };
        check_rc("krun_fs_add_overlay_file", unsafe {
            f(
                ctx_id,
                c_tag.as_ptr(),
                c_path.as_ptr(),
                data_ptr,
                data.len(),
                mode,
                one_shot,
            )
        })
    }

    pub fn start_enter(&self, ctx_id: u32) -> Result<()> {
        let f: libloading::Symbol<unsafe extern "C" fn(u32) -> i32> =
            unsafe { self.lib.get(b"krun_start_enter\0")? };
        let rc = unsafe { f(ctx_id) };
        if rc < 0 {
            check_rc("krun_start_enter", rc)
        } else {
            bail!("krun_start_enter returned unexpectedly with {rc}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_installed_libkrun_and_reports_gpu_feature() {
        let Ok(krun) = KrunLib::load() else {
            eprintln!("skipping libkrun feature check: libkrun.so.1 not installed on this host");
            return;
        };
        assert!(krun.has_feature(KRUN_FEATURE_GPU).unwrap());
        assert!(krun.has_feature(KRUN_FEATURE_NET).unwrap());
    }
}
