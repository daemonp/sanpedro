use crate::mounts::cstr_path;
use sanpedro_proto::boot::FIDO_VSOCK_PORT;
use sanpedro_proto::fido::{
    CTAPHID_ERR_OTHER, CTAPHID_REPORT_LEN, FIDO_HID_REPORT_DESCRIPTOR, HidPacket, error_packet,
    packet_cid,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_env = "musl")]
const AF_VSOCK: libc::c_int = 40;
#[cfg(not(target_env = "musl"))]
const AF_VSOCK: libc::c_int = libc::AF_VSOCK;
const SOCK_CLOEXEC: libc::c_int = libc::O_CLOEXEC;
const VMADDR_CID_HOST: u32 = 2;

const UHID_DEVICE_NAME: &str = "sanpedro-fido2";
const UHID_DEVICE_PHYS: &str = "vsock/5002";
const UHID_DEVICE_UNIQ: &str = "sanpedro-fido2-0";
const BUS_USB: u16 = 0x03;
const VIRTUAL_VENDOR_ID: u32 = 0x1050;
const VIRTUAL_PRODUCT_ID: u32 = 0x0407;
const VIRTUAL_VERSION: u32 = 0x0001;

// From `<linux/uhid.h>`.
const UHID_START: u32 = 2;
const UHID_OPEN: u32 = 4;
const UHID_CLOSE: u32 = 5;
const UHID_OUTPUT: u32 = 6;
const UHID_GET_REPORT: u32 = 9;
const UHID_GET_REPORT_REPLY: u32 = 10;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;
const UHID_SET_REPORT: u32 = 13;
const UHID_SET_REPORT_REPLY: u32 = 14;

const UHID_DATA_MAX: usize = 4096;
const UHID_EVENT_TYPE_LEN: usize = 4;
const UHID_OUTPUT_SIZE_OFFSET: usize = UHID_EVENT_TYPE_LEN + UHID_DATA_MAX;
const UHID_OUTPUT_MIN_LEN: usize = UHID_OUTPUT_SIZE_OFFSET + 3; // size (u16) + rtype (u8)
const UHID_CREATE2_LEN: usize = 4 + 128 + 64 + 64 + 2 + 2 + 4 + 4 + 4 + 4 + UHID_DATA_MAX;
const UHID_INPUT2_LEN: usize = 4 + 2 + CTAPHID_REPORT_LEN;
const UHID_EVENT_MAX_LEN: usize = 4 + 128 + 64 + 64 + 2 + 2 + 4 + 4 + 4 + 4 + UHID_DATA_MAX;

pub fn encode_uhid_create2(name: &str, phys: &str, uniq: &str, rd_data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; UHID_CREATE2_LEN];
    buf[0..4].copy_from_slice(&UHID_CREATE2.to_le_bytes());

    let copy_c = |dst: &mut [u8], s: &str| {
        let bytes = s.as_bytes();
        let n = bytes.len().min(dst.len().saturating_sub(1));
        dst[..n].copy_from_slice(&bytes[..n]);
    };
    copy_c(&mut buf[4..132], name);
    copy_c(&mut buf[132..196], phys);
    copy_c(&mut buf[196..260], uniq);

    let rd_len = rd_data.len().min(UHID_DATA_MAX);
    buf[260..262].copy_from_slice(&(rd_len as u16).to_le_bytes());
    buf[262..264].copy_from_slice(&BUS_USB.to_le_bytes());
    buf[264..268].copy_from_slice(&VIRTUAL_VENDOR_ID.to_le_bytes());
    buf[268..272].copy_from_slice(&VIRTUAL_PRODUCT_ID.to_le_bytes());
    buf[272..276].copy_from_slice(&VIRTUAL_VERSION.to_le_bytes());
    buf[276..280].copy_from_slice(&0u32.to_le_bytes()); // country
    buf[280..280 + rd_len].copy_from_slice(&rd_data[..rd_len]);
    buf
}

pub fn encode_uhid_input2(pkt: &HidPacket) -> [u8; UHID_INPUT2_LEN] {
    let mut buf = [0u8; UHID_INPUT2_LEN];
    buf[0..4].copy_from_slice(&UHID_INPUT2.to_le_bytes());
    buf[4..6].copy_from_slice(&(CTAPHID_REPORT_LEN as u16).to_le_bytes());
    buf[6..6 + CTAPHID_REPORT_LEN].copy_from_slice(pkt);
    buf
}

fn encode_get_report_reply_err(id: u32, err: u16) -> [u8; 4 + 4 + 2 + 2] {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&UHID_GET_REPORT_REPLY.to_le_bytes());
    buf[4..8].copy_from_slice(&id.to_le_bytes());
    buf[8..10].copy_from_slice(&err.to_le_bytes());
    buf
}

fn encode_set_report_reply_err(id: u32, err: u16) -> [u8; 4 + 4 + 2] {
    let mut buf = [0u8; 10];
    buf[0..4].copy_from_slice(&UHID_SET_REPORT_REPLY.to_le_bytes());
    buf[4..8].copy_from_slice(&id.to_le_bytes());
    buf[8..10].copy_from_slice(&err.to_le_bytes());
    buf
}

/// Extract a 64-byte CTAPHID packet from a `UHID_OUTPUT` report payload.
///
/// Linux `hidraw` may deliver either 64 bytes directly or 65 bytes prefixed
/// with report ID `0x00` for unnumbered report descriptors.
pub fn extract_output_packet(data: &[u8]) -> Option<HidPacket> {
    let slice = match data.len() {
        CTAPHID_REPORT_LEN => data,
        len if len == CTAPHID_REPORT_LEN + 1 && data[0] == 0x00 => &data[1..],
        _ => return None,
    };
    let mut pkt = [0u8; CTAPHID_REPORT_LEN];
    pkt.copy_from_slice(slice);
    Some(pkt)
}

/// Scan `<sys_class_hidraw>/hidraw*/device/uevent` for `HID_NAME=<device_name>`.
pub fn find_uhid_hidraw_name_in(sys_class_hidraw: &Path, device_name: &str) -> Option<String> {
    let expected = format!("HID_NAME={device_name}");
    let entries = fs::read_dir(sys_class_hidraw).ok()?;
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("hidraw"))
        .collect();
    names.sort();

    for name in names {
        let uevent_path = sys_class_hidraw.join(&name).join("device/uevent");
        let Ok(contents) = fs::read_to_string(&uevent_path) else {
            continue;
        };
        if contents.lines().any(|line| line.trim() == expected) {
            return Some(name);
        }
    }
    None
}

fn configure_hidraw_node(uid: u32, gid: u32, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    let sys_dir = Path::new("/sys/class/hidraw");
    loop {
        if let Some(name) = find_uhid_hidraw_name_in(sys_dir, UHID_DEVICE_NAME) {
            let dev_path = Path::new("/dev").join(&name);
            if let Ok(meta) = fs::symlink_metadata(&dev_path)
                && meta.file_type().is_char_device()
            {
                let cpath = match cstr_path(&dev_path) {
                    Ok(c) => c,
                    Err(_) => return None,
                };
                let rc = unsafe { libc::lchown(cpath.as_ptr(), uid, gid) };
                if rc != 0 {
                    eprintln!(
                        "[sanpedro-agent] lchown({}) failed: {}",
                        dev_path.display(),
                        io::Error::last_os_error()
                    );
                }
                if let Err(err) = fs::set_permissions(&dev_path, fs::Permissions::from_mode(0o660))
                {
                    eprintln!(
                        "[sanpedro-agent] chmod({}) failed: {err}",
                        dev_path.display()
                    );
                }
                return Some(dev_path.display().to_string());
            }
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn connect_host_vsock(port: u32) -> io::Result<File> {
    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let addr = libc::sockaddr_vm {
        svm_family: AF_VSOCK as libc::sa_family_t,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: VMADDR_CID_HOST,
        svm_zero: [0; 4],
    };
    let rc = unsafe {
        libc::connect(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }
    // SAFETY: `fd` is a valid, freshly connected socket owned solely by this File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn send_uhid_ctap_error(uhid: &mut File, cid: u32, code: u8) {
    let err_pkt = error_packet(cid, code);
    let ev = encode_uhid_input2(&err_pkt);
    let _ = uhid.write_all(&ev);
}

fn run_uhid_bridge(uid: u32, gid: u32, ready_tx: mpsc::SyncSender<Option<String>>) {
    let uhid_path = Path::new("/dev/uhid");
    let mut uhid = match OpenOptions::new().read(true).write(true).open(uhid_path) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("[sanpedro-agent] /dev/uhid unavailable: {err}");
            let _ = ready_tx.send(None);
            return;
        }
    };

    let create = encode_uhid_create2(
        UHID_DEVICE_NAME,
        UHID_DEVICE_PHYS,
        UHID_DEVICE_UNIQ,
        &FIDO_HID_REPORT_DESCRIPTOR,
    );
    if let Err(err) = uhid.write_all(&create) {
        eprintln!("[sanpedro-agent] UHID_CREATE2 failed: {err}");
        let _ = ready_tx.send(None);
        return;
    }

    let mut ready_tx = Some(ready_tx);
    let mut hidraw_ready = false;
    let mut vsock: Option<File> = None;
    let mut vsock_rx_buf = [0u8; CTAPHID_REPORT_LEN];
    let mut vsock_rx_len: usize = 0;
    let mut ev_buf = vec![0u8; UHID_EVENT_MAX_LEN];
    let mut warned_unexpected_len = false;

    let uhid_fd: RawFd = uhid.as_raw_fd();
    let create_deadline = Instant::now() + Duration::from_secs(2);

    loop {
        if !hidraw_ready && Instant::now() >= create_deadline {
            let found = configure_hidraw_node(uid, gid, Duration::from_millis(50));
            hidraw_ready = true;
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(found);
            }
        }

        let mut fds = [
            libc::pollfd {
                fd: uhid_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: vsock.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds = if vsock.is_some() { 2 } else { 1 };
        let timeout_ms = if hidraw_ready { -1 } else { 50 };

        let rc = unsafe { libc::poll(fds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            eprintln!("[sanpedro-agent] uhid poll error: {err}");
            break;
        }
        if rc == 0 {
            continue;
        }

        if (fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
            && (fds[0].revents & libc::POLLIN) == 0
        {
            eprintln!(
                "[sanpedro-agent] /dev/uhid poll hangup/error (revents={:#x})",
                fds[0].revents
            );
            break;
        }

        if (fds[0].revents & libc::POLLIN) != 0 {
            let n = match uhid.read(&mut ev_buf) {
                Ok(0) => {
                    eprintln!("[sanpedro-agent] /dev/uhid closed");
                    break;
                }
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    eprintln!("[sanpedro-agent] /dev/uhid read error: {err}");
                    break;
                }
            };
            if n < 4 {
                continue;
            }
            let ev_type = u32::from_le_bytes([ev_buf[0], ev_buf[1], ev_buf[2], ev_buf[3]]);
            match ev_type {
                UHID_START => {
                    if !hidraw_ready {
                        let found = configure_hidraw_node(uid, gid, Duration::from_secs(2));
                        hidraw_ready = true;
                        if let Some(ref dev) = found {
                            eprintln!("[sanpedro-agent] virtual FIDO2 device ready at {dev}");
                        }
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(found);
                        }
                    }
                }
                UHID_OPEN => {}
                UHID_CLOSE => {
                    vsock = None;
                    vsock_rx_len = 0;
                }
                UHID_OUTPUT => {
                    if n < UHID_OUTPUT_MIN_LEN {
                        continue;
                    }
                    let size = u16::from_le_bytes([
                        ev_buf[UHID_OUTPUT_SIZE_OFFSET],
                        ev_buf[UHID_OUTPUT_SIZE_OFFSET + 1],
                    ]) as usize;
                    if size > UHID_DATA_MAX {
                        continue;
                    }
                    let payload = &ev_buf[UHID_EVENT_TYPE_LEN..UHID_EVENT_TYPE_LEN + size];
                    let Some(pkt) = extract_output_packet(payload) else {
                        if !warned_unexpected_len {
                            eprintln!(
                                "[sanpedro-agent] ignoring UHID_OUTPUT with unexpected length {size}"
                            );
                            warned_unexpected_len = true;
                        }
                        continue;
                    };
                    if vsock.is_none() {
                        match connect_host_vsock(FIDO_VSOCK_PORT) {
                            Ok(stream) => {
                                vsock = Some(stream);
                                vsock_rx_len = 0;
                            }
                            Err(err) => {
                                eprintln!(
                                    "[sanpedro-agent] failed to connect to host FIDO broker on vsock:{FIDO_VSOCK_PORT}: {err}"
                                );
                                send_uhid_ctap_error(
                                    &mut uhid,
                                    packet_cid(&pkt),
                                    CTAPHID_ERR_OTHER,
                                );
                                continue;
                            }
                        }
                    }
                    if let Some(ref mut stream) = vsock
                        && let Err(err) = stream.write_all(&pkt)
                    {
                        eprintln!("[sanpedro-agent] FIDO vsock write failed: {err}");
                        vsock = None;
                        vsock_rx_len = 0;
                        send_uhid_ctap_error(&mut uhid, packet_cid(&pkt), CTAPHID_ERR_OTHER);
                    }
                }
                UHID_GET_REPORT if n >= 8 => {
                    let id = u32::from_le_bytes([ev_buf[4], ev_buf[5], ev_buf[6], ev_buf[7]]);
                    let reply = encode_get_report_reply_err(id, libc::EIO as u16);
                    let _ = uhid.write_all(&reply);
                }
                UHID_SET_REPORT if n >= 8 => {
                    let id = u32::from_le_bytes([ev_buf[4], ev_buf[5], ev_buf[6], ev_buf[7]]);
                    let reply = encode_set_report_reply_err(id, libc::EIO as u16);
                    let _ = uhid.write_all(&reply);
                }
                _ => {}
            }
        }

        if nfds == 2 && (fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            let mut drop_conn = false;
            if let Some(ref mut stream) = vsock {
                match stream.read(&mut vsock_rx_buf[vsock_rx_len..]) {
                    Ok(0) => drop_conn = true,
                    Ok(n) => {
                        vsock_rx_len += n;
                        if vsock_rx_len == CTAPHID_REPORT_LEN {
                            let ev = encode_uhid_input2(&vsock_rx_buf);
                            vsock_rx_len = 0;
                            if let Err(err) = uhid.write_all(&ev) {
                                eprintln!("[sanpedro-agent] UHID_INPUT2 write failed: {err}");
                                drop_conn = true;
                            }
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => {
                        eprintln!("[sanpedro-agent] FIDO vsock read failed: {err}");
                        drop_conn = true;
                    }
                }
            }
            if drop_conn {
                vsock = None;
                vsock_rx_len = 0;
            }
        }
    }

    if let Some(tx) = ready_tx.take() {
        let _ = tx.send(None);
    }
}

/// Start the virtual `/dev/uhid` FIDO2 device if enabled and `/dev/uhid` exists.
///
/// Waits briefly for `/dev/hidraw*` to be created and chowned to `uid:gid` so
/// immediate `fido2-token -L` or Chromium launches see the device right away.
pub fn start_fido_uhid_bridge(enabled: bool, uid: u32, gid: u32) -> Option<String> {
    if !enabled || !Path::new("/dev/uhid").exists() {
        return None;
    }
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("sanpedro-fido-uhid".into())
        .spawn(move || run_uhid_bridge(uid, gid, tx))
        .ok()?;
    rx.recv_timeout(Duration::from_secs(3)).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn encode_uhid_create2_matches_kernel_abi_offsets() {
        let ev = encode_uhid_create2(
            UHID_DEVICE_NAME,
            UHID_DEVICE_PHYS,
            UHID_DEVICE_UNIQ,
            &FIDO_HID_REPORT_DESCRIPTOR,
        );
        assert_eq!(ev.len(), UHID_CREATE2_LEN);
        assert_eq!(
            u32::from_le_bytes(ev[0..4].try_into().unwrap()),
            UHID_CREATE2
        );
        assert_eq!(
            &ev[4..4 + UHID_DEVICE_NAME.len()],
            UHID_DEVICE_NAME.as_bytes()
        );
        assert_eq!(ev[4 + UHID_DEVICE_NAME.len()], 0);
        assert_eq!(u16::from_le_bytes(ev[260..262].try_into().unwrap()), 34);
        assert_eq!(
            u16::from_le_bytes(ev[262..264].try_into().unwrap()),
            BUS_USB
        );
        assert_eq!(
            u32::from_le_bytes(ev[264..268].try_into().unwrap()),
            VIRTUAL_VENDOR_ID
        );
        assert_eq!(
            u32::from_le_bytes(ev[268..272].try_into().unwrap()),
            VIRTUAL_PRODUCT_ID
        );
        assert_eq!(&ev[280..280 + 34], &FIDO_HID_REPORT_DESCRIPTOR);
    }

    #[test]
    fn encode_uhid_input2_sets_type_size_and_payload() {
        let pkt = [0x42u8; CTAPHID_REPORT_LEN];
        let ev = encode_uhid_input2(&pkt);
        assert_eq!(ev.len(), UHID_INPUT2_LEN);
        assert_eq!(
            u32::from_le_bytes(ev[0..4].try_into().unwrap()),
            UHID_INPUT2
        );
        assert_eq!(u16::from_le_bytes(ev[4..6].try_into().unwrap()), 64);
        assert_eq!(&ev[6..70], &pkt);
    }

    #[test]
    fn extract_output_packet_handles_64_and_65_byte_reports() {
        let pkt = [0xab; CTAPHID_REPORT_LEN];
        assert_eq!(extract_output_packet(&pkt), Some(pkt));

        let mut with_id = vec![0x00];
        with_id.extend_from_slice(&pkt);
        assert_eq!(extract_output_packet(&with_id), Some(pkt));

        let mut nonzero_id = vec![0x01];
        nonzero_id.extend_from_slice(&pkt);
        assert_eq!(extract_output_packet(&nonzero_id), None);
        assert_eq!(extract_output_packet(&pkt[..63]), None);
    }

    #[test]
    fn find_uhid_hidraw_name_matches_exact_hid_name_line() {
        let dir = tempdir().unwrap();
        let h0 = dir.path().join("hidraw0/device");
        let h1 = dir.path().join("hidraw1/device");
        fs::create_dir_all(&h0).unwrap();
        fs::create_dir_all(&h1).unwrap();
        fs::write(
            h0.join("uevent"),
            "DRIVER=hid-generic\nHID_NAME=sanpedro-fido2-other\n",
        )
        .unwrap();
        fs::write(
            h1.join("uevent"),
            "DRIVER=hid-generic\nHID_NAME=sanpedro-fido2\nHID_PHYS=vsock/5002\n",
        )
        .unwrap();

        assert_eq!(
            find_uhid_hidraw_name_in(dir.path(), "sanpedro-fido2"),
            Some("hidraw1".to_string())
        );
        assert_eq!(find_uhid_hidraw_name_in(dir.path(), "missing"), None);
    }
}
