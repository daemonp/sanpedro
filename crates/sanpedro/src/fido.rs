use anyhow::{Context, Result, anyhow};
use sanpedro_proto::fido::{
    CTAP2_CMD_GET_ASSERTION, CTAP2_CMD_MAKE_CREDENTIAL, CTAP2_ERR_OPERATION_DENIED,
    CTAPHID_BROADCAST_CID, CTAPHID_CMD_CANCEL, CTAPHID_CMD_CBOR, CTAPHID_CMD_ERROR,
    CTAPHID_CMD_INIT, CTAPHID_CMD_KEEPALIVE, CTAPHID_ERR_CHANNEL_BUSY, CTAPHID_ERR_INVALID_CHANNEL,
    CTAPHID_ERR_INVALID_LEN, CTAPHID_ERR_INVALID_PAR, CTAPHID_ERR_MSG_TIMEOUT, CTAPHID_ERR_OTHER,
    CTAPHID_REPORT_LEN, CTAPHID_TYPE_INIT, CtapHidAssembler, CtapHidMessage, HidPacket,
    error_packet, fragment_ctaphid, hid_descriptor_is_fido, init_packet_cmd, is_init_packet,
    packet_cid, set_packet_cid, write_hid_packet,
};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_CBOR_DEPTH: usize = 16;
const TRANSACTION_TIMEOUT: Duration = Duration::from_secs(120);
const INIT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtapRequestInfo {
    pub cmd: u8,
    pub rp_id: Option<String>,
    pub user_presence: Option<bool>,
}

#[derive(Debug, Clone)]
enum CborValue {
    Uint(u64),
    Text(String),
    Map(Vec<(CborValue, CborValue)>),
    Bool(bool),
    Null,
    Other,
}

struct CborDecoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> CborDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let &b = self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_arg(&mut self, additional: u8) -> Option<u64> {
        match additional {
            0..=23 => Some(additional as u64),
            24 => Some(self.read_u8()? as u64),
            25 => {
                let b = self.read_bytes(2)?;
                Some(u16::from_be_bytes([b[0], b[1]]) as u64)
            }
            26 => {
                let b = self.read_bytes(4)?;
                Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64)
            }
            27 => {
                let b = self.read_bytes(8)?;
                Some(u64::from_be_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]))
            }
            _ => None, // Indefinite length or reserved.
        }
    }

    fn decode(&mut self, depth: usize) -> Option<CborValue> {
        if depth > MAX_CBOR_DEPTH {
            return None;
        }
        let head = self.read_u8()?;
        let major = head >> 5;
        let additional = head & 0x1f;
        match major {
            0 => Some(CborValue::Uint(self.read_arg(additional)?)),
            1 => {
                let _ = self.read_arg(additional)?;
                Some(CborValue::Other)
            }
            2 => {
                let len = usize::try_from(self.read_arg(additional)?).ok()?;
                let _ = self.read_bytes(len)?;
                Some(CborValue::Other)
            }
            3 => {
                let len = usize::try_from(self.read_arg(additional)?).ok()?;
                let s = std::str::from_utf8(self.read_bytes(len)?).ok()?;
                Some(CborValue::Text(s.to_string()))
            }
            4 => {
                let len = usize::try_from(self.read_arg(additional)?).ok()?;
                if len > self.data.len().saturating_sub(self.pos) {
                    return None;
                }
                for _ in 0..len {
                    let _ = self.decode(depth + 1)?;
                }
                Some(CborValue::Other)
            }
            5 => {
                let len = usize::try_from(self.read_arg(additional)?).ok()?;
                if len > self.data.len().saturating_sub(self.pos) / 2 {
                    return None;
                }
                let mut entries = Vec::with_capacity(len);
                for _ in 0..len {
                    let k = self.decode(depth + 1)?;
                    let v = self.decode(depth + 1)?;
                    entries.push((k, v));
                }
                Some(CborValue::Map(entries))
            }
            6 => {
                // Tag: consume tag number and decode inner value.
                let _ = self.read_arg(additional)?;
                self.decode(depth + 1)
            }
            7 => match additional {
                20 => Some(CborValue::Bool(false)),
                21 => Some(CborValue::Bool(true)),
                22 | 23 => Some(CborValue::Null),
                24 => {
                    let _ = self.read_u8()?;
                    Some(CborValue::Other)
                }
                25 => {
                    let _ = self.read_bytes(2)?;
                    Some(CborValue::Other)
                }
                26 => {
                    let _ = self.read_bytes(4)?;
                    Some(CborValue::Other)
                }
                27 => {
                    let _ = self.read_bytes(8)?;
                    Some(CborValue::Other)
                }
                _ => None,
            },
            _ => None,
        }
    }
}

fn map_get_uint(entries: &[(CborValue, CborValue)], key: u64) -> Option<&CborValue> {
    entries.iter().find_map(|(k, v)| match k {
        CborValue::Uint(n) if *n == key => Some(v),
        _ => None,
    })
}

fn map_get_text<'a>(entries: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a str> {
    entries.iter().find_map(|(k, v)| match (k, v) {
        (CborValue::Text(k), CborValue::Text(val)) if k == key => Some(val.as_str()),
        _ => None,
    })
}

fn map_get_bool(entries: &[(CborValue, CborValue)], key: &str) -> Option<bool> {
    entries.iter().find_map(|(k, v)| match (k, v) {
        (CborValue::Text(k), CborValue::Bool(b)) if k == key => Some(*b),
        _ => None,
    })
}

/// Extract the CTAP2 command byte, RP ID, and `options.up` flag from a
/// `CTAPHID_CBOR` payload (`[cmd, cbor_params...]`).
pub fn parse_ctap_request(payload: &[u8]) -> Option<CtapRequestInfo> {
    let (&cmd, body) = payload.split_first()?;
    if cmd != CTAP2_CMD_MAKE_CREDENTIAL && cmd != CTAP2_CMD_GET_ASSERTION {
        return Some(CtapRequestInfo {
            cmd,
            rp_id: None,
            user_presence: None,
        });
    }

    let mut decoder = CborDecoder::new(body);
    let Some(CborValue::Map(entries)) = decoder.decode(0) else {
        return Some(CtapRequestInfo {
            cmd,
            rp_id: None,
            user_presence: None,
        });
    };

    let (rp_id, user_presence) = match cmd {
        CTAP2_CMD_MAKE_CREDENTIAL => {
            let rp_id = match map_get_uint(&entries, 2) {
                Some(CborValue::Map(rp)) => map_get_text(rp, "id").map(str::to_string),
                _ => None,
            };
            (rp_id, None)
        }
        CTAP2_CMD_GET_ASSERTION => {
            let rp_id = match map_get_uint(&entries, 1) {
                Some(CborValue::Text(id)) => Some(id.clone()),
                _ => None,
            };
            let up = match map_get_uint(&entries, 5) {
                Some(CborValue::Map(opts)) => map_get_bool(opts, "up"),
                _ => None,
            };
            (rp_id, up)
        }
        _ => (None, None),
    };

    Some(CtapRequestInfo {
        cmd,
        rp_id,
        user_presence,
    })
}

/// Check whether `rp_id` is allowed by `allowed_rp_ids`.
///
/// An empty allowlist allows any RP ID. When non-empty, a missing RP ID is
/// denied and present RP IDs are matched case-insensitively (exact match).
pub fn is_rp_id_allowed(rp_id: Option<&str>, allowed_rp_ids: &[String]) -> bool {
    if allowed_rp_ids.is_empty() {
        return true;
    }
    let Some(rp_id) = rp_id else {
        return false;
    };
    allowed_rp_ids
        .iter()
        .any(|allowed| rp_id.eq_ignore_ascii_case(allowed))
}

/// Find candidate FIDO2 `/dev/<hidraw*>` paths by inspecting report descriptors
/// under `<sys_class_hidraw>/hidraw*/device/report_descriptor`.
pub fn find_fido_hidraw_paths_in(sys_class_hidraw: &Path, dev_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(sys_class_hidraw) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("hidraw"))
        .collect();
    names.sort();

    let mut matches = Vec::new();
    for name in names {
        let desc_path = sys_class_hidraw
            .join(&name)
            .join("device/report_descriptor");
        let Ok(desc) = fs::read(&desc_path) else {
            continue;
        };
        if hid_descriptor_is_fido(&desc) {
            matches.push(dev_dir.join(name));
        }
    }
    matches
}

fn open_physical_fido_device() -> Result<(File, PathBuf)> {
    let candidates = find_fido_hidraw_paths_in(Path::new("/sys/class/hidraw"), Path::new("/dev"));
    let mut last_err = None;
    for path in candidates {
        match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(err) => last_err = Some((path, err)),
        }
    }
    match last_err {
        Some((path, err)) => Err(anyhow!(
            "found FIDO2 device {} but could not open it: {err}",
            path.display()
        )),
        None => Err(anyhow!("no FIDO2 HID device found on host")),
    }
}

#[must_use = "dropping releases the shared host FIDO2 lock"]
struct FidoLock {
    file: File,
}

impl FidoLock {
    fn acquire_blocking(path: &Path) -> Result<Self> {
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
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to open FIDO lock {}", path.display()))?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));

        // SAFETY: `file` is open and stays alive for the lifetime of `FidoLock`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("flock failed on {}", path.display()));
        }
        Ok(Self { file })
    }
}

impl Drop for FidoLock {
    fn drop(&mut self) {
        // SAFETY: same descriptor locked in `acquire_blocking`.
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn write_hidraw_packet(dev: &mut File, pkt: &HidPacket) -> io::Result<()> {
    // Linux hidraw expects a leading Report ID byte (`0x00` for unnumbered reports).
    let mut frame = [0u8; CTAPHID_REPORT_LEN + 1];
    frame[1..].copy_from_slice(pkt);
    dev.write_all(&frame)
}

fn read_hidraw_packet_timeout(dev: &mut File, timeout: Duration) -> io::Result<Option<HidPacket>> {
    let deadline = Instant::now() + timeout;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        let wait_ms = (deadline - now).as_millis().min(i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: dev.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&raw mut pfd, 1, wait_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(None);
        }
        let mut buf = [0u8; CTAPHID_REPORT_LEN + 1];
        let n = dev.read(&mut buf)?;
        if n == CTAPHID_REPORT_LEN {
            let mut pkt = [0u8; CTAPHID_REPORT_LEN];
            pkt.copy_from_slice(&buf[..CTAPHID_REPORT_LEN]);
            return Ok(Some(pkt));
        }
        if n == CTAPHID_REPORT_LEN + 1 && buf[0] == 0 {
            let mut pkt = [0u8; CTAPHID_REPORT_LEN];
            pkt.copy_from_slice(&buf[1..]);
            return Ok(Some(pkt));
        }
    }
}

struct InitResponse {
    real_cid: u32,
    proto_and_caps: [u8; 5], // protocol, major, minor, build, capabilities
}

fn physical_ctaphid_init(dev: &mut File, nonce: [u8; 8]) -> Result<InitResponse> {
    let packets = fragment_ctaphid(CTAPHID_BROADCAST_CID, CTAPHID_CMD_INIT, &nonce)
        .map_err(|e| anyhow!(e))?;
    write_hidraw_packet(dev, &packets[0]).context("failed to write CTAPHID_INIT")?;

    let deadline = Instant::now() + INIT_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(anyhow!("timed out waiting for CTAPHID_INIT response"));
        }
        let Some(pkt) = read_hidraw_packet_timeout(dev, remaining)? else {
            return Err(anyhow!("timed out waiting for CTAPHID_INIT response"));
        };
        if packet_cid(&pkt) != CTAPHID_BROADCAST_CID || !is_init_packet(&pkt) {
            continue;
        }
        if init_packet_cmd(&pkt) != CTAPHID_CMD_INIT {
            continue;
        }
        let bcnt = u16::from_be_bytes([pkt[5], pkt[6]]) as usize;
        if bcnt < 17 || &pkt[7..15] != nonce.as_slice() {
            continue;
        }
        let real_cid = u32::from_be_bytes([pkt[15], pkt[16], pkt[17], pkt[18]]);
        let mut proto_and_caps = [0u8; 5];
        proto_and_caps.copy_from_slice(&pkt[19..24]);
        return Ok(InitResponse {
            real_cid,
            proto_and_caps,
        });
    }
}

fn send_notify_banner(project_name: &str, rp_id: Option<&str>) {
    let summary = format!("sanpedro [{project_name}] — Touch YubiKey");
    let body = match rp_id {
        Some(rp) if !rp.is_empty() => format!("RP: {rp}"),
        _ => "FIDO2 request".to_string(),
    };
    let _ = thread::Builder::new()
        .name("sanpedro-fido-notify".into())
        .spawn(move || {
            if let Ok(mut child) = Command::new("notify-send")
                .args([
                    "--app-name=sanpedro",
                    "--urgency=normal",
                    "--",
                    &summary,
                    &body,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                let _ = child.wait();
            }
        });
}

fn write_packets(stream: &mut UnixStream, packets: &[HidPacket]) -> io::Result<()> {
    for pkt in packets {
        write_hid_packet(stream, pkt)?;
    }
    Ok(())
}

fn write_ctap2_error(stream: &mut UnixStream, cid: u32, code: u8) -> io::Result<()> {
    let packets = fragment_ctaphid(cid, CTAPHID_CMD_CBOR, &[code])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_packets(stream, &packets)
}

#[derive(Clone)]
pub struct FidoBrokerConfig {
    pub project_name: String,
    pub allowed_rp_ids: Vec<String>,
    pub lock_path: PathBuf,
}

fn send_physical_cancel(dev: &mut File, real_cid: u32) {
    if let Ok(pkts) = fragment_ctaphid(real_cid, CTAPHID_CMD_CANCEL, &[]) {
        let _ = write_hidraw_packet(dev, &pkts[0]);
    }
}

fn forward_transaction(
    stream: &mut UnixStream,
    msg: &CtapHidMessage,
    cfg: &FidoBrokerConfig,
) -> Result<()> {
    let _guard = FidoLock::acquire_blocking(&cfg.lock_path)?;
    let (mut dev, _dev_path) = open_physical_fido_device()?;

    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|e| anyhow!("getrandom failed: {e}"))?;
    let init = physical_ctaphid_init(&mut dev, nonce)?;
    let real_cid = init.real_cid;

    let out_packets = fragment_ctaphid(real_cid, msg.cmd, &msg.payload).map_err(|e| anyhow!(e))?;
    for pkt in &out_packets {
        write_hidraw_packet(&mut dev, pkt).context("failed to write packet to FIDO2 device")?;
    }

    let mut resp_asm = CtapHidAssembler::new();
    let mut guest_rx_buf = [0u8; CTAPHID_REPORT_LEN];
    let mut guest_rx_len = 0usize;
    let deadline = Instant::now() + TRANSACTION_TIMEOUT;

    loop {
        let now = Instant::now();
        if now >= deadline {
            send_physical_cancel(&mut dev, real_cid);
            let _ = write_hid_packet(stream, &error_packet(msg.cid, CTAPHID_ERR_MSG_TIMEOUT));
            return Ok(());
        }
        let wait_ms = (deadline - now).as_millis().min(200) as libc::c_int;
        let mut pfds = [
            libc::pollfd {
                fd: dev.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, wait_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            send_physical_cancel(&mut dev, real_cid);
            return Err(err.into());
        }

        if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            match stream.read(&mut guest_rx_buf[guest_rx_len..]) {
                Ok(0) => {
                    send_physical_cancel(&mut dev, real_cid);
                    return Ok(());
                }
                Ok(n) => {
                    guest_rx_len += n;
                    if guest_rx_len == CTAPHID_REPORT_LEN {
                        let guest_pkt = guest_rx_buf;
                        guest_rx_len = 0;
                        if is_init_packet(&guest_pkt)
                            && init_packet_cmd(&guest_pkt) == CTAPHID_CMD_CANCEL
                            && packet_cid(&guest_pkt) == msg.cid
                        {
                            send_physical_cancel(&mut dev, real_cid);
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    send_physical_cancel(&mut dev, real_cid);
                    return Ok(());
                }
            }
        }

        if (pfds[0].revents & libc::POLLIN) != 0 {
            let mut raw = [0u8; CTAPHID_REPORT_LEN + 1];
            let n = dev.read(&mut raw)?;
            let mut pkt = if n == CTAPHID_REPORT_LEN {
                let mut p = [0u8; CTAPHID_REPORT_LEN];
                p.copy_from_slice(&raw[..CTAPHID_REPORT_LEN]);
                p
            } else if n == CTAPHID_REPORT_LEN + 1 && raw[0] == 0 {
                let mut p = [0u8; CTAPHID_REPORT_LEN];
                p.copy_from_slice(&raw[1..]);
                p
            } else {
                continue;
            };

            if packet_cid(&pkt) != real_cid {
                continue;
            }
            if is_init_packet(&pkt) && init_packet_cmd(&pkt) == CTAPHID_CMD_KEEPALIVE {
                set_packet_cid(&mut pkt, msg.cid);
                write_hid_packet(stream, &pkt)?;
                continue;
            }

            let mut forwarded = pkt;
            set_packet_cid(&mut forwarded, msg.cid);
            write_hid_packet(stream, &forwarded)?;

            match resp_asm.push(&pkt) {
                Ok(Some(done)) if done.cmd == msg.cmd || done.cmd == CTAPHID_CMD_ERROR => {
                    return Ok(());
                }
                Ok(_) => {}
                Err(_) => {
                    let _ = write_hid_packet(stream, &error_packet(msg.cid, CTAPHID_ERR_OTHER));
                    return Ok(());
                }
            }
        }
    }
}

fn handle_guest_connection(mut stream: UnixStream, cfg: Arc<FidoBrokerConfig>) {
    let mut asm = CtapHidAssembler::new();
    let mut next_cid: u32 = 0x0001_0001;
    let mut valid_cids: HashSet<u32> = HashSet::new();

    loop {
        let pkt = match sanpedro_proto::fido::read_hid_packet(&mut stream) {
            Ok(Some(pkt)) => pkt,
            Ok(None) | Err(_) => return,
        };

        // Ignore stray CANCEL when no transaction is active.
        if is_init_packet(&pkt) && init_packet_cmd(&pkt) == CTAPHID_CMD_CANCEL {
            continue;
        }

        let msg = match asm.push(&pkt) {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(err) => {
                let _ = write_hid_packet(&mut stream, &error_packet(err.cid, err.code));
                continue;
            }
        };

        if msg.cmd == CTAPHID_CMD_INIT {
            if msg.cid != CTAPHID_BROADCAST_CID && !valid_cids.contains(&msg.cid) {
                let _ = write_hid_packet(
                    &mut stream,
                    &error_packet(msg.cid, CTAPHID_ERR_INVALID_CHANNEL),
                );
                continue;
            }
            if msg.payload.len() != 8 {
                let _ =
                    write_hid_packet(&mut stream, &error_packet(msg.cid, CTAPHID_ERR_INVALID_LEN));
                continue;
            }
            let mut nonce = [0u8; 8];
            nonce.copy_from_slice(&msg.payload);

            // Briefly probe the physical key so the guest sees authentic CTAPHID
            // capabilities/version, then immediately release fido2.lock.
            let proto_and_caps = {
                let Ok(_guard) = FidoLock::acquire_blocking(&cfg.lock_path) else {
                    let _ =
                        write_hid_packet(&mut stream, &error_packet(msg.cid, CTAPHID_ERR_OTHER));
                    continue;
                };
                match open_physical_fido_device()
                    .and_then(|(mut dev, _)| physical_ctaphid_init(&mut dev, nonce))
                {
                    Ok(init) => init.proto_and_caps,
                    Err(err) => {
                        eprintln!("[sanpedro-fido] INIT probe failed: {err}");
                        let _ = write_hid_packet(
                            &mut stream,
                            &error_packet(msg.cid, CTAPHID_ERR_OTHER),
                        );
                        continue;
                    }
                }
            };

            let assigned_cid = if msg.cid == CTAPHID_BROADCAST_CID {
                let cid = next_cid;
                next_cid = next_cid.wrapping_add(1).max(0x0001_0001);
                valid_cids.insert(cid);
                cid
            } else {
                msg.cid
            };

            let mut resp = [0u8; 17];
            resp[0..8].copy_from_slice(&nonce);
            resp[8..12].copy_from_slice(&assigned_cid.to_be_bytes());
            resp[12..17].copy_from_slice(&proto_and_caps);
            if let Ok(pkts) = fragment_ctaphid(msg.cid, CTAPHID_CMD_INIT, &resp)
                && write_packets(&mut stream, &pkts).is_err()
            {
                return;
            }
            continue;
        }

        if !valid_cids.contains(&msg.cid) {
            let _ = write_hid_packet(
                &mut stream,
                &error_packet(msg.cid, CTAPHID_ERR_INVALID_CHANNEL),
            );
            continue;
        }

        if msg.cmd == CTAPHID_CMD_CBOR {
            let Some(info) = parse_ctap_request(&msg.payload) else {
                let _ =
                    write_hid_packet(&mut stream, &error_packet(msg.cid, CTAPHID_ERR_INVALID_PAR));
                continue;
            };
            if info.cmd == CTAP2_CMD_MAKE_CREDENTIAL || info.cmd == CTAP2_CMD_GET_ASSERTION {
                if !is_rp_id_allowed(info.rp_id.as_deref(), &cfg.allowed_rp_ids) {
                    if write_ctap2_error(&mut stream, msg.cid, CTAP2_ERR_OPERATION_DENIED).is_err()
                    {
                        return;
                    }
                    continue;
                }
                if info.user_presence != Some(false) {
                    send_notify_banner(&cfg.project_name, info.rp_id.as_deref());
                }
            }
        }

        if let Err(err) = forward_transaction(&mut stream, &msg, &cfg) {
            eprintln!(
                "[sanpedro-fido] transaction failed for '{}': {err}",
                cfg.project_name
            );
            let _ = write_hid_packet(
                &mut stream,
                &error_packet(msg.cid, CTAPHID_ERR_CHANNEL_BUSY),
            );
        }
    }
}

pub struct FidoBrokerGuard {
    stop: Arc<AtomicBool>,
    sock_path: PathBuf,
    thread: Option<JoinHandle<()>>,
}

impl FidoBrokerGuard {
    pub fn start(sock_path: PathBuf, cfg: FidoBrokerConfig) -> Result<Self> {
        match fs::remove_file(&sock_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to remove stale {}", sock_path.display()));
            }
        }
        let listener = UnixListener::bind(&sock_path)
            .with_context(|| format!("failed to bind FIDO socket {}", sock_path.display()))?;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        listener
            .set_nonblocking(true)
            .context("failed to set FIDO listener nonblocking")?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let cfg = Arc::new(cfg);

        let handle = thread::Builder::new()
            .name("sanpedro-fido-broker".into())
            .spawn(move || {
                while !stop_clone.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let cfg_conn = Arc::clone(&cfg);
                            let _ = thread::Builder::new()
                                .name("sanpedro-fido-conn".into())
                                .spawn(move || handle_guest_connection(stream, cfg_conn));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(50));
                        }
                        Err(_) => break,
                    }
                }
            })
            .context("failed to spawn FIDO broker thread")?;

        Ok(Self {
            stop,
            sock_path,
            thread: Some(handle),
        })
    }
}

impl Drop for FidoBrokerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.sock_path);
    }
}

// Keep unused-constant warnings clean if CTAPHID_TYPE_INIT is only used via helpers.
const _: u8 = CTAPHID_TYPE_INIT;

#[cfg(test)]
mod tests {
    use super::*;
    use sanpedro_proto::fido::FIDO_HID_REPORT_DESCRIPTOR;
    use tempfile::tempdir;

    fn cbor_uint(out: &mut Vec<u8>, n: u64) {
        if n <= 23 {
            out.push(n as u8);
        } else if n <= u8::MAX as u64 {
            out.push(24);
            out.push(n as u8);
        } else {
            out.push(25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
    }

    fn cbor_text(out: &mut Vec<u8>, s: &str) {
        let len = s.len();
        if len <= 23 {
            out.push(0x60 | len as u8);
        } else {
            out.push(0x78);
            out.push(len as u8);
        }
        out.extend_from_slice(s.as_bytes());
    }

    fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
        let len = b.len();
        if len <= 23 {
            out.push(0x40 | len as u8);
        } else {
            out.push(0x58);
            out.push(len as u8);
        }
        out.extend_from_slice(b);
    }

    #[test]
    fn parse_ctap_request_extracts_make_credential_rp_id() {
        let mut payload = vec![CTAP2_CMD_MAKE_CREDENTIAL];
        payload.push(0xa2); // map(2)
        cbor_uint(&mut payload, 1);
        cbor_bytes(&mut payload, &[0u8; 32]);
        cbor_uint(&mut payload, 2);
        payload.push(0xa2); // map(2)
        cbor_text(&mut payload, "id");
        cbor_text(&mut payload, "webauthn.io");
        cbor_text(&mut payload, "name");
        cbor_text(&mut payload, "WebAuthn.io");

        let info = parse_ctap_request(&payload).unwrap();
        assert_eq!(info.cmd, CTAP2_CMD_MAKE_CREDENTIAL);
        assert_eq!(info.rp_id.as_deref(), Some("webauthn.io"));
        assert_eq!(info.user_presence, None);
    }

    #[test]
    fn parse_ctap_request_extracts_get_assertion_rp_id_and_up_option() {
        let mut payload = vec![CTAP2_CMD_GET_ASSERTION];
        payload.push(0xa3); // map(3)
        cbor_uint(&mut payload, 1);
        cbor_text(&mut payload, "github.com");
        cbor_uint(&mut payload, 2);
        cbor_bytes(&mut payload, &[1u8; 32]);
        cbor_uint(&mut payload, 5);
        payload.push(0xa1); // map(1)
        cbor_text(&mut payload, "up");
        payload.push(0xf4); // false

        let info = parse_ctap_request(&payload).unwrap();
        assert_eq!(info.cmd, CTAP2_CMD_GET_ASSERTION);
        assert_eq!(info.rp_id.as_deref(), Some("github.com"));
        assert_eq!(info.user_presence, Some(false));
    }

    #[test]
    fn parse_ctap_request_handles_malformed_and_other_commands() {
        assert_eq!(parse_ctap_request(&[]), None);
        // getInfo (0x04)
        let info = parse_ctap_request(&[0x04]).unwrap();
        assert_eq!(info.cmd, 0x04);
        assert_eq!(info.rp_id, None);
        // Truncated CBOR for makeCredential
        let bad = parse_ctap_request(&[CTAP2_CMD_MAKE_CREDENTIAL, 0xa5, 0x01]).unwrap();
        assert_eq!(bad.cmd, CTAP2_CMD_MAKE_CREDENTIAL);
        assert_eq!(bad.rp_id, None);
    }

    #[test]
    fn allowed_rp_ids_allow_and_deny_checks() {
        assert!(is_rp_id_allowed(Some("anything.example"), &[]));
        assert!(is_rp_id_allowed(None, &[]));

        let allow = vec!["github.com".to_string(), "okta.com".to_string()];
        assert!(is_rp_id_allowed(Some("github.com"), &allow));
        assert!(is_rp_id_allowed(Some("GITHUB.COM"), &allow));
        assert!(!is_rp_id_allowed(Some("evil.com"), &allow));
        assert!(!is_rp_id_allowed(Some("sub.github.com"), &allow));
        assert!(!is_rp_id_allowed(None, &allow));
    }

    #[test]
    fn find_fido_hidraw_paths_filters_by_usage_page_f1d0() {
        let dir = tempdir().unwrap();
        let sys = dir.path().join("sys");
        let dev = dir.path().join("dev");
        fs::create_dir_all(sys.join("hidraw0/device")).unwrap();
        fs::create_dir_all(sys.join("hidraw1/device")).unwrap();
        fs::create_dir_all(sys.join("hidraw2/device")).unwrap();
        fs::write(
            sys.join("hidraw0/device/report_descriptor"),
            [0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0xC0],
        )
        .unwrap();
        fs::write(
            sys.join("hidraw1/device/report_descriptor"),
            FIDO_HID_REPORT_DESCRIPTOR,
        )
        .unwrap();
        // hidraw2 intentionally missing report_descriptor.

        let found = find_fido_hidraw_paths_in(&sys, &dev);
        assert_eq!(found, vec![dev.join("hidraw1")]);
    }
}
