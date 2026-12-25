use anyhow::{Context, Result};
use sanpedro_proto::notify::{
    NotifyRequest, NotifyResponse, read_notify_frame, write_notify_frame,
};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_NOTIFY_CONNS: usize = 8;
const CONN_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ID_MAP_ENTRIES: usize = 256;
const RATE_LIMIT_BURST: f64 = 10.0;
const RATE_LIMIT_REFILL_PER_SEC: f64 = 2.0;

const MAX_APP_NAME_CHARS: usize = 64;
const MAX_SUMMARY_CHARS: usize = 256;
const MAX_BODY_CHARS: usize = 2048;

#[derive(Debug, Clone)]
pub struct NotifyBrokerConfig {
    pub project_name: String,
    pub title_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedNotification {
    pub app_name: String,
    pub app_icon: Option<String>,
    pub summary: String,
    pub body: String,
    pub urgency: &'static str,
    pub expire_timeout_ms: Option<u32>,
    pub category: Option<String>,
}

pub trait NotifyBackend: Send + Sync {
    fn send(
        &self,
        notif: &SanitizedNotification,
        replace_host_id: Option<u32>,
    ) -> Result<u32, String>;
    fn close(&self, host_id: u32);
}

struct DesktopNotifyBackend;

impl NotifyBackend for DesktopNotifyBackend {
    fn send(
        &self,
        notif: &SanitizedNotification,
        replace_host_id: Option<u32>,
    ) -> Result<u32, String> {
        let args = build_notify_send_args(notif, replace_host_id);
        let output = Command::new("notify-send")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("failed to invoke notify-send: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                format!("notify-send exited with {}", output.status)
            } else {
                format!("notify-send failed: {stderr}")
            });
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout.trim().parse::<u32>().unwrap_or(0))
    }

    fn close(&self, host_id: u32) {
        if host_id == 0 {
            return;
        }
        let _ = Command::new("gdbus")
            .args([
                "call",
                "--session",
                "--dest",
                "org.freedesktop.Notifications",
                "--object-path",
                "/org/freedesktop/Notifications",
                "--method",
                "org.freedesktop.Notifications.CloseNotification",
                &host_id.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn sanitize_single_line(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    cleaned.trim().chars().take(max_chars).collect()
}

fn sanitize_body(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() || c == '\n' || c == '\t')
        .take(max_chars)
        .collect()
}

/// Strictly validate an icon theme name or notification category against
/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` with no path traversal (`..`), slashes,
/// or URI schemes (`:`).
pub fn validate_icon_name(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 64 || raw.contains("..") {
        return None;
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return None;
    }
    if bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Some(raw.to_string())
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
pub fn sanitize_notification(
    cfg: &NotifyBrokerConfig,
    app_name: &str,
    app_icon: &str,
    summary: &str,
    body: &str,
    urgency: u8,
    expire_timeout: i32,
    category: Option<&str>,
) -> SanitizedNotification {
    let raw_prefix = if cfg.title_prefix.trim().is_empty() {
        format!("[{}] ", cfg.project_name)
    } else {
        cfg.title_prefix.clone()
    };
    let prefix_trimmed = raw_prefix.trim();
    let prefix_with_space = format!("{prefix_trimmed} ");

    let clean_app = sanitize_single_line(app_name, MAX_APP_NAME_CHARS);
    let tagged_app_name = if clean_app.is_empty() {
        prefix_trimmed.to_string()
    } else if clean_app == prefix_trimmed || clean_app.starts_with(&prefix_with_space) {
        clean_app
    } else {
        format!("{prefix_trimmed} {clean_app}")
    };

    let clean_summary = sanitize_single_line(summary, MAX_SUMMARY_CHARS);
    let base_summary = if clean_summary.is_empty() {
        "Notification".to_string()
    } else {
        clean_summary
    };
    let tagged_summary = if base_summary.starts_with(&prefix_with_space) {
        base_summary
    } else {
        format!("{prefix_with_space}{base_summary}")
    };

    let clean_body = sanitize_body(body, MAX_BODY_CHARS);
    let valid_icon = validate_icon_name(app_icon.trim());
    let valid_category = category.and_then(|c| validate_icon_name(c.trim()));

    let urgency_str = match urgency {
        0 => "low",
        2 => "critical",
        _ => "normal",
    };

    let expire_timeout_ms = if expire_timeout > 0 {
        Some(expire_timeout.clamp(100, 60_000) as u32)
    } else {
        None
    };

    SanitizedNotification {
        app_name: tagged_app_name,
        app_icon: valid_icon,
        summary: tagged_summary,
        body: clean_body,
        urgency: urgency_str,
        expire_timeout_ms,
        category: valid_category,
    }
}

pub fn build_notify_send_args(
    notif: &SanitizedNotification,
    replace_host_id: Option<u32>,
) -> Vec<String> {
    let mut args = vec![
        "--print-id".to_string(),
        format!("--app-name={}", notif.app_name),
        format!("--urgency={}", notif.urgency),
    ];
    if let Some(ms) = notif.expire_timeout_ms {
        args.push(format!("--expire-time={ms}"));
    }
    if let Some(icon) = &notif.app_icon {
        args.push(format!("--icon={icon}"));
    }
    if let Some(cat) = &notif.category {
        args.push(format!("--category={cat}"));
    }
    if let Some(host_id) = replace_host_id
        && host_id > 0
    {
        args.push(format!("--replace-id={host_id}"));
    }
    args.push("--".to_string());
    args.push(notif.summary.clone());
    if !notif.body.is_empty() {
        args.push(notif.body.clone());
    }
    args
}

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec,
            last_refill: now,
        }
    }

    fn try_acquire(&mut self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
struct NotificationIdMap {
    next_guest_id: u32,
    entries: VecDeque<(u32, u32)>,
    max_entries: usize,
}

impl NotificationIdMap {
    fn new(max_entries: usize) -> Self {
        Self {
            next_guest_id: 1,
            entries: VecDeque::with_capacity(max_entries.min(256)),
            max_entries: max_entries.max(1),
        }
    }

    fn lookup_host_id(&self, guest_id: u32) -> Option<u32> {
        if guest_id == 0 {
            return None;
        }
        self.entries
            .iter()
            .find_map(|&(g, h)| (g == guest_id).then_some(h))
    }

    fn alloc_guest_id(&mut self) -> u32 {
        loop {
            let id = self.next_guest_id;
            self.next_guest_id = self.next_guest_id.wrapping_add(1);
            if self.next_guest_id == 0 {
                self.next_guest_id = 1;
            }
            if !self.entries.iter().any(|&(g, _)| g == id) {
                return id;
            }
        }
    }

    fn record(&mut self, existing_guest_id: Option<u32>, host_id: u32) -> u32 {
        if let Some(gid) = existing_guest_id
            && let Some(pos) = self.entries.iter().position(|&(g, _)| g == gid)
        {
            self.entries.remove(pos);
            self.entries.push_back((gid, host_id));
            return gid;
        }
        let gid = self.alloc_guest_id();
        if self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back((gid, host_id));
        gid
    }

    fn remove(&mut self, guest_id: u32) -> Option<u32> {
        let pos = self.entries.iter().position(|&(g, _)| g == guest_id)?;
        self.entries.remove(pos).map(|(_, h)| h)
    }
}

struct BrokerState {
    rate_limiter: TokenBucket,
    id_map: NotificationIdMap,
}

impl BrokerState {
    fn new(now: Instant) -> Self {
        Self {
            rate_limiter: TokenBucket::new(RATE_LIMIT_BURST, RATE_LIMIT_REFILL_PER_SEC, now),
            id_map: NotificationIdMap::new(MAX_ID_MAP_ENTRIES),
        }
    }
}

fn process_request(
    req: NotifyRequest,
    cfg: &NotifyBrokerConfig,
    state: &Mutex<BrokerState>,
    backend: &dyn NotifyBackend,
    now: Instant,
) -> NotifyResponse {
    match req {
        NotifyRequest::Notify {
            app_name,
            replaces_id,
            app_icon,
            summary,
            body,
            urgency,
            expire_timeout,
            category,
        } => {
            let (allowed, matched_replace) = {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.rate_limiter.try_acquire(now) {
                    (false, None)
                } else {
                    let matched = if replaces_id != 0 {
                        st.id_map
                            .lookup_host_id(replaces_id)
                            .map(|host_id| (replaces_id, host_id))
                    } else {
                        None
                    };
                    (true, matched)
                }
            };
            if !allowed {
                return NotifyResponse::Error {
                    message: "notification rate limit exceeded".to_string(),
                };
            }

            let sanitized = sanitize_notification(
                cfg,
                &app_name,
                &app_icon,
                &summary,
                &body,
                urgency,
                expire_timeout,
                category.as_deref(),
            );
            let replace_host_id = matched_replace.and_then(|(_, h)| (h > 0).then_some(h));

            match backend.send(&sanitized, replace_host_id) {
                Ok(host_id) => {
                    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                    let existing_guest = matched_replace.map(|(g, _)| g);
                    let guest_id = st.id_map.record(existing_guest, host_id);
                    NotifyResponse::NotifyAck { id: guest_id }
                }
                Err(message) => NotifyResponse::Error { message },
            }
        }
        NotifyRequest::Close { id } => {
            let host_id = {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.id_map.remove(id)
            };
            if let Some(hid) = host_id
                && hid > 0
            {
                backend.close(hid);
            }
            NotifyResponse::CloseAck
        }
    }
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_guest_connection(
    stream: UnixStream,
    cfg: Arc<NotifyBrokerConfig>,
    state: Arc<Mutex<BrokerState>>,
    backend: Arc<dyn NotifyBackend>,
    stop: Arc<AtomicBool>,
    _conn_guard: ActiveConnGuard,
) {
    let _ = stream.set_read_timeout(Some(CONN_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONN_IO_TIMEOUT));
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);

    while !stop.load(Ordering::Relaxed) {
        let req = match read_notify_frame::<_, NotifyRequest>(&mut reader) {
            Ok(Some(req)) => req,
            Ok(None) => break,
            Err(err) => {
                let _ = write_notify_frame(
                    &mut writer,
                    &NotifyResponse::Error {
                        message: format!("invalid notification frame: {err}"),
                    },
                );
                break;
            }
        };
        let resp = process_request(req, &cfg, &state, backend.as_ref(), Instant::now());
        if write_notify_frame(&mut writer, &resp).is_err() {
            break;
        }
    }
}

pub struct NotifyBrokerGuard {
    stop: Arc<AtomicBool>,
    sock_path: PathBuf,
    thread: Option<JoinHandle<()>>,
}

impl NotifyBrokerGuard {
    pub fn start(sock_path: PathBuf, cfg: NotifyBrokerConfig) -> Result<Self> {
        Self::start_with_backend(sock_path, cfg, Arc::new(DesktopNotifyBackend))
    }

    fn start_with_backend(
        sock_path: PathBuf,
        cfg: NotifyBrokerConfig,
        backend: Arc<dyn NotifyBackend>,
    ) -> Result<Self> {
        match fs::remove_file(&sock_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to remove stale {}", sock_path.display()));
            }
        }
        let listener = UnixListener::bind(&sock_path)
            .with_context(|| format!("failed to bind notify socket {}", sock_path.display()))?;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        listener
            .set_nonblocking(true)
            .context("failed to set notify listener nonblocking")?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let cfg = Arc::new(cfg);
        let state = Arc::new(Mutex::new(BrokerState::new(Instant::now())));
        let active_conns = Arc::new(AtomicUsize::new(0));

        let handle = thread::Builder::new()
            .name("sanpedro-notify-broker".into())
            .spawn(move || {
                let listen_fd = listener.as_raw_fd();
                while !stop_clone.load(Ordering::Relaxed) {
                    let mut pfd = libc::pollfd {
                        fd: listen_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&raw mut pfd, 1, 50) };
                    if rc < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                    if rc == 0 {
                        continue;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                            if prev >= MAX_NOTIFY_CONNS {
                                active_conns.fetch_sub(1, Ordering::AcqRel);
                                drop(stream);
                                continue;
                            }
                            let _ = stream.set_nonblocking(false);
                            let guard = ActiveConnGuard(Arc::clone(&active_conns));
                            let cfg_conn = Arc::clone(&cfg);
                            let state_conn = Arc::clone(&state);
                            let backend_conn = Arc::clone(&backend);
                            let stop_conn = Arc::clone(&stop_clone);
                            if thread::Builder::new()
                                .name("sanpedro-notify-conn".into())
                                .spawn(move || {
                                    handle_guest_connection(
                                        stream,
                                        cfg_conn,
                                        state_conn,
                                        backend_conn,
                                        stop_conn,
                                        guard,
                                    );
                                })
                                .is_err()
                            {
                                // `guard` dropped here on spawn error, decrementing count.
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => break,
                    }
                }
            })
            .context("failed to spawn notify broker thread")?;

        Ok(Self {
            stop,
            sock_path,
            thread: Some(handle),
        })
    }
}

impl Drop for NotifyBrokerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        match fs::remove_file(&self.sock_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[derive(Default)]
    struct MockBackend {
        next_host_id: AtomicUsize,
        sent: Mutex<Vec<(SanitizedNotification, Option<u32>)>>,
        closed: Mutex<Vec<u32>>,
    }

    impl MockBackend {
        fn new(start_host_id: usize) -> Self {
            Self {
                next_host_id: AtomicUsize::new(start_host_id),
                sent: Mutex::new(Vec::new()),
                closed: Mutex::new(Vec::new()),
            }
        }
    }

    impl NotifyBackend for MockBackend {
        fn send(
            &self,
            notif: &SanitizedNotification,
            replace_host_id: Option<u32>,
        ) -> Result<u32, String> {
            self.sent
                .lock()
                .unwrap()
                .push((notif.clone(), replace_host_id));
            if let Some(rid) = replace_host_id {
                return Ok(rid);
            }
            let id = self.next_host_id.fetch_add(1, Ordering::Relaxed) as u32;
            Ok(id)
        }

        fn close(&self, host_id: u32) {
            self.closed.lock().unwrap().push(host_id);
        }
    }

    fn sample_cfg() -> NotifyBrokerConfig {
        NotifyBrokerConfig {
            project_name: "viktor".into(),
            title_prefix: "[viktor] ".into(),
        }
    }

    #[test]
    fn icon_validation_rejects_paths_uris_and_traversal() {
        assert_eq!(validate_icon_name("chromium"), Some("chromium".into()));
        assert_eq!(
            validate_icon_name("dialog-information"),
            Some("dialog-information".into())
        );
        assert_eq!(
            validate_icon_name("org.gnome.Terminal_1"),
            Some("org.gnome.Terminal_1".into())
        );
        assert_eq!(validate_icon_name(&"a".repeat(64)), Some("a".repeat(64)));

        for bad in [
            "",
            "/etc/passwd",
            "file:///tmp/evil.svg",
            "../evil",
            "foo..bar",
            "-flag-injection",
            "icon with spaces",
            "icon:scheme",
            &"a".repeat(65),
        ] {
            assert_eq!(
                validate_icon_name(bad),
                None,
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn sanitization_tags_jail_identity_strips_controls_and_truncates() {
        let cfg = sample_cfg();
        let notif = sanitize_notification(
            &cfg,
            "Chro\x07mium\n",
            "/etc/passwd",
            "\x1b[31mSystem Update\r\n",
            "Line 1\n\tLine 2\x00\x07",
            2,
            999_999,
            Some("im.received"),
        );
        assert_eq!(notif.app_name, "[viktor] Chromium");
        assert_eq!(notif.app_icon, None);
        assert_eq!(notif.summary, "[viktor] [31mSystem Update");
        assert_eq!(notif.body, "Line 1\n\tLine 2");
        assert_eq!(notif.urgency, "critical");
        assert_eq!(notif.expire_timeout_ms, Some(60_000));
        assert_eq!(notif.category.as_deref(), Some("im.received"));

        // Empty app_name & summary fallback, no double-prefixing
        let empty = sanitize_notification(&cfg, "", "chromium", "", "", 0, -1, None);
        assert_eq!(empty.app_name, "[viktor]");
        assert_eq!(empty.app_icon.as_deref(), Some("chromium"));
        assert_eq!(empty.summary, "[viktor] Notification");
        assert_eq!(empty.urgency, "low");
        assert_eq!(empty.expire_timeout_ms, None);

        let already = sanitize_notification(
            &cfg,
            "[viktor] Slack",
            "",
            "[viktor] Already tagged",
            &"x".repeat(3000),
            99,
            50,
            Some("../bad"),
        );
        assert_eq!(already.app_name, "[viktor] Slack");
        assert_eq!(already.summary, "[viktor] Already tagged");
        assert_eq!(already.body.chars().count(), MAX_BODY_CHARS);
        assert_eq!(already.urgency, "normal");
        assert_eq!(already.expire_timeout_ms, Some(100));
        assert_eq!(already.category, None);
    }

    #[test]
    fn notify_send_args_place_double_dash_before_summary_and_body() {
        let notif = SanitizedNotification {
            app_name: "[viktor] test".into(),
            app_icon: Some("dialog-information".into()),
            summary: "--evil-flag".into(),
            body: "-u critical".into(),
            urgency: "normal",
            expire_timeout_ms: Some(4000),
            category: Some("im.received".into()),
        };
        let args = build_notify_send_args(&notif, Some(77));
        let dd = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(&args[dd + 1..], &["--evil-flag", "-u critical"]);
        assert!(args.contains(&"--print-id".to_string()));
        assert!(args.contains(&"--replace-id=77".to_string()));
        assert!(args.contains(&"--icon=dialog-information".to_string()));
        assert!(args.contains(&"--expire-time=4000".to_string()));
        assert!(args.contains(&"--category=im.received".to_string()));
    }

    #[test]
    fn rate_limiter_enforces_burst_and_refill() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new(10.0, 2.0, t0);
        for _ in 0..10 {
            assert!(bucket.try_acquire(t0));
        }
        assert!(!bucket.try_acquire(t0));
        // After 0.5s at 2.0/s -> 1 token refilled
        assert!(bucket.try_acquire(t0 + Duration::from_millis(500)));
        assert!(!bucket.try_acquire(t0 + Duration::from_millis(500)));
    }

    #[test]
    fn id_map_isolates_replaces_id_and_evicts_fifo() {
        let mut map = NotificationIdMap::new(3);
        let g1 = map.record(None, 101);
        let g2 = map.record(None, 102);
        let g3 = map.record(None, 103);
        assert_eq!(map.lookup_host_id(g1), Some(101));
        assert_eq!(map.lookup_host_id(9999), None);

        // Recording a 4th evicts g1 (FIFO)
        let g4 = map.record(None, 104);
        assert_eq!(map.lookup_host_id(g1), None);
        assert_eq!(map.lookup_host_id(g2), Some(102));
        assert_eq!(map.lookup_host_id(g3), Some(103));
        assert_eq!(map.lookup_host_id(g4), Some(104));

        // Replacing an existing guest ID preserves its guest ID
        assert_eq!(map.record(Some(g2), 202), g2);
        assert_eq!(map.lookup_host_id(g2), Some(202));
        assert_eq!(map.remove(g2), Some(202));
        assert_eq!(map.lookup_host_id(g2), None);
    }

    #[test]
    fn broker_unix_socket_round_trip_replaces_isolation_and_rate_limit() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("notify.sock");
        let backend = Arc::new(MockBackend::new(500));
        let _guard = NotifyBrokerGuard::start_with_backend(
            sock.clone(),
            sample_cfg(),
            Arc::clone(&backend) as Arc<dyn NotifyBackend>,
        )
        .unwrap();

        let send_req = |req: &NotifyRequest| -> NotifyResponse {
            let mut stream = UnixStream::connect(&sock).unwrap();
            write_notify_frame(&mut stream, req).unwrap();
            let mut reader = BufReader::new(stream);
            read_notify_frame(&mut reader).unwrap().unwrap()
        };

        // 1. Forged replaces_id (not in this jail's map) must NOT be passed to host backend
        let r1 = send_req(&NotifyRequest::Notify {
            app_name: "Chromium".into(),
            replaces_id: 9999,
            app_icon: "chromium".into(),
            summary: "First".into(),
            body: "Hello".into(),
            urgency: 1,
            expire_timeout: 5000,
            category: None,
        });
        let guest_id_1 = match r1 {
            NotifyResponse::NotifyAck { id } => id,
            other => panic!("unexpected response: {other:?}"),
        };
        assert_eq!(guest_id_1, 1);

        // 2. Valid replaces_id owned by this jail maps to host_id 500
        let r2 = send_req(&NotifyRequest::Notify {
            app_name: "Chromium".into(),
            replaces_id: guest_id_1,
            app_icon: "chromium".into(),
            summary: "Updated".into(),
            body: "World".into(),
            urgency: 2,
            expire_timeout: 5000,
            category: None,
        });
        assert_eq!(r2, NotifyResponse::NotifyAck { id: guest_id_1 });

        // 3. Close unknown guest ID is ignored; close known guest ID calls backend.close(500)
        assert_eq!(
            send_req(&NotifyRequest::Close { id: 4242 }),
            NotifyResponse::CloseAck
        );
        assert_eq!(
            send_req(&NotifyRequest::Close { id: guest_id_1 }),
            NotifyResponse::CloseAck
        );

        let sent = backend.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].1, None); // forged 9999 was stripped!
        assert_eq!(sent[0].0.summary, "[viktor] First");
        assert_eq!(sent[1].1, Some(500)); // legitimate replacement mapped to host_id 500
        assert_eq!(backend.closed.lock().unwrap().as_slice(), &[500]);

        // 4. Exhaust remaining burst (8 left out of 10) -> next hits rate limit
        for i in 0..8 {
            let r = send_req(&NotifyRequest::Notify {
                app_name: "spam".into(),
                replaces_id: 0,
                app_icon: String::new(),
                summary: format!("msg {i}"),
                body: String::new(),
                urgency: 1,
                expire_timeout: -1,
                category: None,
            });
            assert!(matches!(r, NotifyResponse::NotifyAck { .. }));
        }
        let limited = send_req(&NotifyRequest::Notify {
            app_name: "spam".into(),
            replaces_id: 0,
            app_icon: String::new(),
            summary: "too many".into(),
            body: String::new(),
            urgency: 1,
            expire_timeout: -1,
            category: None,
        });
        assert!(matches!(
            limited,
            NotifyResponse::Error { ref message } if message.contains("rate limit")
        ));
    }
}
