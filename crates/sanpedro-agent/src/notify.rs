use crate::boot::{detach_session, drop_privileges_pre_exec, open_safe_log_file};
use sanpedro_proto::boot::NOTIFY_VSOCK_PORT;
use sanpedro_proto::notify::{
    NotifyRequest, NotifyResponse, read_notify_frame, write_notify_frame,
};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(target_env = "musl")]
const AF_VSOCK: libc::c_int = 40;
#[cfg(not(target_env = "musl"))]
const AF_VSOCK: libc::c_int = libc::AF_VSOCK;
const SOCK_CLOEXEC: libc::c_int = libc::O_CLOEXEC;
const SOCK_NONBLOCK: libc::c_int = libc::O_NONBLOCK;
const VMADDR_CID_HOST: u32 = 2;

const VSOCK_TIMEOUT: Duration = Duration::from_secs(5);
const DBUS_CONNECT_RETRY_WINDOW: Duration = Duration::from_secs(2);

const MAX_DBUS_HEADER_FIELDS: usize = 64 * 1024;
const MAX_DBUS_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_SIG_DEPTH: usize = 32;

const DBUS_MSG_METHOD_CALL: u8 = 1;
const DBUS_MSG_METHOD_RETURN: u8 = 2;
const DBUS_MSG_ERROR: u8 = 3;
const DBUS_MSG_SIGNAL: u8 = 4;

const DBUS_FLAG_NO_REPLY_EXPECTED: u8 = 0x01;

const DBUS_FIELD_PATH: u8 = 1;
const DBUS_FIELD_INTERFACE: u8 = 2;
const DBUS_FIELD_MEMBER: u8 = 3;
const DBUS_FIELD_ERROR_NAME: u8 = 4;
const DBUS_FIELD_REPLY_SERIAL: u8 = 5;
const DBUS_FIELD_DESTINATION: u8 = 6;
const DBUS_FIELD_SENDER: u8 = 7;
const DBUS_FIELD_SIGNATURE: u8 = 8;

const DBUS_NAME_FLAG_DO_NOT_QUEUE: u32 = 0x4;
const DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER: u32 = 1;
const DBUS_REQUEST_NAME_REPLY_ALREADY_OWNER: u32 = 4;

const NOTIFY_BUS_NAME: &str = "org.freedesktop.Notifications";
const NOTIFY_OBJECT_PATH: &str = "/org/freedesktop/Notifications";
const NOTIFY_INTERFACE: &str = "org.freedesktop.Notifications";
const DBUS_PEER_INTERFACE: &str = "org.freedesktop.DBus.Peer";
const DBUS_INTROSPECT_INTERFACE: &str = "org.freedesktop.DBus.Introspectable";

const INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.freedesktop.Notifications">
    <method name="GetCapabilities">
      <arg name="capabilities" type="as" direction="out"/>
    </method>
    <method name="GetServerInformation">
      <arg name="name" type="s" direction="out"/>
      <arg name="vendor" type="s" direction="out"/>
      <arg name="version" type="s" direction="out"/>
      <arg name="spec_version" type="s" direction="out"/>
    </method>
    <method name="Notify">
      <arg name="app_name" type="s" direction="in"/>
      <arg name="replaces_id" type="u" direction="in"/>
      <arg name="app_icon" type="s" direction="in"/>
      <arg name="summary" type="s" direction="in"/>
      <arg name="body" type="s" direction="in"/>
      <arg name="actions" type="as" direction="in"/>
      <arg name="hints" type="a{sv}" direction="in"/>
      <arg name="expire_timeout" type="i" direction="in"/>
      <arg name="id" type="u" direction="out"/>
    </method>
    <method name="CloseNotification">
      <arg name="id" type="u" direction="in"/>
    </method>
    <signal name="NotificationClosed">
      <arg name="id" type="u"/>
      <arg name="reason" type="u"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="xml_data" type="s" direction="out"/>
    </method>
  </interface>
</node>
"#;

/// Spawn `/init.sanpedro __notify-daemon` dropped to `uid:gid` so the guest
/// session D-Bus validates `SO_PEERCRED` on `AUTH EXTERNAL`.
pub fn start_notify_daemon(runtime_dir: &Path, uid: u32, gid: u32) -> io::Result<Child> {
    let log = open_safe_log_file(
        Path::new("/home/sanpedro/.local/state/sanpedro/notify.log"),
        uid,
        gid,
    )?;
    let log_err = log.try_clone()?;
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/init.sanpedro"));
    let bus_addr = format!("unix:path={}", runtime_dir.join("bus").display());

    let mut cmd = Command::new(exe);
    cmd.arg("__notify-daemon")
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("DBUS_SESSION_BUS_ADDRESS", bus_addr)
        .env("HOME", "/home/sanpedro")
        .env("USER", "sanpedro")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    detach_session(&mut cmd);
    drop_privileges_pre_exec(&mut cmd, uid, gid);
    cmd.spawn()
}

pub fn run_notify_daemon() -> Result<(), String> {
    let uid = unsafe { libc::geteuid() };
    let sock_path = resolve_session_bus_socket(uid)?;
    let mut stream =
        connect_unix_with_retry(&sock_path, DBUS_CONNECT_RETRY_WINDOW).map_err(|e| {
            format!(
                "failed to connect to session bus {}: {e}",
                sock_path.display()
            )
        })?;
    let mut transport = VsockNotifyTransport::new(NOTIFY_VSOCK_PORT);
    serve_dbus_stream(&mut stream, uid, &mut transport)
}

fn resolve_session_bus_socket(uid: u32) -> Result<PathBuf, String> {
    if let Ok(addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        && let Some(path) = parse_dbus_unix_path(&addr)
    {
        return Ok(path);
    }
    if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime.is_empty()
    {
        return Ok(PathBuf::from(runtime).join("bus"));
    }
    Ok(PathBuf::from(format!("/run/user/{uid}/bus")))
}

fn parse_dbus_unix_path(addr: &str) -> Option<PathBuf> {
    for entry in addr.split(';') {
        let Some(rest) = entry.strip_prefix("unix:") else {
            continue;
        };
        for kv in rest.split(',') {
            if let Some(raw_path) = kv.strip_prefix("path=")
                && !raw_path.is_empty()
            {
                return Some(PathBuf::from(unescape_dbus_address_value(raw_path)));
            }
        }
    }
    None
}

fn unescape_dbus_address_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn connect_unix_with_retry(path: &Path, window: Duration) -> io::Result<UnixStream> {
    let deadline = Instant::now() + window;
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => return Ok(stream),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err),
        }
    }
}

pub trait NotifyTransport {
    fn send(&mut self, req: &NotifyRequest) -> Result<NotifyResponse, String>;
}

pub struct VsockNotifyTransport {
    port: u32,
}

impl VsockNotifyTransport {
    pub fn new(port: u32) -> Self {
        Self { port }
    }
}

impl NotifyTransport for VsockNotifyTransport {
    fn send(&mut self, req: &NotifyRequest) -> Result<NotifyResponse, String> {
        let mut sock = connect_host_vsock_timeout(self.port, VSOCK_TIMEOUT)
            .map_err(|e| format!("vsock:{} connect failed: {e}", self.port))?;
        write_notify_frame(&mut sock, req)
            .map_err(|e| format!("vsock:{} write failed: {e}", self.port))?;
        let mut reader = BufReader::new(sock);
        match read_notify_frame::<_, NotifyResponse>(&mut reader) {
            Ok(Some(resp)) => Ok(resp),
            Ok(None) => Err(format!("vsock:{} closed without response", self.port)),
            Err(e) => Err(format!("vsock:{} read failed: {e}", self.port)),
        }
    }
}

fn connect_host_vsock_timeout(port: u32, timeout: Duration) -> io::Result<File> {
    let fd = unsafe {
        libc::socket(
            AF_VSOCK,
            libc::SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
            0,
        )
    };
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
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if prc <= 0 {
            let err = if prc == 0 {
                io::Error::new(io::ErrorKind::TimedOut, "vsock connect timed out")
            } else {
                io::Error::last_os_error()
            };
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }
        let mut so_err: libc::c_int = 0;
        let mut optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let grc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut so_err).cast::<libc::c_void>(),
                &raw mut optlen,
            )
        };
        if grc != 0 || so_err != 0 {
            let err = if grc != 0 {
                io::Error::last_os_error()
            } else {
                io::Error::from_raw_os_error(so_err)
            };
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }
    }

    // Switch back to blocking I/O and enforce bounded read/write timeouts.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !SOCK_NONBLOCK) } < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }

    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as _,
        tv_usec: timeout.subsec_micros() as _,
    };
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&raw const tv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }
    }

    // SAFETY: `fd` is a valid, freshly connected socket owned solely by this File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

// ---------------------------------------------------------------------------
// Pure-Rust D-Bus 1.0 wire protocol implementation
// ---------------------------------------------------------------------------

fn align_up(pos: usize, align: usize) -> Result<usize, String> {
    debug_assert!(align.is_power_of_two());
    let mask = align - 1;
    pos.checked_add(mask)
        .map(|v| v & !mask)
        .ok_or_else(|| "D-Bus offset overflow".to_string())
}

fn hex_encode_uid(uid: u32) -> String {
    let dec = uid.to_string();
    let mut out = String::with_capacity(dec.len() * 2);
    for b in dec.bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn perform_sasl_auth<S: Read + Write>(stream: &mut S, uid: u32) -> Result<(), String> {
    let hex_uid = hex_encode_uid(uid);
    let auth_cmd = format!("\0AUTH EXTERNAL {hex_uid}\r\n");
    stream
        .write_all(auth_cmd.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("SASL AUTH write failed: {e}"))?;

    let reply = read_crlf_line(stream)?;
    if !reply.starts_with("OK ") {
        return Err(format!("SASL AUTH rejected by bus: {reply}"));
    }

    stream
        .write_all(b"BEGIN\r\n")
        .and_then(|()| stream.flush())
        .map_err(|e| format!("SASL BEGIN write failed: {e}"))?;
    Ok(())
}

fn read_crlf_line<R: Read>(reader: &mut R) -> Result<String, String> {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while line.len() < 4096 {
        match reader.read(&mut byte) {
            Ok(0) => return Err("unexpected EOF during SASL handshake".into()),
            Ok(_) => {
                line.push(byte[0]);
                if line.ends_with(b"\r\n") {
                    line.truncate(line.len() - 2);
                    return String::from_utf8(line)
                        .map_err(|e| format!("non-UTF-8 SASL reply: {e}"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("SASL read failed: {e}")),
        }
    }
    Err("SASL reply exceeded maximum line length".into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderField<'a> {
    Path(&'a str),
    Interface(&'a str),
    Member(&'a str),
    ErrorName(&'a str),
    ReplySerial(u32),
    Destination(&'a str),
    Signature(&'a str),
}

struct DbusWriter {
    buf: Vec<u8>,
}

impl DbusWriter {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn align(&mut self, align: usize) {
        debug_assert!(align.is_power_of_two());
        let mask = align - 1;
        let pad = (align - (self.buf.len() & mask)) & mask;
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn write_u32(&mut self, v: u32) {
        self.align(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_string(&mut self, s: &str) {
        self.write_u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }

    fn write_signature(&mut self, s: &str) {
        self.write_u8(s.len() as u8);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }

    fn write_string_array(&mut self, items: &[&str]) {
        self.align(4);
        let len_pos = self.buf.len();
        self.buf.extend_from_slice(&0u32.to_le_bytes());
        self.align(4);
        let start = self.buf.len();
        for item in items {
            self.write_string(item);
        }
        let byte_len = (self.buf.len() - start) as u32;
        self.buf[len_pos..len_pos + 4].copy_from_slice(&byte_len.to_le_bytes());
    }

    fn write_header_field(&mut self, field: &HeaderField<'_>) {
        self.align(8);
        match *field {
            HeaderField::Path(v) => {
                self.write_u8(DBUS_FIELD_PATH);
                self.write_signature("o");
                self.write_string(v);
            }
            HeaderField::Interface(v) => {
                self.write_u8(DBUS_FIELD_INTERFACE);
                self.write_signature("s");
                self.write_string(v);
            }
            HeaderField::Member(v) => {
                self.write_u8(DBUS_FIELD_MEMBER);
                self.write_signature("s");
                self.write_string(v);
            }
            HeaderField::ErrorName(v) => {
                self.write_u8(DBUS_FIELD_ERROR_NAME);
                self.write_signature("s");
                self.write_string(v);
            }
            HeaderField::ReplySerial(v) => {
                self.write_u8(DBUS_FIELD_REPLY_SERIAL);
                self.write_signature("u");
                self.write_u32(v);
            }
            HeaderField::Destination(v) => {
                self.write_u8(DBUS_FIELD_DESTINATION);
                self.write_signature("s");
                self.write_string(v);
            }
            HeaderField::Signature(v) => {
                self.write_u8(DBUS_FIELD_SIGNATURE);
                self.write_signature("g");
                self.write_signature(v);
            }
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

fn build_dbus_message(
    msg_type: u8,
    flags: u8,
    serial: u32,
    fields: &[HeaderField<'_>],
    body: &[u8],
) -> Vec<u8> {
    let mut w = DbusWriter::new();
    w.write_u8(b'l');
    w.write_u8(msg_type);
    w.write_u8(flags);
    w.write_u8(1); // D-Bus protocol major version 1
    w.write_u32(body.len() as u32);
    w.write_u32(serial);

    let fields_len_pos = w.buf.len();
    w.write_u32(0); // placeholder for a(yv) byte length
    let fields_start = w.buf.len(); // 16, already 8-byte aligned
    for field in fields {
        w.write_header_field(field);
    }
    let fields_len = (w.buf.len() - fields_start) as u32;
    w.buf[fields_len_pos..fields_len_pos + 4].copy_from_slice(&fields_len.to_le_bytes());

    w.align(8);
    w.buf.extend_from_slice(body);
    w.into_bytes()
}

struct DbusReader<'a> {
    data: &'a [u8],
    pos: usize,
    little_endian: bool,
}

impl<'a> DbusReader<'a> {
    fn new(data: &'a [u8], little_endian: bool) -> Self {
        Self {
            data,
            pos: 0,
            little_endian,
        }
    }

    fn new_at(data: &'a [u8], pos: usize, little_endian: bool) -> Self {
        Self {
            data,
            pos,
            little_endian,
        }
    }

    fn align(&mut self, align: usize) -> Result<(), String> {
        let next = align_up(self.pos, align)?;
        if next > self.data.len() {
            return Err("truncated D-Bus alignment padding".into());
        }
        self.pos = next;
        Ok(())
    }

    fn advance(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "D-Bus length overflow".to_string())?;
        if end > self.data.len() {
            return Err("unexpected end of D-Bus payload".into());
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.advance(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        self.align(4)?;
        let b = self.advance(4)?;
        let arr = [b[0], b[1], b[2], b[3]];
        Ok(if self.little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        })
    }

    fn read_i32(&mut self) -> Result<i32, String> {
        self.align(4)?;
        let b = self.advance(4)?;
        let arr = [b[0], b[1], b[2], b[3]];
        Ok(if self.little_endian {
            i32::from_le_bytes(arr)
        } else {
            i32::from_be_bytes(arr)
        })
    }

    fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_u32()? as usize;
        let raw = self.advance(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err("missing NUL terminator on D-Bus string".into());
        }
        std::str::from_utf8(raw)
            .map(str::to_string)
            .map_err(|e| format!("invalid UTF-8 in D-Bus string: {e}"))
    }

    fn read_signature(&mut self) -> Result<String, String> {
        let len = self.read_u8()? as usize;
        let raw = self.advance(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err("missing NUL terminator on D-Bus signature".into());
        }
        std::str::from_utf8(raw)
            .map(str::to_string)
            .map_err(|e| format!("invalid UTF-8 in D-Bus signature: {e}"))
    }

    fn skip_complete_type(&mut self, ty: &str, depth: usize) -> Result<(), String> {
        if depth > MAX_SIG_DEPTH {
            return Err("D-Bus type nesting exceeded maximum depth".into());
        }
        let first = *ty
            .as_bytes()
            .first()
            .ok_or_else(|| "empty D-Bus type signature".to_string())?;
        match first {
            b'y' => {
                self.read_u8()?;
                Ok(())
            }
            b'n' | b'q' => {
                self.align(2)?;
                self.advance(2)?;
                Ok(())
            }
            b'b' | b'i' | b'u' | b'h' => {
                self.align(4)?;
                self.advance(4)?;
                Ok(())
            }
            b'x' | b't' | b'd' => {
                self.align(8)?;
                self.advance(8)?;
                Ok(())
            }
            b's' | b'o' => {
                self.read_string()?;
                Ok(())
            }
            b'g' => {
                self.read_signature()?;
                Ok(())
            }
            b'v' => {
                let inner_sig = self.read_signature()?;
                let (inner_ty, rest) = parse_complete_type(&inner_sig, depth + 1)?;
                if !rest.is_empty() {
                    return Err(format!(
                        "variant signature '{inner_sig}' has trailing types"
                    ));
                }
                self.skip_complete_type(inner_ty, depth + 1)
            }
            b'a' => {
                let elem_ty = &ty[1..];
                let elem_align = type_alignment(elem_ty)?;
                let byte_len = self.read_u32()? as usize;
                self.align(elem_align)?;
                self.advance(byte_len)?;
                Ok(())
            }
            b'(' | b'{' => {
                if ty.len() < 3 {
                    return Err(format!("invalid D-Bus container type '{ty}'"));
                }
                self.align(8)?;
                let mut rem = &ty[1..ty.len() - 1];
                while !rem.is_empty() {
                    let (field_ty, next) = parse_complete_type(rem, depth + 1)?;
                    self.skip_complete_type(field_ty, depth + 1)?;
                    rem = next;
                }
                Ok(())
            }
            _ => Err(format!("unsupported D-Bus type '{ty}'")),
        }
    }
}

fn type_alignment(ty: &str) -> Result<usize, String> {
    let first = *ty
        .as_bytes()
        .first()
        .ok_or_else(|| "empty D-Bus type".to_string())?;
    match first {
        b'y' | b'g' | b'v' => Ok(1),
        b'n' | b'q' => Ok(2),
        b'b' | b'i' | b'u' | b'h' | b's' | b'o' | b'a' => Ok(4),
        b'x' | b't' | b'd' | b'(' | b'{' => Ok(8),
        _ => Err(format!("unknown D-Bus type '{ty}'")),
    }
}

fn parse_complete_type(sig: &str, depth: usize) -> Result<(&str, &str), String> {
    if depth > MAX_SIG_DEPTH {
        return Err("D-Bus signature nesting exceeded maximum depth".into());
    }
    let first = *sig
        .as_bytes()
        .first()
        .ok_or_else(|| "empty D-Bus signature".to_string())?;
    match first {
        b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b'h' | b's' | b'o'
        | b'g' | b'v' => Ok((&sig[..1], &sig[1..])),
        b'a' => {
            let (elem, rest) = parse_complete_type(&sig[1..], depth + 1)?;
            Ok((&sig[..1 + elem.len()], rest))
        }
        b'(' => {
            let mut rem = &sig[1..];
            let mut fields = 0usize;
            while !rem.starts_with(')') {
                if rem.is_empty() {
                    return Err("unterminated D-Bus struct signature".into());
                }
                let (_, next) = parse_complete_type(rem, depth + 1)?;
                rem = next;
                fields += 1;
            }
            if fields == 0 {
                return Err("empty D-Bus struct signature".into());
            }
            let consumed = sig.len() - rem.len() + 1;
            Ok((&sig[..consumed], &rem[1..]))
        }
        b'{' => {
            let (key, rem1) = parse_complete_type(&sig[1..], depth + 1)?;
            if key.len() != 1
                || !matches!(
                    key.as_bytes()[0],
                    b'y' | b'b'
                        | b'n'
                        | b'q'
                        | b'i'
                        | b'u'
                        | b'x'
                        | b't'
                        | b'd'
                        | b'h'
                        | b's'
                        | b'o'
                        | b'g'
                )
            {
                return Err(format!("non-basic dict key type '{key}'"));
            }
            let (_, rem2) = parse_complete_type(rem1, depth + 1)?;
            let Some(after) = rem2.strip_prefix('}') else {
                return Err("unterminated D-Bus dict entry signature".into());
            };
            let consumed = sig.len() - after.len();
            Ok((&sig[..consumed], after))
        }
        _ => Err(format!("invalid D-Bus signature '{sig}'")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DbusMessage {
    little_endian: bool,
    msg_type: u8,
    flags: u8,
    serial: u32,
    path: Option<String>,
    interface: Option<String>,
    member: Option<String>,
    error_name: Option<String>,
    reply_serial: Option<u32>,
    destination: Option<String>,
    sender: Option<String>,
    signature: Option<String>,
    body: Vec<u8>,
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut offset = 0;
    while offset < buf.len() {
        match reader.read(&mut buf[offset..]) {
            Ok(0) if offset == 0 => return Ok(false),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated D-Bus message",
                ));
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn read_dbus_message<R: Read>(reader: &mut R) -> Result<Option<DbusMessage>, String> {
    let mut prefix = [0u8; 16];
    if !read_exact_or_eof(reader, &mut prefix).map_err(|e| format!("D-Bus read error: {e}"))? {
        return Ok(None);
    }

    let little_endian = match prefix[0] {
        b'l' => true,
        b'B' => false,
        other => return Err(format!("invalid D-Bus endianness byte {other:#x}")),
    };
    let msg_type = prefix[1];
    let flags = prefix[2];
    let version = prefix[3];
    if version != 1 {
        return Err(format!("unsupported D-Bus protocol version {version}"));
    }

    let read_u32_slice = |b: &[u8]| -> u32 {
        let arr = [b[0], b[1], b[2], b[3]];
        if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };
    let body_len = read_u32_slice(&prefix[4..8]) as usize;
    let serial = read_u32_slice(&prefix[8..12]);
    let fields_len = read_u32_slice(&prefix[12..16]) as usize;

    if fields_len > MAX_DBUS_HEADER_FIELDS {
        return Err(format!(
            "D-Bus header fields too large ({fields_len} > {MAX_DBUS_HEADER_FIELDS})"
        ));
    }
    if body_len > MAX_DBUS_BODY_BYTES {
        return Err(format!(
            "D-Bus message body too large ({body_len} > {MAX_DBUS_BODY_BYTES})"
        ));
    }

    let fields_end = 16usize
        .checked_add(fields_len)
        .ok_or_else(|| "D-Bus header length overflow".to_string())?;
    let header_total = align_up(fields_end, 8)?;
    let mut header = vec![0u8; header_total];
    header[..16].copy_from_slice(&prefix);
    if !read_exact_or_eof(reader, &mut header[16..])
        .map_err(|e| format!("D-Bus header read error: {e}"))?
    {
        return Err("unexpected EOF reading D-Bus header".into());
    }

    let mut body = vec![0u8; body_len];
    if body_len > 0
        && !read_exact_or_eof(reader, &mut body)
            .map_err(|e| format!("D-Bus body read error: {e}"))?
    {
        return Err("unexpected EOF reading D-Bus body".into());
    }

    let mut msg = DbusMessage {
        little_endian,
        msg_type,
        flags,
        serial,
        path: None,
        interface: None,
        member: None,
        error_name: None,
        reply_serial: None,
        destination: None,
        sender: None,
        signature: None,
        body,
    };

    let mut r = DbusReader::new_at(&header[..fields_end], 16, little_endian);
    while r.pos < fields_end {
        r.align(8)?;
        let code = r.read_u8()?;
        let sig = r.read_signature()?;
        match (code, sig.as_str()) {
            (DBUS_FIELD_PATH, "o") => msg.path = Some(r.read_string()?),
            (DBUS_FIELD_INTERFACE, "s") => msg.interface = Some(r.read_string()?),
            (DBUS_FIELD_MEMBER, "s") => msg.member = Some(r.read_string()?),
            (DBUS_FIELD_ERROR_NAME, "s") => msg.error_name = Some(r.read_string()?),
            (DBUS_FIELD_REPLY_SERIAL, "u") => msg.reply_serial = Some(r.read_u32()?),
            (DBUS_FIELD_DESTINATION, "s") => msg.destination = Some(r.read_string()?),
            (DBUS_FIELD_SENDER, "s") => msg.sender = Some(r.read_string()?),
            (DBUS_FIELD_SIGNATURE, "g") => msg.signature = Some(r.read_signature()?),
            (_, other) => {
                let (ty, rest) = parse_complete_type(other, 0)?;
                if !rest.is_empty() {
                    return Err(format!("invalid header field variant signature '{other}'"));
                }
                r.skip_complete_type(ty, 0)?;
            }
        }
    }

    Ok(Some(msg))
}

fn truncate_chars(s: String, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s
    } else {
        s.chars().take(max_chars).collect()
    }
}

fn parse_notify_args(body: &[u8], little_endian: bool) -> Result<NotifyRequest, String> {
    let mut r = DbusReader::new(body, little_endian);
    let app_name = truncate_chars(r.read_string()?, 128);
    let replaces_id = r.read_u32()?;
    let app_icon = truncate_chars(r.read_string()?, 128);
    let summary = truncate_chars(r.read_string()?, 512);
    let body_text = truncate_chars(r.read_string()?, 4096);

    // actions: `as` (skipped)
    let actions_len = r.read_u32()? as usize;
    r.align(4)?;
    r.advance(actions_len)?;

    // hints: `a{sv}` (element alignment = 8 even when empty)
    let hints_len = r.read_u32()? as usize;
    r.align(8)?;
    let hints_end = r
        .pos
        .checked_add(hints_len)
        .ok_or_else(|| "D-Bus hints length overflow".to_string())?;
    if hints_end > r.data.len() {
        return Err("D-Bus hints array exceeds message body".into());
    }

    let mut urgency: u8 = 1;
    let mut category: Option<String> = None;
    while r.pos < hints_end {
        r.align(8)?;
        let key = r.read_string()?;
        let vsig = r.read_signature()?;
        match (key.as_str(), vsig.as_str()) {
            ("urgency", "y") => {
                urgency = r.read_u8()?.min(2);
            }
            ("urgency", "u") => {
                urgency = r.read_u32()?.min(2) as u8;
            }
            ("urgency", "i") => {
                urgency = r.read_i32()?.clamp(0, 2) as u8;
            }
            ("category", "s") => {
                let cat = truncate_chars(r.read_string()?, 128);
                if !cat.is_empty() {
                    category = Some(cat);
                }
            }
            (_, sig) => {
                let (ty, rest) = parse_complete_type(sig, 0)?;
                if !rest.is_empty() {
                    return Err(format!("invalid hint variant signature '{sig}'"));
                }
                r.skip_complete_type(ty, 0)?;
            }
        }
        if r.pos > hints_end {
            return Err("D-Bus hint entry overran hints array".into());
        }
    }

    let expire_timeout = r.read_i32()?;

    Ok(NotifyRequest::Notify {
        app_name,
        replaces_id,
        app_icon,
        summary,
        body: body_text,
        urgency,
        expire_timeout,
        category,
    })
}

fn build_hello_msg(serial: u32) -> Vec<u8> {
    build_dbus_message(
        DBUS_MSG_METHOD_CALL,
        0,
        serial,
        &[
            HeaderField::Path("/org/freedesktop/DBus"),
            HeaderField::Interface("org.freedesktop.DBus"),
            HeaderField::Member("Hello"),
            HeaderField::Destination("org.freedesktop.DBus"),
        ],
        &[],
    )
}

fn build_request_name_msg(serial: u32, name: &str, flags: u32) -> Vec<u8> {
    let mut body = DbusWriter::new();
    body.write_string(name);
    body.write_u32(flags);
    build_dbus_message(
        DBUS_MSG_METHOD_CALL,
        0,
        serial,
        &[
            HeaderField::Path("/org/freedesktop/DBus"),
            HeaderField::Interface("org.freedesktop.DBus"),
            HeaderField::Member("RequestName"),
            HeaderField::Destination("org.freedesktop.DBus"),
            HeaderField::Signature("su"),
        ],
        &body.into_bytes(),
    )
}

fn build_method_return(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    signature: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let mut fields = Vec::with_capacity(3);
    fields.push(HeaderField::ReplySerial(reply_serial));
    if let Some(dest) = destination {
        fields.push(HeaderField::Destination(dest));
    }
    if let Some(sig) = signature {
        fields.push(HeaderField::Signature(sig));
    }
    build_dbus_message(DBUS_MSG_METHOD_RETURN, 0, serial, &fields, body)
}

fn build_error_reply(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    error_name: &str,
    message: &str,
) -> Vec<u8> {
    let mut body = DbusWriter::new();
    body.write_string(message);
    let mut fields = Vec::with_capacity(4);
    fields.push(HeaderField::ErrorName(error_name));
    fields.push(HeaderField::ReplySerial(reply_serial));
    if let Some(dest) = destination {
        fields.push(HeaderField::Destination(dest));
    }
    fields.push(HeaderField::Signature("s"));
    build_dbus_message(DBUS_MSG_ERROR, 0, serial, &fields, &body.into_bytes())
}

fn build_notification_closed_signal(serial: u32, id: u32, reason: u32) -> Vec<u8> {
    let mut body = DbusWriter::new();
    body.write_u32(id);
    body.write_u32(reason);
    build_dbus_message(
        DBUS_MSG_SIGNAL,
        0,
        serial,
        &[
            HeaderField::Path(NOTIFY_OBJECT_PATH),
            HeaderField::Interface(NOTIFY_INTERFACE),
            HeaderField::Member("NotificationClosed"),
            HeaderField::Signature("uu"),
        ],
        &body.into_bytes(),
    )
}

fn wait_for_reply<R: Read>(reader: &mut R, expected_serial: u32) -> Result<DbusMessage, String> {
    loop {
        let Some(msg) = read_dbus_message(reader)? else {
            return Err("D-Bus connection closed while awaiting reply".into());
        };
        if matches!(msg.msg_type, DBUS_MSG_METHOD_RETURN | DBUS_MSG_ERROR)
            && msg.reply_serial == Some(expected_serial)
        {
            return Ok(msg);
        }
    }
}

fn next_serial(counter: &mut u32) -> u32 {
    let s = *counter;
    *counter = counter.wrapping_add(1);
    if *counter == 0 {
        *counter = 1;
    }
    s
}

pub fn serve_dbus_stream<S: Read + Write, T: NotifyTransport>(
    stream: &mut S,
    uid: u32,
    transport: &mut T,
) -> Result<(), String> {
    perform_sasl_auth(stream, uid)?;

    let mut serial: u32 = 1;

    // 1. Hello
    let hello_serial = next_serial(&mut serial);
    let hello = build_hello_msg(hello_serial);
    stream
        .write_all(&hello)
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed to send D-Bus Hello: {e}"))?;
    let hello_reply = wait_for_reply(stream, hello_serial)?;
    if hello_reply.msg_type == DBUS_MSG_ERROR {
        return Err(format!(
            "D-Bus Hello failed: {}",
            hello_reply.error_name.as_deref().unwrap_or("unknown")
        ));
    }

    // 2. RequestName("org.freedesktop.Notifications", DBUS_NAME_FLAG_DO_NOT_QUEUE)
    let req_serial = next_serial(&mut serial);
    let req_name = build_request_name_msg(req_serial, NOTIFY_BUS_NAME, DBUS_NAME_FLAG_DO_NOT_QUEUE);
    stream
        .write_all(&req_name)
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed to send RequestName: {e}"))?;
    let req_reply = wait_for_reply(stream, req_serial)?;
    if req_reply.msg_type == DBUS_MSG_ERROR {
        return Err(format!(
            "RequestName({NOTIFY_BUS_NAME}) failed: {}",
            req_reply.error_name.as_deref().unwrap_or("unknown")
        ));
    }
    let mut rr = DbusReader::new(&req_reply.body, req_reply.little_endian);
    let reply_code = rr.read_u32()?;
    if reply_code != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER
        && reply_code != DBUS_REQUEST_NAME_REPLY_ALREADY_OWNER
    {
        return Err(format!(
            "could not acquire {NOTIFY_BUS_NAME} (RequestName code {reply_code})"
        ));
    }

    // 3. Main dispatch loop
    while let Some(msg) = read_dbus_message(stream)? {
        if msg.msg_type != DBUS_MSG_METHOD_CALL {
            continue;
        }
        let no_reply = (msg.flags & DBUS_FLAG_NO_REPLY_EXPECTED) != 0;
        let dest = msg.sender.as_deref();
        let iface = msg.interface.as_deref();
        let member = msg.member.as_deref().unwrap_or("");
        let path_ok = msg.path.as_deref().is_none_or(|p| p == NOTIFY_OBJECT_PATH);

        let mut outgoing: Vec<Vec<u8>> = Vec::new();

        if iface == Some(DBUS_PEER_INTERFACE) || (iface.is_none() && member == "Ping") {
            if member == "Ping" {
                if !no_reply {
                    outgoing.push(build_method_return(
                        next_serial(&mut serial),
                        msg.serial,
                        dest,
                        None,
                        &[],
                    ));
                }
            } else if !no_reply {
                outgoing.push(build_error_reply(
                    next_serial(&mut serial),
                    msg.serial,
                    dest,
                    "org.freedesktop.DBus.Error.UnknownMethod",
                    &format!("Unknown method '{member}' on {DBUS_PEER_INTERFACE}"),
                ));
            }
        } else if iface == Some(DBUS_INTROSPECT_INTERFACE)
            || (iface.is_none() && member == "Introspect")
        {
            if member == "Introspect" {
                if !no_reply {
                    let mut body = DbusWriter::new();
                    body.write_string(INTROSPECT_XML);
                    outgoing.push(build_method_return(
                        next_serial(&mut serial),
                        msg.serial,
                        dest,
                        Some("s"),
                        &body.into_bytes(),
                    ));
                }
            } else if !no_reply {
                outgoing.push(build_error_reply(
                    next_serial(&mut serial),
                    msg.serial,
                    dest,
                    "org.freedesktop.DBus.Error.UnknownMethod",
                    &format!("Unknown method '{member}' on {DBUS_INTROSPECT_INTERFACE}"),
                ));
            }
        } else if path_ok && (iface.is_none() || iface == Some(NOTIFY_INTERFACE)) {
            match member {
                "GetCapabilities" => {
                    if !no_reply {
                        let mut body = DbusWriter::new();
                        body.write_string_array(&["body", "persistence"]);
                        outgoing.push(build_method_return(
                            next_serial(&mut serial),
                            msg.serial,
                            dest,
                            Some("as"),
                            &body.into_bytes(),
                        ));
                    }
                }
                "GetServerInformation" => {
                    if !no_reply {
                        let mut body = DbusWriter::new();
                        body.write_string("sanpedro-notify");
                        body.write_string("sanpedro");
                        body.write_string(env!("CARGO_PKG_VERSION"));
                        body.write_string("1.2");
                        outgoing.push(build_method_return(
                            next_serial(&mut serial),
                            msg.serial,
                            dest,
                            Some("ssss"),
                            &body.into_bytes(),
                        ));
                    }
                }
                "Notify" => match parse_notify_args(&msg.body, msg.little_endian) {
                    Ok(req) => match transport.send(&req) {
                        Ok(NotifyResponse::NotifyAck { id }) => {
                            if !no_reply {
                                let mut body = DbusWriter::new();
                                body.write_u32(id);
                                outgoing.push(build_method_return(
                                    next_serial(&mut serial),
                                    msg.serial,
                                    dest,
                                    Some("u"),
                                    &body.into_bytes(),
                                ));
                            }
                        }
                        Ok(NotifyResponse::Error { message }) => {
                            if !no_reply {
                                outgoing.push(build_error_reply(
                                    next_serial(&mut serial),
                                    msg.serial,
                                    dest,
                                    "org.freedesktop.Notifications.Error.Failed",
                                    &message,
                                ));
                            }
                        }
                        Ok(NotifyResponse::CloseAck) => {
                            if !no_reply {
                                outgoing.push(build_error_reply(
                                    next_serial(&mut serial),
                                    msg.serial,
                                    dest,
                                    "org.freedesktop.Notifications.Error.Failed",
                                    "unexpected CloseAck response from host notification broker",
                                ));
                            }
                        }
                        Err(err) => {
                            eprintln!("[sanpedro-notify] host notify failed: {err}");
                            if !no_reply {
                                outgoing.push(build_error_reply(
                                    next_serial(&mut serial),
                                    msg.serial,
                                    dest,
                                    "org.freedesktop.Notifications.Error.Failed",
                                    &err,
                                ));
                            }
                        }
                    },
                    Err(err) => {
                        if !no_reply {
                            outgoing.push(build_error_reply(
                                next_serial(&mut serial),
                                msg.serial,
                                dest,
                                "org.freedesktop.DBus.Error.InvalidArgs",
                                &err,
                            ));
                        }
                    }
                },
                "CloseNotification" => {
                    let mut r = DbusReader::new(&msg.body, msg.little_endian);
                    match r.read_u32() {
                        Ok(id) => {
                            if let Err(err) = transport.send(&NotifyRequest::Close { id }) {
                                eprintln!("[sanpedro-notify] host close failed: {err}");
                            }
                            if !no_reply {
                                outgoing.push(build_method_return(
                                    next_serial(&mut serial),
                                    msg.serial,
                                    dest,
                                    None,
                                    &[],
                                ));
                            }
                            outgoing.push(build_notification_closed_signal(
                                next_serial(&mut serial),
                                id,
                                3,
                            ));
                        }
                        Err(err) => {
                            if !no_reply {
                                outgoing.push(build_error_reply(
                                    next_serial(&mut serial),
                                    msg.serial,
                                    dest,
                                    "org.freedesktop.DBus.Error.InvalidArgs",
                                    &err,
                                ));
                            }
                        }
                    }
                }
                _ => {
                    if !no_reply {
                        outgoing.push(build_error_reply(
                            next_serial(&mut serial),
                            msg.serial,
                            dest,
                            "org.freedesktop.DBus.Error.UnknownMethod",
                            &format!("Unknown method '{member}'"),
                        ));
                    }
                }
            }
        } else if !no_reply {
            outgoing.push(build_error_reply(
                next_serial(&mut serial),
                msg.serial,
                dest,
                "org.freedesktop.DBus.Error.UnknownMethod",
                &format!("Unknown method '{member}'"),
            ));
        }

        for frame in outgoing {
            stream
                .write_all(&frame)
                .map_err(|e| format!("D-Bus write failed: {e}"))?;
        }
        stream
            .flush()
            .map_err(|e| format!("D-Bus flush failed: {e}"))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::net::UnixStream;
    use std::thread;

    struct MockTransport<F> {
        handler: F,
    }

    impl<F> NotifyTransport for MockTransport<F>
    where
        F: FnMut(&NotifyRequest) -> Result<NotifyResponse, String>,
    {
        fn send(&mut self, req: &NotifyRequest) -> Result<NotifyResponse, String> {
            (self.handler)(req)
        }
    }

    fn write_be_u32(buf: &mut Vec<u8>, v: u32) {
        let pad = (4 - (buf.len() & 3)) & 3;
        buf.resize(buf.len() + pad, 0);
        buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_be_str(buf: &mut Vec<u8>, s: &str) {
        write_be_u32(buf, s.len() as u32);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }

    #[test]
    fn hex_uid_and_address_parsing() {
        assert_eq!(hex_encode_uid(1000), "31303030");
        assert_eq!(hex_encode_uid(0), "30");
        assert_eq!(
            parse_dbus_unix_path("unix:path=/run/user/1000/bus,guid=abcd"),
            Some(PathBuf::from("/run/user/1000/bus"))
        );
        assert_eq!(
            parse_dbus_unix_path("unix:path=/tmp/my%20bus"),
            Some(PathBuf::from("/tmp/my bus"))
        );
        assert_eq!(parse_dbus_unix_path("tcp:host=127.0.0.1,port=1234"), None);
    }

    #[test]
    fn hello_and_request_name_wire_round_trip() {
        let hello = build_hello_msg(1);
        let parsed = read_dbus_message(&mut Cursor::new(&hello))
            .unwrap()
            .unwrap();
        assert!(parsed.little_endian);
        assert_eq!(parsed.msg_type, DBUS_MSG_METHOD_CALL);
        assert_eq!(parsed.serial, 1);
        assert_eq!(parsed.path.as_deref(), Some("/org/freedesktop/DBus"));
        assert_eq!(parsed.interface.as_deref(), Some("org.freedesktop.DBus"));
        assert_eq!(parsed.member.as_deref(), Some("Hello"));
        assert_eq!(parsed.destination.as_deref(), Some("org.freedesktop.DBus"));
        assert!(parsed.body.is_empty());

        let req = build_request_name_msg(2, NOTIFY_BUS_NAME, DBUS_NAME_FLAG_DO_NOT_QUEUE);
        let parsed = read_dbus_message(&mut Cursor::new(&req)).unwrap().unwrap();
        assert_eq!(parsed.member.as_deref(), Some("RequestName"));
        assert_eq!(parsed.signature.as_deref(), Some("su"));
        let mut r = DbusReader::new(&parsed.body, parsed.little_endian);
        assert_eq!(r.read_string().unwrap(), NOTIFY_BUS_NAME);
        assert_eq!(r.read_u32().unwrap(), DBUS_NAME_FLAG_DO_NOT_QUEUE);
    }

    #[test]
    fn parse_notify_with_complex_hints_and_image_data() {
        let mut body = DbusWriter::new();
        body.write_string("Chromium");
        body.write_u32(7);
        body.write_string("chromium");
        body.write_string("Build Finished");
        body.write_string("All tests passed");
        body.write_string_array(&["default", "Open"]);

        // hints: a{sv}
        body.align(4);
        let hints_len_pos = body.buf.len();
        body.buf.extend_from_slice(&0u32.to_le_bytes());
        body.align(8);
        let hints_start = body.buf.len();

        // 1. transient: b (boolean)
        body.align(8);
        body.write_string("transient");
        body.write_signature("b");
        body.write_u32(1);

        // 2. image-data: (iiibiiay) struct with pixel bytes
        body.align(8);
        body.write_string("image-data");
        body.write_signature("(iiibiiay)");
        body.align(8);
        body.write_u32(2); // width
        body.write_u32(2); // height
        body.write_u32(8); // rowstride
        body.write_u32(1); // has_alpha
        body.write_u32(8); // bits_per_sample
        body.write_u32(4); // channels
        body.write_u32(16); // ay length
        body.buf.extend_from_slice(&[0xffu8; 16]);

        // 3. nested variant: v containing s
        body.align(8);
        body.write_string("nested");
        body.write_signature("v");
        body.write_signature("s");
        body.write_string("inner");

        // 4. string array: as
        body.align(8);
        body.write_string("tags");
        body.write_signature("as");
        body.write_string_array(&["one", "two"]);

        // 5. double: d (8-byte aligned)
        body.align(8);
        body.write_string("progress");
        body.write_signature("d");
        body.align(8);
        body.buf.extend_from_slice(&0.75f64.to_le_bytes());

        // 6. urgency: y (critical = 2)
        body.align(8);
        body.write_string("urgency");
        body.write_signature("y");
        body.write_u8(2);

        // 7. category: s
        body.align(8);
        body.write_string("category");
        body.write_signature("s");
        body.write_string("im.received");

        let hints_len = (body.buf.len() - hints_start) as u32;
        body.buf[hints_len_pos..hints_len_pos + 4].copy_from_slice(&hints_len.to_le_bytes());

        // expire_timeout: i32
        body.write_u32(5000);

        let parsed = parse_notify_args(&body.into_bytes(), true).unwrap();
        assert_eq!(
            parsed,
            NotifyRequest::Notify {
                app_name: "Chromium".into(),
                replaces_id: 7,
                app_icon: "chromium".into(),
                summary: "Build Finished".into(),
                body: "All tests passed".into(),
                urgency: 2,
                expire_timeout: 5000,
                category: Some("im.received".into()),
            }
        );
    }

    #[test]
    fn parse_notify_with_empty_hints_respects_8byte_alignment() {
        // Test both body lengths where hints array length falls on 0 mod 8 and 4 mod 8.
        for summary in ["a", "abcd"] {
            let mut body = DbusWriter::new();
            body.write_string("app");
            body.write_u32(0);
            body.write_string("");
            body.write_string(summary);
            body.write_string("body");
            body.write_string_array(&[]);
            // Empty a{sv}: u32 length = 0, THEN pad to 8!
            body.write_u32(0);
            body.align(8);
            // expire_timeout = -1
            body.write_u32((-1i32) as u32);

            let parsed = parse_notify_args(&body.into_bytes(), true).unwrap();
            assert_eq!(
                parsed,
                NotifyRequest::Notify {
                    app_name: "app".into(),
                    replaces_id: 0,
                    app_icon: String::new(),
                    summary: summary.into(),
                    body: "body".into(),
                    urgency: 1,
                    expire_timeout: -1,
                    category: None,
                }
            );
        }
    }

    #[test]
    fn decodes_big_endian_dbus_message() {
        // Construct a big-endian CloseNotification(99) METHOD_CALL.
        let mut body = Vec::new();
        write_be_u32(&mut body, 99);

        let mut fields = Vec::new();
        let push_field_str = |buf: &mut Vec<u8>, code: u8, sig: &str, val: &str| {
            let pad = (8 - (buf.len() & 7)) & 7;
            buf.resize(buf.len() + pad, 0);
            buf.push(code);
            buf.push(sig.len() as u8);
            buf.extend_from_slice(sig.as_bytes());
            buf.push(0);
            write_be_str(buf, val);
        };
        push_field_str(&mut fields, DBUS_FIELD_PATH, "o", NOTIFY_OBJECT_PATH);
        push_field_str(&mut fields, DBUS_FIELD_INTERFACE, "s", NOTIFY_INTERFACE);
        push_field_str(&mut fields, DBUS_FIELD_MEMBER, "s", "CloseNotification");
        push_field_str(&mut fields, DBUS_FIELD_SENDER, "s", ":1.42");

        let mut msg = Vec::new();
        msg.extend_from_slice(&[b'B', DBUS_MSG_METHOD_CALL, 0, 1]);
        msg.extend_from_slice(&(body.len() as u32).to_be_bytes());
        msg.extend_from_slice(&123u32.to_be_bytes());
        msg.extend_from_slice(&(fields.len() as u32).to_be_bytes());
        msg.extend_from_slice(&fields);
        let pad = (8 - (msg.len() & 7)) & 7;
        msg.resize(msg.len() + pad, 0);
        msg.extend_from_slice(&body);

        let decoded = read_dbus_message(&mut Cursor::new(&msg)).unwrap().unwrap();
        assert!(!decoded.little_endian);
        assert_eq!(decoded.serial, 123);
        assert_eq!(decoded.member.as_deref(), Some("CloseNotification"));
        assert_eq!(decoded.sender.as_deref(), Some(":1.42"));
        let mut r = DbusReader::new(&decoded.body, decoded.little_endian);
        assert_eq!(r.read_u32().unwrap(), 99);
    }

    #[test]
    fn end_to_end_mock_dbus_session_loop() {
        let (mut daemon_sock, mut bus_sock) = UnixStream::pair().unwrap();

        let daemon_thread = thread::spawn(move || {
            let mut next_id = 10u32;
            let mut transport = MockTransport {
                handler: move |req: &NotifyRequest| match req {
                    NotifyRequest::Notify { summary, .. } if summary == "FAIL" => {
                        Ok(NotifyResponse::Error {
                            message: "rate limit exceeded".into(),
                        })
                    }
                    NotifyRequest::Notify { .. } => {
                        next_id += 1;
                        Ok(NotifyResponse::NotifyAck { id: next_id })
                    }
                    NotifyRequest::Close { .. } => Ok(NotifyResponse::CloseAck),
                },
            };
            serve_dbus_stream(&mut daemon_sock, 1000, &mut transport).unwrap();
        });

        // 1. Mock bus SASL handshake
        let mut nul = [0u8; 1];
        bus_sock.read_exact(&mut nul).unwrap();
        assert_eq!(nul[0], 0);
        let auth_line = read_crlf_line(&mut bus_sock).unwrap();
        assert_eq!(auth_line, "AUTH EXTERNAL 31303030");
        bus_sock
            .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
            .unwrap();
        let begin_line = read_crlf_line(&mut bus_sock).unwrap();
        assert_eq!(begin_line, "BEGIN");

        // 2. Receive Hello, reply with unique name ":1.9"
        let hello = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(hello.member.as_deref(), Some("Hello"));
        let mut hello_body = DbusWriter::new();
        hello_body.write_string(":1.9");
        bus_sock
            .write_all(&build_method_return(
                100,
                hello.serial,
                Some(":1.9"),
                Some("s"),
                &hello_body.into_bytes(),
            ))
            .unwrap();

        // 3. Receive RequestName, reply PRIMARY_OWNER (1)
        let req_name = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(req_name.member.as_deref(), Some("RequestName"));
        let mut rn_body = DbusWriter::new();
        rn_body.write_u32(DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER);
        bus_sock
            .write_all(&build_method_return(
                101,
                req_name.serial,
                Some(":1.9"),
                Some("u"),
                &rn_body.into_bytes(),
            ))
            .unwrap();

        // 4. Call GetCapabilities
        let get_caps = build_dbus_message(
            DBUS_MSG_METHOD_CALL,
            0,
            200,
            &[
                HeaderField::Path(NOTIFY_OBJECT_PATH),
                HeaderField::Interface(NOTIFY_INTERFACE),
                HeaderField::Member("GetCapabilities"),
                HeaderField::Destination(NOTIFY_BUS_NAME),
                // sender field (code 7)
            ],
            &[],
        );
        bus_sock.write_all(&get_caps).unwrap();
        let caps_reply = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(caps_reply.msg_type, DBUS_MSG_METHOD_RETURN);
        assert_eq!(caps_reply.reply_serial, Some(200));
        let mut r = DbusReader::new(&caps_reply.body, caps_reply.little_endian);
        let arr_len = r.read_u32().unwrap() as usize;
        let end = r.pos + arr_len;
        let mut caps = Vec::new();
        while r.pos < end {
            caps.push(r.read_string().unwrap());
        }
        assert_eq!(caps, vec!["body", "persistence"]);

        // 5. Call GetServerInformation
        let get_info = build_dbus_message(
            DBUS_MSG_METHOD_CALL,
            0,
            201,
            &[
                HeaderField::Path(NOTIFY_OBJECT_PATH),
                HeaderField::Interface(NOTIFY_INTERFACE),
                HeaderField::Member("GetServerInformation"),
            ],
            &[],
        );
        bus_sock.write_all(&get_info).unwrap();
        let info_reply = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(info_reply.msg_type, DBUS_MSG_METHOD_RETURN);
        let mut r = DbusReader::new(&info_reply.body, info_reply.little_endian);
        assert_eq!(r.read_string().unwrap(), "sanpedro-notify");
        assert_eq!(r.read_string().unwrap(), "sanpedro");
        assert_eq!(r.read_string().unwrap(), env!("CARGO_PKG_VERSION"));
        assert_eq!(r.read_string().unwrap(), "1.2");

        // 6. Call Notify -> returns id 11
        let mut nbody = DbusWriter::new();
        nbody.write_string("test-app");
        nbody.write_u32(0);
        nbody.write_string("dialog-information");
        nbody.write_string("Hello");
        nbody.write_string("World");
        nbody.write_string_array(&[]);
        nbody.write_u32(0);
        nbody.align(8);
        nbody.write_u32(3000);
        let notify_call = build_dbus_message(
            DBUS_MSG_METHOD_CALL,
            0,
            202,
            &[
                HeaderField::Path(NOTIFY_OBJECT_PATH),
                HeaderField::Interface(NOTIFY_INTERFACE),
                HeaderField::Member("Notify"),
                HeaderField::Signature("susssasa{sv}i"),
            ],
            &nbody.into_bytes(),
        );
        bus_sock.write_all(&notify_call).unwrap();
        let nreply = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(nreply.msg_type, DBUS_MSG_METHOD_RETURN);
        assert_eq!(nreply.reply_serial, Some(202));
        let mut r = DbusReader::new(&nreply.body, nreply.little_endian);
        assert_eq!(r.read_u32().unwrap(), 11);

        // 7. Call Notify that returns Error -> D-Bus ERROR reply, daemon stays alive
        let mut fbody = DbusWriter::new();
        fbody.write_string("test-app");
        fbody.write_u32(0);
        fbody.write_string("");
        fbody.write_string("FAIL");
        fbody.write_string("");
        fbody.write_string_array(&[]);
        fbody.write_u32(0);
        fbody.align(8);
        fbody.write_u32((-1i32) as u32);
        let fail_call = build_dbus_message(
            DBUS_MSG_METHOD_CALL,
            0,
            203,
            &[
                HeaderField::Path(NOTIFY_OBJECT_PATH),
                HeaderField::Interface(NOTIFY_INTERFACE),
                HeaderField::Member("Notify"),
            ],
            &fbody.into_bytes(),
        );
        bus_sock.write_all(&fail_call).unwrap();
        let freply = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(freply.msg_type, DBUS_MSG_ERROR);
        assert_eq!(
            freply.error_name.as_deref(),
            Some("org.freedesktop.Notifications.Error.Failed")
        );

        // 8. Call CloseNotification(11) -> empty METHOD_RETURN + NotificationClosed(11, 3) signal
        let mut cbody = DbusWriter::new();
        cbody.write_u32(11);
        let close_call = build_dbus_message(
            DBUS_MSG_METHOD_CALL,
            0,
            204,
            &[
                HeaderField::Path(NOTIFY_OBJECT_PATH),
                HeaderField::Interface(NOTIFY_INTERFACE),
                HeaderField::Member("CloseNotification"),
                HeaderField::Signature("u"),
            ],
            &cbody.into_bytes(),
        );
        bus_sock.write_all(&close_call).unwrap();
        let creply = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(creply.msg_type, DBUS_MSG_METHOD_RETURN);
        assert_eq!(creply.reply_serial, Some(204));
        assert!(creply.body.is_empty());

        let sig = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(sig.msg_type, DBUS_MSG_SIGNAL);
        assert_eq!(sig.member.as_deref(), Some("NotificationClosed"));
        let mut r = DbusReader::new(&sig.body, sig.little_endian);
        assert_eq!(r.read_u32().unwrap(), 11);
        assert_eq!(r.read_u32().unwrap(), 3);

        // 9. Call Peer.Ping, Introspect, and UnknownMethod
        let ping_call = build_dbus_message(
            DBUS_MSG_METHOD_CALL,
            0,
            205,
            &[
                HeaderField::Path(NOTIFY_OBJECT_PATH),
                HeaderField::Interface(DBUS_PEER_INTERFACE),
                HeaderField::Member("Ping"),
            ],
            &[],
        );
        bus_sock.write_all(&ping_call).unwrap();
        let preply = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(preply.msg_type, DBUS_MSG_METHOD_RETURN);
        assert_eq!(preply.reply_serial, Some(205));

        let introspect_call = build_dbus_message(
            DBUS_MSG_METHOD_CALL,
            0,
            206,
            &[
                HeaderField::Path(NOTIFY_OBJECT_PATH),
                HeaderField::Interface(DBUS_INTROSPECT_INTERFACE),
                HeaderField::Member("Introspect"),
            ],
            &[],
        );
        bus_sock.write_all(&introspect_call).unwrap();
        let ireply = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(ireply.msg_type, DBUS_MSG_METHOD_RETURN);
        let mut r = DbusReader::new(&ireply.body, ireply.little_endian);
        assert!(
            r.read_string()
                .unwrap()
                .contains("org.freedesktop.Notifications")
        );

        let unknown_call = build_dbus_message(
            DBUS_MSG_METHOD_CALL,
            0,
            207,
            &[
                HeaderField::Path(NOTIFY_OBJECT_PATH),
                HeaderField::Interface(NOTIFY_INTERFACE),
                HeaderField::Member("DoesNotExist"),
            ],
            &[],
        );
        bus_sock.write_all(&unknown_call).unwrap();
        let ureply = read_dbus_message(&mut bus_sock).unwrap().unwrap();
        assert_eq!(ureply.msg_type, DBUS_MSG_ERROR);
        assert_eq!(
            ureply.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.UnknownMethod")
        );

        // Close bus socket -> daemon exits cleanly
        drop(bus_sock);
        daemon_thread.join().unwrap();
    }
}
