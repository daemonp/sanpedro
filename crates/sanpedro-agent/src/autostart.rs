use crate::service::{AgentState, handle_launch_gui};
use sanpedro_proto::boot::BootConfig;
use sanpedro_proto::rpc::ServerMessage;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartEntry {
    pub id: String,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
}

/// Parse an XDG `.desktop` file's `[Desktop Entry]` section for autostart.
/// Returns `Ok(None)` when the entry is disabled (`Hidden=true`,
/// `X-GNOME-Autostart-enabled=false`, non-`Application`, or failing `TryExec`).
pub fn parse_desktop_entry(id: &str, contents: &str) -> Result<Option<AutostartEntry>, String> {
    let mut in_section = false;
    let mut entry_type: Option<&str> = None;
    let mut exec_raw: Option<&str> = None;
    let mut try_exec: Option<&str> = None;
    let mut path_val: Option<&str> = None;
    let mut hidden = false;
    let mut enabled = true;
    let mut terminal = false;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == "[Desktop Entry]";
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "Type" => entry_type = Some(val),
            "Exec" => exec_raw = Some(val),
            "TryExec" => try_exec = Some(val),
            "Path" => path_val = (!val.is_empty()).then_some(val),
            "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
            "X-GNOME-Autostart-enabled" => enabled = !val.eq_ignore_ascii_case("false"),
            "Terminal" => terminal = val.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if hidden || !enabled || terminal {
        return Ok(None);
    }
    if let Some(t) = entry_type
        && t != "Application"
    {
        return Ok(None);
    }
    if let Some(try_bin) = try_exec
        && !is_executable_available(try_bin)
    {
        return Ok(None);
    }
    let Some(exec_raw) = exec_raw else {
        return Ok(None);
    };
    let argv = parse_exec_line(exec_raw)?;
    if argv.is_empty() {
        return Ok(None);
    }
    Ok(Some(AutostartEntry {
        id: id.to_string(),
        argv,
        cwd: path_val.map(str::to_string),
    }))
}

/// Tokenize an XDG `Exec=` value following the Desktop Entry spec quoting and
/// field-code stripping rules (no shell invocation).
pub fn parse_exec_line(raw: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut chars = raw.chars().peekable();

    let mut in_quote = false;
    let mut in_token = false;
    let mut stripped_field_code = false;

    while let Some(c) = chars.next() {
        if in_quote {
            match c {
                '"' => in_quote = false,
                '\\' => {
                    let Some(esc) = chars.next() else {
                        return Err("trailing backslash in Exec=".into());
                    };
                    in_token = true;
                    cur.push(esc);
                }
                '%' => {
                    // Other field codes inside quotes are stripped.
                    if let Some(code) = chars.next() {
                        if code == '%' {
                            in_token = true;
                            cur.push('%');
                        } else {
                            stripped_field_code = true;
                        }
                    }
                }
                _ => {
                    in_token = true;
                    cur.push(c);
                }
            }
            continue;
        }
        match c {
            '"' => {
                in_quote = true;
                stripped_field_code = false;
                if cur.is_empty() {
                    // Track explicit empty "" vs a quoted field code like "%U".
                    in_token = true;
                }
            }
            '\\' => {
                let Some(esc) = chars.next() else {
                    return Err("trailing backslash in Exec=".into());
                };
                in_token = true;
                cur.push(esc);
            }
            '%' => {
                // Strip XDG field codes (%u, %U, %f, %F, %i, %c, %k, etc.).
                if let Some(code) = chars.next()
                    && code == '%'
                {
                    in_token = true;
                    cur.push('%');
                }
            }
            c if c.is_ascii_whitespace() => {
                if in_token && (!cur.is_empty() || !stripped_field_code) {
                    args.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
                in_token = false;
                stripped_field_code = false;
            }
            _ => {
                in_token = true;
                cur.push(c);
            }
        }
    }
    if in_quote {
        return Err("unterminated quote in Exec=".into());
    }
    if in_token && (!cur.is_empty() || !stripped_field_code) {
        args.push(cur);
    }
    Ok(args)
}

fn is_executable_available(bin: &str) -> bool {
    let p = Path::new(bin);
    if p.is_absolute() {
        return fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0));
    }
    let path_var = std::env::var_os("PATH").unwrap_or_else(|| {
        "/home/sanpedro/.local/bin:/home/sanpedro/.cargo/bin:/usr/local/bin:/usr/bin:/bin".into()
    });
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if fs::metadata(&candidate)
            .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        {
            return true;
        }
    }
    false
}

const MAX_DESKTOP_FILE_BYTES: u64 = 64 * 1024;

fn read_desktop_file_bounded(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_DESKTOP_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_DESKTOP_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("exceeds {MAX_DESKTOP_FILE_BYTES} bytes"),
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Load enabled `.desktop` entries across XDG autostart dirs, where later
/// directories override earlier ones by filename (e.g. `~/.config/autostart/`
/// overrides `/etc/xdg/autostart/`).
pub fn collect_autostart_entries(dirs: &[&Path]) -> Vec<AutostartEntry> {
    let mut by_name: BTreeMap<String, PathBuf> = BTreeMap::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".desktop") {
                continue;
            }
            if !fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
                continue;
            }
            by_name.insert(name.to_string(), path);
        }
    }

    let mut out = Vec::new();
    for (filename, path) in by_name {
        let id = filename.trim_end_matches(".desktop");
        let contents = match read_desktop_file_bounded(&path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!(
                    "[sanpedro-agent] autostart read failed for {}: {err}",
                    path.display()
                );
                continue;
            }
        };
        match parse_desktop_entry(id, &contents) {
            Ok(Some(entry)) => out.push(entry),
            Ok(None) => {}
            Err(err) => {
                eprintln!("[sanpedro-agent] autostart skip {}: {err}", path.display());
            }
        }
    }
    out
}

pub fn launch_xdg_autostart(
    state: &Mutex<AgentState>,
    boot: &BootConfig,
    runtime_dir: &Path,
    state_dir: &Path,
) {
    let dirs = [
        Path::new("/etc/xdg/autostart"),
        Path::new("/home/sanpedro/.config/autostart"),
    ];
    for entry in collect_autostart_entries(&dirs) {
        let log_name = format!("autostart-{}", entry.id);
        let reply = handle_launch_gui(
            state,
            boot,
            runtime_dir,
            state_dir,
            &entry.argv,
            entry.cwd.as_deref(),
            &BTreeMap::new(),
            &log_name,
        );
        match reply {
            ServerMessage::GuiLaunched { pid, log_path } => {
                eprintln!(
                    "[sanpedro-agent] autostart launched '{}' (pid {pid}, log {log_path})",
                    entry.id
                );
            }
            ServerMessage::Error { message } => {
                eprintln!(
                    "[sanpedro-agent] autostart '{}' failed: {message}",
                    entry.id
                );
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exec_line_quotes_escapes_and_field_codes() {
        assert_eq!(
            parse_exec_line(r#"/usr/bin/chromium --class="sanpedro-acme" --no-first-run %U"#)
                .unwrap(),
            vec![
                "/usr/bin/chromium",
                "--class=sanpedro-acme",
                "--no-first-run"
            ]
        );
        assert_eq!(
            parse_exec_line(r#"/usr/bin/ghostty "--title=[acme] Term" -e /bin/sh -c "echo 100%%""#)
                .unwrap(),
            vec![
                "/usr/bin/ghostty",
                "--title=[acme] Term",
                "-e",
                "/bin/sh",
                "-c",
                "echo 100%"
            ]
        );
        assert!(parse_exec_line(r#"foo "unterminated"#).is_err());
    }

    #[test]
    fn parse_desktop_entry_respects_hidden_enabled_type_and_path() {
        let entry = parse_desktop_entry(
            "chromium",
            "[Desktop Entry]\nType=Application\nName=Chromium\nExec=/usr/bin/chromium --ozone-platform=wayland %U\nPath=/workspace\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(entry.id, "chromium");
        assert_eq!(
            entry.argv,
            vec!["/usr/bin/chromium", "--ozone-platform=wayland"]
        );
        assert_eq!(entry.cwd.as_deref(), Some("/workspace"));

        assert!(
            parse_desktop_entry(
                "hidden",
                "[Desktop Entry]\nType=Application\nHidden=true\nExec=/bin/true\n",
            )
            .unwrap()
            .is_none()
        );
        assert!(
            parse_desktop_entry(
                "disabled",
                "[Desktop Entry]\nType=Application\nX-GNOME-Autostart-enabled=false\nExec=/bin/true\n",
            )
            .unwrap()
            .is_none()
        );
        assert!(
            parse_desktop_entry(
                "link",
                "[Desktop Entry]\nType=Link\nURL=https://example.com\n",
            )
            .unwrap()
            .is_none()
        );
        assert!(
            parse_desktop_entry(
                "term",
                "[Desktop Entry]\nType=Application\nTerminal=true\nExec=/usr/bin/top\n",
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn collect_autostart_user_dir_overrides_system_dir() {
        let dir = tempfile::tempdir().unwrap();
        let sys = dir.path().join("etc");
        let user = dir.path().join("home");
        fs::create_dir_all(&sys).unwrap();
        fs::create_dir_all(&user).unwrap();

        fs::write(
            sys.join("app.desktop"),
            "[Desktop Entry]\nType=Application\nExec=/bin/echo sys\n",
        )
        .unwrap();
        fs::write(
            sys.join("disabled.desktop"),
            "[Desktop Entry]\nType=Application\nExec=/bin/echo sys\n",
        )
        .unwrap();
        fs::write(
            user.join("app.desktop"),
            "[Desktop Entry]\nType=Application\nExec=/bin/echo user\n",
        )
        .unwrap();
        fs::write(
            user.join("disabled.desktop"),
            "[Desktop Entry]\nType=Application\nHidden=true\nExec=/bin/echo user\n",
        )
        .unwrap();

        let entries = collect_autostart_entries(&[&sys, &user]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "app");
        assert_eq!(entries[0].argv, vec!["/bin/echo", "user"]);
    }
}
