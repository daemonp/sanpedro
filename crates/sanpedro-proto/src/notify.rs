use crate::codec::CodecError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Read, Write};

pub const MAX_NOTIFY_FRAME_BYTES: usize = 16 * 1024;

fn default_urgency() -> u8 {
    1
}

fn default_expire_timeout() -> i32 {
    -1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NotifyRequest {
    Notify {
        #[serde(default)]
        app_name: String,
        #[serde(default)]
        replaces_id: u32,
        #[serde(default)]
        app_icon: String,
        #[serde(default)]
        summary: String,
        #[serde(default)]
        body: String,
        #[serde(default = "default_urgency")]
        urgency: u8,
        #[serde(default = "default_expire_timeout")]
        expire_timeout: i32,
        #[serde(default)]
        category: Option<String>,
    },
    Close {
        id: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NotifyResponse {
    NotifyAck { id: u32 },
    CloseAck,
    Error { message: String },
}

pub fn write_notify_frame<W: Write, T: Serialize>(
    mut writer: W,
    msg: &T,
) -> Result<(), CodecError> {
    let mut line = serde_json::to_vec(msg)?;
    if line.len() > MAX_NOTIFY_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge(line.len()));
    }
    line.push(b'\n');
    writer.write_all(&line)?;
    writer.flush()?;
    Ok(())
}

pub fn read_notify_frame<R: BufRead, T: DeserializeOwned>(
    mut reader: R,
) -> Result<Option<T>, CodecError> {
    let limit = MAX_NOTIFY_FRAME_BYTES + 2;
    const MAX_EMPTY_LINES: usize = 16;
    let mut empty_lines = 0usize;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader
            .by_ref()
            .take(limit as u64)
            .read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Ok(None);
        }

        let saw_newline = buf.last() == Some(&b'\n');
        if !saw_newline && buf.len() == limit {
            return Err(CodecError::FrameTooLarge(buf.len()));
        }
        if saw_newline {
            buf.pop();
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        if buf.len() > MAX_NOTIFY_FRAME_BYTES {
            return Err(CodecError::FrameTooLarge(buf.len()));
        }
        if buf.is_empty() {
            empty_lines += 1;
            if empty_lines > MAX_EMPTY_LINES {
                return Err(CodecError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many consecutive empty lines in notification stream",
                )));
            }
            continue;
        }
        return Ok(Some(serde_json::from_slice(&buf)?));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn notify_request_round_trip() {
        let req = NotifyRequest::Notify {
            app_name: "Chromium".into(),
            replaces_id: 7,
            app_icon: "chromium".into(),
            summary: "New message".into(),
            body: "Hello from guest".into(),
            urgency: 2,
            expire_timeout: 5000,
            category: Some("im.received".into()),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"type\":\"notify\""));
        let decoded: NotifyRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, req);

        let close = NotifyRequest::Close { id: 42 };
        let json = serde_json::to_string(&close).unwrap();
        assert!(json.contains("\"type\":\"close\""));
        let decoded: NotifyRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, close);
    }

    #[test]
    fn notify_request_defaults_optional_fields() {
        let decoded: NotifyRequest =
            serde_json::from_str(r#"{"type":"notify","summary":"hi"}"#).unwrap();
        assert_eq!(
            decoded,
            NotifyRequest::Notify {
                app_name: String::new(),
                replaces_id: 0,
                app_icon: String::new(),
                summary: "hi".into(),
                body: String::new(),
                urgency: 1,
                expire_timeout: -1,
                category: None,
            }
        );
    }

    #[test]
    fn notify_response_round_trip() {
        for resp in [
            NotifyResponse::NotifyAck { id: 99 },
            NotifyResponse::CloseAck,
            NotifyResponse::Error {
                message: "rate limit exceeded".into(),
            },
        ] {
            let json = serde_json::to_string(&resp).unwrap();
            let decoded: NotifyResponse = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, resp);
        }
    }

    #[test]
    fn notify_frame_round_trip_and_size_bound() {
        let req = NotifyRequest::Notify {
            app_name: "app".into(),
            replaces_id: 0,
            app_icon: String::new(),
            summary: "hello".into(),
            body: "world".into(),
            urgency: 1,
            expire_timeout: -1,
            category: None,
        };
        let mut buf = Vec::new();
        write_notify_frame(&mut buf, &req).unwrap();
        let decoded: Option<NotifyRequest> = read_notify_frame(&mut Cursor::new(buf)).unwrap();
        assert_eq!(decoded, Some(req));

        let huge = NotifyRequest::Notify {
            app_name: "app".into(),
            replaces_id: 0,
            app_icon: String::new(),
            summary: "s".into(),
            body: "x".repeat(MAX_NOTIFY_FRAME_BYTES),
            urgency: 1,
            expire_timeout: -1,
            category: None,
        };
        let err = write_notify_frame(&mut Vec::new(), &huge).unwrap_err();
        assert!(matches!(err, CodecError::FrameTooLarge(_)));

        let oversized_raw = vec![b'a'; MAX_NOTIFY_FRAME_BYTES + 10];
        let err =
            read_notify_frame::<_, NotifyRequest>(&mut Cursor::new(oversized_raw)).unwrap_err();
        assert!(matches!(err, CodecError::FrameTooLarge(_)));
    }
}
