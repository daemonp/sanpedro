use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt;
use std::io::{self, BufRead, Read, Write};

pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum CodecError {
    Io(io::Error),
    Json(serde_json::Error),
    Base64(base64::DecodeError),
    FrameTooLarge(usize),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Json(e) => write!(f, "json error: {e}"),
            Self::Base64(e) => write!(f, "base64 error: {e}"),
            Self::FrameTooLarge(n) => write!(f, "frame exceeds max size ({n} > {MAX_FRAME_BYTES})"),
        }
    }
}

impl std::error::Error for CodecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::Base64(err) => Some(err),
            Self::FrameTooLarge(_) => None,
        }
    }
}

impl From<io::Error> for CodecError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for CodecError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

impl From<base64::DecodeError> for CodecError {
    fn from(value: base64::DecodeError) -> Self {
        Self::Base64(value)
    }
}

pub fn write_frame<W: Write, T: Serialize>(mut writer: W, msg: &T) -> Result<(), CodecError> {
    let mut line = serde_json::to_vec(msg)?;
    if line.len() > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge(line.len()));
    }
    line.push(b'\n');
    writer.write_all(&line)?;
    writer.flush()?;
    Ok(())
}

pub fn read_frame<R: BufRead, T: DeserializeOwned>(mut reader: R) -> Result<Option<T>, CodecError> {
    // `write_frame` allows `MAX_FRAME_BYTES` of payload, then appends `\n`.
    // `\r\n` needs one extra byte, so the read bound is payload + 2. `take`
    // stops a peer that never sends a newline from forcing an unbounded read.
    let limit = MAX_FRAME_BYTES + 2;
    const MAX_EMPTY_LINES: usize = 64;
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
        if buf.len() > MAX_FRAME_BYTES {
            return Err(CodecError::FrameTooLarge(buf.len()));
        }
        if buf.is_empty() {
            empty_lines += 1;
            if empty_lines > MAX_EMPTY_LINES {
                return Err(CodecError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many consecutive empty lines in frame stream",
                )));
            }
            continue;
        }
        return Ok(Some(serde_json::from_slice(&buf)?));
    }
}

pub fn encode_b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn decode_b64(input: &str) -> Result<Vec<u8>, CodecError> {
    Ok(STANDARD.decode(input)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{ClientMessage, ServerMessage};
    use std::io::Cursor;

    #[test]
    fn frame_write_and_read_multiple_messages() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &ClientMessage::Ping).unwrap();
        write_frame(
            &mut buf,
            &ClientMessage::Resize {
                cols: 100,
                rows: 30,
            },
        )
        .unwrap();

        let mut reader = Cursor::new(buf);
        let first: Option<ClientMessage> = read_frame(&mut reader).unwrap();
        let second: Option<ClientMessage> = read_frame(&mut reader).unwrap();
        let eof: Option<ClientMessage> = read_frame(&mut reader).unwrap();

        assert_eq!(first, Some(ClientMessage::Ping));
        assert_eq!(
            second,
            Some(ClientMessage::Resize {
                cols: 100,
                rows: 30
            })
        );
        assert_eq!(eof, None);
    }

    #[test]
    fn base64_round_trip() {
        let raw = b"\x00\x01hello\xff\n";
        let encoded = encode_b64(raw);
        assert_eq!(decode_b64(&encoded).unwrap(), raw);
    }

    #[test]
    fn invalid_json_returns_error() {
        let mut reader = Cursor::new(b"{not-json}\n".to_vec());
        let err = read_frame::<_, ServerMessage>(&mut reader).unwrap_err();
        assert!(matches!(err, CodecError::Json(_)));
    }

    #[test]
    fn oversized_frame_without_newline_rejected() {
        let bound = MAX_FRAME_BYTES + 2;
        let mut data = vec![b'x'; bound + 1];
        data[bound] = b'Z';
        let mut reader = Cursor::new(data);

        let err = read_frame::<_, ClientMessage>(&mut reader).unwrap_err();

        assert!(matches!(err, CodecError::FrameTooLarge(n) if n == bound));
        assert_eq!(reader.position(), bound as u64);
        assert_eq!(reader.get_ref()[bound], b'Z');
    }

    #[test]
    fn max_size_frame_round_trips() {
        let mut payload = Vec::with_capacity(MAX_FRAME_BYTES + 2);
        payload.push(b'"');
        payload.resize(MAX_FRAME_BYTES - 1, b'a');
        payload.push(b'"');
        assert_eq!(payload.len(), MAX_FRAME_BYTES);

        let mut crlf = payload.clone();
        crlf.extend_from_slice(b"\r\n");
        let decoded: Option<String> = read_frame(&mut Cursor::new(&crlf)).unwrap();
        assert_eq!(decoded.unwrap().len(), MAX_FRAME_BYTES - 2);

        let mut lf = payload.clone();
        lf.push(b'\n');
        let decoded: Option<String> = read_frame(&mut Cursor::new(&lf)).unwrap();
        let content = decoded.unwrap();
        assert_eq!(content.len(), MAX_FRAME_BYTES - 2);

        let mut written = Vec::new();
        write_frame(&mut written, &content).unwrap();
        assert_eq!(written.len(), MAX_FRAME_BYTES + 1);
        let again: Option<String> = read_frame(&mut Cursor::new(&written)).unwrap();
        assert_eq!(again.unwrap(), content);

        payload.push(b'a');
        assert_eq!(payload.len(), MAX_FRAME_BYTES + 1);
        payload.push(b'\n');
        let err = read_frame::<_, String>(&mut Cursor::new(&payload)).unwrap_err();
        assert!(matches!(
            err,
            CodecError::FrameTooLarge(n) if n == MAX_FRAME_BYTES + 1
        ));

        let too_big = "a".repeat(MAX_FRAME_BYTES - 1);
        let err = write_frame(&mut Vec::new(), &too_big).unwrap_err();
        assert!(matches!(
            err,
            CodecError::FrameTooLarge(n) if n == MAX_FRAME_BYTES + 1
        ));
    }

    #[test]
    fn empty_line_skipped_before_message() {
        let mut raw = b"\n\r\n".to_vec();
        write_frame(&mut raw, &ClientMessage::Ping).unwrap();
        let mut reader = Cursor::new(raw);

        let msg: Option<ClientMessage> = read_frame(&mut reader).unwrap();
        let eof: Option<ClientMessage> = read_frame(&mut reader).unwrap();

        assert_eq!(msg, Some(ClientMessage::Ping));
        assert_eq!(eof, None);
    }

    #[test]
    fn codec_error_source_chains_inner_errors() {
        let io_err = CodecError::Io(std::io::Error::other("disk"));
        assert_eq!(
            std::error::Error::source(&io_err).map(ToString::to_string),
            Some("disk".to_string())
        );

        let json_err = read_frame::<_, ServerMessage>(&mut Cursor::new(b"{not-json}\n".as_slice()))
            .unwrap_err();
        assert!(matches!(json_err, CodecError::Json(_)));
        assert!(std::error::Error::source(&json_err).is_some());

        let b64_err = decode_b64("!!!").unwrap_err();
        assert!(matches!(b64_err, CodecError::Base64(_)));
        assert!(std::error::Error::source(&b64_err).is_some());

        let too_big = CodecError::FrameTooLarge(MAX_FRAME_BYTES + 1);
        assert!(std::error::Error::source(&too_big).is_none());
    }
}
