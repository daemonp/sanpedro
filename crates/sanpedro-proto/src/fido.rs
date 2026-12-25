use std::io::{self, Read, Write};

pub const CTAPHID_REPORT_LEN: usize = 64;
pub const CTAPHID_INIT_DATA_LEN: usize = 57;
pub const CTAPHID_CONT_DATA_LEN: usize = 59;
pub const CTAPHID_MAX_PAYLOAD_LEN: usize = CTAPHID_INIT_DATA_LEN + 128 * CTAPHID_CONT_DATA_LEN;

pub const CTAPHID_BROADCAST_CID: u32 = 0xffff_ffff;

pub const CTAPHID_TYPE_INIT: u8 = 0x80;

pub const CTAPHID_CMD_PING: u8 = 0x01;
pub const CTAPHID_CMD_MSG: u8 = 0x03;
pub const CTAPHID_CMD_LOCK: u8 = 0x04;
pub const CTAPHID_CMD_INIT: u8 = 0x06;
pub const CTAPHID_CMD_WINK: u8 = 0x08;
pub const CTAPHID_CMD_CBOR: u8 = 0x10;
pub const CTAPHID_CMD_CANCEL: u8 = 0x11;
pub const CTAPHID_CMD_KEEPALIVE: u8 = 0x3b;
pub const CTAPHID_CMD_ERROR: u8 = 0x3f;

pub const CTAPHID_ERR_INVALID_CMD: u8 = 0x01;
pub const CTAPHID_ERR_INVALID_PAR: u8 = 0x02;
pub const CTAPHID_ERR_INVALID_LEN: u8 = 0x03;
pub const CTAPHID_ERR_INVALID_SEQ: u8 = 0x04;
pub const CTAPHID_ERR_MSG_TIMEOUT: u8 = 0x05;
pub const CTAPHID_ERR_CHANNEL_BUSY: u8 = 0x06;
pub const CTAPHID_ERR_LOCK_REQUIRED: u8 = 0x0a;
pub const CTAPHID_ERR_INVALID_CHANNEL: u8 = 0x0b;
pub const CTAPHID_ERR_OTHER: u8 = 0x7f;

pub const CTAP2_CMD_MAKE_CREDENTIAL: u8 = 0x01;
pub const CTAP2_CMD_GET_ASSERTION: u8 = 0x02;
pub const CTAP2_CMD_GET_INFO: u8 = 0x04;
pub const CTAP2_CMD_CLIENT_PIN: u8 = 0x06;
pub const CTAP2_CMD_RESET: u8 = 0x07;
pub const CTAP2_CMD_GET_NEXT_ASSERTION: u8 = 0x08;
pub const CTAP2_CMD_SELECTION: u8 = 0x0b;
pub const CTAP2_ERR_INVALID_COMMAND: u8 = 0x01;
pub const CTAP2_ERR_OPERATION_DENIED: u8 = 0x27;

pub const FIDO_USAGE_PAGE: u16 = 0xf1d0;

/// Standard 34-byte FIDO2/CTAP2 HID report descriptor:
/// Usage Page `0xF1D0`, Usage `0x01`, 64-byte Input and Output reports, no Report ID.
pub const FIDO_HID_REPORT_DESCRIPTOR: [u8; 34] = [
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance)
    0x09, 0x01, // Usage (U2F Authenticator Device)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x20, //   Usage (Input Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x81, 0x02, //   Input (Data, Variable, Absolute)
    0x09, 0x21, //   Usage (Output Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x91, 0x02, //   Output (Data, Variable, Absolute)
    0xC0, // End Collection
];

pub type HidPacket = [u8; CTAPHID_REPORT_LEN];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtapHidMessage {
    pub cid: u32,
    pub cmd: u8,
    pub payload: Vec<u8>,
}

/// Read a single fixed 64-byte CTAPHID packet from a byte stream.
///
/// Returns `Ok(None)` on clean EOF at packet boundary, and `Err(UnexpectedEof)`
/// if the stream ends mid-packet.
pub fn read_hid_packet<R: Read>(reader: &mut R) -> io::Result<Option<HidPacket>> {
    let mut pkt = [0u8; CTAPHID_REPORT_LEN];
    let mut offset = 0;
    while offset < CTAPHID_REPORT_LEN {
        match reader.read(&mut pkt[offset..]) {
            Ok(0) if offset == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated CTAPHID packet",
                ));
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(Some(pkt))
}

/// Write a single fixed 64-byte CTAPHID packet and flush the writer.
pub fn write_hid_packet<W: Write>(writer: &mut W, pkt: &HidPacket) -> io::Result<()> {
    writer.write_all(pkt)?;
    writer.flush()
}

pub fn packet_cid(pkt: &HidPacket) -> u32 {
    u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]])
}

pub fn set_packet_cid(pkt: &mut HidPacket, cid: u32) {
    pkt[0..4].copy_from_slice(&cid.to_be_bytes());
}

pub fn is_init_packet(pkt: &HidPacket) -> bool {
    (pkt[4] & CTAPHID_TYPE_INIT) != 0
}

pub fn init_packet_cmd(pkt: &HidPacket) -> u8 {
    pkt[4] & !CTAPHID_TYPE_INIT
}

/// Fragment a CTAPHID message (`cmd` without the `0x80` init bit) into 64-byte packets.
pub fn fragment_ctaphid(cid: u32, cmd: u8, payload: &[u8]) -> Result<Vec<HidPacket>, String> {
    if payload.len() > CTAPHID_MAX_PAYLOAD_LEN {
        return Err(format!(
            "CTAPHID payload length {} exceeds maximum {CTAPHID_MAX_PAYLOAD_LEN}",
            payload.len()
        ));
    }
    let mut packets = Vec::new();
    let mut init = [0u8; CTAPHID_REPORT_LEN];
    init[0..4].copy_from_slice(&cid.to_be_bytes());
    init[4] = (cmd & !CTAPHID_TYPE_INIT) | CTAPHID_TYPE_INIT;
    let bcnt = payload.len() as u16;
    init[5..7].copy_from_slice(&bcnt.to_be_bytes());

    let first_len = payload.len().min(CTAPHID_INIT_DATA_LEN);
    init[7..7 + first_len].copy_from_slice(&payload[..first_len]);
    packets.push(init);

    let mut offset = first_len;
    let mut seq: u8 = 0;
    while offset < payload.len() {
        let mut cont = [0u8; CTAPHID_REPORT_LEN];
        cont[0..4].copy_from_slice(&cid.to_be_bytes());
        cont[4] = seq;
        let chunk_len = (payload.len() - offset).min(CTAPHID_CONT_DATA_LEN);
        cont[5..5 + chunk_len].copy_from_slice(&payload[offset..offset + chunk_len]);
        packets.push(cont);
        offset += chunk_len;
        seq = seq.checked_add(1).ok_or("CTAPHID sequence overflow")?;
    }

    Ok(packets)
}

/// Build a single `CTAPHID_ERROR` packet (`cmd = 0x3F`).
pub fn error_packet(cid: u32, err_code: u8) -> HidPacket {
    let mut pkt = [0u8; CTAPHID_REPORT_LEN];
    pkt[0..4].copy_from_slice(&cid.to_be_bytes());
    pkt[4] = CTAPHID_TYPE_INIT | CTAPHID_CMD_ERROR;
    pkt[5..7].copy_from_slice(&1u16.to_be_bytes());
    pkt[7] = err_code;
    pkt
}

#[derive(Debug, Default)]
pub struct CtapHidAssembler {
    in_flight: Option<InFlightMessage>,
}

#[derive(Debug)]
struct InFlightMessage {
    cid: u32,
    cmd: u8,
    expected_len: usize,
    next_seq: u8,
    payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssemblyError {
    pub cid: u32,
    pub code: u8,
}

impl CtapHidAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.in_flight = None;
    }

    pub fn in_flight_cid(&self) -> Option<u32> {
        self.in_flight.as_ref().map(|m| m.cid)
    }

    /// Feed a 64-byte CTAPHID packet into the assembler.
    ///
    /// Returns:
    /// - `Ok(Some(msg))` when a full message has been reassembled.
    /// - `Ok(None)` when more continuation packets are needed.
    /// - `Err(AssemblyError)` for malformed length, sequence, or unexpected continuation.
    pub fn push(&mut self, pkt: &HidPacket) -> Result<Option<CtapHidMessage>, AssemblyError> {
        let cid = packet_cid(pkt);
        if is_init_packet(pkt) {
            let cmd = init_packet_cmd(pkt);
            let bcnt = u16::from_be_bytes([pkt[5], pkt[6]]) as usize;
            if let Some(ref msg) = self.in_flight
                && msg.cid != cid
            {
                // Do not let another channel clobber an active multi-packet
                // reassembly; broadcast INIT (single packet) is allowed without
                // disturbing the in-flight transaction.
                if cid == CTAPHID_BROADCAST_CID
                    && cmd == CTAPHID_CMD_INIT
                    && bcnt <= CTAPHID_INIT_DATA_LEN
                {
                    return Ok(Some(CtapHidMessage {
                        cid,
                        cmd,
                        payload: pkt[7..7 + bcnt].to_vec(),
                    }));
                }
                return Err(AssemblyError {
                    cid,
                    code: CTAPHID_ERR_CHANNEL_BUSY,
                });
            }
            if bcnt > CTAPHID_MAX_PAYLOAD_LEN {
                self.in_flight = None;
                return Err(AssemblyError {
                    cid,
                    code: CTAPHID_ERR_INVALID_LEN,
                });
            }
            let take = bcnt.min(CTAPHID_INIT_DATA_LEN);
            let mut payload = Vec::with_capacity(bcnt);
            payload.extend_from_slice(&pkt[7..7 + take]);
            if payload.len() >= bcnt {
                self.in_flight = None;
                return Ok(Some(CtapHidMessage { cid, cmd, payload }));
            }
            self.in_flight = Some(InFlightMessage {
                cid,
                cmd,
                expected_len: bcnt,
                next_seq: 0,
                payload,
            });
            return Ok(None);
        }

        let seq = pkt[4];
        let Some(ref mut msg) = self.in_flight else {
            return Err(AssemblyError {
                cid,
                code: CTAPHID_ERR_INVALID_SEQ,
            });
        };
        if cid != msg.cid {
            return Err(AssemblyError {
                cid,
                code: CTAPHID_ERR_CHANNEL_BUSY,
            });
        }
        if seq != msg.next_seq {
            self.in_flight = None;
            return Err(AssemblyError {
                cid,
                code: CTAPHID_ERR_INVALID_SEQ,
            });
        }
        let remaining = msg.expected_len - msg.payload.len();
        let take = remaining.min(CTAPHID_CONT_DATA_LEN);
        msg.payload.extend_from_slice(&pkt[5..5 + take]);
        msg.next_seq = msg.next_seq.wrapping_add(1);

        if msg.payload.len() >= msg.expected_len {
            let done = self.in_flight.take().expect("in_flight is Some");
            return Ok(Some(CtapHidMessage {
                cid: done.cid,
                cmd: done.cmd,
                payload: done.payload,
            }));
        }
        Ok(None)
    }
}

/// Inspect a raw USB/UHID report descriptor and return true if it declares
/// the FIDO Alliance Usage Page (`0xF1D0`).
pub fn hid_descriptor_is_fido(desc: &[u8]) -> bool {
    let mut i = 0;
    while i < desc.len() {
        let prefix = desc[i];
        i += 1;
        // Long item marker (HID 1.11 section 6.2.2.3).
        if prefix == 0xFE {
            if i + 2 > desc.len() {
                return false;
            }
            let data_len = desc[i] as usize;
            i = i.saturating_add(2).saturating_add(data_len);
            continue;
        }
        let size_code = prefix & 0x03;
        let data_len = if size_code == 3 {
            4
        } else {
            size_code as usize
        };
        if i + data_len > desc.len() {
            return false;
        }
        let item_type = (prefix >> 2) & 0x03;
        let item_tag = (prefix >> 4) & 0x0f;
        // Global item (type 1), Usage Page (tag 0).
        if item_type == 1 && item_tag == 0 {
            let mut value: u32 = 0;
            for (shift_idx, &b) in desc[i..i + data_len].iter().enumerate() {
                value |= (b as u32) << (shift_idx * 8);
            }
            if value == FIDO_USAGE_PAGE as u32 {
                return true;
            }
        }
        i += data_len;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn fido_report_descriptor_is_34_bytes_and_detected() {
        assert_eq!(FIDO_HID_REPORT_DESCRIPTOR.len(), 34);
        assert!(hid_descriptor_is_fido(&FIDO_HID_REPORT_DESCRIPTOR));
    }

    #[test]
    fn hid_descriptor_rejects_non_fido_and_handles_long_items() {
        // Generic Desktop (0x01) Keyboard descriptor snippet.
        let keyboard = [0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0xC0];
        assert!(!hid_descriptor_is_fido(&keyboard));

        // Bytes `0x06, 0xD0, 0xF1` hidden inside a long item payload must not match.
        let with_long_item = [0xFE, 0x03, 0x00, 0x06, 0xD0, 0xF1, 0x05, 0x01, 0xC0];
        assert!(!hid_descriptor_is_fido(&with_long_item));

        // Truncated descriptor must not panic.
        assert!(!hid_descriptor_is_fido(&[0x06, 0xD0]));
        assert!(!hid_descriptor_is_fido(&[0xFE, 0x01]));
    }

    #[test]
    fn ctaphid_fragment_and_reassemble_single_and_multi_packet() {
        let cases: &[&[u8]] = &[&[], &[0x04], &[0xaa; 57], &[0xbb; 58], &[0xcc; 500]];
        for (idx, payload) in cases.iter().enumerate() {
            let cid = 0x0001_0001 + idx as u32;
            let packets = fragment_ctaphid(cid, CTAPHID_CMD_CBOR, payload).unwrap();
            let mut asm = CtapHidAssembler::new();
            let mut result = None;
            for pkt in &packets {
                result = asm.push(pkt).unwrap();
            }
            let msg = result.expect("expected complete message");
            assert_eq!(msg.cid, cid);
            assert_eq!(msg.cmd, CTAPHID_CMD_CBOR);
            assert_eq!(msg.payload.as_slice(), *payload);
        }
    }

    #[test]
    fn ctaphid_assembler_rejects_bad_seq_oversize_and_wrong_cid() {
        let mut asm = CtapHidAssembler::new();

        // Unexpected continuation packet.
        let mut cont = [0u8; CTAPHID_REPORT_LEN];
        set_packet_cid(&mut cont, 1);
        cont[4] = 0;
        assert_eq!(
            asm.push(&cont).unwrap_err(),
            AssemblyError {
                cid: 1,
                code: CTAPHID_ERR_INVALID_SEQ
            }
        );

        // Oversize payload length.
        let mut oversize = [0u8; CTAPHID_REPORT_LEN];
        set_packet_cid(&mut oversize, 7);
        oversize[4] = CTAPHID_TYPE_INIT | CTAPHID_CMD_CBOR;
        oversize[5..7].copy_from_slice(&((CTAPHID_MAX_PAYLOAD_LEN + 1) as u16).to_be_bytes());
        assert_eq!(
            asm.push(&oversize).unwrap_err(),
            AssemblyError {
                cid: 7,
                code: CTAPHID_ERR_INVALID_LEN
            }
        );

        // Wrong CID mid-message (both continuation and INIT packets) reports
        // CHANNEL_BUSY without dropping in-flight state.
        let packets = fragment_ctaphid(42, CTAPHID_CMD_CBOR, &[1u8; 100]).unwrap();
        assert_eq!(asm.push(&packets[0]).unwrap(), None);
        let mut intruder_cont = packets[1];
        set_packet_cid(&mut intruder_cont, 99);
        assert_eq!(
            asm.push(&intruder_cont).unwrap_err(),
            AssemblyError {
                cid: 99,
                code: CTAPHID_ERR_CHANNEL_BUSY
            }
        );
        let intruder_init = fragment_ctaphid(99, CTAPHID_CMD_PING, b"hi").unwrap()[0];
        assert_eq!(
            asm.push(&intruder_init).unwrap_err(),
            AssemblyError {
                cid: 99,
                code: CTAPHID_ERR_CHANNEL_BUSY
            }
        );
        let done = asm.push(&packets[1]).unwrap().unwrap();
        assert_eq!(done.cid, 42);
        assert_eq!(done.payload, vec![1u8; 100]);
    }

    #[test]
    fn hid_packet_io_round_trip_and_eof_handling() {
        let pkt = error_packet(0x1234_5678, CTAPHID_ERR_OTHER);
        let mut buf = Vec::new();
        write_hid_packet(&mut buf, &pkt).unwrap();
        assert_eq!(buf.len(), CTAPHID_REPORT_LEN);

        let mut cursor = Cursor::new(&buf);
        assert_eq!(read_hid_packet(&mut cursor).unwrap(), Some(pkt));
        assert_eq!(read_hid_packet(&mut cursor).unwrap(), None);

        let mut short = Cursor::new(&buf[..10]);
        assert_eq!(
            read_hid_packet(&mut short).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
