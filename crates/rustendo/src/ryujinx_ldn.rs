//! RyuLDN TCP wire framing used by Ryujinx's internet LDN mode.
//!
//! This is deliberately separate from the Switch ldn_mitm framing in ldn_mitm.rs.
//! Packet payload layouts and matchmaking behavior are implemented by later phases.

use anyhow::{bail, Result};

pub(crate) const MAGIC: u32 = 0x4e44_4c52; // "RLDN" on the wire
pub(crate) const VERSION: u8 = 1;
pub(crate) const HEADER_LEN: usize = 10;
pub(crate) const MAX_PACKET_SIZE: usize = 131_072;
pub(crate) const MAX_PAYLOAD_SIZE: usize = MAX_PACKET_SIZE - HEADER_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Packet {
    pub packet_type: u8,
    pub payload: Vec<u8>,
}

/// Incremental decoder: TCP may split a header/payload or coalesce several packets.
#[derive(Default)]
pub(crate) struct Decoder {
    buffer: Vec<u8>,
}

impl Decoder {
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<Vec<Packet>> {
        if self.buffer.len().saturating_add(bytes.len()) > MAX_PACKET_SIZE * 2 {
            bail!("RyuLDN receive buffer limit exceeded");
        }
        self.buffer.extend_from_slice(bytes);
        let mut packets = Vec::new();

        loop {
            if self.buffer.len() < HEADER_LEN {
                break;
            }
            let magic = u32::from_le_bytes(self.buffer[0..4].try_into()?);
            if magic != MAGIC {
                bail!("invalid RyuLDN magic");
            }
            let packet_type = self.buffer[4];
            let version = self.buffer[5];
            if version != VERSION {
                bail!("unsupported RyuLDN protocol version {version}");
            }
            let payload_len = i32::from_le_bytes(self.buffer[6..10].try_into()?);
            if payload_len < 0 || payload_len as usize > MAX_PAYLOAD_SIZE {
                bail!("invalid RyuLDN payload length {payload_len}");
            }
            let frame_len = HEADER_LEN + payload_len as usize;
            if self.buffer.len() < frame_len {
                break;
            }
            let payload = self.buffer[HEADER_LEN..frame_len].to_vec();
            self.buffer.drain(..frame_len);
            packets.push(Packet { packet_type, payload });
        }

        Ok(packets)
    }

    pub(crate) fn buffered_len(&self) -> usize {
        self.buffer.len()
    }
}

pub(crate) fn encode(packet_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD_SIZE {
        bail!("RyuLDN payload exceeds maximum size");
    }
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(packet_type);
    out.push(VERSION);
    out.extend_from_slice(&(payload.len() as i32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_matches_rldn_wire_layout() {
        let bytes = encode(0x0a, &[1, 2, 3]).unwrap();
        assert_eq!(&bytes[..4], b"RLDN");
        assert_eq!(bytes[4], 0x0a);
        assert_eq!(bytes[5], 1);
        assert_eq!(i32::from_le_bytes(bytes[6..10].try_into().unwrap()), 3);
    }

    #[test]
    fn decoder_handles_split_header_and_payload() {
        let encoded = encode(0x0b, b"ryujinx").unwrap();
        let mut decoder = Decoder::default();
        assert!(decoder.push(&encoded[..4]).unwrap().is_empty());
        assert!(decoder.push(&encoded[4..12]).unwrap().is_empty());
        let packets = decoder.push(&encoded[12..]).unwrap();
        assert_eq!(packets, vec![Packet { packet_type: 0x0b, payload: b"ryujinx".to_vec() }]);
        assert_eq!(decoder.buffered_len(), 0);
    }

    #[test]
    fn decoder_handles_multiple_packets_in_one_read() {
        let mut bytes = encode(0, b"init").unwrap();
        bytes.extend_from_slice(&encode(10, b"scan").unwrap());
        let mut decoder = Decoder::default();
        let packets = decoder.push(&bytes).unwrap();
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].packet_type, 0);
        assert_eq!(packets[1].packet_type, 10);
    }

    #[test]
    fn decoder_rejects_bad_magic_version_and_lengths() {
        let mut decoder = Decoder::default();
        assert!(decoder.push(b"NOPE\x00\x01\x00\x00\x00\x00").is_err());

        let mut bad_version = encode(0, &[]).unwrap();
        bad_version[5] = 2;
        assert!(Decoder::default().push(&bad_version).is_err());

        let mut bad_length = encode(0, &[]).unwrap();
        bad_length[6..10].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(Decoder::default().push(&bad_length).is_err());
    }

    #[test]
    fn encode_rejects_oversized_payload() {
        assert!(encode(0, &vec![0; MAX_PAYLOAD_SIZE + 1]).is_err());
    }
}
