//! The CNV1 block request format and the WebSocket frame header it rides in.

extern crate alloc;

use alloc::{vec, vec::Vec};

use wasm_direct_core::primitive::{Primitive, U64Primitive};

pub use crate::consts::protocol::{
    BAD_ID, DIRECT_DEVICE_COUNT, DIRECT_GEOMETRY, FLUSH, HEADER, INVALID,
    IO_ALIGNMENT, IO_ERROR, MAX_DATA, MAX_MESSAGE, OK, RANGE, READ, READ_ONLY,
    STRIPE_BYTES, WRITE,
};

/// One CNV1 request header.
#[derive(Copy, Clone, Debug)]
pub struct Request {
    /// Operation: [`READ`], [`WRITE`] or [`FLUSH`].
    pub op: u8,
    /// Request identifier, increasing per connection.
    pub id: u32,
    /// Namespace identifier.
    pub nsid: u32,
    /// First logical block.
    pub lba: u64,
    /// Number of logical blocks.
    pub blocks: u32,
    /// Payload length in bytes.
    pub len: u32,
}

impl Request {
    /// Decodes the header at the start of `b`, answering [`INVALID`] for a
    /// malformed one.
    pub fn decode(b: &[u8]) -> Result<Self, u8> {
        if b.len() < HEADER || &b[..4] != b"CNV1" || b[5..8] != [0, 0, 0] {
            return Err(INVALID);
        }
        Ok(Self {
            op: b[4],
            id: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            nsid: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            lba: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            blocks: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            len: u32::from_le_bytes(b[28..32].try_into().unwrap()),
        })
    }

    /// Answers the payload size the request moves within a namespace of
    /// `capacity` bytes, or the status that ends it.
    pub fn admit(
        &self,
        actual: usize,
        capacity: u64,
        block_size: u32,
        nsid: u32,
        readonly: bool,
    ) -> Result<usize, u8> {
        if self.nsid != nsid
            || self.id == 0
            || actual != HEADER + self.len.to_usize_or_max()
        {
            return Err(INVALID);
        }
        if self.op == FLUSH {
            if self.lba != 0 || self.blocks != 0 || self.len != 0 {
                return Err(INVALID);
            }
            return if readonly { Err(READ_ONLY) } else { Ok(0) };
        }
        if self.op != READ && self.op != WRITE {
            return Err(INVALID);
        }
        let bytes = u64::from(self.blocks)
            .checked_mul(u64::from(block_size))
            .ok_or(RANGE)?;
        if self.blocks == 0 || self.blocks > 65536 || bytes > MAX_DATA.to_u64()
        {
            return Err(RANGE);
        }
        let end = self.lba.checked_add(u64::from(self.blocks)).ok_or(RANGE)?;
        if block_size == 0 || end > capacity / u64::from(block_size) {
            return Err(RANGE);
        }
        if (self.op == READ && self.len != 0)
            || (self.op == WRITE && u64::from(self.len) != bytes)
        {
            return Err(INVALID);
        }
        if readonly && self.op == WRITE {
            return Err(READ_ONLY);
        }
        Ok(bytes.to_usize_or_max())
    }

    /// Encodes the completion of this request with `status` and `data`.
    pub fn response(&self, status: u8, data: &[u8]) -> Vec<u8> {
        let mut b = vec![0; HEADER];
        b[..4].copy_from_slice(b"CNV1");
        b[4] = self.op;
        b[5] = status;
        b[8..12].copy_from_slice(&self.id.to_le_bytes());
        b[12..16].copy_from_slice(&self.nsid.to_le_bytes());
        b[16..24].copy_from_slice(&self.lba.to_le_bytes());
        b[24..28].copy_from_slice(&self.blocks.to_le_bytes());
        b[28..32].copy_from_slice(
            &u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes(),
        );
        b.extend_from_slice(data);
        b
    }
}

/// RFC 6455 section 5.2: extended length is BEFORE the masking key.
/// Returns FIN, opcode, payload length and the complete header length.
pub fn frame_header(b: &[u8]) -> Result<Option<(bool, u8, usize, usize)>, u16> {
    if b.len() < 2 {
        return Ok(None);
    }
    let fin = b[0] & 128 != 0;
    let op = b[0] & 15;
    let small = b[1] & 127;
    if b[0] & 0x70 != 0 || b[1] & 128 == 0 || ![0, 1, 2, 8, 9, 10].contains(&op)
    {
        return Err(1002);
    }
    if op >= 8 && (!fin || small > 125) {
        return Err(1002);
    }
    let extra = match small {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    if b.len() < 2 + extra {
        return Ok(None);
    }
    let len = match small {
        126 => u64::from(u16::from_be_bytes(b[2..4].try_into().unwrap())),
        127 => u64::from_be_bytes(b[2..10].try_into().unwrap()),
        n => u64::from(n),
    };
    if (small == 126 && len < 126)
        || (small == 127 && (len < 65536 || len >> 63 != 0))
    {
        return Err(1002);
    }
    if len > MAX_MESSAGE.to_u64() {
        return Err(1009);
    }
    let h = 2 + extra + 4;
    if b.len() < h {
        return Ok(None);
    }
    Ok(Some((fin, op, len.to_usize_or_max(), h)))
}
