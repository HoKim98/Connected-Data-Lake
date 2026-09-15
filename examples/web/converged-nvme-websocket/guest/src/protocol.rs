extern crate alloc;
use alloc::{vec, vec::Vec};

pub const HEADER: usize = 32;
pub const MAX_DATA: usize = 1024 * 1024;
pub const MAX_MESSAGE: usize = HEADER + MAX_DATA;
pub const READ: u8 = 2;
pub const WRITE: u8 = 1;
pub const FLUSH: u8 = 0;
pub const OK: u8 = 0;
pub const INVALID: u8 = 1;
pub const RANGE: u8 = 2;
pub const READ_ONLY: u8 = 3;
pub const IO_ERROR: u8 = 4;
pub const BAD_ID: u8 = 5;

#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub op: u8,
    pub id: u32,
    pub nsid: u32,
    pub lba: u64,
    pub blocks: u32,
    pub len: u32,
}

impl Request {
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

    pub fn validate(
        &self,
        actual: usize,
        capacity: u64,
        block_size: u32,
        nsid: u32,
        readonly: bool,
    ) -> Result<usize, u8> {
        if self.nsid != nsid
            || self.id == 0
            || actual != HEADER + self.len as usize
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
        if self.blocks == 0 || self.blocks > 65536 || bytes > MAX_DATA as u64 {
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
        Ok(bytes as usize)
    }

    pub fn response(&self, status: u8, data: &[u8]) -> Vec<u8> {
        let mut b = vec![0; HEADER];
        b[..4].copy_from_slice(b"CNV1");
        b[4] = self.op;
        b[5] = status;
        b[8..12].copy_from_slice(&self.id.to_le_bytes());
        b[12..16].copy_from_slice(&self.nsid.to_le_bytes());
        b[16..24].copy_from_slice(&self.lba.to_le_bytes());
        b[24..28].copy_from_slice(&self.blocks.to_le_bytes());
        b[28..32].copy_from_slice(&(data.len() as u32).to_le_bytes());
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
    if len > MAX_MESSAGE as u64 {
        return Err(1009);
    }
    let h = 2 + extra + 4;
    if b.len() < h {
        return Ok(None);
    }
    Ok(Some((fin, op, len as usize, h)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extended_length_before_mask_and_limits() {
        assert_eq!(
            frame_header(&[0x82, 254, 1, 0, 7, 8, 9, 10]),
            Ok(Some((true, 2, 256, 8)))
        );
        let mut h = vec![0x82, 255];
        h.extend_from_slice(&65536u64.to_be_bytes());
        h.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(frame_header(&h), Ok(Some((true, 2, 65536, 14))));
        assert_eq!(frame_header(&[0x82, 254, 0, 125]), Err(1002));
        assert_eq!(frame_header(&[0x89, 254]), Err(1002));
        assert_eq!(frame_header(&[0x82, 0]), Err(1002));
        assert_eq!(frame_header(&[0xc2, 128]), Err(1002));
        h[2] = 128;
        assert_eq!(frame_header(&h), Err(1002));
    }
    #[test]
    fn request_ranges_and_readonly() {
        let mut r = Request {
            op: READ,
            id: 1,
            nsid: 1,
            lba: 3,
            blocks: 1,
            len: 0,
        };
        assert_eq!(r.validate(32, 16384, 4096, 1, true), Ok(4096));
        r.lba = u64::MAX;
        assert_eq!(r.validate(32, 16384, 4096, 1, true), Err(RANGE));
        r.lba = 0;
        r.op = WRITE;
        r.len = 4096;
        assert_eq!(r.validate(4128, 16384, 4096, 1, true), Err(READ_ONLY));
        assert_eq!(r.validate(32, 16384, 4096, 1, false), Err(INVALID));
        r.op = FLUSH;
        r.blocks = 0;
        r.len = 0;
        assert_eq!(r.validate(32, 16384, 4096, 1, true), Err(READ_ONLY));
        assert_eq!(r.validate(32, 16384, 4096, 1, false), Ok(0));
    }
}
