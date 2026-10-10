//! Guest application protocol. Storage comes from the Rust runner.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;

use wasm_direct_core::{error::bail, primitive::U64Primitive, result::Result};

pub use self::consts::{BLOCK, HEADER, MAX_MESSAGE};

mod consts;

/// Block storage the protocol reads, writes and flushes; the runner provides
/// it.
pub trait Storage {
    /// Fills `dst` with the stored bytes from byte `offset` on.
    fn read_blocks(&mut self, offset: u64, dst: &mut [u8]) -> Result<()>;

    /// Stores `src` from byte `offset` on.
    fn write_blocks(&mut self, offset: u64, src: &[u8]) -> Result<()>;

    /// Makes every written block durable.
    fn flush_blocks(&mut self) -> Result<()>;
}

/// Executes one CDLB request against `disk` of `capacity` blocks and answers
/// its reply; a malformed or failed request answers status 1.
pub fn execute(
    bytes: &[u8],
    capacity: u64,
    disk: &mut impl Storage,
) -> Result<Vec<u8>> {
    if bytes.len() < HEADER || &bytes[..5] != b"CDLB\x01" {
        bail!(
            InvalidData,
            "a CDLB request opens with CDLB, version 1 and a 24-byte header"
        );
    }
    let op = bytes[5];
    let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let Ok(blocks) = usize::try_from(count) else {
        bail!(InvalidData, "a CDLB block count fits the address width");
    };
    let block = BLOCK.to_u64();
    let lba = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let mut reply = bytes[..HEADER].to_vec();
    let valid = bytes[6..8] == [0, 0]
        && match op {
            0 | 3 => count == 0 && lba == 0 && bytes.len() == HEADER,
            1 | 2 => {
                count > 0
                    && count <= 16
                    && lba
                        .checked_add(u64::from(count))
                        .is_some_and(|end| end <= capacity)
                    && bytes.len()
                        == HEADER + if op == 2 { blocks * BLOCK } else { 0 }
            }
            _ => false,
        };
    if !valid {
        reply[6..8].copy_from_slice(&1u16.to_le_bytes());
        return Ok(reply);
    }
    let action = (|| -> Result<()> {
        match op {
            0 => reply.extend_from_slice(&capacity.to_le_bytes()),
            3 => disk.flush_blocks()?,
            1 => {
                reply.resize(HEADER + blocks * BLOCK, 0);
                disk.read_blocks(lba * block, &mut reply[HEADER..])?;
            }
            2 => disk.write_blocks(lba * block, &bytes[HEADER..])?,
            _ => unreachable!(),
        }
        Ok(())
    })();
    if action.is_err() {
        reply.truncate(HEADER);
        reply[6..8].copy_from_slice(&1u16.to_le_bytes());
    }
    Ok(reply)
}
