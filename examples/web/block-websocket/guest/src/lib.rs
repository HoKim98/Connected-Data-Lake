//! Guest application protocol. Storage comes from the Rust runner.

use std::io::{self, Read, Seek, SeekFrom, Write};

pub use self::consts::{BLOCK, HEADER, MAX_MESSAGE};

mod consts;

/// Block storage the protocol reads, writes and flushes.
pub trait Storage: Read + Write + Seek {
    /// Makes every written block durable.
    fn flush_blocks(&mut self) -> io::Result<()>;
}

impl Storage for std::fs::File {
    fn flush_blocks(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}

/// Executes one CDLB request against `disk` of `capacity` blocks and answers
/// its reply; a malformed or failed request answers status 1.
pub fn execute(
    bytes: &[u8],
    capacity: u64,
    disk: &mut impl Storage,
) -> io::Result<Vec<u8>> {
    if bytes.len() < HEADER || &bytes[..5] != b"CDLB\x01" {
        return Err(io::Error::other("bad magic/version or short header"));
    }
    let op = bytes[5];
    let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let blocks = usize::try_from(count).map_err(io::Error::other)?;
    let block = u64::try_from(BLOCK).map_err(io::Error::other)?;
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
    let action = (|| -> io::Result<()> {
        match op {
            0 => reply.extend_from_slice(&capacity.to_le_bytes()),
            3 => disk.flush_blocks()?,
            1 => {
                disk.seek(SeekFrom::Start(lba * block))?;
                reply.resize(HEADER + blocks * BLOCK, 0);
                disk.read_exact(&mut reply[HEADER..])?;
            }
            2 => {
                disk.seek(SeekFrom::Start(lba * block))?;
                disk.write_all(&bytes[HEADER..])?;
            }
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
