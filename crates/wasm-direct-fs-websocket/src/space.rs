//! Filesystem capacity in the payload of a STATFS completion.

use alloc::vec::Vec;

use wasm_direct_core::{error::bail, result::Result};

/// Allocation unit and inode counts for a backing filesystem.
pub struct Space {
    /// Size of one allocation unit, in bytes.
    pub block_size: u32,
    /// Total allocation units in the filesystem.
    pub blocks: u64,
    /// Free allocation units, including reserved space.
    pub free: u64,
    /// Allocation units available to the user.
    pub available: u64,
    /// Total inodes reported by the filesystem.
    pub files: u64,
    /// Free inodes reported by the filesystem.
    pub free_files: u64,
}

impl Space {
    /// Appends five little-endian counts followed by the allocation unit size.
    pub fn encode(&self, data: &mut Vec<u8>) {
        for value in [
            self.blocks,
            self.free,
            self.available,
            self.files,
            self.free_files,
        ] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        data.extend_from_slice(&self.block_size.to_le_bytes());
    }

    /// Reads and validates a STATFS completion payload.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let (counts, unit) = data.as_chunks::<8>();
        let ([blocks, free, available, files, free_files], Ok(unit)) =
            (counts, <[u8; 4]>::try_from(unit))
        else {
            bail!(InvalidData, "STATFS payload of {} bytes", data.len());
        };
        let block_size = u32::from_le_bytes(unit);
        let (blocks, free, available, files, free_files) = (
            u64::from_le_bytes(*blocks),
            u64::from_le_bytes(*free),
            u64::from_le_bytes(*available),
            u64::from_le_bytes(*files),
            u64::from_le_bytes(*free_files),
        );
        if block_size == 0
            || available > free
            || free > blocks
            || free_files > files
        {
            bail!(InvalidData, "inconsistent STATFS counts");
        }
        Ok(Self {
            block_size,
            blocks,
            free,
            available,
            files,
            free_files,
        })
    }
}
