//! Recovered SFR load argument word. This does not schedule an SFR load or
//! establish the address relocation needed by an executable image.

use crate::{Error, Result};

/// Raw fields of `LoadSfrFromMemoryArg` from the pinned RNGD implementation.
/// `address` is the encoded 24-bit field, not a host pointer or an inferred
/// physical byte address. `size` counts eight-byte words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadFromMemory {
    pub address: u32,
    pub size: u8,
    pub sfr_address: u32,
}

impl LoadFromMemory {
    /// Construct the unrelocated argument used by the configuration consumer.
    /// The caller supplies the SFR offset, before its `0xff0000` address bias.
    pub fn configuration(byte_len: usize, sfr_offset: u32) -> Result<Self> {
        if !byte_len.is_multiple_of(8) || byte_len > 0x7f8 {
            return Err(Error::Invalid(
                "RNGD SFR buffer size out of range or unaligned",
            ));
        }
        let sfr_address = sfr_offset
            .checked_add(0xff0000)
            .ok_or(Error::Invalid("RNGD SFR address out of range"))?;
        Ok(Self {
            address: 0,
            size: u8::try_from(byte_len / 8).map_err(|_| {
                Error::Invalid("RNGD SFR buffer size out of range")
            })?,
            sfr_address,
        })
    }

    pub fn encode(self) -> Result<[u8; 8]> {
        if self.address > 0xffffff {
            return Err(Error::Invalid("RNGD SFR source field out of range"));
        }
        Ok((u64::from(self.address)
            | (u64::from(self.size) << 24)
            | (u64::from(self.sfr_address) << 32))
            .to_le_bytes())
    }
}
