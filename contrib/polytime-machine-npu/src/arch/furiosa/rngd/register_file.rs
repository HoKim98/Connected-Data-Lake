//! Recovered RNGD register-file load argument encodings.
//! These are native argument words, not complete executable tensor programs.
//! Provenance and instruction addresses are in `REVERSE_ENGINEERING.md`.

use crate::{Error, Result};

/// `LoadRegisterFileArg2`: write-row geometry of a TRF load.
/// Values are raw hardware fields; zero is preserved without assuming a
/// count-minus-one convention. No address or instruction opcode is implied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteRows {
    pub row_base: u16,
    pub row_count: u16,
    pub mac_rows: u8,
    pub flits_per_period: u16,
    pub valid_flits_per_period: u16,
}

impl WriteRows {
    pub fn encode(self) -> Result<[u8; 8]> {
        if self.row_base >= 4096
            || self.row_count >= 4096
            || self.mac_rows >= 16
            || self.flits_per_period >= 4096
            || self.valid_flits_per_period >= 4096
        {
            return Err(Error::Invalid(
                "RNGD register-file write field out of range",
            ));
        }
        Ok((u64::from(self.row_base)
            | (u64::from(self.row_count) << 16)
            | (u64::from(self.mac_rows) << 28)
            | (u64::from(self.flits_per_period) << 32)
            | (u64::from(self.valid_flits_per_period) << 48))
            .to_le_bytes())
    }
}
