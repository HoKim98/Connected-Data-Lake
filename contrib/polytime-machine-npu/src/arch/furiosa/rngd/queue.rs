//! RNGD cluster routing in the driver's BAR2 and completion mappings.
//! See the pinned public `furiosa-opt-rt/src/device/engine/mmio.rs` ABI.

use crate::{Error, Result};

pub const QUEUE_BASE: u64 = 0x40_0000;
pub const BAR_BYTES: usize = 0x40_1000;
pub const COMPLETION_OFFSET: i64 = 0x1_0000;
pub const COMPLETION_BYTES: usize = 4096;
pub const MAX_CHIPS: u8 = 8;

/// One independently reserved driver fusion node, within one four-PE cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeRange {
    lead: u8,
    count: u8,
}

impl PeRange {
    pub fn new(lead: u8, count: u8) -> Result<Self> {
        if !matches!(count, 1 | 2 | 4)
            || lead >= 8
            || !lead.is_multiple_of(count)
            || count > 8 - lead
        {
            return Err(Error::Invalid(
                "RNGD requires 1, 2 or 4 aligned PEs within a chip",
            ));
        }
        Ok(Self { lead, count })
    }

    pub const fn lead(self) -> u8 {
        self.lead
    }

    pub const fn count(self) -> u8 {
        self.count
    }

    pub const fn mask(self) -> u8 {
        ((1 << self.count) - 1) << self.lead
    }

    pub fn bar_offset(self) -> i64 {
        i64::from(self.lead) * (512 << 20)
            + i64::try_from(QUEUE_BASE).expect("BAR offset fits i64")
    }

    /// Byte offsets relative to the mapped BAR window, not physical addresses.
    pub fn registers(self, rank: u8) -> Result<Registers> {
        if rank >= MAX_CHIPS {
            return Err(Error::Invalid(
                "RNGD chip rank exceeds the eight-chip group",
            ));
        }
        let index = usize::from(rank) * 8 + usize::from(self.lead);
        Ok(Registers {
            entries: 1024 * index,
            tail: 0x40_0800 + 4 * index,
            head: 0x40_0900 + 4 * index,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registers {
    pub entries: usize,
    pub tail: usize,
    pub head: usize,
}
