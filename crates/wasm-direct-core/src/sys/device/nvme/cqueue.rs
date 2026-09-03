use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::{primitive::SplitPrimitive, result::Result};

/// NVMe spec 4.6
/// Completion queue entry
#[derive(
    Copy, Clone, Debug, Default, KnownLayout, Immutable, FromBytes, IntoBytes,
)]
#[repr(C, align(16))]
pub struct Entry {
    /// Command specific
    pub command_specific: u32,
    /// Reserved
    pub rsvd0: u32,
    /// Submission queue head
    pub sqhead: u16,
    /// Submission queue ID
    pub sqid: u16,
    /// Command ID
    pub cid: u16,
    /// Status field
    pub status: u16,
}

impl Extend<Entry> for () {
    #[inline]
    fn extend<T>(&mut self, _: T)
    where
        T: IntoIterator<Item = Entry>,
    {
    }
}

impl Entry {
    #[inline]
    pub const fn is_ready(&self, phase: bool) -> bool {
        self.status() & 0x0001 == u16::from(phase)
    }

    #[inline]
    pub const fn cid(&self) -> u16 {
        self.cid
    }

    #[inline]
    pub fn handle_error(self) -> Result<Self> {
        // TODO: Handle errors
        match self.status() & !(0x0001) {
            0 => Ok(self),
            status => panic!(
                "Status: 0x{status:x}, Status Code 0x{:x}, Status Code Type: 0x{:x}",
                self.status_code(),
                self.status_code_type(),
            ),
        }
    }

    #[inline]
    pub const fn status(&self) -> u16 {
        self.status
    }

    #[inline]
    pub const fn status_code(&self) -> u8 {
        self.status().low_half()
    }

    #[inline]
    pub const fn status_code_type(&self) -> u8 {
        self.status().high_half() & 0x0F
    }
}
