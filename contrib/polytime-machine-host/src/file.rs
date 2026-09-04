//! What the guest register file is, laid out so no two parts of it overlap.
//!
//! A number naming a region of the file said nothing about where the region
//! beside it ends, so the host's dispatch pointer was given the slot floating
//! register zero occupies, and a guest that wrote its first float overwrote
//! the address its following host call went through. That is not caught by a
//! test that reads the emitter's own account of what it wrote, because the
//! account agrees with the emitter. What catches it is that the number
//! cannot be written down apart from what it names.
//!
//! Which *host* register is which is not here. A host register is a fact
//! about the silicon, so it is [`crate::arch::x86_64::Register`], stated
//! once, under the architecture that has them; a second enum here would be
//! the same numbering written twice and free to drift.

use ::num_enum::{IntoPrimitive, TryFromPrimitive, UnsafeFromPrimitive};

use crate::consts::{REGISTER_NAME_WIDTH, VECTOR_BYTES, WORD_BYTES};

/// One region of the guest register file.
///
/// The file is not one array. It is three banks the guest addresses and two
/// pointers the host installs, and every one of them is a separate
/// constant that had to agree with the others by hand. They agree by
/// construction here: each region begins where the one before it ends, so
/// there is no arrangement of them that overlaps and none that leaves a hole.
///
/// The order is not arbitrary either. Every number the format fixes comes
/// first and every number a caller may move comes after, because a caller that
/// moves one must not be able to move it into a bank the guest writes.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    IntoPrimitive,
    TryFromPrimitive,
    UnsafeFromPrimitive,
)]
#[repr(u8)]
pub enum Region {
    /// The guest's integer registers.
    Integer = 0,
    /// The guest's floating registers.
    Floating = 1,
    /// The guest's vector registers, each two words wide.
    Vector = 2,
    /// The address a computed call is translated through.
    IndirectDispatch = 3,
}

impl Region {
    /// Every region, in the order the file lays them out.
    pub const ALL: [Self; 4] = [
        Self::Integer,
        Self::Floating,
        Self::Vector,
        Self::IndirectDispatch,
    ];

    /// How many bytes this region occupies.
    #[inline]
    pub const fn bytes(self) -> usize {
        let registers = usize::from(REGISTER_NAME_WIDTH);
        let word = usize::from(WORD_BYTES);
        match self {
            Self::Integer | Self::Floating => registers * word,
            Self::Vector => registers * usize::from(VECTOR_BYTES),
            Self::IndirectDispatch => word,
        }
    }

    /// Where this region ends.
    #[inline]
    pub const fn end(self) -> usize {
        self.offset() + self.bytes()
    }

    /// Where this region begins.
    ///
    /// Derived from the region below it rather than written down, which is
    /// what makes an overlap unspellable: there is no number here for a
    /// reader to get wrong.
    #[inline]
    pub const fn offset(self) -> usize {
        match self {
            Self::Integer => 0,
            Self::Floating => Self::Integer.end(),
            Self::Vector => Self::Floating.end(),
            Self::IndirectDispatch => Self::Vector.end(),
        }
    }

    /// Which eight-byte slot of the file this region begins at.
    ///
    /// The dispatch pointer is named to a machine by a slot rather than by a
    /// byte offset, because that is what the instruction reaching it
    /// carries.
    ///
    /// The slot is narrowed here rather than cast. A file that outgrew the
    /// numbering an instruction carries a slot in would otherwise be
    /// truncated into a slot naming some other region, and the machine would
    /// reach it without a word; narrowing at compile time stops the build
    /// instead.
    #[inline]
    pub const fn slot(self) -> u32 {
        match u32::try_from(self.offset() / usize::from(WORD_BYTES)) {
            Ok(slot) => slot,
            Err(_) => panic!(
                "the register file outgrew the slot numbering an instruction \
                 names a region by"
            ),
        }
    }
}

/// How many bytes the whole guest register file occupies.
#[inline]
pub const fn register_file_bytes() -> usize {
    Region::IndirectDispatch.end()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_two_regions_of_the_file_share_a_byte() {
        for (index, region) in Region::ALL.iter().enumerate() {
            for other in Region::ALL.iter().skip(index + 1) {
                assert!(
                    region.end() <= other.offset()
                        || other.end() <= region.offset(),
                    "{region:?} at {}..{} overlaps {other:?} at {}..{}",
                    region.offset(),
                    region.end(),
                    other.offset(),
                    other.end(),
                );
            }
        }
    }

    #[test]
    fn the_regions_leave_no_hole_and_cover_the_file() {
        let mut reached = 0;
        for region in Region::ALL {
            assert_eq!(
                region.offset(),
                reached,
                "{region:?} does not begin where the region below it ends",
            );
            reached = region.end();
        }
        assert_eq!(reached, register_file_bytes());
    }

    #[test]
    fn every_bank_the_guest_writes_lies_below_every_pointer_the_host_installs()
    {
        for bank in [Region::Integer, Region::Floating, Region::Vector] {
            for installed in [Region::IndirectDispatch] {
                assert!(
                    bank.end() <= installed.offset(),
                    "{bank:?} reaches past {installed:?}, so a caller that \
                     moved the pointer could move it into the bank",
                );
            }
        }
    }
}
