//! What the guest register file is, and which host register is which.
//!
//! Two questions is answered by bare integers, and both went wrong in
//! the same way. A number naming a register said nothing about *which file* it
//! indexed, so a cell holding a floating register's number is read against
//! the integer file and the guest is handed a value from a register it never
//! wrote. A number naming a region of the file said nothing about where the
//! region beside it ended, so the host's dispatch pointer is given the slot
//! floating register zero already occupied and a guest that wrote its first
//! float overwrote the address its next host call went through.
//!
//! Neither is caught by a test that read the emitter's own account of what it
//! wrote, because the account agreed with the emitter. What catches them is
//! that the number cannot be written down apart from what it names.

use ::num_enum::{IntoPrimitive, TryFromPrimitive, UnsafeFromPrimitive};

use crate::consts::{REGISTER_NAME_WIDTH, VECTOR_BYTES, WORD_BYTES};

/// One host register of this machine's sixteen.
///
/// A closed set of sixteen is a set of sixteen kinds, so it is an `enum` and
/// the conversions are derived rather than written: the encoding needs the
/// number, and a hand-written `match` between the two is a second statement of
/// the same table that can disagree with the first.
///
/// [`Self::low`] and [`Self::high`] are the whole reason this is a type. An
/// instruction names a register in two places, three bits in the operand
/// byte and one in the prefix, and every site that formed them shifted a
/// bare integer. A shift on an integer is a shift on anything; a shift on this
/// is a shift on a register.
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
pub enum HostRegister {
    /// The register a body answers its status in, and the one this machine
    /// keeps for itself.
    Accumulator = 0,
    /// The first register the cache holds a guest register in.
    Counter = 1,
    /// The second.
    Data = 2,
    /// Callee-saved, and untouched by any body this machine emits.
    Base = 3,
    /// The host stack pointer, which no body moves.
    StackPointer = 4,
    /// The guest frame pointer a standing body keeps.
    FramePointer = 5,
    /// The base of the guest's linear memory.
    Source = 6,
    /// The guest register file.
    Destination = 7,
    /// The third register the cache holds a guest register in.
    Eighth = 8,
    /// The fourth.
    Ninth = 9,
    /// The fifth.
    Tenth = 10,
    /// The sixth.
    Eleventh = 11,
    /// Callee-saved.
    Twelfth = 12,
    /// Callee-saved, and where an entry point keeps a guest address across a
    /// call.
    Thirteenth = 13,
    /// Callee-saved.
    Fourteenth = 14,
    /// Callee-saved.
    Fifteenth = 15,
}

impl HostRegister {
    /// The three bits an operand byte names this register by.
    #[inline]
    pub const fn low(self) -> u8 {
        (self as u8) & 7
    }

    /// The bit a prefix names this register's upper half by.
    ///
    /// Zero for the first eight, one for the rest, and it is the only thing
    /// that distinguishes them in an operand byte, which is why an
    /// instruction that forgot it names a different register and still
    /// assembles.
    #[inline]
    pub const fn high(self) -> u8 {
        (self as u8) >> 3
    }
}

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
    /// The address a host operation is reached through.
    HostDispatch = 3,
    /// The address a computed call is translated through.
    IndirectDispatch = 4,
}

impl Region {
    /// Every region, in the order the file lays them out.
    pub const ALL: [Self; 5] = [
        Self::Integer,
        Self::Floating,
        Self::Vector,
        Self::HostDispatch,
        Self::IndirectDispatch,
    ];

    /// How many bytes this region occupies.
    #[inline]
    pub const fn bytes(self) -> usize {
        let registers = REGISTER_NAME_WIDTH as usize;
        let word = WORD_BYTES as usize;
        match self {
            Self::Integer | Self::Floating => registers * word,
            Self::Vector => registers * (VECTOR_BYTES as usize),
            Self::HostDispatch | Self::IndirectDispatch => word,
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
            Self::HostDispatch => Self::Vector.end(),
            Self::IndirectDispatch => Self::HostDispatch.end(),
        }
    }

    /// Which eight-byte slot of the file this region begins at.
    ///
    /// The two dispatch pointers are named to a machine by a slot rather than
    /// by a byte offset, because that is what the instruction reaching them
    /// carries.
    #[inline]
    pub const fn slot(self) -> u32 {
        (self.offset() / (WORD_BYTES as usize)) as u32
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
            for installed in [Region::HostDispatch, Region::IndirectDispatch] {
                assert!(
                    bank.end() <= installed.offset(),
                    "{bank:?} reaches past {installed:?}, so a caller that \
                     moved the pointer could move it into the bank",
                );
            }
        }
    }

    #[test]
    fn a_host_register_names_itself_in_both_halves_of_an_instruction() {
        for number in 0..16 {
            let register = HostRegister::try_from(number)
                .expect("sixteen registers are named");
            assert_eq!(u8::from(register), number);
            assert_eq!(register.low() | (register.high() << 3), number);
        }
        assert!(HostRegister::try_from(16).is_err());
    }
}
