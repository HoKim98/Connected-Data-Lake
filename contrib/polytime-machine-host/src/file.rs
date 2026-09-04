//! What the guest register file is, and which host register is which.
//!
//! Two questions is answered by bare integers, and both go wrong in
//! the same way. A number naming a register said nothing about *which file* it
//! indexed, so a cell holding a floating register's number is read against
//! the integer file and the guest is handed a value from a register it never
//! wrote. A number naming a region of the file said nothing about where the
//! region beside it ends, so the host's dispatch pointer is given the slot
//! floating register zero occupies and a guest that writes its first
//! float overwrites the address its following host call goes through.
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
/// [`Self::low`] and [`Self::high`] are what this type exists to offer. An
/// instruction names a register in two places, three bits in the operand byte
/// and one in the prefix, and a site that forms them out of a bare integer is
/// shifting anything at all, while a site that forms them out of this is
/// shifting a register.
///
/// The offer stands unaccepted. [`crate::arch::x86_64`] still spells both
/// halves as
/// shifts and masks on bare integers, at twelve sites, and nothing outside
/// this module's own assertions calls either method. So this is what the
/// encoder should reach for and not yet what it reaches for, and saying that
/// plainly is the difference between a claim and a plan: a doc that reads as
/// though the sites already came across is one nobody goes and moves.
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

/// How many bits of a register's name one operand byte carries.
///
/// Three, which is the operand byte's own field width and not a choice this
/// crate makes: a register past the first eight is named by those three bits
/// and by one more the prefix carries, which is the whole reason
/// [`HostRegister::high`] exists. It is said once here and both halves of the
/// split are read from it, so there is no second number to disagree with.
pub const fn operand_byte_name_bits() -> u32 {
    3
}

/// The bits of a register's name one operand byte carries.
///
/// Derived from [`operand_byte_name_bits`] rather than written beside it. A
/// mask written as its own number is a second statement of the field width,
/// and the two are free to drift apart into a mask that keeps a bit the
/// prefix also names.
pub const fn operand_byte_name_mask() -> u8 {
    (1 << operand_byte_name_bits()) - 1
}

impl HostRegister {
    /// The three bits an operand byte names this register by.
    ///
    /// The number comes through the derived conversion and not through a
    /// cast, which is what the type's own doc says the derive is there for: a
    /// cast keeps answering the number a variant had before it was
    /// renumbered, while the derive changes both directions at once. That is
    /// also why this is not a `const fn`. A derived conversion is not
    /// const-callable, so a `const` here could only be spelled with the cast
    /// the type exists to avoid, and nothing in this tree asks for either of
    /// these in a constant.
    #[inline]
    pub fn low(self) -> u8 {
        u8::from(self) & operand_byte_name_mask()
    }

    /// The bit a prefix names this register's upper half by.
    ///
    /// Zero for the first eight, one for the rest, and it is the only thing
    /// that distinguishes them in an operand byte, which is why an
    /// instruction that forgot it names a different register and still
    /// assembles.
    #[inline]
    pub fn high(self) -> u8 {
        u8::from(self) >> operand_byte_name_bits()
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

    #[test]
    fn a_host_register_names_itself_in_both_halves_of_an_instruction() {
        for number in 0..16 {
            let register = HostRegister::try_from(number)
                .expect("sixteen registers are named");
            assert_eq!(u8::from(register), number);
            assert_eq!(
                register.low() | (register.high() << operand_byte_name_bits()),
                number,
            );
        }
        assert!(HostRegister::try_from(16).is_err());
    }
}
