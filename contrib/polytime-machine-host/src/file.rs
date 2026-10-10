//! What the guest register file is, laid out so no two parts of it overlap.
//!
//! A number naming a region of the file says nothing about where the region
//! beside it ends, so a dispatch pointer given the slot floating register zero
//! occupies is overwritten by the guest's first float, and the following host
//! call goes through that float. A check that reads the emitter's own account
//! of what it wrote agrees with the emitter and misses it. What rules it out
//! is that the number is written down together with what it names, and only
//! there.
//!
//! Which *host* register is which lives elsewhere. A host register is a fact
//! about the silicon, so it is [`crate::arch::x86_64::Register`], stated
//! once, under the architecture that has them; a second enum here would be
//! the same numbering written twice and free to drift.

use ::num_enum::{IntoPrimitive, TryFromPrimitive, UnsafeFromPrimitive};

use crate::consts::{REGISTER_NAME_WIDTH, VECTOR_BYTES, WORD_BYTES};

/// One region of the guest register file.
///
/// The file is three banks the guest addresses and two pointers the host
/// installs, each a separate constant that has to agree with the others. They
/// agree by construction here: each region begins where the one before it
/// ends, so every arrangement of them is free of overlaps and holes.
///
/// The order is deliberate too. Every number the format fixes comes first and
/// every number a caller moves comes after, so a caller that moves one keeps
/// it clear of every bank the guest writes.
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
