//! Native AArch64 instruction emission.
//!
//! This module owns the complete AArch64 alphabet used by the host machine.
//! Registers are typed names, instructions are written as little-endian
//! words, and every relative transfer is resolved in instruction units as
//! required by the architecture.

mod emitter;
mod executable;
mod private;
mod raw;
mod stub;

#[cfg(all(test, target_arch = "aarch64"))]
mod emission_tests;

pub(crate) type Emitter<'lent> = emitter::Emission<'lent>;
pub(crate) type Machine<'lent> = emitter::Emission<'lent>;

use ::core::mem;

use ::num_enum::{IntoPrimitive, TryFromPrimitive};
use ::polyasm_format::register::Register as GuestRegister;
use ::wasm_direct_core::{
    error::{bail, error},
    result::Result,
};

use crate::{
    file::Region,
    record::{Resolved, Transfer},
};

/// One AArch64 general-purpose register.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    IntoPrimitive,
    TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum Register {
    X0 = 0,
    X1 = 1,
    X2 = 2,
    X3 = 3,
    X4 = 4,
    X5 = 5,
    X6 = 6,
    X7 = 7,
    X8 = 8,
    X9 = 9,
    X10 = 10,
    X11 = 11,
    X12 = 12,
    X13 = 13,
    X14 = 14,
    X15 = 15,
    X16 = 16,
    X17 = 17,
    X18 = 18,
    X19 = 19,
    X20 = 20,
    X21 = 21,
    X22 = 22,
    X23 = 23,
    X24 = 24,
    X25 = 25,
    X26 = 26,
    X27 = 27,
    X28 = 28,
    X29 = 29,
    X30 = 30,
}

/// One AArch64 SIMD and floating-point register.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    IntoPrimitive,
    TryFromPrimitive,
)]
#[repr(u8)]
pub(crate) enum VectorRegister {
    V0 = 0,
    V1 = 1,
    V2 = 2,
    V3 = 3,
    V4 = 4,
    V5 = 5,
    V6 = 6,
    V7 = 7,
    V8 = 8,
    V9 = 9,
    V10 = 10,
    V11 = 11,
    V12 = 12,
    V13 = 13,
    V14 = 14,
    V15 = 15,
    V16 = 16,
    V17 = 17,
    V18 = 18,
    V19 = 19,
    V20 = 20,
    V21 = 21,
    V22 = 22,
    V23 = 23,
    V24 = 24,
    V25 = 25,
    V26 = 26,
    V27 = 27,
    V28 = 28,
    V29 = 29,
    V30 = 30,
    V31 = 31,
}

impl VectorRegister {
    #[inline]
    #[must_use]
    const fn bits(self) -> u32 {
        self as u32
    }
}

impl Register {
    #[inline]
    #[must_use]
    const fn bits(self) -> u32 {
        self as u32
    }
}

/// One AArch64 scalar condition code.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Condition {
    Equal = 0,
    NotEqual = 1,
    CarrySet = 2,
    CarryClear = 3,
    Minus = 4,
    NoOverflow = 7,
    Above = 8,
    BelowOrEqual = 9,
    GreaterOrEqual = 10,
    Less = 11,
    Greater = 12,
    LessOrEqual = 13,
}

impl Condition {
    #[inline]
    #[must_use]
    const fn bits(self) -> u32 {
        self as u32
    }

    #[inline]
    #[must_use]
    const fn inverted(self) -> u32 {
        self.bits() ^ 1
    }
}

/// The integer width selected by an AArch64 instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Width {
    Word,
    Doubleword,
}

/// One named guest-register load.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuestLoad {
    pub(crate) destination: Register,
    pub(crate) source: GuestRegister,
    pub(crate) width: Width,
}

/// One named guest-register store.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuestStore {
    pub(crate) destination: GuestRegister,
    pub(crate) source: Register,
    pub(crate) width: Width,
}

/// One named immediate placement.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Immediate {
    pub(crate) destination: Register,
    pub(crate) value: u64,
}

/// The byte writer for AArch64 code.
#[derive(Debug)]
pub(crate) struct Assembler<'bytes> {
    pub(crate) into: &'bytes mut [u8],
    pub(crate) written: usize,
}

impl Assembler<'_> {
    #[inline]
    pub(crate) fn word(&mut self, word: u32) -> Result<()> {
        let end = self.written.checked_add(mem::size_of::<u32>()).ok_or_else(
            || error!(WriteZero, "AArch64 code length overflowed"),
        )?;
        let Some(room) = self.into.get_mut(self.written..end) else {
            bail!(
                WriteZero,
                "an AArch64 record wanted four bytes past the {} it was lent",
                self.into.len()
            )
        };
        room.copy_from_slice(&word.to_le_bytes());
        self.written = end;
        Ok(())
    }

    #[inline]
    pub(crate) fn nop(&mut self) -> Result<()> {
        self.word(0xd503_201f)
    }

    #[inline]
    pub(crate) fn returns(&mut self) -> Result<()> {
        self.word(0xd65f_03c0)
    }

    #[inline]
    pub(crate) fn trap(&mut self, refusal: u32) -> Result<()> {
        self.immediate(Immediate {
            destination: Register::X0,
            value: u64::from(refusal),
        })?;
        self.returns()
    }

    #[inline]
    pub(crate) fn fault(&mut self, refusal: u32) -> Result<()> {
        self.immediate(Immediate {
            destination: Register::X0,
            value: u64::from(refusal),
        })?;
        self.word(0xd420_0000)
    }

    #[inline]
    pub(crate) fn load_guest(&mut self, loaded: GuestLoad) -> Result<()> {
        let GuestLoad {
            destination,
            source,
            width,
        } = loaded;
        let slot = u32::from(source.number());
        let (opcode, scaled_slot) = match width {
            Width::Word => (0xb940_0000, slot << 1),
            Width::Doubleword => (0xf940_0000, slot),
        };
        self.word(
            opcode
                | (scaled_slot << 10)
                | (register_file().bits() << 5)
                | destination.bits(),
        )
    }

    #[inline]
    pub(crate) fn store_guest(&mut self, stored: GuestStore) -> Result<()> {
        let GuestStore {
            destination,
            source,
            width,
        } = stored;
        let slot = u32::from(destination.number());
        let (opcode, scaled_slot) = match width {
            Width::Word => (0xb900_0000, slot << 1),
            Width::Doubleword => (0xf900_0000, slot),
        };
        self.word(
            opcode
                | (scaled_slot << 10)
                | (register_file().bits() << 5)
                | source.bits(),
        )
    }

    /// Materializes `value` in as few words as it takes: `movz` (or `movn`
    /// where more halves read all ones than all zeros) for one half, then
    /// `movk` for every other half the first word leaves wrong.
    #[inline]
    pub(crate) fn immediate(&mut self, placed: Immediate) -> Result<()> {
        let Immediate { destination, value } = placed;
        let halves: [u32; 4] = ::core::array::from_fn(|index| {
            ((value >> (16 * index)) & 0xffff) as u32
        });
        let zeros = halves.iter().filter(|half| **half == 0).count();
        let ones = halves.iter().filter(|half| **half == 0xffff).count();
        let (filler, first) = if ones > zeros {
            let first = halves.iter().position(|half| *half != 0xffff).unwrap_or(0);
            self.word(
                0x9280_0000
                    | ((first as u32) << 21)
                    | ((!halves[first] & 0xffff) << 5)
                    | destination.bits(),
            )?;
            (0xffff, first)
        } else {
            let first = halves.iter().position(|half| *half != 0).unwrap_or(0);
            self.word(
                0xd280_0000
                    | ((first as u32) << 21)
                    | (halves[first] << 5)
                    | destination.bits(),
            )?;
            (0, first)
        };
        for (shift, half) in halves.into_iter().enumerate() {
            if shift == first || half == filler {
                continue;
            }
            self.word(
                0xf280_0000
                    | ((shift as u32) << 21)
                    | (half << 5)
                    | destination.bits(),
            )?;
        }
        Ok(())
    }

    /// Materializes `value` in exactly four words (`movz` and three `movk`),
    /// the form a later pass may write another value over in place.
    #[inline]
    pub(crate) fn immediate_fixed(&mut self, placed: Immediate) -> Result<()> {
        let Immediate { destination, value } = placed;
        self.word(
            0xd280_0000 | (((value & 0xffff) as u32) << 5) | destination.bits(),
        )?;
        let halves = [
            ((value >> 16) & 0xffff) as u32,
            ((value >> 32) & 0xffff) as u32,
            ((value >> 48) & 0xffff) as u32,
        ];
        for (shift, half) in halves.into_iter().enumerate() {
            self.word(
                0xf280_0000
                    | ((u32::try_from(shift).unwrap_or_default() + 1) << 21)
                    | (half << 5)
                    | destination.bits(),
            )?;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn pending_call(&mut self) -> Result<Transfer> {
        let patch = self.written;
        self.word(0x9400_0000)?;
        Ok(Transfer {
            patch,
            after: self.written,
        })
    }

    #[inline]
    pub(crate) fn pending_jump(&mut self) -> Result<Transfer> {
        let patch = self.written;
        self.word(0x1400_0000)?;
        Ok(Transfer {
            patch,
            after: self.written,
        })
    }

    #[inline]
    pub(crate) fn pending_conditional(
        &mut self,
        condition: Condition,
    ) -> Result<Transfer> {
        let patch = self.written;
        self.word(0x5400_0000 | condition.bits())?;
        Ok(Transfer {
            patch,
            after: self.written,
        })
    }

    /// A `cbz` on the low word of `tested`, landing where a later
    /// [`Self::resolve`] says.
    #[inline]
    pub(crate) fn pending_zero(&mut self, tested: Register) -> Result<Transfer> {
        let patch = self.written;
        self.word(0x3400_0000 | tested.bits())?;
        Ok(Transfer {
            patch,
            after: self.written,
        })
    }

    #[inline]
    pub(crate) fn pending_address(
        &mut self,
        destination: Register,
    ) -> Result<Transfer> {
        let patch = self.written;
        self.word(0x1000_0000 | destination.bits())?;
        Ok(Transfer {
            patch,
            after: self.written,
        })
    }

    #[inline]
    pub(crate) fn resolve(&mut self, resolved: Resolved) -> Result<()> {
        let Resolved { transfer, landing } = resolved;
        let word_end = transfer
            .patch
            .checked_add(mem::size_of::<u32>())
            .ok_or_else(|| error!(InvalidData, "an AArch64 branch wraps"))?;
        let Some(bytes) = self.into.get_mut(transfer.patch..word_end) else {
            bail!(InvalidData, "an AArch64 branch patch lies outside its code")
        };
        let original =
            u32::from_le_bytes(bytes.try_into().map_err(|_| {
                error!(InvalidData, "an AArch64 branch is torn")
            })?);
        let from = i64::try_from(transfer.patch).map_err(|_| {
            error!(Unsupported, "an AArch64 offset is too wide")
        })?;
        let to = i64::try_from(landing).map_err(|_| {
            error!(Unsupported, "an AArch64 landing is too wide")
        })?;
        let displacement = to.checked_sub(from).ok_or_else(|| {
            error!(Unsupported, "an AArch64 branch distance overflowed")
        })?;
        if displacement & 3 != 0 {
            bail!(InvalidData, "an AArch64 branch landing is not word aligned")
        }
        let words = displacement / 4;
        let (mask, bits, shift) = if original & 0x7c00_0000 == 0x1400_0000 {
            (0x03ff_ffff_u32, 26_u32, 0_u32)
        } else {
            (0x00ff_ffe0_u32, 19_u32, 5_u32)
        };
        let lower = -(1_i64 << (bits - 1));
        let upper = (1_i64 << (bits - 1)) - 1;
        if !(lower..=upper).contains(&words) {
            bail!(Unsupported, "an AArch64 branch is out of range")
        }
        let encoded = ((words as u64 as u32) & ((1_u32 << bits) - 1)) << shift;
        bytes.copy_from_slice(&((original & !mask) | encoded).to_le_bytes());
        Ok(())
    }
}

#[inline]
#[must_use]
pub(crate) const fn register_file() -> Register {
    Register::X19
}

#[inline]
#[must_use]
pub(crate) const fn scratch() -> Register {
    Register::X9
}

#[inline]
#[must_use]
pub(crate) const fn second_scratch() -> Register {
    Register::X10
}

#[inline]
#[must_use]
pub(crate) const fn word_bytes() -> usize {
    mem::size_of::<u64>()
}

#[inline]
#[must_use]
pub(crate) const fn vector_bytes() -> usize {
    mem::size_of::<u128>()
}

#[inline]
pub(crate) fn floating_offset(register: GuestRegister) -> Result<u32> {
    let bytes = Region::Floating
        .offset()
        .checked_add(usize::from(register.number()) * word_bytes())
        .ok_or_else(|| {
            error!(Unsupported, "a floating slot offset overflowed")
        })?;
    u32::try_from(bytes)
        .map_err(|_| error!(Unsupported, "a floating slot offset is too wide"))
}

#[inline]
pub(crate) fn vector_offset(register: GuestRegister) -> Result<u32> {
    let bytes = Region::Vector
        .offset()
        .checked_add(usize::from(register.number()) * vector_bytes())
        .ok_or_else(|| {
            error!(Unsupported, "a vector slot offset overflowed")
        })?;
    u32::try_from(bytes)
        .map_err(|_| error!(Unsupported, "a vector slot offset is too wide"))
}
