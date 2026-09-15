//! Native RV64GC instruction emission.
//!
//! This module is the RV64GC alphabet of the host machine.  Every hardware
//! register is a named enum value and every instruction is written as one
//! little-endian instruction word.  The row emitter lives below this module;
//! this file only spells instructions and resolves their immediate fields.

mod emitter;
mod executable;
mod private;
mod stub;

#[cfg(test)]
mod branch_tests;

#[cfg(all(test, target_arch = "riscv64"))]
mod emission_tests;

pub(crate) type Emitter<'lent> = emitter::Emission<'lent>;
pub(crate) type Machine<'lent> = emitter::Emission<'lent>;

use core::mem;

use num_enum::{IntoPrimitive, TryFromPrimitive};
use polyasm_format::register::Register as GuestRegister;
use wasm_direct_core::{
    error::{bail, error},
    result::Result,
};

use crate::{
    file::Region,
    record::{Resolved, Transfer},
};

/// One RV64 integer register, named by the standard ABI.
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
#[repr(u32)]
pub(crate) enum Register {
    Zero = 0,
    Ra = 1,
    Sp = 2,
    Gp = 3,
    Tp = 4,
    T0 = 5,
    T1 = 6,
    T2 = 7,
    S0 = 8,
    S1 = 9,
    A0 = 10,
    A1 = 11,
    A2 = 12,
    A3 = 13,
    A4 = 14,
    A5 = 15,
    A6 = 16,
    A7 = 17,
    S2 = 18,
    S3 = 19,
    S4 = 20,
    S5 = 21,
    S6 = 22,
    S7 = 23,
    S8 = 24,
    S9 = 25,
    S10 = 26,
    S11 = 27,
    T3 = 28,
    T4 = 29,
    T5 = 30,
    T6 = 31,
}

impl Register {
    #[inline]
    #[must_use]
    const fn bits(self) -> u32 {
        self as u32
    }
}

/// One RV64 floating-point register.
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
#[repr(u32)]
pub(crate) enum FloatRegister {
    Ft0 = 0,
    Ft1 = 1,
    Ft2 = 2,
    Ft3 = 3,
    Ft4 = 4,
    Ft5 = 5,
    Ft6 = 6,
    Ft7 = 7,
    Fs0 = 8,
    Fs1 = 9,
    Fa0 = 10,
    Fa1 = 11,
    Fa2 = 12,
    Fa3 = 13,
    Fa4 = 14,
    Fa5 = 15,
    Fa6 = 16,
    Fa7 = 17,
    Fs2 = 18,
    Fs3 = 19,
    Fs4 = 20,
    Fs5 = 21,
    Fs6 = 22,
    Fs7 = 23,
    Fs8 = 24,
    Fs9 = 25,
    Fs10 = 26,
    Fs11 = 27,
    Ft8 = 28,
    Ft9 = 29,
    Ft10 = 30,
    Ft11 = 31,
}

impl FloatRegister {
    #[inline]
    #[must_use]
    const fn bits(self) -> u32 {
        self as u32
    }
}

/// The integer width selected by an instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Width {
    Word,
    Doubleword,
}

/// Whether a direct jump writes the return-address register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Link {
    No,
    Yes,
}

/// One RV64 branch relation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum BranchCondition {
    Equal,
    NotEqual,
    LessSigned,
    GreaterOrEqualSigned,
    LessUnsigned,
    GreaterOrEqualUnsigned,
}

impl BranchCondition {
    #[inline]
    #[must_use]
    const fn funct3(self) -> u32 {
        match self {
            Self::Equal => 0b000,
            Self::NotEqual => 0b001,
            Self::LessSigned => 0b100,
            Self::GreaterOrEqualSigned => 0b101,
            Self::LessUnsigned => 0b110,
            Self::GreaterOrEqualUnsigned => 0b111,
        }
    }
}

/// One rounding mode carried by an RV64 floating-point instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum RoundingMode {
    NearestEven,
    TowardZero,
    Down,
    Up,
    NearestMaximumMagnitude,
    Dynamic,
}

impl RoundingMode {
    #[inline]
    #[must_use]
    const fn bits(self) -> u32 {
        match self {
            Self::NearestEven => 0,
            Self::TowardZero => 1,
            Self::Down => 2,
            Self::Up => 3,
            Self::NearestMaximumMagnitude => 4,
            Self::Dynamic => 7,
        }
    }
}

/// One named three-register integer instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IntegerRegisters {
    pub(crate) destination: Register,
    pub(crate) lhs: Register,
    pub(crate) rhs: Register,
}

/// One named register-immediate instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IntegerImmediate {
    pub(crate) destination: Register,
    pub(crate) source: Register,
    pub(crate) immediate: i32,
}

/// One named shift-immediate instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ShiftImmediate {
    pub(crate) destination: Register,
    pub(crate) source: Register,
    pub(crate) amount: u32,
}

/// One named immediate placement.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Immediate {
    pub(crate) destination: Register,
    pub(crate) value: u64,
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

/// One integer load through a base register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IntegerLoad {
    pub(crate) destination: Register,
    pub(crate) base: Register,
    pub(crate) offset: i32,
}

/// One integer store through a base register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IntegerStore {
    pub(crate) source: Register,
    pub(crate) base: Register,
    pub(crate) offset: i32,
}

/// One conditional transfer with an immediate supplied by the assembler.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Branch {
    pub(crate) condition: BranchCondition,
    pub(crate) lhs: Register,
    pub(crate) rhs: Register,
}

/// One indirect jump.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IndirectJump {
    pub(crate) destination: Register,
    pub(crate) base: Register,
    pub(crate) offset: i32,
}

/// One three-register floating operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct FloatRegisters {
    pub(crate) destination: FloatRegister,
    pub(crate) lhs: FloatRegister,
    pub(crate) rhs: FloatRegister,
}

/// One two-register floating operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct FloatUnary {
    pub(crate) destination: FloatRegister,
    pub(crate) source: FloatRegister,
}

/// One floating-point load through an integer base.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct FloatLoad {
    pub(crate) destination: FloatRegister,
    pub(crate) base: Register,
    pub(crate) offset: i32,
}

/// One floating-point store through an integer base.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct FloatStore {
    pub(crate) source: FloatRegister,
    pub(crate) base: Register,
    pub(crate) offset: i32,
}

/// One floating comparison whose integer answer is zero or one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct FloatCompare {
    pub(crate) destination: Register,
    pub(crate) lhs: FloatRegister,
    pub(crate) rhs: FloatRegister,
}

/// One conversion from a floating register to an integer register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct FloatToInteger {
    pub(crate) destination: Register,
    pub(crate) source: FloatRegister,
    pub(crate) rounding: RoundingMode,
}

/// One conversion from an integer register to a floating register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IntegerToFloat {
    pub(crate) destination: FloatRegister,
    pub(crate) source: Register,
    pub(crate) rounding: RoundingMode,
}

/// One exact move from an integer register into floating-point bits.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct FloatFromIntegerBits {
    pub(crate) destination: FloatRegister,
    pub(crate) source: Register,
}

/// One named guest floating-register load.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuestFloatLoad {
    pub(crate) destination: FloatRegister,
    pub(crate) source: GuestRegister,
    pub(crate) width: Width,
}

/// One named guest floating-register store.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuestFloatStore {
    pub(crate) destination: GuestRegister,
    pub(crate) source: FloatRegister,
    pub(crate) width: Width,
}

/// One RV64 atomic read-modify-write instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Atomic {
    pub(crate) destination: Register,
    pub(crate) address: Register,
    pub(crate) source: Register,
    pub(crate) ordering: AtomicOrdering,
    pub(crate) width: Width,
}

/// The ordering bits carried in an RV64 A-extension instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum AtomicOrdering {
    Relaxed,
    Acquire,
    Release,
    AcquireRelease,
}

impl AtomicOrdering {
    #[inline]
    #[must_use]
    const fn bits(self) -> u32 {
        match self {
            Self::Relaxed => 0,
            Self::Acquire => 0b10,
            Self::Release => 0b01,
            Self::AcquireRelease => 0b11,
        }
    }
}

/// One RV64 load-reserved instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct AtomicLoadReserved {
    pub(crate) destination: Register,
    pub(crate) address: Register,
    pub(crate) ordering: AtomicOrdering,
    pub(crate) width: Width,
}

/// The byte writer for RV64GC code.
#[derive(Debug)]
pub(crate) struct Assembler<'bytes> {
    pub(crate) into: &'bytes mut [u8],
    pub(crate) written: usize,
}

impl Assembler<'_> {
    #[inline]
    pub(crate) fn word(&mut self, instruction: u32) -> Result<()> {
        let end = self
            .written
            .checked_add(instruction_bytes())
            .ok_or_else(|| error!(WriteZero, "RV64 code length overflowed"))?;
        let Some(room) = self.into.get_mut(self.written..end) else {
            bail!(
                WriteZero,
                "an RV64 record wanted four bytes past the {} it was lent",
                self.into.len()
            )
        };
        room.copy_from_slice(&instruction.to_le_bytes());
        self.written = end;
        Ok(())
    }

    #[inline]
    fn r(
        &mut self,
        registers: IntegerRegisters,
        opcode: u32,
        funct3: u32,
        funct7: u32,
    ) -> Result<()> {
        let IntegerRegisters {
            destination,
            lhs,
            rhs,
        } = registers;
        self.word(
            (funct7 << 25)
                | (rhs.bits() << 20)
                | (lhs.bits() << 15)
                | (funct3 << 12)
                | (destination.bits() << 7)
                | opcode,
        )
    }

    #[inline]
    fn i(
        &mut self,
        immediate: IntegerImmediate,
        opcode: u32,
        funct3: u32,
    ) -> Result<()> {
        let IntegerImmediate {
            destination,
            source,
            immediate,
        } = immediate;
        if !(-2048..=2047).contains(&immediate) {
            bail!(Unsupported, "an RV64 I-immediate is outside twelve bits")
        }
        self.word(
            (((immediate as u32) & 0x0fff) << 20)
                | (source.bits() << 15)
                | (funct3 << 12)
                | (destination.bits() << 7)
                | opcode,
        )
    }

    #[inline]
    fn s(&mut self, stored: IntegerStore, funct3: u32) -> Result<()> {
        let IntegerStore {
            source,
            base,
            offset,
        } = stored;
        if !(-2048..=2047).contains(&offset) {
            bail!(Unsupported, "an RV64 S-immediate is outside twelve bits")
        }
        let immediate = (offset as u32) & 0x0fff;
        self.word(
            ((immediate >> 5) << 25)
                | (source.bits() << 20)
                | (base.bits() << 15)
                | (funct3 << 12)
                | ((immediate & 0x1f) << 7)
                | 0x23,
        )
    }

    #[inline]
    fn load(&mut self, loaded: IntegerLoad, funct3: u32) -> Result<()> {
        let IntegerLoad {
            destination,
            base,
            offset,
        } = loaded;
        self.i(
            IntegerImmediate {
                destination,
                source: base,
                immediate: offset,
            },
            0x03,
            funct3,
        )
    }

    #[inline]
    pub(crate) fn nop(&mut self) -> Result<()> {
        self.addi(IntegerImmediate {
            destination: Register::Zero,
            source: Register::Zero,
            immediate: 0,
        })
    }

    #[inline]
    pub(crate) fn returns(&mut self) -> Result<()> {
        self.jalr(IndirectJump {
            destination: Register::Zero,
            base: Register::Ra,
            offset: 0,
        })
    }

    #[inline]
    pub(crate) fn trap(&mut self, refusal: u32) -> Result<()> {
        self.immediate(Immediate {
            destination: Register::A0,
            value: u64::from(refusal),
        })?;
        self.returns()
    }

    #[inline]
    pub(crate) fn fault(&mut self, refusal: u32) -> Result<()> {
        self.immediate(Immediate {
            destination: Register::A0,
            value: u64::from(refusal),
        })?;
        self.word(0x0010_0073)
    }

    #[inline]
    pub(crate) fn immediate(&mut self, placed: Immediate) -> Result<()> {
        let Immediate { destination, value } = placed;
        self.addi(IntegerImmediate {
            destination,
            source: Register::Zero,
            immediate: i32::from(((value >> 60) & 0x0f) as u8),
        })?;
        for shift in (0..=56_u32).rev().step_by(4) {
            self.slli(ShiftImmediate {
                destination,
                source: destination,
                amount: 4,
            })?;
            self.ori(IntegerImmediate {
                destination,
                source: destination,
                immediate: i32::from(((value >> shift) & 0x0f) as u8),
            })?;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn load_guest(&mut self, loaded: GuestLoad) -> Result<()> {
        let GuestLoad {
            destination,
            source,
            width,
        } = loaded;
        let word = i32::try_from(word_bytes())
            .map_err(|_| error!(Unsupported, "an RV64 word is too wide"))?;
        let offset = i32::from(source.number())
            .checked_mul(word)
            .ok_or_else(|| error!(Unsupported, "a guest slot overflowed"))?;
        match width {
            Width::Word => self.lwu(IntegerLoad {
                destination,
                base: register_file(),
                offset,
            }),
            Width::Doubleword => self.ld(IntegerLoad {
                destination,
                base: register_file(),
                offset,
            }),
        }
    }

    #[inline]
    pub(crate) fn store_guest(&mut self, stored: GuestStore) -> Result<()> {
        let GuestStore {
            destination,
            source,
            width,
        } = stored;
        let word = i32::try_from(word_bytes())
            .map_err(|_| error!(Unsupported, "an RV64 word is too wide"))?;
        let offset = i32::from(destination.number())
            .checked_mul(word)
            .ok_or_else(|| error!(Unsupported, "a guest slot overflowed"))?;
        match width {
            Width::Word => self.sw(IntegerStore {
                source,
                base: register_file(),
                offset,
            }),
            Width::Doubleword => self.sd(IntegerStore {
                source,
                base: register_file(),
                offset,
            }),
        }
    }

    #[inline]
    pub(crate) fn load_guest_float(
        &mut self,
        loaded: GuestFloatLoad,
    ) -> Result<()> {
        let GuestFloatLoad {
            destination,
            source,
            width,
        } = loaded;
        let offset = floating_offset(source)?;
        match width {
            Width::Word => self.flw(FloatLoad {
                destination,
                base: register_file(),
                offset,
            }),
            Width::Doubleword => self.fld(FloatLoad {
                destination,
                base: register_file(),
                offset,
            }),
        }
    }

    #[inline]
    pub(crate) fn store_guest_float(
        &mut self,
        stored: GuestFloatStore,
    ) -> Result<()> {
        let GuestFloatStore {
            destination,
            source,
            width,
        } = stored;
        let offset = floating_offset(destination)?;
        match width {
            Width::Word => self.fsw(FloatStore {
                source,
                base: register_file(),
                offset,
            }),
            Width::Doubleword => self.fsd(FloatStore {
                source,
                base: register_file(),
                offset,
            }),
        }
    }

    #[inline]
    pub(crate) fn add(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 0, 0)
    }

    #[inline]
    pub(crate) fn addw(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x3b, 0, 0)
    }

    #[inline]
    pub(crate) fn sub(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 0, 0x20)
    }

    #[inline]
    pub(crate) fn subw(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x3b, 0, 0x20)
    }

    #[inline]
    pub(crate) fn mul(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 0, 1)
    }

    #[inline]
    pub(crate) fn mulw(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x3b, 0, 1)
    }

    #[inline]
    pub(crate) fn mulh(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 1, 1)
    }

    #[inline]
    pub(crate) fn mulhu(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 3, 1)
    }

    #[inline]
    pub(crate) fn div(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 4, 1)
    }

    #[inline]
    pub(crate) fn divu(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 5, 1)
    }

    #[inline]
    pub(crate) fn rem(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 6, 1)
    }

    #[inline]
    pub(crate) fn remu(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 7, 1)
    }

    #[inline]
    pub(crate) fn and(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 7, 0)
    }

    #[inline]
    pub(crate) fn or(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 6, 0)
    }

    #[inline]
    pub(crate) fn xor(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 4, 0)
    }

    #[inline]
    pub(crate) fn sll(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 1, 0)
    }

    #[inline]
    pub(crate) fn sllw(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x3b, 1, 0)
    }

    #[inline]
    pub(crate) fn srl(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 5, 0)
    }

    #[inline]
    pub(crate) fn srlw(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x3b, 5, 0)
    }

    #[inline]
    pub(crate) fn sra(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 5, 0x20)
    }

    #[inline]
    pub(crate) fn sraw(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x3b, 5, 0x20)
    }

    #[inline]
    pub(crate) fn slt(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 2, 0)
    }

    #[inline]
    pub(crate) fn sltu(&mut self, operands: IntegerRegisters) -> Result<()> {
        self.r(operands, 0x33, 3, 0)
    }

    #[inline]
    pub(crate) fn addi(&mut self, operands: IntegerImmediate) -> Result<()> {
        self.i(operands, 0x13, 0)
    }

    #[inline]
    pub(crate) fn addiw(&mut self, operands: IntegerImmediate) -> Result<()> {
        self.i(operands, 0x1b, 0)
    }

    #[inline]
    pub(crate) fn andi(&mut self, operands: IntegerImmediate) -> Result<()> {
        self.i(operands, 0x13, 7)
    }

    #[inline]
    pub(crate) fn ori(&mut self, operands: IntegerImmediate) -> Result<()> {
        self.i(operands, 0x13, 6)
    }

    #[inline]
    pub(crate) fn xori(&mut self, operands: IntegerImmediate) -> Result<()> {
        self.i(operands, 0x13, 4)
    }

    #[inline]
    pub(crate) fn sltiu(&mut self, operands: IntegerImmediate) -> Result<()> {
        self.i(operands, 0x13, 3)
    }

    #[inline]
    pub(crate) fn slli(&mut self, shifted: ShiftImmediate) -> Result<()> {
        let ShiftImmediate {
            destination,
            source,
            amount,
        } = shifted;
        if amount > 63 {
            bail!(Unsupported, "an RV64 left shift exceeds its register")
        }
        self.word(
            (amount << 20)
                | (source.bits() << 15)
                | (1 << 12)
                | (destination.bits() << 7)
                | 0x13,
        )
    }

    #[inline]
    pub(crate) fn srli(&mut self, shifted: ShiftImmediate) -> Result<()> {
        let ShiftImmediate {
            destination,
            source,
            amount,
        } = shifted;
        if amount > 63 {
            bail!(Unsupported, "an RV64 right shift exceeds its register")
        }
        self.word(
            (amount << 20)
                | (source.bits() << 15)
                | (5 << 12)
                | (destination.bits() << 7)
                | 0x13,
        )
    }

    #[inline]
    pub(crate) fn srai(&mut self, shifted: ShiftImmediate) -> Result<()> {
        let ShiftImmediate {
            destination,
            source,
            amount,
        } = shifted;
        if amount > 63 {
            bail!(Unsupported, "an RV64 arithmetic shift exceeds its register")
        }
        self.word(
            ((0x400 | amount) << 20)
                | (source.bits() << 15)
                | (5 << 12)
                | (destination.bits() << 7)
                | 0x13,
        )
    }

    #[inline]
    pub(crate) fn lb(&mut self, loaded: IntegerLoad) -> Result<()> {
        self.load(loaded, 0)
    }

    #[inline]
    pub(crate) fn lh(&mut self, loaded: IntegerLoad) -> Result<()> {
        self.load(loaded, 1)
    }

    #[inline]
    pub(crate) fn lw(&mut self, loaded: IntegerLoad) -> Result<()> {
        self.load(loaded, 2)
    }

    #[inline]
    pub(crate) fn ld(&mut self, loaded: IntegerLoad) -> Result<()> {
        self.load(loaded, 3)
    }

    #[inline]
    pub(crate) fn lbu(&mut self, loaded: IntegerLoad) -> Result<()> {
        self.load(loaded, 4)
    }

    #[inline]
    pub(crate) fn lhu(&mut self, loaded: IntegerLoad) -> Result<()> {
        self.load(loaded, 5)
    }

    #[inline]
    pub(crate) fn lwu(&mut self, loaded: IntegerLoad) -> Result<()> {
        self.load(loaded, 6)
    }

    #[inline]
    pub(crate) fn sb(&mut self, stored: IntegerStore) -> Result<()> {
        self.s(stored, 0)
    }

    #[inline]
    pub(crate) fn sh(&mut self, stored: IntegerStore) -> Result<()> {
        self.s(stored, 1)
    }

    #[inline]
    pub(crate) fn sw(&mut self, stored: IntegerStore) -> Result<()> {
        self.s(stored, 2)
    }

    #[inline]
    pub(crate) fn sd(&mut self, stored: IntegerStore) -> Result<()> {
        self.s(stored, 3)
    }

    #[inline]
    pub(crate) fn jalr(&mut self, jumped: IndirectJump) -> Result<()> {
        let IndirectJump {
            destination,
            base,
            offset,
        } = jumped;
        self.i(
            IntegerImmediate {
                destination,
                source: base,
                immediate: offset,
            },
            0x67,
            0,
        )
    }

    #[inline]
    pub(crate) fn pending_jump(&mut self, link: Link) -> Result<Transfer> {
        let patch = self.written;
        let destination = match link {
            Link::No => Register::Zero,
            Link::Yes => Register::Ra,
        };
        self.word((destination.bits() << 7) | 0x6f)?;
        Ok(Transfer {
            patch,
            after: self.written,
        })
    }

    /// Leaves an AUIPC/JALR pair for an ELF PLT relocation.
    #[inline]
    pub(crate) fn pending_external_call(&mut self) -> Result<Transfer> {
        let patch = self.written;
        self.word((Register::Ra.bits() << 7) | 0x17)?;
        self.jalr(IndirectJump {
            destination: Register::Ra,
            base: Register::Ra,
            offset: 0,
        })?;
        Ok(Transfer {
            patch,
            after: self.written,
        })
    }

    /// Leaves an AUIPC/ADDI pair for an object binder to relocate together.
    #[inline]
    pub(crate) fn pending_address(
        &mut self,
        destination: Register,
    ) -> Result<Transfer> {
        let patch = self.written;
        self.word((destination.bits() << 7) | 0x17)?;
        self.addi(IntegerImmediate {
            destination,
            source: destination,
            immediate: 0,
        })?;
        Ok(Transfer {
            patch,
            after: self.written,
        })
    }

    #[inline]
    pub(crate) fn pending_branch(
        &mut self,
        branched: Branch,
    ) -> Result<Transfer> {
        let Branch {
            condition,
            lhs,
            rhs,
        } = branched;
        // Invert the relation and skip a JAL when the original condition is
        // false. The relocatable JAL reaches beyond the B-type +/-4 KiB range
        // without reserving a scratch register or changing fallthrough state.
        self.word(
            (rhs.bits() << 20)
                | (lhs.bits() << 15)
                | ((condition.funct3() ^ 1) << 12)
                | (4 << 8)
                | 0x63,
        )?;
        self.pending_jump(Link::No)
    }

    #[inline]
    pub(crate) fn resolve(&mut self, resolved: Resolved) -> Result<()> {
        let Resolved { transfer, landing } = resolved;
        let end = transfer
            .patch
            .checked_add(instruction_bytes())
            .ok_or_else(|| error!(InvalidData, "an RV64 branch wraps"))?;
        let Some(bytes) = self.into.get_mut(transfer.patch..end) else {
            bail!(InvalidData, "an RV64 branch patch lies outside its code")
        };
        let instruction =
            u32::from_le_bytes(bytes.try_into().map_err(|_| {
                error!(InvalidData, "an RV64 branch instruction is torn")
            })?);
        let from = i64::try_from(transfer.patch).map_err(|_| {
            error!(Unsupported, "an RV64 branch origin is too wide")
        })?;
        let to = i64::try_from(landing).map_err(|_| {
            error!(Unsupported, "an RV64 branch landing is too wide")
        })?;
        let displacement = to.checked_sub(from).ok_or_else(|| {
            error!(Unsupported, "an RV64 branch distance overflowed")
        })?;
        if displacement & 1 != 0 {
            bail!(
                InvalidData,
                "an RV64 branch landing is not halfword aligned"
            )
        }
        let opcode = instruction & 0x7f;
        let patched = match opcode {
            0x6f => {
                if !(-(1_i64 << 20)..=(1_i64 << 20) - 2).contains(&displacement)
                {
                    bail!(Unsupported, "an RV64 JAL target is out of range")
                }
                let immediate = displacement as u32;
                (instruction & 0x0000_0fff)
                    | (((immediate >> 20) & 0x1) << 31)
                    | (((immediate >> 1) & 0x03ff) << 21)
                    | (((immediate >> 11) & 0x1) << 20)
                    | (((immediate >> 12) & 0x00ff) << 12)
            }
            0x63 => {
                if !(-4096..=4094).contains(&displacement) {
                    bail!(
                        Unsupported,
                        "an RV64 conditional target is out of range"
                    )
                }
                let immediate = displacement as u32;
                (instruction & 0x01ff_f07f)
                    | (((immediate >> 12) & 0x1) << 31)
                    | (((immediate >> 5) & 0x3f) << 25)
                    | (((immediate >> 1) & 0x0f) << 8)
                    | (((immediate >> 11) & 0x1) << 7)
            }
            _ => {
                bail!(InvalidData, "an RV64 transfer is neither branch nor JAL")
            }
        };
        bytes.copy_from_slice(&patched.to_le_bytes());
        Ok(())
    }

    #[inline]
    fn float_r(
        &mut self,
        registers: FloatRegisters,
        funct7: u32,
        rounding: RoundingMode,
    ) -> Result<()> {
        let FloatRegisters {
            destination,
            lhs,
            rhs,
        } = registers;
        self.word(
            (funct7 << 25)
                | (rhs.bits() << 20)
                | (lhs.bits() << 15)
                | (rounding.bits() << 12)
                | (destination.bits() << 7)
                | 0x53,
        )
    }

    #[inline]
    fn float_unary(
        &mut self,
        unary: FloatUnary,
        funct7: u32,
        source_kind: u32,
        rounding: RoundingMode,
    ) -> Result<()> {
        let FloatUnary {
            destination,
            source,
        } = unary;
        self.word(
            (funct7 << 25)
                | (source_kind << 20)
                | (source.bits() << 15)
                | (rounding.bits() << 12)
                | (destination.bits() << 7)
                | 0x53,
        )
    }

    #[inline]
    pub(crate) fn flw(&mut self, loaded: FloatLoad) -> Result<()> {
        self.float_load(loaded, 2)
    }

    #[inline]
    pub(crate) fn fld(&mut self, loaded: FloatLoad) -> Result<()> {
        self.float_load(loaded, 3)
    }

    #[inline]
    fn float_load(&mut self, loaded: FloatLoad, funct3: u32) -> Result<()> {
        let FloatLoad {
            destination,
            base,
            offset,
        } = loaded;
        if !(-2048..=2047).contains(&offset) {
            bail!(
                Unsupported,
                "an RV64 floating load offset is outside twelve bits"
            )
        }
        self.word(
            (((offset as u32) & 0x0fff) << 20)
                | (base.bits() << 15)
                | (funct3 << 12)
                | (destination.bits() << 7)
                | 0x07,
        )
    }

    #[inline]
    pub(crate) fn fsw(&mut self, stored: FloatStore) -> Result<()> {
        self.float_store(stored, 2)
    }

    #[inline]
    pub(crate) fn fsd(&mut self, stored: FloatStore) -> Result<()> {
        self.float_store(stored, 3)
    }

    #[inline]
    fn float_store(&mut self, stored: FloatStore, funct3: u32) -> Result<()> {
        let FloatStore {
            source,
            base,
            offset,
        } = stored;
        if !(-2048..=2047).contains(&offset) {
            bail!(
                Unsupported,
                "an RV64 floating store offset is outside twelve bits"
            )
        }
        let immediate = (offset as u32) & 0x0fff;
        self.word(
            ((immediate >> 5) << 25)
                | (source.bits() << 20)
                | (base.bits() << 15)
                | (funct3 << 12)
                | ((immediate & 0x1f) << 7)
                | 0x27,
        )
    }

    #[inline]
    pub(crate) fn fadd_s(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x00, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fadd_d(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x01, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fsub_s(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x04, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fsub_d(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x05, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fmul_s(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x08, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fmul_d(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x09, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fdiv_s(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x0c, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fdiv_d(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x0d, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fsqrt_s(&mut self, unary: FloatUnary) -> Result<()> {
        self.float_unary(unary, 0x2c, 0, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fsqrt_d(&mut self, unary: FloatUnary) -> Result<()> {
        self.float_unary(unary, 0x2d, 0, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fsgnj_s(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x10, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fsgnj_d(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x11, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fsgnjn_s(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x10, RoundingMode::TowardZero)
    }

    #[inline]
    pub(crate) fn fsgnjn_d(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x11, RoundingMode::TowardZero)
    }

    #[inline]
    pub(crate) fn fsgnjx_s(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x10, RoundingMode::Down)
    }

    #[inline]
    pub(crate) fn fsgnjx_d(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x11, RoundingMode::Down)
    }

    #[inline]
    pub(crate) fn fmin_s(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x14, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fmin_d(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x15, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fmax_s(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x14, RoundingMode::TowardZero)
    }

    #[inline]
    pub(crate) fn fmax_d(&mut self, registers: FloatRegisters) -> Result<()> {
        self.float_r(registers, 0x15, RoundingMode::TowardZero)
    }

    #[inline]
    pub(crate) fn fcvt_s_d(&mut self, unary: FloatUnary) -> Result<()> {
        self.float_unary(unary, 0x20, 1, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fcvt_d_s(&mut self, unary: FloatUnary) -> Result<()> {
        self.float_unary(unary, 0x21, 0, RoundingMode::NearestEven)
    }

    #[inline]
    pub(crate) fn fmv_w_x(
        &mut self,
        moved: FloatFromIntegerBits,
    ) -> Result<()> {
        let FloatFromIntegerBits {
            destination,
            source,
        } = moved;
        self.word(
            (0x78 << 25)
                | (source.bits() << 15)
                | (destination.bits() << 7)
                | 0x53,
        )
    }

    #[inline]
    pub(crate) fn fmv_d_x(
        &mut self,
        moved: FloatFromIntegerBits,
    ) -> Result<()> {
        let FloatFromIntegerBits {
            destination,
            source,
        } = moved;
        self.word(
            (0x79 << 25)
                | (source.bits() << 15)
                | (destination.bits() << 7)
                | 0x53,
        )
    }

    #[inline]
    fn integer_to_float(
        &mut self,
        converted: IntegerToFloat,
        funct7: u32,
        source_kind: u32,
    ) -> Result<()> {
        let IntegerToFloat {
            destination,
            source,
            rounding,
        } = converted;
        self.word(
            (funct7 << 25)
                | (source_kind << 20)
                | (source.bits() << 15)
                | (rounding.bits() << 12)
                | (destination.bits() << 7)
                | 0x53,
        )
    }

    #[inline]
    pub(crate) fn fcvt_s_w(&mut self, converted: IntegerToFloat) -> Result<()> {
        self.integer_to_float(converted, 0x68, 0)
    }

    #[inline]
    pub(crate) fn fcvt_s_wu(
        &mut self,
        converted: IntegerToFloat,
    ) -> Result<()> {
        self.integer_to_float(converted, 0x68, 1)
    }

    #[inline]
    pub(crate) fn fcvt_s_l(&mut self, converted: IntegerToFloat) -> Result<()> {
        self.integer_to_float(converted, 0x68, 2)
    }

    #[inline]
    pub(crate) fn fcvt_s_lu(
        &mut self,
        converted: IntegerToFloat,
    ) -> Result<()> {
        self.integer_to_float(converted, 0x68, 3)
    }

    #[inline]
    pub(crate) fn fcvt_d_w(&mut self, converted: IntegerToFloat) -> Result<()> {
        self.integer_to_float(converted, 0x69, 0)
    }

    #[inline]
    pub(crate) fn fcvt_d_wu(
        &mut self,
        converted: IntegerToFloat,
    ) -> Result<()> {
        self.integer_to_float(converted, 0x69, 1)
    }

    #[inline]
    pub(crate) fn fcvt_d_l(&mut self, converted: IntegerToFloat) -> Result<()> {
        self.integer_to_float(converted, 0x69, 2)
    }

    #[inline]
    pub(crate) fn fcvt_d_lu(
        &mut self,
        converted: IntegerToFloat,
    ) -> Result<()> {
        self.integer_to_float(converted, 0x69, 3)
    }

    #[inline]
    fn float_to_integer(
        &mut self,
        converted: FloatToInteger,
        funct7: u32,
        destination_kind: u32,
    ) -> Result<()> {
        let FloatToInteger {
            destination,
            source,
            rounding,
        } = converted;
        self.word(
            (funct7 << 25)
                | (destination_kind << 20)
                | (source.bits() << 15)
                | (rounding.bits() << 12)
                | (destination.bits() << 7)
                | 0x53,
        )
    }

    #[inline]
    pub(crate) fn fcvt_w_s(&mut self, converted: FloatToInteger) -> Result<()> {
        self.float_to_integer(converted, 0x60, 0)
    }

    #[inline]
    pub(crate) fn fcvt_wu_s(
        &mut self,
        converted: FloatToInteger,
    ) -> Result<()> {
        self.float_to_integer(converted, 0x60, 1)
    }

    #[inline]
    pub(crate) fn fcvt_l_s(&mut self, converted: FloatToInteger) -> Result<()> {
        self.float_to_integer(converted, 0x60, 2)
    }

    #[inline]
    pub(crate) fn fcvt_lu_s(
        &mut self,
        converted: FloatToInteger,
    ) -> Result<()> {
        self.float_to_integer(converted, 0x60, 3)
    }

    #[inline]
    pub(crate) fn fcvt_w_d(&mut self, converted: FloatToInteger) -> Result<()> {
        self.float_to_integer(converted, 0x61, 0)
    }

    #[inline]
    pub(crate) fn fcvt_wu_d(
        &mut self,
        converted: FloatToInteger,
    ) -> Result<()> {
        self.float_to_integer(converted, 0x61, 1)
    }

    #[inline]
    pub(crate) fn fcvt_l_d(&mut self, converted: FloatToInteger) -> Result<()> {
        self.float_to_integer(converted, 0x61, 2)
    }

    #[inline]
    pub(crate) fn fcvt_lu_d(
        &mut self,
        converted: FloatToInteger,
    ) -> Result<()> {
        self.float_to_integer(converted, 0x61, 3)
    }

    #[inline]
    fn float_compare(
        &mut self,
        compared: FloatCompare,
        funct7: u32,
        funct3: u32,
    ) -> Result<()> {
        let FloatCompare {
            destination,
            lhs,
            rhs,
        } = compared;
        self.word(
            (funct7 << 25)
                | (rhs.bits() << 20)
                | (lhs.bits() << 15)
                | (funct3 << 12)
                | (destination.bits() << 7)
                | 0x53,
        )
    }

    #[inline]
    pub(crate) fn feq_s(&mut self, compared: FloatCompare) -> Result<()> {
        self.float_compare(compared, 0x50, 2)
    }

    #[inline]
    pub(crate) fn flt_s(&mut self, compared: FloatCompare) -> Result<()> {
        self.float_compare(compared, 0x50, 1)
    }

    #[inline]
    pub(crate) fn fle_s(&mut self, compared: FloatCompare) -> Result<()> {
        self.float_compare(compared, 0x50, 0)
    }

    #[inline]
    pub(crate) fn feq_d(&mut self, compared: FloatCompare) -> Result<()> {
        self.float_compare(compared, 0x51, 2)
    }

    #[inline]
    pub(crate) fn flt_d(&mut self, compared: FloatCompare) -> Result<()> {
        self.float_compare(compared, 0x51, 1)
    }

    #[inline]
    pub(crate) fn fle_d(&mut self, compared: FloatCompare) -> Result<()> {
        self.float_compare(compared, 0x51, 0)
    }

    #[inline]
    fn atomic(&mut self, atomic: Atomic, operation: u32) -> Result<()> {
        let Atomic {
            destination,
            address,
            source,
            ordering,
            width,
        } = atomic;
        let funct3 = match width {
            Width::Word => 2,
            Width::Doubleword => 3,
        };
        self.word(
            (operation << 27)
                | (ordering.bits() << 25)
                | (source.bits() << 20)
                | (address.bits() << 15)
                | (funct3 << 12)
                | (destination.bits() << 7)
                | 0x2f,
        )
    }

    #[inline]
    pub(crate) fn amoadd(&mut self, atomic: Atomic) -> Result<()> {
        self.atomic(atomic, 0x00)
    }

    #[inline]
    pub(crate) fn amoswap(&mut self, atomic: Atomic) -> Result<()> {
        self.atomic(atomic, 0x01)
    }

    #[inline]
    pub(crate) fn amoxor(&mut self, atomic: Atomic) -> Result<()> {
        self.atomic(atomic, 0x04)
    }

    #[inline]
    pub(crate) fn amoor(&mut self, atomic: Atomic) -> Result<()> {
        self.atomic(atomic, 0x08)
    }

    #[inline]
    pub(crate) fn amoand(&mut self, atomic: Atomic) -> Result<()> {
        self.atomic(atomic, 0x0c)
    }

    #[inline]
    pub(crate) fn amomin(&mut self, atomic: Atomic) -> Result<()> {
        self.atomic(atomic, 0x10)
    }

    #[inline]
    pub(crate) fn amomax(&mut self, atomic: Atomic) -> Result<()> {
        self.atomic(atomic, 0x14)
    }

    #[inline]
    pub(crate) fn amominu(&mut self, atomic: Atomic) -> Result<()> {
        self.atomic(atomic, 0x18)
    }

    #[inline]
    pub(crate) fn amomaxu(&mut self, atomic: Atomic) -> Result<()> {
        self.atomic(atomic, 0x1c)
    }

    #[inline]
    pub(crate) fn load_reserved(
        &mut self,
        reserved: AtomicLoadReserved,
    ) -> Result<()> {
        let AtomicLoadReserved {
            destination,
            address,
            ordering,
            width,
        } = reserved;
        self.atomic(
            Atomic {
                destination,
                address,
                source: Register::Zero,
                ordering,
                width,
            },
            0x02,
        )
    }

    #[inline]
    pub(crate) fn store_conditional(&mut self, atomic: Atomic) -> Result<()> {
        self.atomic(atomic, 0x03)
    }

    #[inline]
    pub(crate) fn fence(&mut self) -> Result<()> {
        self.word(0x0ff0_000f)
    }
}

#[inline]
#[must_use]
pub(crate) const fn register_file() -> Register {
    Register::S1
}

#[inline]
#[must_use]
pub(crate) const fn linear_memory() -> Register {
    Register::S2
}

#[inline]
#[must_use]
pub(crate) const fn scratch() -> Register {
    Register::T0
}

#[inline]
#[must_use]
pub(crate) const fn second_scratch() -> Register {
    Register::T1
}

#[inline]
#[must_use]
pub(crate) const fn third_scratch() -> Register {
    Register::T2
}

#[inline]
#[must_use]
pub(crate) const fn fourth_scratch() -> Register {
    Register::T3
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
#[must_use]
pub(crate) const fn instruction_bytes() -> usize {
    mem::size_of::<u32>()
}

#[inline]
pub(crate) fn floating_offset(register: GuestRegister) -> Result<i32> {
    let bytes = Region::Floating
        .offset()
        .checked_add(usize::from(register.number()) * word_bytes())
        .ok_or_else(|| {
            error!(Unsupported, "a floating slot offset overflowed")
        })?;
    i32::try_from(bytes)
        .map_err(|_| error!(Unsupported, "a floating slot offset is too wide"))
}

#[inline]
pub(crate) fn vector_offset(register: GuestRegister) -> Result<i32> {
    let bytes = Region::Vector
        .offset()
        .checked_add(usize::from(register.number()) * vector_bytes())
        .ok_or_else(|| {
            error!(Unsupported, "a vector slot offset overflowed")
        })?;
    i32::try_from(bytes)
        .map_err(|_| error!(Unsupported, "a vector slot offset is too wide"))
}
