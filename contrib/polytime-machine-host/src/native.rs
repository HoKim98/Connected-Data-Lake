//! The machine that compiles a record into host instructions.
//!
//! Handed over from `contrib/polytime-backend-jit`, where the register cache
//! and the entry contract below are that backend's `src/lower.rs` and its
//! `src/image.rs`, and the assembler is its `src/encode.rs`. Emission is
//! ruled to be the machine's work, so they live here;
//! what the backend kept is the decision of which records to open and when.
//!
//! What a body is entered with is fixed, and every part of it is chosen so a
//! body that enters nothing needs no prologue at all:
//!
//! * the guest register file is entered through `rdi`,
//! * the guest linear memory through `rsi`,
//! * a status is answered in `eax`,
//! * every host register a guest register is held in is caller-saved, so a body
//!   owes its caller nothing and never has to save one,
//! * a host operation is reached through a pointer the file carries, at the
//!   slot [`NativeMachineOptions::host_dispatch_slot`] names, because it is the
//!   one address that is not known when the body is emitted.
//!
//! A guest register is held in a host register only for as long as one
//! straight run lasts. A landing, a transfer or an entry into anything ends
//! the run and writes every held register back, which is what makes a second
//! read of a guest register inside one run cost nothing.

use ::polyasm_format::ir::Program;
use ::polyasm_format::{
    access::{AddressFamily, Direction, Value},
    bank::Bank,
    executable::{ByteOrder, Opcode},
    ir::Step,
};
use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::{Emitter, Machine},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{ShortPrimitive, UnsignedPrimitive},
};

pub use crate::consts::SAVES_NOTHING;
use crate::{
    consts::{
        ADD_EXTENSION, ADDRESSED_BYTES, AND_EXTENSION, DOUBLE_SIGN_MASK, FLOOR,
        NEGATE_EXTENSION, NOT_EXTENSION, OR_EXTENSION, PAIRED_HIGH_HALF,
        PAIRED_OPERAND, POINTER_BYTES, ROTATE_LEFT_EXTENSION,
        ROTATE_RIGHT_EXTENSION, SAVED_BANK_FIRST, SAVED_BANK_WIDTH,
        SCAN_ANSWER_FOR_ZERO, SELECTED_REGISTERS, SELECTIONS_PER_STEP,
        SHIFT_COUNT, SHIFT_LEFT_EXTENSION, SHIFT_RIGHT_ARITHMETIC_EXTENSION,
        SHIFT_RIGHT_LOGICAL_EXTENSION, SINGLE_SIGN_MASK, SUBTRACT_EXTENSION,
        VECTOR_BYTES, VECTOR_OPERAND, VECTOR_SCRATCH, WORD_BYTES,
        XOR_EXTENSION,
    },
    encode::{
        Assembler, Condition, Entry, FLOAT_MASK, FLOAT_OPERAND, FLOAT_SCRATCH,
        FRAME, GUEST_STACK_POINTER, HELD, HOST_CALL_ORDINAL, INDIRECT_ARGUMENT,
        Kind, Packed, SCRATCH, Transfer, Width,
    },
    options::NativeMachineOptions,
};

/// Answers the width and signedness one load or store tag carries.
///
/// What an opcode touches is `polyasm_format`'s answer and is read from it
/// rather than derived here from the tag's position in the registry's run.
/// Deriving it is a second statement of that layout, and it would have gone
/// quietly wrong the first time the run grew, which it since has.
///
/// Which answers this backend acts on stays its own. Only the families whose
/// address is a base register and a four-byte displacement are answered: a
/// guarded access carries a bound this backend has no register to compare
/// against, and an eight-byte address is not one its addressing modes form,
/// so both are refused rather than guessed at.
pub fn access(opcode: Opcode) -> Option<(Direction, Width, Bank)> {
    let shape = ::polyasm_format::access::access(opcode).filter(|shape| {
        shape.atomic.is_none()
            && shape.address_bytes == ADDRESSED_BYTES
            && !matches!(shape.family, AddressFamily::Guarded)
            && !matches!(shape.order, Some(ByteOrder::Big))
    })?;
    let bank = match shape.value {
        Value::Integer { .. } => Bank::Integer,
        Value::Float => Bank::Float,
        Value::Vector {
            lane_bytes,
            lane_register_bytes,
            ..
        } if lane_bytes == lane_register_bytes
            && shape.width == VECTOR_BYTES =>
        {
            Bank::Vector
        }
        Value::Vector { .. } => return None,
    };
    Some((
        shape.direction,
        Width {
            bytes: shape.width,
            signed: matches!(shape.value, Value::Integer { signed: true }),
        },
        bank,
    ))
}

/// Answers the comparison one branch tag carries.
///
/// The answer names the condition, whether a second register is read, and
/// whether a constant is compared against.
pub fn comparison(opcode: Opcode) -> Option<(Condition, bool, bool)> {
    Some(match opcode {
        Opcode::BrIf => (Condition::NotZero, false, false),
        Opcode::BrIfNot => (Condition::Zero, false, false),
        Opcode::BrIfXeq32 | Opcode::BrIfXeq64 => (Condition::Zero, true, false),
        Opcode::BrIfXneq32 | Opcode::BrIfXneq64 => {
            (Condition::NotZero, true, false)
        }
        Opcode::BrIfXult32 | Opcode::BrIfXult64 => {
            (Condition::Below, true, false)
        }
        Opcode::BrIfXulteq32 | Opcode::BrIfXulteq64 => {
            (Condition::BelowOrEqual, true, false)
        }
        Opcode::BrIfXslt32 | Opcode::BrIfXslt64 => {
            (Condition::Less, true, false)
        }
        Opcode::BrIfXslteq32 | Opcode::BrIfXslteq64 => {
            (Condition::LessOrEqual, true, false)
        }
        Opcode::BrIfXeq32I8
        | Opcode::BrIfXeq32I32
        | Opcode::BrIfXeq64I8
        | Opcode::BrIfXeq64I32 => (Condition::Zero, false, true),
        Opcode::BrIfXneq32I8
        | Opcode::BrIfXneq32I32
        | Opcode::BrIfXneq64I8
        | Opcode::BrIfXneq64I32 => (Condition::NotZero, false, true),
        Opcode::BrIfXult32U8
        | Opcode::BrIfXult32U32
        | Opcode::BrIfXult64U8
        | Opcode::BrIfXult64U32 => (Condition::Below, false, true),
        Opcode::BrIfXulteq32U8
        | Opcode::BrIfXulteq32U32
        | Opcode::BrIfXulteq64U8
        | Opcode::BrIfXulteq64U32 => (Condition::BelowOrEqual, false, true),
        Opcode::BrIfXugt32U8
        | Opcode::BrIfXugt32U32
        | Opcode::BrIfXugt64U8
        | Opcode::BrIfXugt64U32 => (Condition::Above, false, true),
        Opcode::BrIfXugteq32U8
        | Opcode::BrIfXugteq32U32
        | Opcode::BrIfXugteq64U8
        | Opcode::BrIfXugteq64U32 => (Condition::AboveOrEqual, false, true),
        Opcode::BrIfXslt32I8
        | Opcode::BrIfXslt32I32
        | Opcode::BrIfXslt64I8
        | Opcode::BrIfXslt64I32 => (Condition::Less, false, true),
        Opcode::BrIfXslteq32I8
        | Opcode::BrIfXslteq32I32
        | Opcode::BrIfXslteq64I8
        | Opcode::BrIfXslteq64I32 => (Condition::LessOrEqual, false, true),
        Opcode::BrIfXsgt32I8
        | Opcode::BrIfXsgt32I32
        | Opcode::BrIfXsgt64I8
        | Opcode::BrIfXsgt64I32 => (Condition::Greater, false, true),
        Opcode::BrIfXsgteq32I8
        | Opcode::BrIfXsgteq32I32
        | Opcode::BrIfXsgteq64I8
        | Opcode::BrIfXsgteq64I32 => (Condition::GreaterOrEqual, false, true),
        _ => return None,
    })
}

/// Answers whether one step means the whole sixty-four-bit register.
///
/// Every PolyASM arithmetic opcode is spelled at one of two widths and the
/// narrow one is not a subset: it answers a thirty-two-bit result, and this
/// machine emits that as the narrow operand size so the register's upper half
/// is cleared. A step this table does not name is emitted wide, which is what
/// the sixty-four-bit spellings and the address arithmetic want.
const fn wide(opcode: Opcode) -> bool {
    !matches!(
        opcode,
        Opcode::Xadd32
            | Opcode::Xsub32
            | Opcode::XMul32
            | Opcode::XBand32
            | Opcode::XBor32
            | Opcode::XBxor32
            | Opcode::Xshl32
            | Opcode::Xshr32S
            | Opcode::Xshr32U
            | Opcode::Xrotl32
            | Opcode::Xrotr32
            | Opcode::XDiv32S
            | Opcode::XDiv32U
            | Opcode::XRem32S
            | Opcode::XRem32U
            | Opcode::Xmin32S
            | Opcode::Xmin32U
            | Opcode::Xmax32S
            | Opcode::Xmax32U
            | Opcode::Xeq32
            | Opcode::Xneq32
            | Opcode::Xslt32
            | Opcode::Xslteq32
            | Opcode::Xult32
            | Opcode::Xulteq32
            | Opcode::Xadd32U8
            | Opcode::Xadd32U32
            | Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xband32S8
            | Opcode::Xband32S32
            | Opcode::Xbor32S8
            | Opcode::Xbor32S32
            | Opcode::Xbxor32S8
            | Opcode::Xbxor32S32
            | Opcode::Xmul32S8
            | Opcode::Xmul32S32
            | Opcode::Xshl32U6
            | Opcode::Xshr32SU6
            | Opcode::Xshr32UU6
            | Opcode::Xclz32
            | Opcode::Xctz32
            | Opcode::Xpopcnt32
            | Opcode::XAbs32
            | Opcode::XBnot32
            | Opcode::Xneg32
            | Opcode::Bswap32
            | Opcode::XSelect32
            | Opcode::Xmadd32
            | Opcode::FConst32
    )
}

/// What one floating step with two operands and a floating answer is.
///
/// The byte is the architecture's second opcode byte and the flag the
/// precision, which together are the whole of what the encoder needs.
const fn floating_arithmetic(opcode: Opcode) -> Option<(u8, bool)> {
    Some(match opcode {
        Opcode::Fadd32 => (0x58, false),
        Opcode::Fadd64 => (0x58, true),
        Opcode::Fsub32 => (0x5c, false),
        Opcode::Fsub64 => (0x5c, true),
        Opcode::Fmul32 => (0x59, false),
        Opcode::Fmul64 => (0x59, true),
        Opcode::Fdiv32 => (0x5e, false),
        Opcode::Fdiv64 => (0x5e, true),
        _ => return None,
    })
}

/// What one floating comparison answers, and at which precision.
///
/// A floating comparison writes an *integer* register, which is the one place
/// a step reads one bank and writes the other, and why the bank cannot be one
/// answer per opcode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ordering {
    /// Equal, and neither operand a value that is not a number.
    Equal,
    /// Not equal, or either operand not a number.
    NotEqual,
    /// Ordered, by this condition read with the operands exchanged.
    ///
    /// The exchange is what makes "not a number" answer false: an unordered
    /// comparison sets carry, zero and parity together, and the two
    /// conditions named here are exactly the two that are false when carry is
    /// set. Reading the operands in their written order and asking for
    /// "below" instead would answer true for a value that is not a number.
    Ordered(Condition),
}

/// Answers what one floating comparison is, and at which precision.
const fn floating_comparison(opcode: Opcode) -> Option<(Ordering, bool)> {
    Some(match opcode {
        Opcode::Feq32 => (Ordering::Equal, false),
        Opcode::Feq64 => (Ordering::Equal, true),
        Opcode::Fneq32 => (Ordering::NotEqual, false),
        Opcode::Fneq64 => (Ordering::NotEqual, true),
        Opcode::Flt32 => (Ordering::Ordered(Condition::Above), false),
        Opcode::Flt64 => (Ordering::Ordered(Condition::Above), true),
        Opcode::Flteq32 => (Ordering::Ordered(Condition::AboveOrEqual), false),
        Opcode::Flteq64 => (Ordering::Ordered(Condition::AboveOrEqual), true),
        _ => return None,
    })
}

/// What one floating step with a single operand does.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Single {
    /// The bits are masked by this pattern, through this bitwise opcode byte.
    Masked(u8, u64),
    /// One floating instruction, named by its second opcode byte.
    Arithmetic(u8),
    /// The value is rounded, by this rounding immediate.
    Rounded(u8),
    /// The precision changes, and `wide` names the *source*'s.
    Reprecision,
    /// An integer of this width becomes a number.
    FromInteger(bool),
    /// A number becomes an integer of this width, towards zero.
    ToInteger(bool),
    /// The bits of an integer register become a floating one's, unchanged.
    FromBits,
    /// The bits of a floating register become an integer one's, unchanged.
    ToBits,
}

/// Answers what one single-operand floating step does, and at which
/// precision.
///
/// The precision is the *floating* side's at every spelling, so a conversion
/// carries the integer width inside the answer instead: the two are
/// independent, and a thirty-two-bit integer becomes either precision.
const fn floating_single(opcode: Opcode) -> Option<(Single, bool)> {
    Some(match opcode {
        Opcode::Fabs32 => (Single::Masked(0x54, !SINGLE_SIGN_MASK), false),
        Opcode::Fabs64 => (Single::Masked(0x54, !DOUBLE_SIGN_MASK), true),
        Opcode::Fneg32 => (Single::Masked(0x57, SINGLE_SIGN_MASK), false),
        Opcode::Fneg64 => (Single::Masked(0x57, DOUBLE_SIGN_MASK), true),
        Opcode::Fsqrt32 => (Single::Arithmetic(0x51), false),
        Opcode::Fsqrt64 => (Single::Arithmetic(0x51), true),
        Opcode::Fnearest32 => (Single::Rounded(0b1000), false),
        Opcode::Fnearest64 => (Single::Rounded(0b1000), true),
        Opcode::Ffloor32 => (Single::Rounded(0b1001), false),
        Opcode::Ffloor64 => (Single::Rounded(0b1001), true),
        Opcode::Fceil32 => (Single::Rounded(0b1010), false),
        Opcode::Fceil64 => (Single::Rounded(0b1010), true),
        Opcode::Ftrunc32 => (Single::Rounded(0b1011), false),
        Opcode::Ftrunc64 => (Single::Rounded(0b1011), true),
        Opcode::F32FromF64 => (Single::Reprecision, true),
        Opcode::F64FromF32 => (Single::Reprecision, false),
        Opcode::F32FromX32S => (Single::FromInteger(false), false),
        Opcode::F32FromX64S => (Single::FromInteger(true), false),
        Opcode::F64FromX32S => (Single::FromInteger(false), true),
        Opcode::F64FromX64S => (Single::FromInteger(true), true),
        Opcode::X32FromF32S => (Single::ToInteger(false), false),
        Opcode::X64FromF32S => (Single::ToInteger(true), false),
        Opcode::X32FromF64S => (Single::ToInteger(false), true),
        Opcode::X64FromF64S => (Single::ToInteger(true), true),
        Opcode::BitcastFloatFromInt32 => (Single::FromBits, false),
        Opcode::BitcastFloatFromInt64 => (Single::FromBits, true),
        Opcode::BitcastIntFromFloat32 => (Single::ToBits, false),
        Opcode::BitcastIntFromFloat64 => (Single::ToBits, true),
        _ => return None,
    })
}

/// Answers whether one step is a high-half multiply, and whether it is signed.
const fn high_multiply(opcode: Opcode) -> Option<bool> {
    Some(match opcode {
        Opcode::XMulHi64S => true,
        Opcode::XMulHi64U => false,
        _ => return None,
    })
}

/// Answers whether one step is a division, and which half of one it answers.
///
/// The first flag names the remainder rather than the quotient and the second
/// a signed division, because the encoding needs
/// both and the opcode is the only thing that says either.
const fn division(opcode: Opcode) -> Option<(bool, bool)> {
    Some(match opcode {
        Opcode::XDiv32S | Opcode::XDiv64S => (false, true),
        Opcode::XDiv32U | Opcode::XDiv64U => (false, false),
        Opcode::XRem32S | Opcode::XRem64S => (true, true),
        Opcode::XRem32U | Opcode::XRem64U => (true, false),
        _ => return None,
    })
}

/// Answers the group-two extension digit one register-counted shift spells.
const fn variable_shift(opcode: Opcode) -> Option<u8> {
    Some(match opcode {
        Opcode::Xshl32 | Opcode::Xshl64 => SHIFT_LEFT_EXTENSION,
        Opcode::Xshr32U | Opcode::Xshr64U => SHIFT_RIGHT_LOGICAL_EXTENSION,
        Opcode::Xshr32S | Opcode::Xshr64S => SHIFT_RIGHT_ARITHMETIC_EXTENSION,
        Opcode::Xrotl32 | Opcode::Xrotl64 => ROTATE_LEFT_EXTENSION,
        Opcode::Xrotr32 | Opcode::Xrotr64 => ROTATE_RIGHT_EXTENSION,
        _ => return None,
    })
}

/// Answers which condition takes the second operand of a smallest-or-largest
/// step.
///
/// The destination already holds the first operand by the time this is used,
/// so the condition is the one under which the first loses: a smallest takes
/// the second when the first is the larger of the two, and a largest when it
/// is the smaller.
const fn extremum(opcode: Opcode) -> Option<Condition> {
    Some(match opcode {
        Opcode::Xmin32S | Opcode::Xmin64S => Condition::Greater,
        Opcode::Xmin32U | Opcode::Xmin64U => Condition::Above,
        Opcode::Xmax32S | Opcode::Xmax64S => Condition::Less,
        Opcode::Xmax32U | Opcode::Xmax64U => Condition::Below,
        _ => return None,
    })
}

/// Answers how many bits one bit-counting step counts over.
const fn counted_bits(opcode: Opcode) -> Option<i64> {
    Some(match opcode {
        Opcode::Xclz32 | Opcode::Xctz32 | Opcode::Xpopcnt32 => 32,
        Opcode::Xclz64 | Opcode::Xctz64 | Opcode::Xpopcnt64 => 64,
        _ => return None,
    })
}

/// One guest register a host register is currently standing for.
///
/// The two facts travel together because neither means anything without the
/// other: a slot that holds nothing has nothing to write back, so the whole
/// pair is one [`Option`], with no value beside a flag.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Held {
    /// Whether the host register is written since it is loaded.
    dirty: bool,

    /// The guest register the host register stands for.
    guest: u8,
}

/// The host registers a guest register is held in, while a run lasts.
#[derive(Copy, Clone, Debug)]
struct Cache {
    held: usize,
    next: usize,
    slots: [Option<Held>; HELD.len()],
}

impl Cache {
    /// Clamps the requested width into what this host can actually hold.
    ///
    /// Below `FLOOR` the cache cannot spell a three-operand step at all, so a
    /// machine that answered fewer is held to three rather than being allowed
    /// to refuse almost every step. Above [`HELD`]'s length there are no
    /// more host registers to give, so the request is truncated instead of
    /// indexing past the table. Both clamps are silent because neither is a
    /// caller error: the capability answer is a statement about a machine,
    /// not a request this code could grant.
    const fn new(held: usize) -> Self {
        Self {
            held: if held < FLOOR {
                FLOOR
            } else if held > HELD.len() {
                HELD.len()
            } else {
                held
            },
            next: 0,
            slots: [None; HELD.len()],
        }
    }

    /// Answers the host register one cache slot stands for.
    ///
    /// The table is a fixed array and every slot this cache names is inside
    /// it, so a slot past its end is a refusal, and never a trap.
    fn host(slot: usize) -> Result<u8> {
        HELD.get(slot)
            .copied()
            .ok_or_else(|| error!(StorageFull, "no host register holds {slot}"))
    }

    /// Answers one cache slot for writing.
    fn slot_mut(&mut self, slot: usize) -> Result<&mut Option<Held>> {
        self.slots
            .get_mut(slot)
            .ok_or_else(|| error!(StorageFull, "this cache has no slot {slot}"))
    }

    /// Finds which host register currently holds a guest register.
    ///
    /// A linear scan over at most [`HELD`]'s length entries, not a map: the
    /// table is six wide, so the scan is shorter than a hash and it runs on
    /// the emission path for every operand of every step.
    ///
    /// The search is bounded by `held` rather than by the array, so slots the
    /// capabilities excluded are never found and therefore never allocated.
    #[inline]
    fn slot_of(&self, guest: u8) -> Option<usize> {
        self.slots
            .get(..self.held)?
            .iter()
            .position(|slot| slot.is_some_and(|held| held.guest == guest))
    }

    /// Finds a slot for a guest register, evicting one if it must.
    ///
    /// A free slot is taken first, because taking one costs no store. Otherwise
    /// the eviction is round-robin from `next` rather than least-recently-used:
    /// a single step touches at most three registers, so recency carries
    /// almost no information here while the counter costs one add.
    ///
    /// `pinned` is a bit set of slots the step in progress is still reading,
    /// and nothing pinned is evicted, evicting an operand would spill the value
    /// the step is about to use. When every slot is pinned at once the
    /// emission fails rather than spilling something live, which is why `FLOOR`
    /// is three.
    fn allocate(
        &mut self,
        pinned: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<usize> {
        let free = (0..self.held).find(|slot| {
            self.slots.get(*slot).is_some_and(Option::is_none)
                && pinned & (1 << slot) == 0
        });
        if let Some(slot) = free {
            return Ok(slot);
        }
        for _ in 0..self.held {
            let slot = self.next % self.held;
            self.next = self.next.wrapping_add(1) % self.held;
            if pinned & (1 << slot) != 0 {
                continue;
            }
            let host = Self::host(slot)?;
            let taken = self.slot_mut(slot)?.take();
            if let Some(held) = taken
                && held.dirty
            {
                assembler.file_store(host, held.guest)?;
            }
            return Ok(slot);
        }
        bail!(StorageFull, "every held register is pinned at once")
    }

    /// Gets a guest register into a host one for reading, loading it if it is
    /// not already held.
    ///
    /// Answers the pin bit alongside the host register, so the caller can pass
    /// it to the next `read` or `write` of the same step and stop it
    /// evicting what is just loaded. A freshly loaded slot is marked
    /// clean: it matches the file, so a later eviction has nothing to write
    /// back.
    fn read(
        &mut self,
        guest: u8,
        pinned: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<(u8, u32)> {
        if let Some(slot) = self.slot_of(guest) {
            return Ok((Self::host(slot)?, 1 << slot));
        }
        let slot = self.allocate(pinned, assembler)?;
        let host = Self::host(slot)?;
        assembler.file_load(host, guest)?;
        *self.slot_mut(slot)? = Some(Held {
            dirty: false,
            guest,
        });
        Ok((host, 1 << slot))
    }

    /// Gets a host register to write a guest register into.
    ///
    /// No load is emitted even when the slot is fresh, because the step is
    /// about to overwrite the whole register. The slot is marked dirty
    /// either way, which is what makes the eventual spill write it back.
    fn write(
        &mut self,
        guest: u8,
        pinned: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<u8> {
        let slot = match self.slot_of(guest) {
            Some(slot) => slot,
            None => self.allocate(pinned, assembler)?,
        };
        *self.slot_mut(slot)? = Some(Held { dirty: true, guest });
        Self::host(slot)
    }

    /// Writes every dirty slot back to the register file and empties the cache.
    ///
    /// Called wherever control can arrive from somewhere else, a label, a
    /// branch, a call, a return. Holding a guest register in a host one is only
    /// sound while the emitter knows every path that reaches the next
    /// instruction, and at those points it does not.
    ///
    /// Clean slots are dropped without a store, so a body that only reads a
    /// register pays nothing at the spill.
    fn spill(&mut self, assembler: &mut Assembler<'_>) -> Result<()> {
        for (slot, host) in HELD.iter().enumerate().take(self.held) {
            let taken = self.slots.get_mut(slot).and_then(Option::take);
            if let Some(held) = taken
                && held.dirty
            {
                assembler.file_store(*host, held.guest)?;
            }
        }
        Ok(())
    }
}

/// Where one record's emitted code and map sit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Placed {
    /// The record number this body is given.
    pub record: u32,
    /// Where this body's code begins.
    pub code: u32,
    /// How many bytes this body's code occupies.
    pub code_len: u32,
    /// Where this body's map begins.
    pub map: u32,
    /// How many instructions this body's map names.
    pub map_len: u32,
    /// How many directed steps this body is emitted from.
    pub steps: u32,
    /// Whether this body is emitted standing in a frame.
    pub frame: bool,
}

impl Placed {
    /// The slot a record table holds before anything is placed in it.
    pub const EMPTY: Self = Self {
        record: u32::MAX,
        code: 0,
        code_len: 0,
        map: 0,
        map_len: 0,
        steps: 0,
        frame: false,
    };
}

/// One entry into a record whose address is not known when it is written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// Which instruction carries the distance.
    pub entry: u32,
    /// Which record it enters.
    pub record: u32,
}

impl Pending {
    /// The slot a pending table holds before anything is pending in it.
    pub const EMPTY: Self = Self {
        entry: u32::MAX,
        record: 0,
    };
}

/// What one PolyASM step is selected as, before any byte is written.
///
/// A selection names the operation and the operands and nothing about where the
/// instruction lands, because [`Machine::select`] is `&self` and knows only the
/// step it is handed. Everything positional (which host register a guest
/// register is held in, how long the instruction encodes to, and what a
/// transfer reaches) is decided in [`Machine::finish`], which is the one place
/// that sees the whole record.
///
/// That split is what keeps bounded register promotion intact. Promotion is a
/// decision over a run of steps, so it cannot happen in a pure per-step
/// selection; it happens in `finish`, over the selection as a whole, exactly
/// as it happens today across a record's directives.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Selected {
    /// The operation this step becomes, as the opcode tag it came from.
    ///
    /// The tag and not a decoded enum, so this crate never owns a second
    /// spelling of the instruction set.
    pub operation: u32,
    /// The guest registers the step's schema named, in schema order.
    pub registers: [u8; SELECTED_REGISTERS],
    /// The signed immediate the step's schema named.
    pub immediate: i64,
    /// The unsigned immediate the step's schema named.
    pub auxiliary: u32,
    /// The step index a transfer reaches, absent where this is no transfer.
    ///
    /// An index and not an offset, because what an index costs in bytes is
    /// not known until every instruction before it is encoded, which is
    /// `finish`'s work and not this one's.
    pub target: Option<u32>,
    /// The program counter the guest's own image gave the step.
    ///
    /// Carried so a trap can name where it happened in the guest's own terms
    /// rather than in this machine's.
    pub pc: u32,
    /// Where this instruction begins, once a region is laid out.
    ///
    /// Zero until [`Machine::region`] assigns it, which is why the field is
    /// here rather than in a table beside the selection. A transfer's distance
    /// is the difference of two of these, and [`Machine::finish`] takes
    /// `&[Self::Emit]`. It cannot write a layout of its own. `region` takes
    /// `&mut [Self::Emit]`, so the one method that may write is the one that
    /// knows every step of the record. That is what the trait leaves room for
    /// by making `region` overridable, and it is why this machine overrides it
    /// instead of taking the sequential default.
    pub offset: u32,
    /// How many bytes this instruction encodes to.
    ///
    /// Assigned with [`Selected::offset`] and by the same pass. It is stored
    /// rather than recomputed because `finish` would otherwise have to encode
    /// every instruction twice (once to learn its width and once to place it),
    /// and the widths are what the offsets are a running sum of.
    pub length: u16,
}

/// A machine that turns directives into the instructions this host runs.
#[derive(Debug)]
pub struct NativeMachine<'a, const REGISTERS: usize> {
    assembler: Assembler<'a>,
    cache: Cache,
    capabilities: Capabilities,
    frame: bool,
    linear: &'a mut [u8],
    open: Option<(u32, u32, u32)>,
    options: NativeMachineOptions,
    pending: &'a mut [Pending],
    pending_len: usize,
    placed: &'a mut [Placed],
    placed_len: usize,
    registers: [u64; REGISTERS],
    standing: bool,
    steps: u32,
}

impl<'a, const REGISTERS: usize> NativeMachine<'a, REGISTERS> {
    /// Lends this machine every slice it writes into.
    ///
    /// Nothing here is grown, so a caller that has no heap sizes each slice
    /// from what a backend answered it would ask for.
    pub fn new(
        options: NativeMachineOptions,
        capabilities: Capabilities,
        code: &'a mut [u8],
        map: &'a mut [Entry],
        placed: &'a mut [Placed],
        pending: &'a mut [Pending],
        linear: &'a mut [u8],
    ) -> Self {
        let held = capabilities.held_registers.to_usize();
        Self {
            assembler: Assembler::new(code, map),
            cache: Cache::new(if held == 0 { HELD.len() } else { held }),
            capabilities,
            frame: false,
            linear,
            open: None,
            options,
            pending,
            pending_len: 0,
            placed,
            placed_len: 0,
            registers: [0; REGISTERS],
            standing: false,
            steps: 0,
        }
    }

    /// Answers every instruction written so far.
    #[inline]
    pub fn code(&self) -> &[u8] {
        self.assembler.code()
    }

    /// Answers the map of what is written so far.
    #[inline]
    pub fn map(&self) -> &[Entry] {
        self.assembler.map()
    }

    /// Answers every record that is emitted.
    #[inline]
    pub fn placed(&self) -> &[Placed] {
        self.placed.get(..self.placed_len).unwrap_or_default()
    }

    /// Answers every call site still waiting for the record it enters.
    ///
    /// [`Self::link`] is one answer to these, write the byte distance into the
    /// instruction, which is what a caller that keeps the whole image in one
    /// buffer wants. A caller that emits an object instead wants the other
    /// answer: turn each of them into a relocation naming the callee's symbol,
    /// so the linker binds what this machine left open and a record nothing
    /// emitted becomes a reference to a refusal, and never a failure. That
    /// caller has to read the table, and this is what it reads.
    #[inline]
    pub fn pending(&self) -> &[Pending] {
        self.pending.get(..self.pending_len).unwrap_or_default()
    }

    /// Answers where one record is placed.
    #[inline]
    pub fn record(&self, record: u32) -> Option<&Placed> {
        self.placed().iter().find(|placed| placed.record == record)
    }

    /// Answers one record's instructions.
    #[inline]
    pub fn instructions(&self, record: u32) -> Option<&[Entry]> {
        let placed = self.record(record)?;
        let first = placed.map.to_usize();
        self.map()
            .get(first..first.checked_add(placed.map_len.to_usize())?)
    }

    /// Answers one record's code.
    #[inline]
    pub fn body(&self, record: u32) -> Option<&[u8]> {
        let placed = self.record(record)?;
        let first = placed.code.to_usize();
        self.code()
            .get(first..first.checked_add(placed.code_len.to_usize())?)
    }

    /// Writes the distance into every entry that is waiting for a record.
    ///
    /// A body may enter one that had not been emitted when it is written, so
    /// this is what a caller runs once every record it wanted is closed.
    #[::tracing::instrument(
        name = "native_link",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    )]
    pub fn link(&mut self) -> Result<usize> {
        for index in 0..self.pending_len {
            let Some(pending) = self.pending.get(index).copied() else {
                bail!(NotFound, "the pending table has no entry {index}")
            };
            let Some(placed) =
                self.placed.get(..self.placed_len).and_then(|placed| {
                    placed.iter().find(|placed| placed.record == pending.record)
                })
            else {
                bail!(NotFound, "a body enters a record nothing is emitted for")
            };
            let target = i64::from(placed.code);
            let Some(entry) = usize::try_from(pending.entry)
                .ok()
                .and_then(|entry| self.assembler.map().get(entry).copied())
            else {
                bail!(NotFound, "a body enters through no written instruction")
            };
            let after = i64::from(entry.offset) + i64::from(entry.length);
            let Ok(distance) = i32::try_from(target - after) else {
                bail!(InvalidData, "a body reaches further than a call can")
            };
            self.assembler.resolve(pending.entry, distance)?;
        }
        let linked = self.pending_len;
        self.pending_len = 0;
        Ok(linked)
    }

    /// Marks the assembler's next instructions as belonging to the next
    /// directed step.
    ///
    /// The step ordinal is what a jump or a branch names, so the map has to
    /// record which instructions each one produced; a program counter would
    /// not do, because one directive becomes several instructions here.
    #[inline]
    fn step(&mut self) {
        self.assembler.stepping(self.steps);
        self.steps += 1;
    }

    /// Takes the right operand out of the register the answer is about to be
    /// written into.
    ///
    /// Two operands and one answer become two registers on this host, so the
    /// answer is written over the left operand. That is exact until the *right*
    /// operand is held in the register the answer goes to, which is what
    /// happens whenever a step writes into the register it reads on the right,
    /// `r = a + r`, and every address a guest forms by adding an offset into
    /// the register that held the offset. The copy of the left operand would
    /// land on the right one first, and the instruction that followed would
    /// combine the left operand with itself: an address of `base + base` where
    /// the guest asked for `base + offset`, which reaches somewhere it never
    /// named.
    ///
    /// The right operand is therefore moved into the scratch register, which is
    /// reserved and holds nothing a guest named, and the caller combines with
    /// that instead. Where the answer is the left operand as well there is
    /// nothing to protect, all three name one register and combining it with
    /// itself is what the step asked for.
    fn protect(
        &mut self,
        destination: u8,
        first: u8,
        second: u8,
        right: u8,
    ) -> Result<u8> {
        if destination != second || destination == first {
            return Ok(second);
        }
        self.assembler.copy(SCRATCH, second, right)?;
        Ok(SCRATCH)
    }

    /// Emits a division through the fixed register pair the encoding names.
    ///
    /// The cache is spilled first and never refilled, so this reads both
    /// operands out of the register file and writes its answer straight back
    /// into it. That is the whole reason it can use fixed registers at all:
    /// the accumulator, the register above it and the divisor are all free
    /// once nothing is held, and a spill is what makes them free.
    ///
    /// Neither a zero divisor nor the one signed quotient that has no
    /// representation is guarded. The format says a record traps at both, and
    /// this silicon faults instead; guarding needs a conditional transfer
    /// *inside* one directive, and every transfer this machine spells names a
    /// directed step, and no offset within one. The gap is stated
    /// rather than papered over, because a clamp would answer a number the
    /// guest never asked for.
    fn divide(
        &mut self,
        into: u8,
        left: u8,
        right: u8,
        remainder: bool,
        signed: bool,
        wide: bool,
    ) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        self.assembler.file_load(PAIRED_OPERAND, right)?;
        self.assembler.file_load(SCRATCH, left)?;
        if signed {
            self.assembler.widen_accumulator(wide)?;
        } else {
            self.assembler.zero(PAIRED_HIGH_HALF, into)?;
        }
        self.assembler.divide(PAIRED_OPERAND, signed, wide, into)?;
        let answer = if remainder { PAIRED_HIGH_HALF } else { SCRATCH };
        self.assembler.file_store(answer, into)?;
        Ok(())
    }

    /// Emits one floating step whose two operands and answer are all
    /// floating.
    ///
    /// Nothing is spilled, because nothing needs to be: the floating bank is
    /// a region of the same file the integer cache writes back to, and no
    /// slot of one is a slot of the other, so a floating step and a held
    /// integer register never name the same eight bytes.
    fn floating_binary(
        &mut self,
        tail: u8,
        into: u8,
        left: u8,
        right: u8,
        wide: bool,
    ) -> Result<()> {
        self.step();
        self.assembler.float_file_load(FLOAT_SCRATCH, left, wide)?;
        self.assembler.float_file_load(FLOAT_OPERAND, right, wide)?;
        self.assembler.float_arithmetic(
            tail,
            FLOAT_SCRATCH,
            FLOAT_OPERAND,
            wide,
            into,
        )?;
        self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
        Ok(())
    }

    /// Emits one floating comparison, whose answer is an integer register.
    ///
    /// The equality spellings are three instructions rather than one, because
    /// an unordered comparison sets the zero flag exactly as an equal one
    /// does and only the parity flag tells them apart. The scratch register
    /// holds the parity half; it is outside the held bank, so taking it costs
    /// the cache nothing.
    fn floating_compare(
        &mut self,
        order: Ordering,
        into: u8,
        left: u8,
        right: u8,
        wide: bool,
    ) -> Result<()> {
        self.step();
        self.assembler.float_file_load(FLOAT_SCRATCH, left, wide)?;
        self.assembler.float_file_load(FLOAT_OPERAND, right, wide)?;
        match order {
            Ordering::Ordered(condition) => {
                self.assembler.float_compare(
                    FLOAT_OPERAND,
                    FLOAT_SCRATCH,
                    wide,
                )?;
                let destination =
                    self.cache.write(into, 0, &mut self.assembler)?;
                self.assembler.set(destination, condition, into)?;
            }
            Ordering::Equal => {
                self.assembler.float_compare(
                    FLOAT_SCRATCH,
                    FLOAT_OPERAND,
                    wide,
                )?;
                let destination =
                    self.cache.write(into, 0, &mut self.assembler)?;
                self.assembler.set(SCRATCH, Condition::NoParity, into)?;
                self.assembler.set(destination, Condition::Zero, into)?;
                self.assembler.bitwise(
                    0x21,
                    destination,
                    SCRATCH,
                    false,
                    into,
                )?;
            }
            Ordering::NotEqual => {
                self.assembler.float_compare(
                    FLOAT_SCRATCH,
                    FLOAT_OPERAND,
                    wide,
                )?;
                let destination =
                    self.cache.write(into, 0, &mut self.assembler)?;
                self.assembler.set(SCRATCH, Condition::Parity, into)?;
                self.assembler.set(destination, Condition::NotZero, into)?;
                self.assembler.bitwise(
                    0x09,
                    destination,
                    SCRATCH,
                    false,
                    into,
                )?;
            }
        }
        Ok(())
    }

    /// Emits the sign-carrying step, which reads two banks of neither.
    ///
    /// Three registers of the floating bank rather than two: the mask is a
    /// number no slot of the file holds, so it is materialised through the
    /// integer scratch register and moved across. There is no constant pool
    /// to reach it from, and building one would be an addressing mode this
    /// machine does not form.
    fn floating_copy_sign(
        &mut self,
        into: u8,
        left: u8,
        right: u8,
        wide: bool,
    ) -> Result<()> {
        self.step();
        let mask = if wide {
            DOUBLE_SIGN_MASK
        } else {
            SINGLE_SIGN_MASK
        };
        self.assembler.float_file_load(FLOAT_SCRATCH, left, wide)?;
        self.assembler.float_file_load(FLOAT_OPERAND, right, wide)?;
        self.assembler.constant(SCRATCH, mask.to_signed(), into)?;
        self.assembler
            .float_from_bits(FLOAT_MASK, SCRATCH, true, into)?;
        self.assembler.float_bits(
            0x54,
            FLOAT_OPERAND,
            FLOAT_MASK,
            wide,
            into,
        )?;
        self.assembler.float_bits(
            0x55,
            FLOAT_MASK,
            FLOAT_SCRATCH,
            wide,
            into,
        )?;
        self.assembler.float_bits(
            0x56,
            FLOAT_MASK,
            FLOAT_OPERAND,
            wide,
            into,
        )?;
        self.assembler.float_file_store(FLOAT_MASK, into, wide)?;
        Ok(())
    }

    /// Emits one floating step with a single operand.
    ///
    /// The three conversions that cross banks read or write the integer cache
    /// and the rest never touch it, which is why the bank each operand names
    /// is decided here per operand rather than once per step.
    fn floating_single(
        &mut self,
        single: Single,
        into: u8,
        from: u8,
        wide: bool,
    ) -> Result<()> {
        self.step();
        match single {
            Single::Masked(tail, mask) => {
                self.assembler.float_file_load(FLOAT_SCRATCH, from, wide)?;
                self.assembler.constant(SCRATCH, mask.to_signed(), into)?;
                self.assembler
                    .float_from_bits(FLOAT_MASK, SCRATCH, true, into)?;
                self.assembler.float_bits(
                    tail,
                    FLOAT_SCRATCH,
                    FLOAT_MASK,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::Arithmetic(tail) => {
                self.assembler.float_file_load(FLOAT_OPERAND, from, wide)?;
                self.assembler.float_arithmetic(
                    tail,
                    FLOAT_SCRATCH,
                    FLOAT_OPERAND,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::Rounded(mode) => {
                self.assembler.float_file_load(FLOAT_OPERAND, from, wide)?;
                self.assembler.float_round(
                    FLOAT_SCRATCH,
                    FLOAT_OPERAND,
                    mode,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::Reprecision => {
                self.assembler.float_file_load(FLOAT_OPERAND, from, wide)?;
                self.assembler.float_reprecision(
                    FLOAT_SCRATCH,
                    FLOAT_OPERAND,
                    wide,
                    into,
                )?;
                self.assembler
                    .float_file_store(FLOAT_SCRATCH, into, !wide)?;
            }
            Single::FromInteger(source_wide) => {
                let (source, _) =
                    self.cache.read(from, 0, &mut self.assembler)?;
                self.assembler.float_from_integer(
                    FLOAT_SCRATCH,
                    source,
                    source_wide,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::ToInteger(destination_wide) => {
                self.assembler.float_file_load(FLOAT_OPERAND, from, wide)?;
                let destination =
                    self.cache.write(into, 0, &mut self.assembler)?;
                self.assembler.integer_from_float(
                    destination,
                    FLOAT_OPERAND,
                    destination_wide,
                    wide,
                    into,
                )?;
            }
            Single::FromBits => {
                let (source, _) =
                    self.cache.read(from, 0, &mut self.assembler)?;
                self.assembler.float_from_bits(
                    FLOAT_SCRATCH,
                    source,
                    wide,
                    into,
                )?;
                self.assembler.float_file_store(FLOAT_SCRATCH, into, wide)?;
            }
            Single::ToBits => {
                self.assembler.float_file_load(FLOAT_OPERAND, from, wide)?;
                let destination =
                    self.cache.write(into, 0, &mut self.assembler)?;
                self.assembler.bits_from_float(
                    destination,
                    FLOAT_OPERAND,
                    wide,
                    into,
                )?;
            }
        }
        Ok(())
    }

    /// Emits the high half of a doubled-width product.
    ///
    /// Spilled and fixed-register for the same reason a division is, and it
    /// answers out of the same pair: the low half is dropped in the
    /// accumulator and the half this step names is read back from the
    /// register above it.
    fn multiply_high(
        &mut self,
        into: u8,
        left: u8,
        right: u8,
        signed: bool,
        wide: bool,
    ) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        self.assembler.file_load(PAIRED_OPERAND, right)?;
        self.assembler.file_load(SCRATCH, left)?;
        self.assembler
            .multiply_wide(PAIRED_OPERAND, signed, wide, into)?;
        self.assembler.file_store(PAIRED_HIGH_HALF, into)?;
        Ok(())
    }

    /// Emits a shift or a rotation whose count is a register.
    ///
    /// Spilled for the same reason a division is: the count register the
    /// encoding reads is one of the held ones, so nothing can be held when it
    /// is filled. The count is loaded before the value so that loading the
    /// value cannot land on the register the count is just put in.
    fn shift(
        &mut self,
        extension: u8,
        into: u8,
        left: u8,
        right: u8,
        wide: bool,
    ) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        self.assembler.file_load(SHIFT_COUNT, right)?;
        self.assembler.file_load(SCRATCH, left)?;
        self.assembler.shift(extension, SCRATCH, wide, into)?;
        self.assembler.file_store(SCRATCH, into)?;
        Ok(())
    }

    /// Reads an access's direction and width out of its opcode tag.
    ///
    /// Both come from the tag rather than from separate parameters, because the
    /// format already carries them together, an eight-bit signed load and an
    /// eight-bit unsigned one are the same width and not the same instruction.
    /// Returning the direction lets the caller catch a store tag arriving on
    /// the load directive, which would otherwise emit a read where a write is
    /// meant.
    #[inline]
    fn width_of(&self, operation: u32) -> Result<(Direction, Width, Bank)> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(answer) = tag.and_then(access) else {
            bail!(Unsupported, "this machine spells no such access")
        };
        Ok(answer)
    }

    /// Writes the callee-saved bank `saved` names into the frame, or reads it
    /// back out.
    ///
    /// The slots descend from the frame pointer, eight bytes apart, in bit
    /// order, the layout the legacy lowering's `push_frame_save` uses, so a
    /// body compiled here and one compiled there agree about where a preserved
    /// register lives. `storing` picks the direction; the offsets are computed
    /// identically either way, which is what makes an open and the close that
    /// answers it read the same slots.
    ///
    /// The frame register holds a guest address, so every slot is a guest
    /// address too and the store lands in the guest's own linear memory.
    fn preserve(&mut self, saved: u32, storing: bool) -> Result<()> {
        if saved == SAVES_NOTHING {
            return Ok(());
        }
        let mut slot = 0_i32;
        for bit in 0..SAVED_BANK_WIDTH {
            if saved & (1 << bit) == 0 {
                continue;
            }
            let Some(next) = slot.checked_sub(POINTER_BYTES) else {
                bail!(InvalidData, "a frame saves more than it can hold")
            };
            slot = next;
            let register = SAVED_BANK_FIRST + bit;
            let width = Width {
                bytes: WORD_BYTES,
                signed: false,
            };
            if storing {
                let (value, _) =
                    self.cache.read(register, 0, &mut self.assembler)?;
                self.assembler
                    .memory_store(value, FRAME, slot, width, register)?;
            } else {
                let held =
                    self.cache.write(register, 0, &mut self.assembler)?;
                self.assembler
                    .memory_load(held, FRAME, slot, width, register)?;
            }
        }
        Ok(())
    }

    /// Answers whether this machine has an instruction for one opcode.
    ///
    /// Read by [`Machine::select`] so the coverage question is asked in one
    /// place. It answers about the *opcode* only: whether a particular
    /// operand fits the encoding is a `finish` question, because that is
    /// where the encoding happens.
    fn spells(&self, opcode: Opcode) -> bool {
        if access(opcode).is_some() || comparison(opcode).is_some() {
            return true;
        }
        matches!(
            opcode,
            Opcode::Nop
                | Opcode::Ret
                | Opcode::Trap
                | Opcode::Jump
                | Opcode::Xmov
                | Opcode::Zext32
                | Opcode::XmovFp
                | Opcode::Call
                | Opcode::Call1
                | Opcode::Call2
                | Opcode::Call3
                | Opcode::Call4
                | Opcode::CallIndirect
                | Opcode::CallIndirectHost
                | Opcode::PushFrame
                | Opcode::PopFrame
                | Opcode::PushFrameSave
                | Opcode::PopFrameRestore
                | Opcode::StackAlloc32
                | Opcode::StackFree32
                | Opcode::Xzero
                | Opcode::Xone
                | Opcode::Xconst8
                | Opcode::Xconst16
                | Opcode::Xconst32
                | Opcode::Xconst64
                | Opcode::Xadd32
                | Opcode::Xadd64
                | Opcode::Xsub32
                | Opcode::Xsub64
                | Opcode::XBand32
                | Opcode::XBand64
                | Opcode::XBor32
                | Opcode::XBor64
                | Opcode::XBxor32
                | Opcode::XBxor64
                | Opcode::Xadd32U8
                | Opcode::Xadd32U32
                | Opcode::Xadd64U8
                | Opcode::Xadd64U32
                | Opcode::Xsub32U8
                | Opcode::Xsub32U32
                | Opcode::Xsub64U8
                | Opcode::Xsub64U32
                | Opcode::Xband32S8
                | Opcode::Xband32S32
                | Opcode::Xband64S8
                | Opcode::Xband64S32
                | Opcode::Xbor32S8
                | Opcode::Xbor32S32
                | Opcode::Xbor64S8
                | Opcode::Xbor64S32
                | Opcode::Xbxor32S8
                | Opcode::Xbxor32S32
                | Opcode::Xbxor64S8
                | Opcode::Xbxor64S32
        )
    }

    /// Ends a body: spill, set the status, unwind any frame, return.
    ///
    /// The order is forced. Spilling after the epilogue would write through a
    /// frame pointer that no longer stands, and setting the status before
    /// the spill would let a spill store clobber the status register.
    ///
    /// The epilogue is emitted for every body that ever pushed, and not for
    /// the ones whose guest frame happens to stand at this point. Whether a
    /// body pushed is a fact about the body; whether its guest frame stands is
    /// a fact about the path, and a body with two exits has two paths.
    /// Deciding the pop by the second answered a body whose `PopFrame` sat on
    /// one exit and whose other exit returned with the pushed register still
    /// on the stack, so that `ret` took the saved register for its return
    /// address and left for wherever the caller is holding.
    fn leave(&mut self, status: u32) -> Result<()> {
        self.cache.spill(&mut self.assembler)?;
        self.assembler.status(status)?;
        if self.frame {
            self.assembler.epilogue()?;
        }
        self.assembler.ret()?;
        Ok(())
    }
}

impl<const REGISTERS: usize> Environment for NativeMachine<'_, REGISTERS> {
    /// Answers what the caller declared when the machine is built.
    ///
    /// Not derived from the host, because this machine emits for a host that
    /// may not be the one it is running on; the declaration is the caller's
    /// statement about the target and this code has no better source.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// The memory the caller lent. Present because the trait names one state
    /// and one emission half; an emitting machine still holds the guest's
    /// memory so that a caller can prepare it before running the code.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    /// The guest register file the emitted code loads from and spills to. It is
    /// real state, not a placeholder: the cache above holds values in host
    /// registers only within a step run, and the file is where they live
    /// between.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Refuses to run, but only after checking the record is emitted.
    ///
    /// The lookup happens first so that the two failures are distinguishable: a
    /// record that is never emitted is `NotFound`, while one that is is
    /// `Unsupported`. This machine writes machine code and hands it back;
    /// jumping into it needs a mapping this machine does not own.
    fn enter(&mut self, record: u32) -> Result<u32> {
        if self.record(record).is_none() {
            bail!(NotFound, "nothing is emitted for that record")
        }
        bail!(
            Unsupported,
            "this machine emits a body; running one is the caller's to do \
             with the code it is given"
        )
    }

    /// Refuses. The emitted code reaches the host through the dispatch slot the
    /// options name, so a host call is a store and an indirect call in the
    /// body, not something this machine performs on the guest's behalf.
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        bail!(
            Unsupported,
            "a host call is reached through the file, not through this"
        )
    }
}

impl<const REGISTERS: usize> Emitter for NativeMachine<'_, REGISTERS> {
    /// One selected step of this host's instruction set.
    ///
    /// [`Selected`] and not `()`, because [`Machine::select`] answers real
    /// operations now. It carries the operation and its operands and nothing
    /// positional: a selection says what to emit, and `finish` says where.
    type Emit = Selected;

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    /// Selects one step, naming the operation and its operands.
    ///
    /// `&self` and pure: nothing here reads or writes the register cache, so
    /// two identical steps select identically wherever they sit. What a
    /// branch reaches is carried as the step index it named, because the byte
    /// distance is not knowable until every instruction before it is encoded.
    ///
    /// The step is refused here only when this machine has no instruction for
    /// its opcode at all. An operand this machine cannot spell (a displacement
    /// too wide, a constant too wide to fold) is a `finish` refusal, because
    /// whether it fits is a fact about the encoding alone.
    fn select(&self, step: Step, into: &mut [Self::Emit]) -> Result<usize> {
        let Some(slot) = into.first_mut() else {
            bail!(InvalidInput, "a step is lent no room to be selected into")
        };
        let operation = u32::from(step.opcode.tag());
        if !self.spells(step.opcode) {
            bail!(
                Unsupported,
                "this machine spells no instruction for {operation}"
            )
        }
        let mut registers = [0_u8; SELECTED_REGISTERS];
        for (slot, named) in registers.iter_mut().zip(step.registers) {
            *slot = named.number();
        }
        *slot = Selected {
            operation,
            registers,
            immediate: step.immediate,
            auxiliary: step.auxiliary,
            target: step.target,
            pc: step.pc,
            offset: 0,
            length: 0,
        };
        Ok(1)
    }

    /// Begins a body, recording where its code and map start.
    ///
    /// The cache is rebuilt rather than merely spilled: nothing can be held
    /// across a record boundary, and a fresh cache makes that structural
    /// instead of depending on the previous body having ended cleanly.
    /// `held` is carried over because it is the machine's width, not the
    /// body's.
    ///
    /// Refusing a nested open keeps the start marks single-valued; without it a
    /// close would report a length spanning two bodies.
    #[::tracing::instrument(
        name = "native_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    )]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one is already open")
        }
        self.open =
            Some((record, self.assembler.here(), self.assembler.entries()));
        self.cache = Cache::new(self.cache.held);
        self.frame = false;
        self.standing = false;
        self.steps = 0;
        Ok(())
    }

    /// Closes the record and writes every distance inside it.
    ///
    /// A transfer names a directed step, and the map says which instruction
    /// each step begins at, so nothing outside this record is needed to
    /// resolve one.
    #[::tracing::instrument(
        name = "native_close",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    )]
    fn close(&mut self) -> Result<usize> {
        let Some((record, code, map)) = self.open.take() else {
            bail!(InvalidInput, "a record closed with none open")
        };
        for index in map..self.assembler.entries() {
            let Some(entry) =
                self.assembler.map().get(index.to_usize()).copied()
            else {
                bail!(NotFound, "a record ends past what is written")
            };
            if !matches!(entry.kind, Kind::Branch | Kind::Jump) {
                continue;
            }
            let Some(wanted) = entry.transfer.and_then(Transfer::aim) else {
                bail!(InvalidData, "a transfer that names no step")
            };
            let Some(offset) = self.assembler.step_at(map, wanted) else {
                bail!(InvalidData, "a transfer names a step nothing emitted")
            };
            let after = i64::from(entry.offset) + i64::from(entry.length);
            let Ok(distance) = i32::try_from(i64::from(offset) - after) else {
                bail!(InvalidData, "a body reaches further than a branch can")
            };
            self.assembler.resolve(index, distance)?;
        }
        let (Some(code_len), Some(map_len)) = (
            self.assembler.here().checked_sub(code),
            self.assembler.entries().checked_sub(map),
        ) else {
            bail!(InvalidData, "a record ended before it began")
        };
        let slot = self.placed.get_mut(self.placed_len).ok_or_else(|| {
            error!(StorageFull, "the record table holds no further body")
        })?;
        *slot = Placed {
            record,
            code,
            code_len,
            map,
            map_len,
            steps: self.steps,
            frame: self.frame,
        };
        self.placed_len += 1;
        Ok(code_len.to_usize())
    }

    /// Materialises a constant into whatever host register the guest one is
    /// held in.
    ///
    /// Nothing is pinned, because the constant has no operand to protect, the
    /// destination is the only register involved.
    ///
    /// Which file the constant lands in is the registry's answer and not the
    /// value's: a float constant is a bit pattern like any other, and only
    /// the opcode says the register it names belongs to the floating bank. It
    /// travels through the scratch register because this silicon materialises
    /// an immediate into a general register and nowhere else, so a float
    /// constant is placed there and moved across.
    #[inline]
    fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        self.step();
        let narrow = u64::try_from(value).map_err(|_| {
            error!(Unsupported, "this machine holds no constant that wide")
        })?;
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let floating = tag.is_some_and(|opcode| {
            matches!(opcode.banks().slots().first(), Some(Some(Bank::Float)))
        });
        if floating {
            let wide = tag.is_some_and(|opcode| self::wide(opcode));
            self.assembler.scratch_constant(narrow.to_signed())?;
            self.assembler.float_from_bits(
                FLOAT_SCRATCH,
                SCRATCH,
                wide,
                register,
            )?;
            self.assembler
                .float_file_store(FLOAT_SCRATCH, register, wide)?;
            return Ok(());
        }
        let host = self.cache.write(register, 0, &mut self.assembler)?;
        self.assembler
            .constant(host, narrow.to_signed(), register)?;
        Ok(())
    }

    /// Copies one guest register to another, and emits nothing when both are
    /// already held in the same host register.
    ///
    /// The source's pin is passed into the destination's allocation, so the
    /// copy cannot evict the very value it is about to read.
    fn emit_move(&mut self, _operation: u32, into: u8, from: u8) -> Result<()> {
        self.step();
        let (source, pinned) = self.cache.read(from, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        if destination != source {
            self.assembler.copy(destination, source, into)?;
        }
        Ok(())
    }

    /// Multiplies two registers and adds a third, all into one register.
    ///
    /// The product is formed in the scratch register and not in the
    /// destination. That is the whole reason this is one directive rather
    /// than the pair a walk hands over for a step that writes some other
    /// register: where the destination is the addend, forming the product
    /// there would destroy the value about to be added to it. The scratch
    /// register sits outside [`HELD`], so it holds nothing a guest named and
    /// taking it evicts nothing.
    ///
    /// All three operands are read before the destination is allocated, and
    /// each read pins what the one before it took, so the allocation cannot
    /// spill a value this step is about to use.
    fn emit_multiply_add(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        let wide = self::wide(opcode);
        self.step();
        let (first, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let (second, held) =
            self.cache.read(right, pinned, &mut self.assembler)?;
        let (carried, others) =
            self.cache
                .read(addend, pinned | held, &mut self.assembler)?;
        self.assembler.copy(SCRATCH, first, into)?;
        self.assembler.multiply(SCRATCH, second, wide, into)?;
        let destination = self.cache.write(
            into,
            pinned | held | others,
            &mut self.assembler,
        )?;
        if destination != carried {
            self.assembler.copy(destination, carried, into)?;
        }
        self.assembler.add(destination, SCRATCH, wide, into)?;
        Ok(())
    }

    /// Chooses one of two registers with a conditional move.
    ///
    /// The condition is compared at thirty-two bits at both widths. That is
    /// the format's rule and not this host's: a condition whose only set bits
    /// sit above bit thirty-one is false.
    ///
    /// The comparison is written before the destination is allocated, because
    /// allocating one emits at most a copy or a write-back and neither
    /// disturbs the flags, while a destination allocated first can be the very
    /// host register the condition is held in.
    ///
    /// Where the destination already holds the value taken when the condition
    /// holds, the choice is spelled the other way around, and the value taken
    /// when it does not is moved in on zero. Copying over the destination
    /// first would have destroyed the operand the move is about to read.
    ///
    /// Nothing of the half above a narrow answer survives: the encoding clears
    /// the top thirty-two bits of a thirty-two bit conditional move's
    /// destination whether the move is taken or not, so both paths leave the
    /// low half alone in the file.
    ///
    /// Only a select whose every named slot is the integer file is spelled.
    /// The floating pair reads and writes the floating bank, which this host
    /// has no conditional move over, so it is refused by name rather than
    /// spelled through the wrong file.
    fn emit_select(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        if opcode
            .banks()
            .slots()
            .iter()
            .flatten()
            .any(|bank| !matches!(bank, Bank::Integer))
        {
            bail!(
                Unsupported,
                "this machine moves nothing conditionally outside the integer \
                 file, and {} names another one",
                opcode.tag()
            )
        }
        let wide = self::wide(opcode);
        self.step();
        let (test, pinned) =
            self.cache.read(condition, 0, &mut self.assembler)?;
        let (taken, held) =
            self.cache.read(when_true, pinned, &mut self.assembler)?;
        let (fallen, others) =
            self.cache
                .read(when_false, pinned | held, &mut self.assembler)?;
        self.assembler.compare_constant(test, 0, false)?;
        let destination = self.cache.write(
            into,
            pinned | held | others,
            &mut self.assembler,
        )?;
        if destination == taken {
            self.assembler.conditional_move(
                destination,
                fallen,
                Condition::Zero,
                wide,
                into,
            )?;
            return Ok(());
        }
        if destination != fallen {
            self.assembler.copy(destination, fallen, into)?;
        }
        self.assembler.conditional_move(
            destination,
            taken,
            Condition::NotZero,
            wide,
            into,
        )?;
        Ok(())
    }

    /// Emits an arithmetic, logical, or comparison step.
    ///
    /// Both operands are read before the destination is allocated, and each
    /// read pins what the previous one took, so a three-register step
    /// cannot lose an operand to its own destination. That accumulation of
    /// pins is what `FLOOR` is sized for.
    ///
    /// Comparison opcodes take a different shape from arithmetic ones (a
    /// compare and a conditional set rather than one instruction), so the
    /// opcode is classified here rather than passed through to the assembler.
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        let wide = self::wide(opcode);
        if let Some((remainder, signed)) = division(opcode) {
            return self.divide(into, left, right, remainder, signed, wide);
        }
        if let Some(signed) = high_multiply(opcode) {
            return self.multiply_high(into, left, right, signed, wide);
        }
        if let Some((tail, precision)) = floating_arithmetic(opcode) {
            return self.floating_binary(tail, into, left, right, precision);
        }
        if let Some((order, precision)) = floating_comparison(opcode) {
            return self.floating_compare(order, into, left, right, precision);
        }
        if matches!(opcode, Opcode::FCopySign32 | Opcode::FCopySign64) {
            let precision = matches!(opcode, Opcode::FCopySign64);
            return self.floating_copy_sign(into, left, right, precision);
        }
        if matches!(
            opcode,
            Opcode::Fminimum32
                | Opcode::Fminimum64
                | Opcode::Fmaximum32
                | Opcode::Fmaximum64
        ) {
            bail!(
                Unsupported,
                "this host's smallest and largest answer a different value \
                 than the format does when an operand is not a number or the \
                 two are zeroes of opposite sign, and correcting either needs \
                 a transfer inside one directive, which every transfer this \
                 machine spells names a directed step instead of"
            )
        }
        if let Some(extension) = variable_shift(opcode) {
            return self.shift(extension, into, left, right, wide);
        }
        self.step();
        let (first, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let (second, held) =
            self.cache.read(right, pinned, &mut self.assembler)?;
        let compare = match opcode {
            Opcode::Xult64 | Opcode::Xult32 => Some(Condition::Below),
            Opcode::Xulteq64 | Opcode::Xulteq32 => {
                Some(Condition::BelowOrEqual)
            }
            Opcode::Xslt64 | Opcode::Xslt32 => Some(Condition::Less),
            Opcode::Xslteq64 | Opcode::Xslteq32 => Some(Condition::LessOrEqual),
            Opcode::Xeq64 | Opcode::Xeq32 => Some(Condition::Zero),
            Opcode::Xneq64 | Opcode::Xneq32 => Some(Condition::NotZero),
            _ => None,
        };
        if let Some(condition) = compare {
            self.assembler.compare(first, second, wide)?;
            let destination =
                self.cache.write(into, pinned | held, &mut self.assembler)?;
            self.assembler.set(destination, condition, into)?;
            return Ok(());
        }
        let destination =
            self.cache.write(into, pinned | held, &mut self.assembler)?;
        let second = self.protect(destination, first, second, right)?;
        if destination != first {
            self.assembler.copy(destination, first, into)?;
        }
        if let Some(condition) = extremum(opcode) {
            self.assembler.compare(destination, second, wide)?;
            self.assembler.conditional_move(
                destination,
                second,
                condition,
                wide,
                into,
            )?;
            return Ok(());
        }
        match opcode {
            Opcode::Xadd64 | Opcode::Xadd32 => {
                self.assembler.add(destination, second, wide, into)?;
            }
            Opcode::Xsub64 | Opcode::Xsub32 => {
                self.assembler.subtract(destination, second, wide, into)?;
            }
            Opcode::XBand64 | Opcode::XBand32 => {
                self.assembler.bitwise(
                    0x21,
                    destination,
                    second,
                    wide,
                    into,
                )?;
            }
            Opcode::XBor64 | Opcode::XBor32 => {
                self.assembler.bitwise(
                    0x09,
                    destination,
                    second,
                    wide,
                    into,
                )?;
            }
            Opcode::XBxor64 | Opcode::XBxor32 => {
                self.assembler.bitwise(
                    0x31,
                    destination,
                    second,
                    wide,
                    into,
                )?;
            }
            Opcode::XMul64 | Opcode::XMul32 => {
                self.assembler.multiply(destination, second, wide, into)?;
            }
            _ => bail!(Unsupported, "this machine spells no such step"),
        }
        Ok(())
    }

    /// Folds the immediate, because this machine spells one in the step.
    ///
    /// Every one of these forms is one instruction here with the constant in
    /// its own field, which is why this machine's capabilities answer that it
    /// folds. A constant wider than that field still folds: it goes into the
    /// scratch register first, which is reserved and holds nothing a guest
    /// named, so it costs an instruction and never a refusal.
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        let wide = self::wide(opcode);
        let shift = match opcode {
            Opcode::Xshl32U6 | Opcode::Xshl64U6 => Some(SHIFT_LEFT_EXTENSION),
            Opcode::Xshr32UU6 | Opcode::Xshr64UU6 => {
                Some(SHIFT_RIGHT_LOGICAL_EXTENSION)
            }
            Opcode::Xshr32SU6 | Opcode::Xshr64SU6 => {
                Some(SHIFT_RIGHT_ARITHMETIC_EXTENSION)
            }
            _ => None,
        };
        if let Some(extension) = shift {
            self.step();
            let Ok(amount) = u8::try_from(immediate) else {
                bail!(InvalidData, "a shift names a count no byte holds")
            };
            let (source, pinned) =
                self.cache.read(left, 0, &mut self.assembler)?;
            let destination =
                self.cache.write(into, pinned, &mut self.assembler)?;
            if destination != source {
                self.assembler.copy(destination, source, into)?;
            }
            self.assembler.shift_constant(
                extension,
                destination,
                amount,
                wide,
                into,
            )?;
            return Ok(());
        }
        if matches!(
            opcode,
            Opcode::Xmul32S8
                | Opcode::Xmul32S32
                | Opcode::Xmul64S8
                | Opcode::Xmul64S32
        ) {
            self.step();
            let Ok(value) = i32::try_from(immediate) else {
                bail!(InvalidData, "a multiply names a wider constant")
            };
            let (source, pinned) =
                self.cache.read(left, 0, &mut self.assembler)?;
            let destination =
                self.cache.write(into, pinned, &mut self.assembler)?;
            self.assembler.multiply_constant(
                destination,
                source,
                value,
                wide,
                into,
            )?;
            return Ok(());
        }
        let extension = match opcode {
            Opcode::Xadd32U8
            | Opcode::Xadd32U32
            | Opcode::Xadd64U8
            | Opcode::Xadd64U32 => ADD_EXTENSION,
            Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xsub64U8
            | Opcode::Xsub64U32 => SUBTRACT_EXTENSION,
            Opcode::Xband32S8
            | Opcode::Xband32S32
            | Opcode::Xband64S8
            | Opcode::Xband64S32 => AND_EXTENSION,
            Opcode::Xbor32S8
            | Opcode::Xbor32S32
            | Opcode::Xbor64S8
            | Opcode::Xbor64S32 => OR_EXTENSION,
            Opcode::Xbxor32S8
            | Opcode::Xbxor32S32
            | Opcode::Xbxor64S8
            | Opcode::Xbxor64S32 => XOR_EXTENSION,
            _ => bail!(Unsupported, "this machine spells no such step"),
        };
        self.step();
        let (source, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        if destination != source {
            self.assembler.copy(destination, source, into)?;
        }
        match i32::try_from(immediate) {
            Ok(value) => {
                self.assembler.combine_constant(
                    extension,
                    destination,
                    value,
                    wide,
                    into,
                )?;
            }
            Err(_) => {
                self.assembler.constant(SCRATCH, immediate, into)?;
                let opcode = match extension {
                    ADD_EXTENSION => 0x01,
                    OR_EXTENSION => 0x09,
                    AND_EXTENSION => 0x21,
                    SUBTRACT_EXTENSION => 0x29,
                    _ => 0x31,
                };
                self.assembler.bitwise(
                    opcode,
                    destination,
                    SCRATCH,
                    wide,
                    into,
                )?;
            }
        }
        Ok(())
    }

    /// Emits a load, refusing a store tag that arrived on this directive.
    ///
    /// The direction check is not redundant with the backend: the tag is a
    /// `u32` from the format and nothing in the type system stops a store
    /// tag reaching here. Emitting the wrong direction would produce a body
    /// that reads where it should write, which no later check would catch.
    ///
    /// A displacement wider than `i32` is refused rather than materialised into
    /// a register, because materialising would need a scratch register this
    /// step has not reserved.
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.step();
        let (direction, width, bank) = self.width_of(operation)?;
        if !matches!(direction, Direction::Read) {
            bail!(InvalidInput, "a store arrived where a load is directed")
        }
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(InvalidData, "an access reaches further than one offset")
        };
        if matches!(bank, Bank::Float | Bank::Vector) {
            let (address, _) = self.cache.read(base, 0, &mut self.assembler)?;
            if matches!(bank, Bank::Vector) {
                self.assembler.vector_memory_load(
                    VECTOR_SCRATCH,
                    address,
                    displacement,
                    into,
                )?;
                self.assembler.vector_file_store(VECTOR_SCRATCH, into)?;
                return Ok(());
            }
            self.assembler.float_memory_load(
                FLOAT_SCRATCH,
                address,
                displacement,
                width.bytes == WORD_BYTES,
                into,
            )?;
            self.assembler.float_file_store(
                FLOAT_SCRATCH,
                into,
                width.bytes == WORD_BYTES,
            )?;
            return Ok(());
        }
        let (address, pinned) =
            self.cache.read(base, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        self.assembler.memory_load(
            destination,
            address,
            displacement,
            width,
            into,
        )?;
        Ok(())
    }

    /// Emits a store, refusing a load tag for the same reason the load refuses
    /// a store tag.
    ///
    /// The value is read after the address so that the address's pin protects
    /// it, and no destination is allocated at all, a store writes memory, not a
    /// register.
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.step();
        let (direction, width, bank) = self.width_of(operation)?;
        if matches!(direction, Direction::Read) {
            bail!(InvalidInput, "a load arrived where a store is directed")
        }
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(InvalidData, "an access reaches further than one offset")
        };
        if matches!(bank, Bank::Float | Bank::Vector) {
            let (address, _) = self.cache.read(base, 0, &mut self.assembler)?;
            if matches!(bank, Bank::Vector) {
                self.assembler.vector_file_load(VECTOR_SCRATCH, from)?;
                self.assembler.vector_memory_store(
                    VECTOR_SCRATCH,
                    address,
                    displacement,
                    from,
                )?;
                return Ok(());
            }
            let precision = width.bytes == WORD_BYTES;
            self.assembler
                .float_file_load(FLOAT_SCRATCH, from, precision)?;
            self.assembler.float_memory_store(
                FLOAT_SCRATCH,
                address,
                displacement,
                precision,
                from,
            )?;
            return Ok(());
        }
        let (address, pinned) =
            self.cache.read(base, 0, &mut self.assembler)?;
        let (value, _) = self.cache.read(from, pinned, &mut self.assembler)?;
        self.assembler.memory_store(
            value,
            address,
            displacement,
            width,
            from,
        )?;
        Ok(())
    }

    /// Spills before the jump, then aims it at a directed step ordinal.
    ///
    /// The spill is what makes the jump legal: the code at the target has its
    /// own idea of which host registers hold what, and the only state both
    /// sides agree on is the register file itself.
    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        let entry = self.assembler.jump()?;
        self.assembler.aim(entry, target)
    }

    /// Emits a comparison and a conditional transfer.
    ///
    /// The operands are read before the spill, not after: the spill empties the
    /// cache, so reading afterwards would reload from the file the values that
    /// are just written to it. The compare itself is emitted after the
    /// spill because the flags it sets must survive to the branch, and a
    /// spill store would not disturb them.
    ///
    /// Three shapes are covered (register against register, register against a
    /// constant, and register against zero), because the tag says which.
    ///
    /// A constant an immediate field cannot hold goes into the scratch
    /// register and the comparison reads two registers. That costs the cache
    /// nothing, because the scratch register sits outside the held bank: an
    /// unsigned branch against a value above two thousand million has no
    /// signed word to ride in, and refusing one turned bodies away over a
    /// field width rather than over anything this machine cannot do.
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        self.step();
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some((condition, pair, constant)) = tag.and_then(comparison) else {
            bail!(Unsupported, "this machine spells no such branch")
        };
        let (first, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let second = if pair {
            Some(self.cache.read(right, pinned, &mut self.assembler)?.0)
        } else {
            None
        };
        self.cache.spill(&mut self.assembler)?;
        match (second, constant) {
            (Some(second), _) => {
                self.assembler.compare(first, second, true)?;
            }
            (None, true) => match i32::try_from(immediate) {
                Ok(value) => {
                    self.assembler.compare_constant(first, value, true)?;
                }
                Err(_) => {
                    self.assembler.scratch_constant(immediate)?;
                    self.assembler.compare(first, SCRATCH, true)?;
                }
            },
            (None, false) => {
                self.assembler.test(first)?;
            }
        }
        let entry = self.assembler.branch(condition)?;
        self.assembler.aim(entry, target)
    }

    /// Writes every held register back, because control may arrive here.
    ///
    /// This is the directive that lets this machine hold a guest register in
    /// a host one at all: without it every step would have to write back, and
    /// with it a run holds until something can reach into the middle of it.
    #[inline]
    fn emit_label(&mut self, _step: u32) -> Result<()> {
        self.cache.spill(&mut self.assembler)
    }

    /// Reads the guest frame pointer into a guest register.
    ///
    /// The value is a guest address, so a body that stores through what this
    /// answers writes the guest's own linear memory. Nothing is pinned, because
    /// the frame pointer is not held in the cache. It is kept in a fixed host
    /// register outside [`HELD`].
    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.step();
        let destination = self.cache.write(into, 0, &mut self.assembler)?;
        self.assembler.read_frame(destination, into)?;
        Ok(())
    }

    /// Emits a call whose distance is not yet known, and records it for
    /// linking.
    ///
    /// The spill is before the call because the callee sees the register file
    /// and not this body's cache. The distance is left pending because the
    /// callee may not are emitted yet, which is why records can be
    /// emitted in any order.
    fn emit_call(&mut self, record: u32) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        let entry = self.assembler.call()?;
        let slot = self.pending.get_mut(self.pending_len).ok_or_else(|| {
            error!(StorageFull, "the pending table holds no further entry")
        })?;
        *slot = Pending { entry, record };
        self.pending_len += 1;
        Ok(())
    }

    /// Reads the target register before spilling, then enters it through the
    /// indirect dispatcher.
    ///
    /// The order matters: after the spill the cache is empty, so reading first
    /// is what keeps the target in a host register across the spill instead
    /// of being reloaded from a file the call is about to hand to the
    /// callee.
    ///
    /// What the register holds is a program counter of the guest's own image
    /// and never an address on this host, so calling through it directly
    /// entered whatever happened to live at that number. The shim named by
    /// [`NativeMachineOptions::indirect_dispatch_slot`] is what turns the one
    /// into the other; it is handed the counter in [`INDIRECT_ARGUMENT`] and
    /// enters the body itself, so the body answers this call site directly.
    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        self.step();
        let (host, _) = self.cache.read(register, 0, &mut self.assembler)?;
        self.cache.spill(&mut self.assembler)?;
        self.assembler.copy(INDIRECT_ARGUMENT, host, register)?;
        self.assembler
            .scratch_load(self.options.indirect_dispatch_slot)?;
        self.assembler.call_through(SCRATCH, register)?;
        Ok(())
    }

    /// Places the ordinal, loads the host dispatch pointer from its slot, and
    /// calls through it.
    ///
    /// The ordinal is what says *which* host operation is asked for, and it
    /// has to arrive in a register: the dispatcher is one address for every
    /// operation, so a call that carried the ordinal nowhere left it with no
    /// way to tell them apart. It is placed in [`HOST_CALL_ORDINAL`], which is
    /// the third argument register of this host's C convention, so the
    /// dispatcher is an ordinary `extern "C"` function taking the file, the
    /// guest memory and the ordinal.
    ///
    /// The pointer is loaded per call rather than kept in a register, because a
    /// register holding it across a body would be one fewer for the cache and
    /// the host call is not the hot path. The slot itself is an option so
    /// that a caller decides where the dispatch pointer lives.
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        let Ok(names) = u8::try_from(ordinal) else {
            bail!(InvalidInput, "no host call is spelled {ordinal}")
        };
        self.assembler.constant(
            HOST_CALL_ORDINAL,
            i64::from(ordinal),
            names,
        )?;
        self.assembler
            .scratch_load(self.options.host_dispatch_slot)?;
        self.assembler.call_through(SCRATCH, names)?;
        Ok(())
    }

    /// Stands the guest frame up, then moves the guest stack pointer down.
    ///
    /// PolyASM's frame is a window in the guest's own linear memory and its
    /// stack pointer is [`GUEST_STACK_POINTER`] of the guest file, so this
    /// moves that register and never the host's. The host prologue is reduced
    /// to preserving the one host register a body clobbers (the one the guest
    /// frame pointer is kept in), and that push is also what carries a caller's
    /// frame across a call it makes.
    ///
    /// The frame is read before the stack pointer moves, because PolyASM's
    /// `PushFrame` sets the frame to the stack pointer it found and the
    /// allocation that follows is what puts the locals below it.
    ///
    /// The prologue is emitted lazily, well after `open`, so a body that
    /// never opens a frame pays no prologue at all, which is most bodies. It is
    /// emitted once and never again: the push is what pairs with the pop at
    /// each of the body's exits, and a second push would leave a word of the
    /// host stack behind on every path that reached only one of them.
    fn emit_frame_open(&mut self, bytes: u32, saved: u32) -> Result<()> {
        self.step();
        if !self.frame {
            self.assembler.prologue()?;
            self.frame = true;
        }
        self.standing = true;
        let (stack, pinned) =
            self.cache
                .read(GUEST_STACK_POINTER, 0, &mut self.assembler)?;
        self.assembler.stand_frame(stack)?;
        if bytes != 0 {
            let Ok(amount) = i32::try_from(bytes) else {
                bail!(InvalidData, "a frame is wider than one displacement")
            };
            let moved = self.cache.write(
                GUEST_STACK_POINTER,
                pinned,
                &mut self.assembler,
            )?;
            self.assembler.combine_constant(
                SUBTRACT_EXTENSION,
                moved,
                amount,
                true,
                GUEST_STACK_POINTER,
            )?;
        }
        self.preserve(saved, true)?;
        Ok(())
    }

    /// Gives the bytes back to the guest stack and takes the frame down.
    ///
    /// The guest stack pointer rises before the host register holding the
    /// frame is popped, because the frame the caller gets back is the one the
    /// push preserved and restoring it first would leave this body's own
    /// arithmetic reading a frame that is no longer its own.
    fn emit_frame_close(&mut self, bytes: u32, saved: u32) -> Result<()> {
        self.step();
        self.preserve(saved, false)?;
        if bytes != 0 {
            let Ok(amount) = i32::try_from(bytes) else {
                bail!(InvalidData, "a frame is wider than one displacement")
            };
            let (stack, pinned) =
                self.cache
                    .read(GUEST_STACK_POINTER, 0, &mut self.assembler)?;
            let _ = stack;
            let moved = self.cache.write(
                GUEST_STACK_POINTER,
                pinned,
                &mut self.assembler,
            )?;
            self.assembler.combine_constant(
                ADD_EXTENSION,
                moved,
                amount,
                true,
                GUEST_STACK_POINTER,
            )?;
        }
        self.standing = false;
        Ok(())
    }

    /// Emits the one-operand shapes this machine spells.
    ///
    /// A move whose source and destination land in the same host register emits
    /// nothing, which is the common case after the cache has already placed
    /// both. Any other tag is refused: a
    /// truncation emitted as a copy would be wrong in exactly the bits that
    /// matter.
    ///
    /// A bit count is three or six instructions rather than one, because the
    /// scan this host has answers nothing at all for a zero operand and sets
    /// the zero flag instead. The conditional move after each scan is what
    /// turns that into the count the format names, and the leading-zero form
    /// needs a subtraction on top because the scan answers the position of
    /// the highest set bit rather than how many bits sit above it.
    ///
    /// The thirty-two-bit forms are emitted in the narrow operand size rather
    /// than the wide one, because that size clears the upper half of the
    /// register it writes, which is the whole of what a thirty-two-bit PolyASM
    /// step means when the file it writes into is sixty-four bits wide.
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        if let Some((single, precision)) = tag.and_then(floating_single) {
            return self.floating_single(single, into, from, precision);
        }
        if matches!(tag, Some(Opcode::Fmov)) {
            bail!(
                Unsupported,
                "a floating move arrives on a directive that carries no \
                 opcode, so nothing here can tell which bank it names"
            )
        }
        if matches!(tag, Some(Opcode::VectorBitmask8X128)) {
            self.step();
            self.assembler.vector_file_load(VECTOR_SCRATCH, from)?;
            let destination = self.cache.write(into, 0, &mut self.assembler)?;
            self.assembler
                .vector_bitmask(destination, VECTOR_SCRATCH, into)?;
            return Ok(());
        }
        self.step();
        let (source, pinned) = self.cache.read(from, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        match tag {
            Some(Opcode::Zext32) => {
                self.assembler.extend(destination, source, into)?;
            }
            Some(Opcode::Zext8) => {
                self.assembler.widen(destination, source, 1, false, into)?;
            }
            Some(Opcode::Zext16) => {
                self.assembler.widen(destination, source, 2, false, into)?;
            }
            Some(Opcode::Sext8) => {
                self.assembler.widen(destination, source, 1, true, into)?;
            }
            Some(Opcode::Sext16) => {
                self.assembler.widen(destination, source, 2, true, into)?;
            }
            Some(Opcode::Sext32) => {
                self.assembler.widen(destination, source, 4, true, into)?;
            }
            Some(Opcode::Xmov) => {
                if destination != source {
                    self.assembler.copy(destination, source, into)?;
                }
            }
            Some(
                held @ (Opcode::XBnot32
                | Opcode::XBnot64
                | Opcode::Xneg32
                | Opcode::Xneg64),
            ) => {
                if destination != source {
                    self.assembler.copy(destination, source, into)?;
                }
                let extension = match held {
                    Opcode::XBnot32 | Opcode::XBnot64 => NOT_EXTENSION,
                    _ => NEGATE_EXTENSION,
                };
                let wide = matches!(held, Opcode::XBnot64 | Opcode::Xneg64);
                self.assembler.rewrite(extension, destination, wide, into)?;
            }
            Some(held @ (Opcode::Bswap32 | Opcode::Bswap64)) => {
                if destination != source {
                    self.assembler.copy(destination, source, into)?;
                }
                self.assembler.reverse_bytes(
                    destination,
                    matches!(held, Opcode::Bswap64),
                    into,
                )?;
            }
            Some(held @ (Opcode::XAbs32 | Opcode::XAbs64)) => {
                let wide = self::wide(held);
                if destination != source {
                    self.assembler.copy(destination, source, into)?;
                }
                self.assembler.rewrite(
                    NEGATE_EXTENSION,
                    destination,
                    wide,
                    into,
                )?;
                self.assembler.conditional_move(
                    destination,
                    source,
                    Condition::Sign,
                    wide,
                    into,
                )?;
            }
            Some(held @ (Opcode::Xpopcnt32 | Opcode::Xpopcnt64)) => {
                self.assembler.count_ones(
                    destination,
                    source,
                    self::wide(held),
                    into,
                )?;
            }
            Some(held @ (Opcode::Xctz32 | Opcode::Xctz64)) => {
                let Some(bits) = counted_bits(held) else {
                    bail!(Unsupported, "this machine spells no such step")
                };
                let wide = self::wide(held);
                self.assembler.constant(SCRATCH, bits, into)?;
                self.assembler.scan(destination, source, true, wide, into)?;
                self.assembler.conditional_move(
                    destination,
                    SCRATCH,
                    Condition::Zero,
                    wide,
                    into,
                )?;
            }
            Some(held @ (Opcode::Xclz32 | Opcode::Xclz64)) => {
                let Some(bits) = counted_bits(held) else {
                    bail!(Unsupported, "this machine spells no such step")
                };
                let wide = self::wide(held);
                self.assembler
                    .constant(SCRATCH, SCAN_ANSWER_FOR_ZERO, into)?;
                self.assembler
                    .scan(destination, source, false, wide, into)?;
                self.assembler.conditional_move(
                    destination,
                    SCRATCH,
                    Condition::Zero,
                    wide,
                    into,
                )?;
                self.assembler.constant(SCRATCH, bits - 1, into)?;
                self.assembler.subtract(SCRATCH, destination, wide, into)?;
                self.assembler.copy(destination, SCRATCH, into)?;
            }
            _ => bail!(Unsupported, "this machine spells no such step"),
        }
        Ok(())
    }

    /// Refuses.
    ///
    /// There is no bulk step in the instruction set this emits and no host
    /// routine reachable from a body that has already spilled its cache.
    /// Refusing tells the backend to lower the copy itself; expanding it
    /// here would be a loop this machine has no register budget to hold.
    #[inline]
    fn emit_memory(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this machine has no bulk memory step and no host routine to \
             reach for one"
        )
    }

    /// Declines every constant copy, because there is nothing to expand into.
    ///
    /// A machine that expanded one would emit the loop itself; this one has
    /// no ceiling to expand under until it does, and saying so is what stops
    /// a backend from believing the copy is taken.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _bytes: u64,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Combines two whole vectors out of the vector bank into a third.
    ///
    /// The bank is read and written every step, exactly as the floating one
    /// is, so nothing is held in a vector host register across a directive
    /// and the integer cache never learns that vectors exist.
    ///
    /// Only the operations [`Packed`] names are spelled. A packed shift by
    /// byte lanes is not among them because this silicon has none: its
    /// narrowest packed shift moves sixteen-bit lanes, and spelling an
    /// eight-bit shift with it would carry each lane's bits into its
    /// neighbour. It is refused by name, and answering it wrongly is what
    /// naming it prevents.
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        let packed = match opcode {
            Opcode::VectorCompareEq8X128 => Packed::CompareEqualBytes,
            Opcode::VectorAndX128 => Packed::And,
            Opcode::VectorOrX128 => Packed::Or,
            Opcode::VectorSwizzle8X128 => Packed::SwizzleBytes,
            _ => bail!(
                Unsupported,
                "this machine spells no vector step for {}",
                opcode.tag()
            ),
        };
        self.step();
        self.assembler.vector_file_load(VECTOR_SCRATCH, left)?;
        self.assembler.vector_file_load(VECTOR_OPERAND, right)?;
        self.assembler.vector_arithmetic(
            packed,
            VECTOR_SCRATCH,
            VECTOR_OPERAND,
            into,
        )?;
        self.assembler.vector_file_store(VECTOR_SCRATCH, into)?;
        Ok(())
    }

    /// Spells the one atomic step that names no address, and refuses the
    /// rest.
    ///
    /// A fence orders the writes this thread has already made and reaches no
    /// memory of its own, so the three registers this directive carries are
    /// all it needs and none of them is read.
    ///
    /// Every other atomic addresses memory at a base register plus a
    /// displacement, and this directive carries the base and not the
    /// displacement. Emitting one from the base alone would reach the guest's
    /// memory at an address the guest never named, which under concurrency is
    /// a wrong answer that no run reports. The gap is in the directive and
    /// not in the silicon: this host has `lock xadd`, `lock cmpxchg` and an
    /// ordered load and store for every width the format names.
    fn emit_atomic(
        &mut self,
        operation: u32,
        _into: u8,
        _base: u8,
        _operand: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        if !matches!(tag, Some(Opcode::AtomicFence)) {
            bail!(
                Unsupported,
                "this machine spells no atomic step whose address it is not \
                 given the whole of"
            )
        }
        self.step();
        self.assembler.fence()?;
        Ok(())
    }

    /// Multiplies two registers into a product that fills two.
    ///
    /// The same fixed pair the divide and the high multiply use, and for the
    /// same reason: the encoding names neither operand nor answer, reading
    /// the accumulator and writing the accumulator and the register above it.
    /// The cache is spilled first, which is what makes those three registers
    /// free to take.
    fn emit_multiply_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let signed = match tag {
            Some(Opcode::Xwidemul64S) => true,
            Some(Opcode::Xwidemul64U) => false,
            _ => bail!(
                Unsupported,
                "this machine spells no widening multiply for {operation}"
            ),
        };
        self.step();
        self.cache.spill(&mut self.assembler)?;
        self.assembler.file_load(PAIRED_OPERAND, right)?;
        self.assembler.file_load(SCRATCH, left)?;
        self.assembler
            .multiply_wide(PAIRED_OPERAND, signed, true, low)?;
        self.assembler.file_store(SCRATCH, low)?;
        self.assembler.file_store(PAIRED_HIGH_HALF, high)?;
        Ok(())
    }

    /// Ends the body with the trapped status.
    ///
    /// The spill happens even though the body is about to stop, so that the
    /// register file a caller inspects afterwards reflects what the guest had
    /// reached. The kind and the program counter are dropped: this status word
    /// is all the emitted code has room to answer with.
    fn emit_trap(&mut self, _kind: u32, _pc: u32) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        self.assembler.status(self.options.status_trapped)?;
        if self.frame {
            self.assembler.epilogue()?;
        }
        self.assembler.trap()?;
        Ok(())
    }

    /// Ends the body with the returned status, through the same
    /// `leave` sequence the trap uses, so a returning and a trapping body
    /// unwind identically and differ only in the status word.
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.step();
        self.leave(self.options.status_returned)
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized, const REGISTERS: usize> Machine<P>
    for NativeMachine<'_, REGISTERS>
{
    /// One selection per step, and one more for every step that needs a
    /// constant placed before it.
    ///
    /// A step selects to exactly one [`Selected`] here, except an immediate
    /// this machine cannot fold into the instruction, which places the constant
    /// first and then combines, two. Sizing at twice the step count is
    /// therefore an upper bound and not a guess, and it is stated as a
    /// multiplier so that a selection which learns a third form has one number
    /// to raise.
    #[inline]
    fn upper_bound(&self, program: &P, record: u32) -> usize {
        program.steps(record).to_usize() * SELECTIONS_PER_STEP
    }
}
