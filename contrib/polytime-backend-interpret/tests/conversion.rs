//! What a conversion between the two scalar files *answers*, run on both
//! machines and read back.
//!
//! [`::polyasm_format::convert`] states the two ends and what a value the
//! destination does not hold becomes, and a judge beside it reads the bytes
//! this host emits and asks which instruction and which condition each
//! correction is written under. Neither of those runs anything. A machine can
//! write the right instruction against the right bound and still answer the
//! wrong number, because the bound is compared the wrong way round or because
//! the silicon's own reading of an exceptional input is not the one the
//! sequence was written for.
//!
//! So every conversion here is asked at five places — inside the range, just
//! under the high end, the first value past it, at and just under the low
//! end, and at a value that is not a number — and at both infinities and at
//! negative zero. The answer expected at each place is written out as a
//! number, not derived: a derivation shares a road with one of the two
//! machines and stops being an independent statement of what the format
//! means.
//!
//! Two machines are asked the same question. `polytime-machine-host` emits
//! the record, the bytes are mapped executable and entered as an ordinary
//! host call, and the register file is read back.
//! `polytime-backend-interpret` steps the same record out of a real `.poly`
//! image. Where the two differ, one of them is wrong; where both differ from
//! the number written here, the format has no machine behind it.

mod fixture;

use ::core::mem::{MaybeUninit, transmute};

use ::polyasm_format::{
    bank::{FloatFile, IntegerFile},
    executable::Opcode,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use ::polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, Reach, Result,
};
use ::polytime_backend_jit::{
    analysis::Bodies,
    rows::{Directing, Issue, issue},
};
use ::polytime_core::{
    capability::{Capabilities, Windows},
    machine::Emitter,
};
use ::polytime_machine_host::{
    NativeMachine, NativeMachineInput, Waiting,
    file::{Region, register_file_bytes},
    native::Pending,
    options::NativeMachineOptions,
    sys::linux::virtual_memory::VirtualMemory,
};
use ::wasm_direct_core::{
    buf::{Buf, BufMut},
    primitive::BigPrimitive,
};

use crate::fixture::{
    Body, Guest, LINEAR_BYTES as LINEAR, MAX_ACCESS_BYTES, OPERAND_OFFSET,
    STACK_BASE, STACK_BYTES,
};

/// The guest register file every run here is handed.
const REGISTERS: usize = ::polyasm_format::executable::REGISTER_SET_WIDTH;

/// The register a conversion writes.
const INTO: Register = Register::R1;

/// The register a conversion reads.
const FROM: Register = Register::R2;

/// How many operand slots one issued row carries.
///
/// `polytime_backend_jit::rows::Issue` declares the width of its own register
/// array and exports no name for the number, so this stands beside it and the
/// compiler holds the two equal: the array this sizes is handed straight into
/// that field, and a width that parted from it would not build.
const SLOTS: usize = 6;

/// What stands in a slot the row being issued does not name.
///
/// The registry's fan-out reads exactly the slots one row's operand schema
/// names and never the rest, so nothing here is read. It is named rather than
/// left as a bare zero so that a reader sees a slot the row leaves alone and
/// not a register this fixture chose.
const UNNAMED: Option<Register> = None;

/// What a row that names no signed immediate carries in the field for one.
const NO_IMMEDIATE: i64 = 0;

/// What a row that names no unsigned immediate carries in the field for one.
const NO_AUXILIARY: u32 = 0;

/// What a row that names no step carries in the field for one.
const NO_STEP: i32 = 0;

/// The counter the row being asked about stands at.
///
/// The first of the record, because each record here holds the row and the
/// return that closes it. Only a `Trap` reads its own site back, and neither
/// row here is one, but they are given the places they occupy rather than one
/// number shared between them.
const ASKED_SITE: u32 = 0;

/// The counter the return closing the record stands at.
const RETURN_SITE: u32 = 1;

/// The image address a row that reads none is issued with.
///
/// `Issue::address` is not an `Option`, because it is what a decoder read out
/// of the bytes a linker wrote and a walk holding a step holds it. `Xpcadd`
/// is the row that reads it and no row issued here is one, so nothing below
/// is ever read out of this. It is named rather than left as a bare zero so
/// that a reader sees a field the row does not name.
const UNREAD_ADDRESS: u32 = 0;

/// How many bytes the mapping the emitted record is entered through covers.
const PAGE: usize = 4096;

/// How many bytes one slot of the register file occupies.
const SLOT_BYTES: usize = 8;

/// What the destination register holds before a run, so an answer that was
/// never written is not read as a zero somebody meant.
const POISON: u64 = 0xdead_beef_dead_beef;

/// The bits a narrow destination's answer occupies.
const NARROW_MASK: u64 = 0xffff_ffff;

/// A word standing above the one a narrow source is read out of.
///
/// A thirty-two bit row reads the low word of the register it names and the
/// word above it belongs to no part of the value, so a probe that leaves this
/// standing there is asking whether the row cuts. Nothing forbids a guest
/// from having left it: the register is sixty-four bits wide and whatever
/// whole-width step wrote it last put something in both halves.
const ABOVE_THE_WORD: u64 = 0xfeed_face_0000_0000;

/// The state one interpreted run is handed.
struct Lent {
    linear: [u8; LINEAR],
    registers: [u64; REGISTERS],
    floats: [u64; REGISTERS],
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [POISON; REGISTERS],
            floats: [POISON; REGISTERS],
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: u64::from_usize(LINEAR),
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: 0,
                max_access_bytes: MAX_ACCESS_BYTES,
            },
            ..Capabilities::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        Ok(0)
    }
}

/// Which file a conversion's two registers belong to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Shape {
    /// A float is read and a whole number is written.
    ToInteger,
    /// A whole number is read and a float is written.
    ToFloat,
    /// A float is read and a float of the other precision is written.
    ///
    /// Both ends name the floating file, so the pair of registers is not the
    /// one either other shape lays out. It is the only shape whose narrowing
    /// direction rounds a float to a float, which is the rounding neither of
    /// the others performs.
    Between,
}

/// How much of the destination slot the answer is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Held {
    /// The whole slot.
    Whole,
    /// Its low half alone.
    ///
    /// A narrow float is stored into the low half of its slot and the half
    /// above it is left as it is found, so the bits above the answer are
    /// nobody's statement and asking about them would be asking about the
    /// poison this fixture wrote.
    Low,
}

/// One place a conversion is asked at.
struct Probe {
    /// What the register the conversion reads holds.
    source: u64,
    /// What the register it writes is expected to hold.
    answer: u64,
    /// Which place of the destination's range this is.
    place: &'static str,
}

/// One conversion and every place it is asked at.
struct Asked {
    /// The row being asked about.
    instruction: OpCode<'static>,
    /// Which file each of its two registers belongs to.
    shape: Shape,
    /// How much of the destination slot the answer is.
    held: Held,
    /// The places.
    probes: Vec<Probe>,
}

impl Asked {
    fn opcode(&self) -> Opcode {
        self.instruction.opcode()
    }
}

/// Answers one single-precision source or answer as the slot that carries it.
fn narrow(value: f32) -> u64 {
    u64::from(value.to_bits())
}

/// Answers one double-precision source or answer as the slot that carries it.
fn wide(value: f64) -> u64 {
    value.to_bits()
}

/// Answers one narrow signed answer as the register that carries it.
fn narrow_signed(value: i32) -> u64 {
    u64::from(value.cast_unsigned())
}

/// Answers one narrow unsigned answer as the register that carries it.
fn narrow_unsigned(value: u32) -> u64 {
    u64::from(value)
}

/// Answers one whole signed answer as the register that carries it.
fn wide_signed(value: i64) -> u64 {
    value.cast_unsigned()
}

/// Names one place.
fn probe(source: u64, answer: u64, place: &'static str) -> Probe {
    Probe {
        source,
        answer,
        place,
    }
}

/// Every conversion this host spells, and every place each is asked at.
///
/// The numbers are the format's, written out. Each "last float under" value
/// is the last float the source precision holds before the end it names,
/// which is why it is not the end less one: the last `f32` below
/// two-to-the-thirty-first is two-to-the-thirty-first less
/// two-to-the-seventh, and a fixture asking at the end less one would be
/// asking at a value the source precision rounds back to the end.
fn asked() -> Vec<Asked> {
    vec![
        Asked {
            instruction: OpCode::X32FromF32SSat(operands::X32FromF32SSat {
                into: Banked {
                    register: INTO,
                    file: IntegerFile,
                },
                from: Banked {
                    register: FROM,
                    file: FloatFile,
                },
            }),
            shape: Shape::ToInteger,
            held: Held::Whole,
            probes: vec![
                probe(narrow(1.5), narrow_signed(1), "inside the range"),
                probe(
                    narrow(2_147_483_520.0),
                    narrow_signed(2_147_483_520),
                    "the last float under the high end",
                ),
                probe(
                    narrow(2_147_483_648.0),
                    narrow_signed(i32::MAX),
                    "the first float past the high end",
                ),
                probe(
                    narrow(-2_147_483_648.0),
                    narrow_signed(i32::MIN),
                    "the low end itself",
                ),
                probe(
                    narrow(-2_147_483_904.0),
                    narrow_signed(i32::MIN),
                    "the first float under the low end",
                ),
                probe(narrow(f32::NAN), narrow_signed(0), "not a number"),
                probe(
                    narrow(f32::INFINITY),
                    narrow_signed(i32::MAX),
                    "above every number",
                ),
                probe(
                    narrow(f32::NEG_INFINITY),
                    narrow_signed(i32::MIN),
                    "below every number",
                ),
                probe(narrow(-0.0), narrow_signed(0), "negative zero"),
            ],
        },
        Asked {
            instruction: OpCode::X32FromF32USat(operands::X32FromF32USat {
                into: Banked {
                    register: INTO,
                    file: IntegerFile,
                },
                from: Banked {
                    register: FROM,
                    file: FloatFile,
                },
            }),
            shape: Shape::ToInteger,
            held: Held::Whole,
            probes: vec![
                probe(narrow(1.5), narrow_unsigned(1), "inside the range"),
                probe(
                    narrow(4_294_967_040.0),
                    narrow_unsigned(4_294_967_040),
                    "the last float under the high end",
                ),
                probe(
                    narrow(4_294_967_296.0),
                    narrow_unsigned(u32::MAX),
                    "the first float past the high end",
                ),
                probe(
                    narrow(0.0),
                    narrow_unsigned(u32::MIN),
                    "the low end itself",
                ),
                probe(
                    narrow(-1.0),
                    narrow_unsigned(u32::MIN),
                    "under the low end",
                ),
                probe(
                    narrow(-0.5),
                    narrow_unsigned(u32::MIN),
                    "a negative that truncates into the range",
                ),
                probe(narrow(f32::NAN), narrow_unsigned(0), "not a number"),
                probe(
                    narrow(f32::INFINITY),
                    narrow_unsigned(u32::MAX),
                    "above every number",
                ),
                probe(
                    narrow(f32::NEG_INFINITY),
                    narrow_unsigned(u32::MIN),
                    "below every number",
                ),
                probe(narrow(-0.0), narrow_unsigned(0), "negative zero"),
            ],
        },
        Asked {
            instruction: OpCode::X32FromF64SSat(operands::X32FromF64SSat {
                into: Banked {
                    register: INTO,
                    file: IntegerFile,
                },
                from: Banked {
                    register: FROM,
                    file: FloatFile,
                },
            }),
            shape: Shape::ToInteger,
            held: Held::Whole,
            probes: vec![
                probe(wide(1.5), narrow_signed(1), "inside the range"),
                probe(
                    wide(2_147_483_647.0),
                    narrow_signed(i32::MAX),
                    "the high end itself",
                ),
                probe(
                    wide(2_147_483_648.0),
                    narrow_signed(i32::MAX),
                    "the first float past the high end",
                ),
                probe(
                    wide(-2_147_483_648.0),
                    narrow_signed(i32::MIN),
                    "the low end itself",
                ),
                probe(
                    wide(-2_147_483_649.0),
                    narrow_signed(i32::MIN),
                    "the first float under the low end",
                ),
                probe(wide(f64::NAN), narrow_signed(0), "not a number"),
                probe(
                    wide(f64::INFINITY),
                    narrow_signed(i32::MAX),
                    "above every number",
                ),
                probe(
                    wide(f64::NEG_INFINITY),
                    narrow_signed(i32::MIN),
                    "below every number",
                ),
                probe(wide(-0.0), narrow_signed(0), "negative zero"),
            ],
        },
        Asked {
            instruction: OpCode::X32FromF64USat(operands::X32FromF64USat {
                into: Banked {
                    register: INTO,
                    file: IntegerFile,
                },
                from: Banked {
                    register: FROM,
                    file: FloatFile,
                },
            }),
            shape: Shape::ToInteger,
            held: Held::Whole,
            probes: vec![
                probe(wide(1.5), narrow_unsigned(1), "inside the range"),
                probe(
                    wide(4_294_967_295.0),
                    narrow_unsigned(u32::MAX),
                    "the high end itself",
                ),
                probe(
                    wide(4_294_967_296.0),
                    narrow_unsigned(u32::MAX),
                    "the first float past the high end",
                ),
                probe(
                    wide(0.0),
                    narrow_unsigned(u32::MIN),
                    "the low end itself",
                ),
                probe(
                    wide(-1.0),
                    narrow_unsigned(u32::MIN),
                    "under the low end",
                ),
                probe(wide(f64::NAN), narrow_unsigned(0), "not a number"),
                probe(
                    wide(f64::INFINITY),
                    narrow_unsigned(u32::MAX),
                    "above every number",
                ),
                probe(
                    wide(f64::NEG_INFINITY),
                    narrow_unsigned(u32::MIN),
                    "below every number",
                ),
                probe(wide(-0.0), narrow_unsigned(0), "negative zero"),
            ],
        },
        Asked {
            instruction: OpCode::X64FromF32SSat(operands::X64FromF32SSat {
                into: Banked {
                    register: INTO,
                    file: IntegerFile,
                },
                from: Banked {
                    register: FROM,
                    file: FloatFile,
                },
            }),
            shape: Shape::ToInteger,
            held: Held::Whole,
            probes: vec![
                probe(narrow(1.5), wide_signed(1), "inside the range"),
                probe(
                    narrow(9_223_371_487_098_961_920.0),
                    wide_signed(9_223_371_487_098_961_920),
                    "the last float under the high end",
                ),
                probe(
                    narrow(9_223_372_036_854_775_808.0),
                    wide_signed(i64::MAX),
                    "the first float past the high end",
                ),
                probe(
                    narrow(-9_223_372_036_854_775_808.0),
                    wide_signed(i64::MIN),
                    "the low end itself",
                ),
                probe(
                    narrow(-9_223_373_136_366_403_584.0),
                    wide_signed(i64::MIN),
                    "the first float under the low end",
                ),
                probe(narrow(f32::NAN), wide_signed(0), "not a number"),
                probe(
                    narrow(f32::INFINITY),
                    wide_signed(i64::MAX),
                    "above every number",
                ),
                probe(
                    narrow(f32::NEG_INFINITY),
                    wide_signed(i64::MIN),
                    "below every number",
                ),
                probe(narrow(-0.0), wide_signed(0), "negative zero"),
            ],
        },
        Asked {
            instruction: OpCode::X64FromF64SSat(operands::X64FromF64SSat {
                into: Banked {
                    register: INTO,
                    file: IntegerFile,
                },
                from: Banked {
                    register: FROM,
                    file: FloatFile,
                },
            }),
            shape: Shape::ToInteger,
            held: Held::Whole,
            probes: vec![
                probe(wide(1.5), wide_signed(1), "inside the range"),
                probe(
                    wide(9_223_372_036_854_774_784.0),
                    wide_signed(9_223_372_036_854_774_784),
                    "the last float under the high end",
                ),
                probe(
                    wide(9_223_372_036_854_775_808.0),
                    wide_signed(i64::MAX),
                    "the first float past the high end",
                ),
                probe(
                    wide(-9_223_372_036_854_775_808.0),
                    wide_signed(i64::MIN),
                    "the low end itself",
                ),
                probe(
                    wide(-9_223_372_036_854_777_856.0),
                    wide_signed(i64::MIN),
                    "the first float under the low end",
                ),
                probe(wide(f64::NAN), wide_signed(0), "not a number"),
                probe(
                    wide(f64::INFINITY),
                    wide_signed(i64::MAX),
                    "above every number",
                ),
                probe(
                    wide(f64::NEG_INFINITY),
                    wide_signed(i64::MIN),
                    "below every number",
                ),
                probe(wide(-0.0), wide_signed(0), "negative zero"),
            ],
        },
        Asked {
            instruction: OpCode::F32FromX32S(operands::F32FromX32S {
                into: Banked {
                    register: INTO,
                    file: FloatFile,
                },
                from: Banked {
                    register: FROM,
                    file: IntegerFile,
                },
            }),
            shape: Shape::ToFloat,
            held: Held::Low,
            probes: vec![
                probe(0, narrow(0.0), "zero"),
                probe(1, narrow(1.0), "one"),
                probe(narrow_signed(-1), narrow(-1.0), "below zero"),
                probe(
                    narrow_signed(i32::MIN),
                    narrow(-2_147_483_648.0),
                    "the lowest the source holds",
                ),
                probe(
                    narrow_signed(i32::MAX),
                    narrow(2_147_483_648.0),
                    "the highest the source holds, which rounds up",
                ),
                probe(
                    16_777_217,
                    narrow(16_777_216.0),
                    "the first whole number the precision rounds",
                ),
                probe(
                    ABOVE_THE_WORD | 1,
                    narrow(1.0),
                    "one under a word this row does not read",
                ),
            ],
        },
        Asked {
            instruction: OpCode::F32FromX32U(operands::F32FromX32U {
                into: Banked {
                    register: INTO,
                    file: FloatFile,
                },
                from: Banked {
                    register: FROM,
                    file: IntegerFile,
                },
            }),
            shape: Shape::ToFloat,
            held: Held::Low,
            probes: vec![
                probe(0, narrow(0.0), "zero"),
                probe(1, narrow(1.0), "one"),
                probe(
                    narrow_unsigned(u32::MAX),
                    narrow(4_294_967_296.0),
                    "the highest the source holds, which rounds up",
                ),
                probe(
                    16_777_217,
                    narrow(16_777_216.0),
                    "the first whole number the precision rounds",
                ),
                probe(
                    ABOVE_THE_WORD | 1,
                    narrow(1.0),
                    "one under a word this row does not read",
                ),
            ],
        },
        Asked {
            instruction: OpCode::F32FromX64S(operands::F32FromX64S {
                into: Banked {
                    register: INTO,
                    file: FloatFile,
                },
                from: Banked {
                    register: FROM,
                    file: IntegerFile,
                },
            }),
            shape: Shape::ToFloat,
            held: Held::Low,
            probes: vec![
                probe(0, narrow(0.0), "zero"),
                probe(1, narrow(1.0), "one"),
                probe(wide_signed(-1), narrow(-1.0), "below zero"),
                probe(
                    wide_signed(i64::MIN),
                    narrow(-9_223_372_036_854_775_808.0),
                    "the lowest the source holds",
                ),
                probe(
                    wide_signed(i64::MAX),
                    narrow(9_223_372_036_854_775_808.0),
                    "the highest the source holds, which rounds up",
                ),
                probe(
                    wide_signed(-16_777_217),
                    narrow(-16_777_216.0),
                    "the first whole number the precision rounds, negated",
                ),
            ],
        },
        Asked {
            instruction: OpCode::F64FromX32S(operands::F64FromX32S {
                into: Banked {
                    register: INTO,
                    file: FloatFile,
                },
                from: Banked {
                    register: FROM,
                    file: IntegerFile,
                },
            }),
            shape: Shape::ToFloat,
            held: Held::Whole,
            probes: vec![
                probe(0, wide(0.0), "zero"),
                probe(1, wide(1.0), "one"),
                probe(narrow_signed(-1), wide(-1.0), "below zero"),
                probe(
                    narrow_signed(i32::MIN),
                    wide(-2_147_483_648.0),
                    "the lowest the source holds",
                ),
                probe(
                    narrow_signed(i32::MAX),
                    wide(2_147_483_647.0),
                    "the highest the source holds, which is exact",
                ),
                probe(
                    ABOVE_THE_WORD | narrow_signed(-1),
                    wide(-1.0),
                    "below zero under a word this row does not read",
                ),
            ],
        },
        Asked {
            instruction: OpCode::F64FromX32U(operands::F64FromX32U {
                into: Banked {
                    register: INTO,
                    file: FloatFile,
                },
                from: Banked {
                    register: FROM,
                    file: IntegerFile,
                },
            }),
            shape: Shape::ToFloat,
            held: Held::Whole,
            probes: vec![
                probe(0, wide(0.0), "zero"),
                probe(1, wide(1.0), "one"),
                probe(
                    narrow_unsigned(u32::MAX),
                    wide(4_294_967_295.0),
                    "the highest the source holds, which is exact",
                ),
                probe(
                    ABOVE_THE_WORD | 1,
                    wide(1.0),
                    "one under a word this row does not read",
                ),
            ],
        },
        Asked {
            instruction: OpCode::F64FromX64S(operands::F64FromX64S {
                into: Banked {
                    register: INTO,
                    file: FloatFile,
                },
                from: Banked {
                    register: FROM,
                    file: IntegerFile,
                },
            }),
            shape: Shape::ToFloat,
            held: Held::Whole,
            probes: vec![
                probe(0, wide(0.0), "zero"),
                probe(1, wide(1.0), "one"),
                probe(wide_signed(-1), wide(-1.0), "below zero"),
                probe(
                    wide_signed(i64::MIN),
                    wide(-9_223_372_036_854_775_808.0),
                    "the lowest the source holds",
                ),
                probe(
                    wide_signed(i64::MAX),
                    wide(9_223_372_036_854_775_808.0),
                    "the highest the source holds, which rounds up",
                ),
                probe(
                    9_007_199_254_740_993,
                    wide(9_007_199_254_740_992.0),
                    "the first whole number the precision rounds",
                ),
                probe(
                    wide_signed(-9_007_199_254_740_993),
                    wide(-9_007_199_254_740_992.0),
                    "the first whole number the precision rounds, negated",
                ),
            ],
        },
        Asked {
            instruction: OpCode::F32FromX64U(operands::F32FromX64U {
                into: Banked {
                    register: INTO,
                    file: FloatFile,
                },
                from: Banked {
                    register: FROM,
                    file: IntegerFile,
                },
            }),
            shape: Shape::ToFloat,
            held: Held::Low,
            probes: vec![
                probe(0, narrow(0.0), "zero"),
                probe(1, narrow(1.0), "one"),
                probe(
                    16_777_217,
                    narrow(16_777_216.0),
                    "the first whole number the precision rounds",
                ),
                probe(
                    9_223_372_036_854_775_808,
                    narrow(9_223_372_036_854_775_808.0),
                    "the first source whose top bit is set",
                ),
                probe(
                    9_223_372_586_610_589_696,
                    narrow(9_223_372_036_854_775_808.0),
                    "halfway above it, which rounds to even",
                ),
                probe(
                    9_223_372_586_610_589_697,
                    narrow(9_223_373_136_366_403_584.0),
                    "one past halfway, which the halving must carry",
                ),
                probe(
                    u64::MAX,
                    narrow(18_446_744_073_709_551_616.0),
                    "every bit set",
                ),
            ],
        },
        Asked {
            instruction: OpCode::F64FromX64U(operands::F64FromX64U {
                into: Banked {
                    register: INTO,
                    file: FloatFile,
                },
                from: Banked {
                    register: FROM,
                    file: IntegerFile,
                },
            }),
            shape: Shape::ToFloat,
            held: Held::Whole,
            probes: vec![
                probe(0, wide(0.0), "zero"),
                probe(1, wide(1.0), "one"),
                probe(
                    9_007_199_254_740_993,
                    wide(9_007_199_254_740_992.0),
                    "the first whole number the precision rounds",
                ),
                probe(
                    9_223_372_036_854_775_808,
                    wide(9_223_372_036_854_775_808.0),
                    "the first source whose top bit is set",
                ),
                probe(
                    9_223_372_036_854_776_832,
                    wide(9_223_372_036_854_775_808.0),
                    "halfway above it, which rounds to even",
                ),
                probe(
                    9_223_372_036_854_776_833,
                    wide(9_223_372_036_854_777_856.0),
                    "one past halfway, which the halving must carry",
                ),
                probe(
                    u64::MAX,
                    wide(18_446_744_073_709_551_616.0),
                    "every bit set",
                ),
            ],
        },
        Asked {
            instruction: OpCode::F64FromF32(operands::F64FromF32 {
                into: Banked {
                    register: INTO,
                    file: FloatFile,
                },
                from: Banked {
                    register: FROM,
                    file: FloatFile,
                },
            }),
            shape: Shape::Between,
            held: Held::Whole,
            probes: vec![
                probe(narrow(0.0), wide(0.0), "zero"),
                probe(narrow(-0.0), wide(-0.0), "negative zero"),
                probe(narrow(1.0), wide(1.0), "one"),
                probe(narrow(-1.0), wide(-1.0), "below zero"),
                probe(
                    narrow(f32::MIN_POSITIVE),
                    0x3810_0000_0000_0000,
                    "the smallest normal the source holds",
                ),
                probe(
                    0x0000_0001,
                    0x36a0_0000_0000_0000,
                    "the smallest subnormal the source holds, which the \
                     destination holds as a normal",
                ),
                probe(
                    narrow(f32::MAX),
                    0x47ef_ffff_e000_0000,
                    "the largest the source holds",
                ),
                probe(
                    narrow(f32::INFINITY),
                    wide(f64::INFINITY),
                    "above every number",
                ),
                probe(
                    narrow(f32::NEG_INFINITY),
                    wide(f64::NEG_INFINITY),
                    "below every number",
                ),
                probe(narrow(f32::NAN), wide(f64::NAN), "not a number"),
            ],
        },
        Asked {
            instruction: OpCode::F32FromF64(operands::F32FromF64 {
                into: Banked {
                    register: INTO,
                    file: FloatFile,
                },
                from: Banked {
                    register: FROM,
                    file: FloatFile,
                },
            }),
            shape: Shape::Between,
            held: Held::Low,
            probes: vec![
                probe(wide(0.0), narrow(0.0), "zero"),
                probe(wide(-0.0), narrow(-0.0), "negative zero"),
                probe(wide(1.0), narrow(1.0), "one"),
                probe(wide(-1.0), narrow(-1.0), "below zero"),
                probe(
                    0x3ff0_0000_1000_0000,
                    narrow(1.0),
                    "halfway to the float above one, which rounds to even",
                ),
                probe(
                    0x3ff0_0000_1000_0001,
                    0x3f80_0001,
                    "one past that halfway, which rounds up",
                ),
                probe(
                    0x3ff0_0000_3000_0000,
                    0x3f80_0002,
                    "halfway between the next two, which rounds to even the \
                     other way",
                ),
                probe(
                    0x3730_0000_0000_0000,
                    0x0000_0200,
                    "a number below every normal the destination holds, \
                     which it holds as a subnormal",
                ),
                probe(
                    0x3370_0000_0000_0000,
                    narrow(0.0),
                    "a number below every subnormal the destination holds",
                ),
                probe(
                    wide(f64::MAX),
                    narrow(f32::INFINITY),
                    "the largest the source holds, which is past the high end",
                ),
                probe(
                    wide(f64::MIN),
                    narrow(f32::NEG_INFINITY),
                    "the lowest the source holds, which is past the low end",
                ),
                probe(
                    wide(f64::INFINITY),
                    narrow(f32::INFINITY),
                    "above every number",
                ),
                probe(
                    wide(f64::NEG_INFINITY),
                    narrow(f32::NEG_INFINITY),
                    "below every number",
                ),
                probe(wide(f64::NAN), narrow(f32::NAN), "not a number"),
            ],
        },
    ]
}

/// The room one emitted record is written into.
struct Room {
    code: Vec<u8>,
    linear: Vec<u8>,
    file: Vec<u64>,
    landings: Vec<Option<usize>>,
    transfers: Vec<Option<Waiting>>,
    pendings: Vec<Option<Pending>>,
}

impl Room {
    fn new() -> Self {
        Self {
            code: vec![0; 1 << 16],
            linear: vec![0; LINEAR],
            file: vec![0; REGISTERS],
            landings: vec![None; 64],
            transfers: vec![None; 64],
            pendings: vec![None; 64],
        }
    }

    fn machine(&mut self) -> NativeMachine<'_> {
        NativeMachine::create(NativeMachineInput {
            code: &mut self.code,
            capabilities: Capabilities::default(),
            landings: &mut self.landings,
            linear_memory: &mut self.linear,
            options: NativeMachineOptions::default(),
            pending_relocations: &mut self.pendings,
            register_file: &mut self.file,
            waiting_transfers: &mut self.transfers,
        })
        .expect("a native machine")
    }
}

/// The directive one row alone in a record is issued as.
///
/// A conversion names two registers and nothing else, and a return names
/// nothing at all, so every other field is the absence the row carries.
/// `registers` is handed over whole because the fan-out reads only the slots
/// the row's own schema names, and [`UNNAMED`] stands in the rest.
///
/// `target` and `record` are two absences and not one. A row that lands on a
/// directed step and a row that enters a record carry different numbers, and
/// nothing turns one into the other; neither of the two rows issued here
/// carries either. `site` is the counter the row stands at, which only a
/// `Trap` reads back — it is passed rather than left at a number this fixture
/// picked, so the two rows of a record say where each of them is.
fn issued(
    opcode: Opcode,
    registers: [Option<Register>; SLOTS],
    site: u32,
) -> Issue {
    Issue {
        opcode,
        registers,
        immediate: NO_IMMEDIATE,
        aux: NO_AUXILIARY,
        step: NO_STEP,
        wide: None,
        site,
        target: None,
        record: None,
        address: UNREAD_ADDRESS,
        target_index: 0,
        target_offset: 0,
    }
}

/// Answers the bytes this host emits for one conversion alone in a record,
/// and nothing where it refuses to spell it.
///
/// The row is named and never its tag. `polytime_backend_jit::rows::issue` is
/// the registry's own fan-out, so the method this reaches is the method the
/// conversion declares and a host that has not answered that row is named by
/// its own refusal rather than by a shared `emit_unary` that took the tag as
/// an argument.
fn body(opcode: Opcode) -> Option<Vec<u8>> {
    let mut room = Room::new();
    let asked = issued(
        opcode,
        [Some(INTO), Some(FROM), UNNAMED, UNNAMED, UNNAMED, UNNAMED],
        ASKED_SITE,
    );
    let returned = issued(
        Opcode::Ret,
        [UNNAMED, UNNAMED, UNNAMED, UNNAMED, UNNAMED, UNNAMED],
        RETURN_SITE,
    );
    let written = {
        let mut machine = room.machine();
        machine.open(0).expect("a record that will not open");
        issue(Directing {
            machine: &mut machine,
            issued: &asked,
        })
        .ok()?;
        issue(Directing {
            machine: &mut machine,
            issued: &returned,
        })
        .expect("a return");
        machine.close().expect("a record that will not close")
    };
    room.code.get(..written).map(<[u8]>::to_vec)
}

/// Answers which slot of the register file one register of one region is.
fn slot(region: Region, register: Register) -> usize {
    region
        .offset()
        .checked_div(SLOT_BYTES)
        .and_then(|first| first.checked_add(usize::from(register.number())))
        .expect("a region the file lays out")
}

/// Runs one emitted record against a register file and answers the status it
/// left.
fn ran_native(bytes: &[u8], file: &mut [u64], linear: &mut [u8]) -> u32 {
    let mut memory =
        VirtualMemory::anonymous(PAGE).expect("a page that will not map");
    let room = memory.as_mut_slice();
    for (cell, byte) in room.iter_mut().zip(bytes.iter().copied()) {
        *cell = MaybeUninit::new(byte);
    }
    let executable = memory
        .into_executable()
        .expect("a page that will not turn executable");
    let entered: extern "C" fn(*mut u64, *mut u8) -> u32 =
        // SAFETY: the mapping holds one whole record this machine emitted,
        // which begins at its first byte, takes the register file in the
        // first argument register and linear memory in the second, saves and
        // restores every register the host convention asks it to, and ends
        // in a return. Both pointers outlive the call.
        unsafe { transmute(executable.as_ptr()) };
    entered(file.as_mut_ptr(), linear.as_mut_ptr())
}

/// Answers what this host's emitted record makes of one probe, and nothing
/// where the host refuses the row.
fn native(asked: &Asked, probe: &Probe) -> Option<u64> {
    let bytes = body(asked.opcode())?;
    let slots = register_file_bytes()
        .checked_div(SLOT_BYTES)
        .expect("a file laid out in slots");
    let mut file = vec![POISON; slots];
    let mut linear = vec![0_u8; LINEAR];
    let (source, answer) = match asked.shape {
        Shape::ToInteger => {
            (slot(Region::Floating, FROM), slot(Region::Integer, INTO))
        }
        Shape::ToFloat => {
            (slot(Region::Integer, FROM), slot(Region::Floating, INTO))
        }
        Shape::Between => {
            (slot(Region::Floating, FROM), slot(Region::Floating, INTO))
        }
    };
    file[source] = probe.source;
    let status = ran_native(&bytes, &mut file, &mut linear);
    assert_eq!(status, 0, "{:?} left the record refusing", asked.opcode());
    Some(file[answer])
}

/// Answers what the interpreter makes of one probe, and nothing where it
/// refuses the row.
fn interpreted(asked: &Asked, probe: &Probe) -> Option<u64> {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(&mut body, &asked.instruction).ok()?;
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).ok()?;
    let mut guest = Guest::default();
    let record = guest.record("conversion/one", body);
    guest.enter(record);
    let program = guest.build().expect("a guest that will not be written");
    let opened = Bodies::open(&program).expect("a program opened");
    let entry = opened.entry().expect("a program with an entry record");
    let mut lent = Lent::default();
    match asked.shape {
        Shape::ToInteger | Shape::Between => {
            lent.floats[usize::from(FROM.number())] = probe.source;
        }
        Shape::ToFloat => {
            lent.registers[usize::from(FROM.number())] = probe.source
        }
    }
    InterpretBackend::default()
        .perform::<Lent>(&opened, Reach::Entered(entry), &mut lent)
        .ok()?;
    Some(match asked.shape {
        Shape::ToInteger => lent.registers[usize::from(INTO.number())],
        Shape::ToFloat | Shape::Between => {
            lent.floats[usize::from(INTO.number())]
        }
    })
}

/// Answers the bits of one slot that carry the answer.
fn carried(answer: u64, held: Held) -> u64 {
    match held {
        Held::Whole => answer,
        Held::Low => answer & NARROW_MASK,
    }
}

/// Every conversion this host spells answers, at every place, what the format
/// says it answers.
#[test]
fn what_this_host_runs_is_what_the_format_states() {
    let mut walked = 0_usize;
    let mut refused = 0_usize;
    let mut wrong = Vec::new();
    for asked in &asked() {
        for probe in &asked.probes {
            let Some(held) = native(asked, probe) else {
                refused += 1;
                continue;
            };
            walked += 1;
            if carried(held, asked.held) != carried(probe.answer, asked.held) {
                wrong.push(format!(
                    "{:?} at {}: ran {:#x} against {:#x}",
                    asked.opcode(),
                    probe.place,
                    carried(held, asked.held),
                    carried(probe.answer, asked.held),
                ));
            }
        }
    }
    assert_eq!(
        refused, 0,
        "this host refused a row this fixture only names because it spells \
         it, so the refusal is a row that stopped being spelled and not a \
         place nobody asked about: {walked} places walked"
    );
    assert!(
        walked > 0,
        "this host spelled none of the rows asked about, refusing {refused} \
         places"
    );
    assert!(
        wrong.is_empty(),
        "of {walked} places this host walked, these answer something else: \
         {wrong:?}"
    );
}

/// The interpreter answers, at every place, what the format says it answers.
#[test]
fn what_the_interpreter_runs_is_what_the_format_states() {
    let mut walked = 0_usize;
    let mut refused = 0_usize;
    let mut wrong = Vec::new();
    for asked in &asked() {
        for probe in &asked.probes {
            let Some(held) = interpreted(asked, probe) else {
                refused += 1;
                continue;
            };
            walked += 1;
            if carried(held, asked.held) != carried(probe.answer, asked.held) {
                wrong.push(format!(
                    "{:?} at {}: ran {:#x} against {:#x}",
                    asked.opcode(),
                    probe.place,
                    carried(held, asked.held),
                    carried(probe.answer, asked.held),
                ));
            }
        }
    }
    assert!(
        walked > 0,
        "the interpreter spelled none of the rows, refusing {refused} places"
    );
    assert!(
        wrong.is_empty(),
        "of {walked} places the interpreter walked, these answer something \
         else: {wrong:?}"
    );
}

/// The two machines answer the same thing wherever both answer at all, and
/// the rows only one of them spells are named.
#[test]
fn the_two_machines_answer_the_same_thing() {
    let mut agreed = 0_usize;
    let mut only_native = Vec::new();
    let mut only_interpreted = Vec::new();
    let mut apart = Vec::new();
    for asked in &asked() {
        for probe in &asked.probes {
            match (native(asked, probe), interpreted(asked, probe)) {
                (Some(here), Some(there)) => {
                    if carried(here, asked.held) == carried(there, asked.held) {
                        agreed += 1;
                    } else {
                        apart.push(format!(
                            "{:?} at {}: this host {:#x}, the interpreter \
                             {:#x}",
                            asked.opcode(),
                            probe.place,
                            carried(here, asked.held),
                            carried(there, asked.held),
                        ));
                    }
                }
                (Some(_), None) => {
                    only_native.push(format!(
                        "{:?} at {}",
                        asked.opcode(),
                        probe.place
                    ));
                }
                (None, Some(_)) => {
                    only_interpreted.push(format!(
                        "{:?} at {}",
                        asked.opcode(),
                        probe.place
                    ));
                }
                (None, None) => {}
            }
        }
    }
    assert!(
        apart.is_empty(),
        "of {agreed} places the two machines both answer, these two answers \
         are apart: {apart:?}"
    );
    assert!(
        only_native.is_empty(),
        "rows this host answers and the interpreter refuses: {only_native:?}"
    );
    assert!(
        only_interpreted.is_empty(),
        "rows the interpreter answers and this host refuses: \
         {only_interpreted:?}"
    );
}
