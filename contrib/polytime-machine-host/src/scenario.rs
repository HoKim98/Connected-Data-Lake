//! A closed set of body shapes, written directly as PolyASM.
//!
//! A machine test may not depend on a frontend, so these are written in the
//! instruction set rather than compiled into it: a record that does nothing,
//! records that copy one word, one cache line and one page once and inside a
//! loop, and records that take an allocation of each of those sizes, once and
//! inside a loop, leaving it as it is found or zeroing it first.
//!
//! Each is named for the shape it exercises. Nothing here is named for what
//! any harness measures: what a machine has to get right is the shape, and
//! borrowing a workload's name would tie this crate to something it must be
//! free to ignore.
//!
//! An allocation on a machine with no allocator is the guest stack
//! descending, so the `allocate-*` shapes are `stack-alloc` and `stack-free`
//! here. That is the point of the exercise: heap traffic still runs where
//! there is no heap.
//!
//! This module is the one part of the crate that allocates. It builds
//! programs; it is not the machine, and no machine reaches it.

extern crate alloc;

use alloc::{vec, vec::Vec};

use ::polyasm_format::{
    Header, encode_container,
    executable::{
        CallingConvention, Function, Image, InstructionRecord,
        InstructionStream, Linkage, Opcode, encode,
    },
    syscall::Id,
};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::error,
    page::PAGE_SIZE,
    primitive::{BigPrimitive, Primitive, U64Primitive, UnsignedPrimitive},
};

pub use crate::consts::SCENARIOS;
use crate::{
    consts::{
        COUNTER, DESTINATION, EXTENT, LIMIT, OFFSET, SOURCE, VALUE, WORD_BYTES,
    },
    machine::Body,
};

/// One body shape a machine can be handed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Scenario {
    /// Enter and answer, touching nothing.
    Noop,
    /// Copy `bytes` from the low half of memory to the high half, `repeats`
    /// times over.
    Copy {
        /// How many bytes one pass copies.
        bytes: u32,
        /// How many passes the record makes.
        repeats: u32,
    },
    /// Take an allocation of `bytes`, `repeats` times over, zeroing each one
    /// when `zeroed`.
    Malloc {
        /// How many bytes one allocation takes.
        bytes: u32,
        /// How many allocations the record takes, all of them live at once.
        repeats: u32,
        /// Whether each allocation is zeroed before the next is taken.
        zeroed: bool,
    },
    /// Ask the host to sleep, which is the `host-timed-op-call` shape.
    YieldNowByHost,
}

impl Scenario {
    /// Answers how many bytes of linear memory this body reaches into.
    pub const fn footprint(&self) -> u64 {
        match self {
            Self::Noop | Self::YieldNowByHost => 0,
            Self::Copy { bytes, .. } => 2 * bytes.to_u64(),
            Self::Malloc { bytes, repeats, .. } => {
                bytes.to_u64() * repeats.to_u64()
            }
        }
    }

    /// Answers where a copying body reads from.
    #[inline]
    pub const fn source(&self) -> u64 {
        0
    }

    /// Answers where a copying body writes to.
    #[inline]
    pub const fn destination(&self) -> u64 {
        match self {
            Self::Copy { bytes, .. } => bytes.to_u64(),
            _ => 0,
        }
    }

    /// Answers the value a record leaves in its answering register.
    pub const fn status(&self) -> u32 {
        match self {
            Self::Noop | Self::YieldNowByHost => 0,
            Self::Copy { repeats, .. } | Self::Malloc { repeats, .. } => {
                *repeats
            }
        }
    }
}

/// One body shape under the name that describes it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Named {
    /// The name describing the shape this body exercises.
    pub name: &'static str,
    /// The body itself.
    pub scenario: Scenario,
}

/// One record under construction, and where its next instruction lands.
struct Assembler {
    pc: u32,
    records: Vec<InstructionRecord>,
}

impl Assembler {
    /// Starts an empty record with its program counter at zero, which is where
    /// every record's first instruction sits.
    #[inline]
    fn new() -> Self {
        Self {
            pc: 0,
            records: Vec::new(),
        }
    }

    /// Appends one instruction and answers the program counter it took.
    ///
    /// The operand offset is the width of the opcode tag the format itself
    /// publishes, so the virtual encoding this assembler describes is the
    /// tag followed by its operands and nothing else.
    fn push(&mut self, opcode: Opcode, operands: Vec<u8>) -> Result<u32> {
        let offset = size_of_val(&opcode.tag())
            .try_to_u16()
            .ok_or_else(|| error!(InvalidInput, "an opcode tag is too wide"))?;
        let advance = u16::try_from(operands.len())
            .ok()
            .and_then(|len| len.checked_add(offset))
            .ok_or_else(|| {
                error!(InvalidInput, "an instruction is too wide")
            })?;
        let pc = self.pc;
        self.records.push(wire(InstructionRecord::new(
            opcode, advance, offset, operands,
        ))?);
        self.pc += u32::from(advance);
        Ok(pc)
    }

    /// Appends a branch back to an instruction already appended.
    #[inline]
    fn branch_back(
        &mut self,
        opcode: Opcode,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<u32> {
        let offset = (i64::from(target) - i64::from(self.pc))
            .try_to_i32()
            .ok_or_else(|| error!(InvalidInput, "a branch reaches too far"))?;
        let mut operands = vec![first, second];
        operands.extend_from_slice(&offset.to_le_bytes());
        self.push(opcode, operands)
    }
}

/// Carries a wire-format failure into the one error type every boundary
/// reports through.
fn wire<T>(answer: ::polyasm_format::result::Result<T>) -> Result<T> {
    answer.map_err(|failure| error!(InvalidData, "{failure}"))
}

/// Lays out the operands of a wide constant: the register, then eight signed
/// little-endian bytes.
///
/// The value is carried through `i64` because that is the encoding's own type;
/// the bits are the same either way, and naming the reinterpretation keeps the
/// encoding visible rather than implied.
fn constant(register: u8, value: u64) -> Vec<u8> {
    let mut operands = vec![register];
    operands.extend_from_slice(&value.to_signed().to_le_bytes());
    operands
}

/// Lays out the operands of an add-with-constant: two registers, then a
/// four-byte unsigned addend. This is the form every loop counter and pointer
/// stride below uses.
fn add(destination: u8, source: u8, addend: u32) -> Vec<u8> {
    let mut operands = vec![destination, source];
    operands.extend_from_slice(&addend.to_le_bytes());
    operands
}

/// Lays out a load's operands with a zero displacement.
///
/// The displacement is written even though it is zero, because the encoding is
/// fixed-width, the scenarios stride by advancing the base register rather than
/// by varying the offset.
fn load(destination: u8, base: u8) -> Vec<u8> {
    let mut operands = vec![destination, base];
    operands.extend_from_slice(&0_i32.to_le_bytes());
    operands
}

/// Lays out a store's operands: base, displacement, then the value register.
///
/// Note the order differs from the load, where the destination comes first.
/// This is the format's layout for the store opcode, not a choice made here.
fn store(base: u8, source: u8) -> Vec<u8> {
    let mut operands = vec![base];
    operands.extend_from_slice(&0_i32.to_le_bytes());
    operands.push(source);
    operands
}

/// Builds the copy scenario as two nested counted loops.
///
/// The inner loop moves `bytes` a word at a time and the outer repeats the
/// whole copy, so the working set stays the same size while the work grows.
/// That separation is the point of the shape: a machine that caches well and
/// one that does not are distinguished by the outer count, not by the buffer.
///
/// Source and destination are reset inside the outer loop rather than outside,
/// so every repetition touches the same addresses instead of walking off the
/// end of memory.
///
/// The bound is carried in `EXTENT` and `LIMIT` registers rather than
/// rematerialised, which is what keeps each loop's tail to a compare and a
/// branch.
fn emit_copy(bytes: u32, repeats: u32) -> Result<Vec<InstructionRecord>> {
    let word = u32::from(WORD_BYTES);
    let mut assembler = Assembler::new();
    assembler.push(Opcode::Xconst64, constant(LIMIT, u64::from(repeats)))?;
    assembler.push(Opcode::Xzero, vec![COUNTER])?;
    let outer = assembler.pc;
    assembler.push(Opcode::Xconst64, constant(SOURCE, 0))?;
    assembler
        .push(Opcode::Xconst64, constant(DESTINATION, u64::from(bytes)))?;
    assembler.push(Opcode::Xzero, vec![OFFSET])?;
    assembler.push(Opcode::Xconst64, constant(EXTENT, u64::from(bytes)))?;
    let inner = assembler.pc;
    assembler.push(Opcode::XLoad64LeO32, load(VALUE, SOURCE))?;
    assembler.push(Opcode::XStore64LeO32, store(DESTINATION, VALUE))?;
    assembler.push(Opcode::Xadd64U32, add(SOURCE, SOURCE, word))?;
    assembler.push(Opcode::Xadd64U32, add(DESTINATION, DESTINATION, word))?;
    assembler.push(Opcode::Xadd64U32, add(OFFSET, OFFSET, word))?;
    assembler.branch_back(Opcode::BrIfXult64, OFFSET, EXTENT, inner)?;
    assembler.push(Opcode::Xadd64U32, add(COUNTER, COUNTER, 1))?;
    assembler.branch_back(Opcode::BrIfXult64, COUNTER, LIMIT, outer)?;
    assembler.push(Opcode::Ret, Vec::new())?;
    Ok(assembler.records)
}

/// Builds the allocation scenario: take a frame, optionally zero it, repeat,
/// then release everything at once.
///
/// The zeroing loop is emitted only when it is asked for and the request is at
/// least one word wide, so the unzeroed and the sub-word cases measure
/// allocation alone, with no loop that does nothing added to it.
///
/// Every allocation is released in a single `StackFree32` after the loop rather
/// than per iteration, because releasing inside would let each iteration reuse
/// the same bytes and the scenario would stop measuring what it claims to. The
/// total is computed in `u64` and refused if it does not fit, so an oversized
/// request fails here rather than wrapping into a small release.
fn emit_malloc(
    bytes: u32,
    repeats: u32,
    zeroed: bool,
) -> Result<Vec<InstructionRecord>> {
    let word = u32::from(WORD_BYTES);
    let mut assembler = Assembler::new();
    assembler.push(Opcode::Xconst64, constant(LIMIT, u64::from(repeats)))?;
    assembler.push(Opcode::Xzero, vec![COUNTER])?;
    let taking = assembler.pc;
    assembler.push(Opcode::StackAlloc32, bytes.to_le_bytes().to_vec())?;
    assembler.push(Opcode::XmovFp, vec![DESTINATION])?;
    if zeroed && bytes >= word {
        assembler.push(Opcode::Xzero, vec![OFFSET])?;
        assembler.push(Opcode::Xzero, vec![VALUE])?;
        assembler.push(Opcode::Xconst64, constant(EXTENT, u64::from(bytes)))?;
        let zeroing = assembler.pc;
        assembler.push(Opcode::XStore64LeO32, store(DESTINATION, VALUE))?;
        assembler
            .push(Opcode::Xadd64U32, add(DESTINATION, DESTINATION, word))?;
        assembler.push(Opcode::Xadd64U32, add(OFFSET, OFFSET, word))?;
        assembler.branch_back(Opcode::BrIfXult64, OFFSET, EXTENT, zeroing)?;
    }
    assembler.push(Opcode::Xadd64U32, add(COUNTER, COUNTER, 1))?;
    assembler.branch_back(Opcode::BrIfXult64, COUNTER, LIMIT, taking)?;
    let taken = u32::try_from(u64::from(bytes) * u64::from(repeats))
        .map_err(|_| error!(InvalidInput, "the allocations do not fit"))?;
    assembler.push(Opcode::StackFree32, taken.to_le_bytes().to_vec())?;
    assembler.push(Opcode::Ret, Vec::new())?;
    Ok(assembler.records)
}

/// Turns a scenario into the records that express it.
///
/// The two smallest cases are spelled inline because each is two or three
/// instructions and a helper would be longer than the body. `YieldNowByHost`
/// zeroes a register after the host call so that the scenario ends in a known
/// state whatever the host answered.
fn emit(scenario: Scenario) -> Result<Vec<InstructionRecord>> {
    match scenario {
        Scenario::Noop => {
            let mut assembler = Assembler::new();
            assembler.push(Opcode::Nop, Vec::new())?;
            assembler.push(Opcode::Ret, Vec::new())?;
            Ok(assembler.records)
        }
        Scenario::YieldNowByHost => {
            let mut assembler = Assembler::new();
            assembler.push(
                Opcode::CallIndirectHost,
                vec![Id::TimeSleepRaw.to_byte()],
            )?;
            assembler.push(Opcode::Xzero, vec![COUNTER])?;
            assembler.push(Opcode::Ret, Vec::new())?;
            Ok(assembler.records)
        }
        Scenario::Copy { bytes, repeats } => emit_copy(bytes, repeats),
        Scenario::Malloc {
            bytes,
            repeats,
            zeroed,
        } => emit_malloc(bytes, repeats, zeroed),
    }
}

/// One built program: the bodies a machine runs and the container a backend
/// compiles, over the same records in the same order.
#[derive(Clone, Debug)]
pub struct Program {
    bodies: Vec<Body>,
    code: Vec<u8>,
    container: Vec<u8>,
    linear_bytes: usize,
    named: Vec<Named>,
}

impl Program {
    /// Builds one program out of the named bodies given.
    pub fn build(scenarios: &[Named]) -> Result<Self> {
        let mut image = Image::new(Some(0));
        let mut bodies = Vec::new();
        let mut code = Vec::new();
        let mut reach = 0;
        for named in scenarios {
            let stream = wire(InstructionStream::new(&emit(named.scenario)?))?;
            let start = u32::try_from(code.len()).map_err(|_| {
                error!(InvalidInput, "the program outgrew its offsets")
            })?;
            let length = u32::try_from(stream.bytes().len()).map_err(|_| {
                error!(InvalidInput, "a record outgrew its offsets")
            })?;
            code.extend_from_slice(stream.bytes());
            bodies.push([start, length, stream.code_size()]);
            reach += named.scenario.footprint();
            image.push_function(Function::defined(
                named.name,
                Linkage::Export,
                CallingConvention::Fast,
                Vec::new(),
                Vec::new(),
                1,
                stream,
                Vec::new(),
            ));
        }
        let page_bytes = u64::from_usize(PAGE_SIZE);
        let memory_bytes = (reach / page_bytes + 2) * page_bytes;
        let linear_bytes = memory_bytes
            .try_to_usize()
            .ok_or_else(|| error!(OutOfMemory, "the program wants too much"))?;
        let functions = u32::try_from(scenarios.len())
            .map_err(|_| error!(InvalidInput, "too many records"))?;
        let header = Header::new(memory_bytes, Some(0), functions, 0);
        let container =
            wire(encode_container(header, &[], &[wire(encode(&image))?]))?;
        Ok(Self {
            bodies,
            code,
            container,
            linear_bytes,
            named: scenarios.to_vec(),
        })
    }

    /// Builds every body this crate writes.
    #[inline]
    pub fn all() -> Result<Self> {
        Self::build(SCENARIOS)
    }

    /// Answers where each record's instructions live.
    #[inline]
    pub fn bodies(&self) -> &[Body] {
        &self.bodies
    }

    /// Answers the framed instructions of every record, end to end.
    #[inline]
    pub fn code(&self) -> &[u8] {
        &self.code
    }

    /// Answers the container a backend compiles.
    #[inline]
    pub fn container(&self) -> &[u8] {
        &self.container
    }

    /// Answers how much linear memory every record together reaches into.
    #[inline]
    pub const fn linear_bytes(&self) -> usize {
        self.linear_bytes
    }

    /// Answers the bodies this program is built from.
    #[inline]
    pub fn named(&self) -> &[Named] {
        &self.named
    }

    /// Answers which record one shape name is written into.
    #[inline]
    pub fn record(&self, name: &str) -> Result<u32> {
        self.named
            .iter()
            .position(|named| named.name == name)
            .and_then(|record| u32::try_from(record).ok())
            .ok_or_else(|| error!(NotFound, "no record named {name}"))
    }

    /// Answers the body one record carries.
    #[inline]
    pub fn scenario(&self, record: u32) -> Result<Scenario> {
        usize::try_from(record)
            .ok()
            .and_then(|record| self.named.get(record))
            .map(|named| named.scenario)
            .ok_or_else(|| error!(NotFound, "no record {record}"))
    }
}
