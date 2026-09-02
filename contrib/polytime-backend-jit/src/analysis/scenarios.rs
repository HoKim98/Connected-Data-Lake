//! The guest bodies every backend and machine is tested against.
//!
//! Each one is a shape a backend has to handle: a copy loop, an allocator
//! call, a chain of host calls. What a Rust guest would reach through a
//! frontend is written here directly as the records and transfers that
//! arrive at a backend, so a test can name exactly which step a pass is
//! supposed to remove or which directive a machine is supposed to be given.
//!
//! Every body is named for its shape and none for a workload measured
//! elsewhere: what a pass or a machine has to get right is the shape, and a
//! borrowed name would tie this crate to a harness it must be free to
//! ignore.
//!
//! They live in this crate rather than in one backend's tests because every
//! backend and every machine wants the same bodies, and because a scenario
//! that only one crate can see is a scenario the others quietly stop
//! agreeing with.
//!
//! This module is not behind a feature and must not be put behind one. A
//! `cfg` is branching, and branching on a feature is what the rules of this
//! tree forbid; an unreferenced `pub` item costs a production image nothing,
//! because nothing references it and the linker drops it.

extern crate alloc;

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use ::polyasm_format::{
    container::{self, Header},
    executable::{
        CallingConvention, Function, Image, InstructionRecord,
        InstructionStream, Linkage, Opcode, PACKED_REGISTER_BITS,
        PACKED_REGISTER_MASK, encode,
    },
};
use ::polytime_core::Result;
use ::wasm_direct_core::{error::bail, primitive::Primitive};

use crate::consts::{
    NO_SOURCES, OPCODE_BYTES, OPCODE_BYTES_U16, SCENARIO_MEMORY_BYTES,
    TARGET_BYTES, WORD_BYTES,
};

pub use crate::consts::{ALLOCATOR, DST, EMPTY, SRC, TRAMPOLINE, TURNS};

/// Where one transfer written by a scenario reaches.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The transfer carries no target.
    Nowhere,
    /// The transfer reaches one step of the body it sits in.
    Step(usize),
    /// The transfer reaches the first step of one record.
    Record(usize),
}

#[derive(Clone, Debug)]
struct Raw {
    opcode: Opcode,
    operands: Vec<u8>,
    reach: Reach,
}

/// One record's body, written one instruction at a time.
#[derive(Clone, Debug, Default)]
pub struct Body {
    raw: Vec<Raw>,
}

impl Body {
    /// Answers the index the next instruction written will take.
    pub fn here(&self) -> usize {
        self.raw.len()
    }

    /// Points one already-written transfer at one step.
    ///
    /// The index is the one the writing method answered, so a body that has
    /// been built in order always finds it; a body that has not is refused
    /// here rather than reaching a machine with a transfer aimed at nothing.
    pub fn patch(&mut self, at: usize, to: usize) -> Result<()> {
        let Some(transfer) = self.raw.get_mut(at) else {
            bail!(InvalidInput, "no instruction stands at {at} to be aimed")
        };
        transfer.reach = Reach::Step(to);
        Ok(())
    }

    fn push(
        &mut self,
        opcode: Opcode,
        operands: Vec<u8>,
        reach: Reach,
    ) -> usize {
        let at = self.raw.len();
        self.raw.push(Raw {
            opcode,
            operands,
            reach,
        });
        at
    }

    /// Writes a return.
    pub fn ret(&mut self) -> usize {
        self.push(Opcode::Ret, Vec::new(), Reach::Nowhere)
    }

    /// Writes a no-operation.
    pub fn nop(&mut self) -> usize {
        self.push(Opcode::Nop, Vec::new(), Reach::Nowhere)
    }

    /// Writes a frame push.
    pub fn push_frame(&mut self) -> usize {
        self.push(Opcode::PushFrame, Vec::new(), Reach::Nowhere)
    }

    /// Writes a frame pop.
    pub fn pop_frame(&mut self) -> usize {
        self.push(Opcode::PopFrame, Vec::new(), Reach::Nowhere)
    }

    /// Writes a stack reservation.
    pub fn stack_alloc(&mut self, bytes: u32) -> usize {
        self.push(
            Opcode::StackAlloc32,
            bytes.to_le_bytes().to_vec(),
            Reach::Nowhere,
        )
    }

    /// Writes a stack release.
    pub fn stack_free(&mut self, bytes: u32) -> usize {
        self.push(
            Opcode::StackFree32,
            bytes.to_le_bytes().to_vec(),
            Reach::Nowhere,
        )
    }

    /// Writes a read of the frame pointer.
    pub fn read_frame(&mut self, register: u8) -> usize {
        self.push(Opcode::XmovFp, vec![register], Reach::Nowhere)
    }

    /// Writes a wide constant.
    pub fn constant(&mut self, register: u8, value: i64) -> usize {
        let mut operands = vec![register];
        operands.extend_from_slice(&value.to_le_bytes());
        self.push(Opcode::Xconst64, operands, Reach::Nowhere)
    }

    /// Writes the constant one.
    ///
    /// This carries its value in its opcode and nowhere else, which is the
    /// only constant in the set that does.
    pub fn one(&mut self, register: u8) -> usize {
        self.push(Opcode::Xone, vec![register], Reach::Nowhere)
    }

    /// Writes a refusal.
    pub fn trap(&mut self) -> usize {
        self.push(Opcode::Trap, Vec::new(), Reach::Nowhere)
    }

    /// Writes a bitwise and against a signed thirty-two-bit constant.
    ///
    /// The constant travels in the field a schema calls unsigned, so a
    /// consumer that reads the field rather than the opcode loses its sign.
    pub fn and_constant(
        &mut self,
        destination: u8,
        source: u8,
        value: i32,
    ) -> usize {
        let mut operands = vec![destination, source];
        operands.extend_from_slice(&value.to_le_bytes());
        self.push(Opcode::Xband64S32, operands, Reach::Nowhere)
    }

    /// Writes a move.
    pub fn mov(&mut self, destination: u8, source: u8) -> usize {
        self.push(Opcode::Xmov, vec![destination, source], Reach::Nowhere)
    }

    /// Writes a wide shift left by a constant amount.
    ///
    /// The one schema whose third slot is not a register: the amount rides in
    /// the top six bits of the single packed operand word, and the registry
    /// says so by leaving that slot unnamed. An amount above thirty-one is
    /// therefore an ordinary shift and not a step naming register
    /// sixty-three, which is what a reader that counted slots instead of
    /// asking made of it.
    pub fn shift_left(
        &mut self,
        destination: u8,
        source: u8,
        amount: u8,
    ) -> usize {
        let packed = (u16::from(destination) & PACKED_REGISTER_MASK)
            | ((u16::from(source) & PACKED_REGISTER_MASK)
                << PACKED_REGISTER_BITS)
            | ((u16::from(amount)
                & ::polytime_core::consts::PACKED_SHIFT_AMOUNT_MASK)
                << (PACKED_REGISTER_BITS * 2));
        self.push(
            Opcode::Xshl64U6,
            packed.to_le_bytes().to_vec(),
            Reach::Nowhere,
        )
    }

    /// Writes a wide fused multiply-add.
    ///
    /// The four registers travel in schema order: destination, the two
    /// multiplied, and the one added to the product.
    pub fn multiply_add(
        &mut self,
        destination: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> usize {
        self.push(
            Opcode::Xmadd64,
            vec![destination, left, right, addend],
            Reach::Nowhere,
        )
    }

    /// Writes a wide choice between two registers.
    ///
    /// The four registers travel in schema order: destination, condition, the
    /// value taken when the condition holds, and the value taken when it does
    /// not. That is the order a decoded step holds them in, and so the order
    /// a directive has to carry them in.
    pub fn select(
        &mut self,
        destination: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> usize {
        self.push(
            Opcode::XSelect64,
            vec![destination, condition, when_true, when_false],
            Reach::Nowhere,
        )
    }

    /// Writes a narrow choice between two registers.
    ///
    /// The narrow spelling reads its condition at thirty-two bits exactly as
    /// the wide one does, and differs only in how much of the chosen value
    /// reaches the destination.
    pub fn select_narrow(
        &mut self,
        destination: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> usize {
        self.push(
            Opcode::XSelect32,
            vec![destination, condition, when_true, when_false],
            Reach::Nowhere,
        )
    }

    /// Writes an add of one unsigned immediate.
    pub fn add(&mut self, destination: u8, source: u8, value: u32) -> usize {
        let mut operands = vec![destination, source];
        operands.extend_from_slice(&value.to_le_bytes());
        self.push(Opcode::Xadd64U32, operands, Reach::Nowhere)
    }

    /// Writes a wide load.
    pub fn load(&mut self, destination: u8, base: u8, offset: i32) -> usize {
        let mut operands = vec![destination, base];
        operands.extend_from_slice(&offset.to_le_bytes());
        self.push(Opcode::XLoad64LeO32, operands, Reach::Nowhere)
    }

    /// Writes a wide store.
    pub fn store(&mut self, base: u8, offset: i32, value: u8) -> usize {
        let mut operands = vec![base];
        operands.extend_from_slice(&offset.to_le_bytes());
        operands.push(value);
        self.push(Opcode::XStore64LeO32, operands, Reach::Nowhere)
    }

    /// Writes a widening multiply, which no shape here directs.
    ///
    /// One of the steps this backend has no shape for, so a body carrying it
    /// is refused at exactly this step and at no other. That is what a report
    /// naming causes has to be checked against.
    pub fn wide_multiply(
        &mut self,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> usize {
        self.push(
            Opcode::Xwidemul64U,
            vec![low, high, left, right],
            Reach::Nowhere,
        )
    }

    /// Writes a copy between two floating registers.
    ///
    /// A step that writes the floating file and nothing else, which is what a
    /// cell of another file has to survive.
    pub fn float_move(&mut self, destination: u8, source: u8) -> usize {
        self.push(Opcode::Fmov, vec![destination, source], Reach::Nowhere)
    }

    /// Writes an unsigned widening multiply, which fills two registers.
    pub fn wide_multiply_unsigned(
        &mut self,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> usize {
        self.push(
            Opcode::Xwidemul64U,
            vec![low, high, left, right],
            Reach::Nowhere,
        )
    }

    /// Writes a fence, the one atomic step that names no address.
    pub fn fence(&mut self) -> usize {
        self.push(Opcode::AtomicFence, Vec::new(), Reach::Nowhere)
    }

    /// Writes a narrow float constant.
    ///
    /// Its schema is `RegisterU32` and its value travels in the auxiliary
    /// word, which is the one field the wide float constant does not use.
    pub fn float_constant_narrow(&mut self, register: u8, bits: u32) -> usize {
        let mut operands = vec![register];
        operands.extend_from_slice(&bits.to_le_bytes());
        self.push(Opcode::FConst32, operands, Reach::Nowhere)
    }

    /// Writes a wide float constant.
    pub fn float_constant(&mut self, register: u8, bits: u64) -> usize {
        let mut operands = vec![register];
        operands.extend_from_slice(&bits.to_le_bytes());
        self.push(Opcode::FConst64, operands, Reach::Nowhere)
    }

    /// Writes a whole-vector comparison of byte lanes.
    pub fn vector_compare(
        &mut self,
        destination: u8,
        left: u8,
        right: u8,
    ) -> usize {
        self.push(
            Opcode::VectorCompareEq8X128,
            vec![destination, left, right],
            Reach::Nowhere,
        )
    }

    /// Writes a whole-vector shift of byte lanes, which no host here spells.
    pub fn vector_shift(
        &mut self,
        destination: u8,
        left: u8,
        right: u8,
    ) -> usize {
        self.push(
            Opcode::VectorShiftLeft8X128,
            vec![destination, left, right],
            Reach::Nowhere,
        )
    }

    /// Writes a whole-vector byte shuffle, which carries a mask beside its
    /// three registers.
    pub fn vector_shuffle(
        &mut self,
        destination: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> usize {
        let mut operands = vec![destination, left, right];
        operands.extend_from_slice(&mask.to_le_bytes());
        self.push(Opcode::VectorShuffle8X128, operands, Reach::Nowhere)
    }

    /// Writes a load of one whole vector.
    ///
    /// The same address shape as [`Self::load`] and a value four times as
    /// wide, which is what a cell built for a register cannot hold.
    pub fn vector_load(
        &mut self,
        destination: u8,
        base: u8,
        offset: i32,
    ) -> usize {
        let mut operands = vec![destination, base];
        operands.extend_from_slice(&offset.to_le_bytes());
        self.push(Opcode::VectorLoadX128, operands, Reach::Nowhere)
    }

    /// Writes a store of one whole vector.
    pub fn vector_store(&mut self, base: u8, offset: i32, value: u8) -> usize {
        let mut operands = vec![base];
        operands.extend_from_slice(&offset.to_le_bytes());
        operands.push(value);
        self.push(Opcode::VectorStoreX128, operands, Reach::Nowhere)
    }

    /// Writes a wide store of a floating register.
    ///
    /// The same address, the same width and the same family as
    /// [`Self::store`], differing only in which file the value comes out of.
    /// That is what a cell naming its register by number alone could not tell
    /// apart.
    pub fn float_store(&mut self, base: u8, offset: i32, value: u8) -> usize {
        let mut operands = vec![base];
        operands.extend_from_slice(&offset.to_le_bytes());
        operands.push(value);
        self.push(Opcode::Fstore64LeO32, operands, Reach::Nowhere)
    }

    /// Writes a wide load into a floating register.
    pub fn float_load(
        &mut self,
        destination: u8,
        base: u8,
        offset: i32,
    ) -> usize {
        let mut operands = vec![destination, base];
        operands.extend_from_slice(&offset.to_le_bytes());
        self.push(Opcode::Fload64LeO32, operands, Reach::Nowhere)
    }

    /// Writes a byte load.
    pub fn load_byte(
        &mut self,
        destination: u8,
        base: u8,
        offset: i32,
    ) -> usize {
        let mut operands = vec![destination, base];
        operands.extend_from_slice(&offset.to_le_bytes());
        self.push(Opcode::XLoad8U32O32, operands, Reach::Nowhere)
    }

    /// Writes an unconditional jump.
    pub fn jump(&mut self, to: Reach) -> usize {
        self.push(Opcode::Jump, vec![0; 4], to)
    }

    /// Writes a branch taken when `left` is at least `right`.
    pub fn branch_unless_less(
        &mut self,
        left: u8,
        right: u8,
        to: Reach,
    ) -> usize {
        let mut operands = vec![right, left];
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(Opcode::BrIfXulteq64, operands, to)
    }

    /// Writes a branch taken when the register is below a signed constant.
    ///
    /// The constant travels in the field a schema calls unsigned, and only
    /// the opcode says it can be negative.
    pub fn branch_if_below_constant(
        &mut self,
        register: u8,
        value: i32,
        to: Reach,
    ) -> usize {
        let mut operands = vec![register];
        operands.extend_from_slice(&value.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(Opcode::BrIfXslt64I32, operands, to)
    }

    /// Writes a branch taken when the register is zero.
    pub fn branch_unless(&mut self, register: u8, to: Reach) -> usize {
        let mut operands = vec![register];
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(Opcode::BrIfNot, operands, to)
    }

    /// Writes a call carrying no argument.
    pub fn call(&mut self, record: usize) -> usize {
        self.push(Opcode::Call, vec![0; 4], Reach::Record(record))
    }

    /// Writes a call carrying one argument.
    pub fn call_one(&mut self, register: u8, record: usize) -> usize {
        let mut operands = vec![register];
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(Opcode::Call1, operands, Reach::Record(record))
    }

    /// Writes a host operation.
    pub fn host_call(&mut self, ordinal: u8) -> usize {
        self.push(Opcode::CallIndirectHost, vec![ordinal], Reach::Nowhere)
    }
}

/// One whole guest, as the records a backend receives.
#[derive(Clone, Debug, Default)]
pub struct Guest {
    records: Vec<(String, Body)>,
    entry: usize,
}

impl Guest {
    /// Adds one named record and answers the index scenarios name it by.
    pub fn record(&mut self, name: &str, body: Body) -> usize {
        let at = self.records.len();
        self.records.push((name.to_string(), body));
        at
    }

    /// Names the record a run of this guest begins at.
    pub fn enter(&mut self, record: usize) {
        self.entry = record;
    }

    /// Writes this guest out as the container bytes a backend compiles.
    ///
    /// Records are placed in name order because the format admits only an
    /// ascending name table, so the index a scenario wrote is mapped onto the
    /// record number the image gives it before any target is resolved.
    pub fn build(&self) -> Result<Vec<u8>> {
        let mut order: Vec<usize> = (0..self.records.len()).collect();
        order.sort_by_key(|written| {
            self.records.get(*written).map(|(name, _)| name.clone())
        });
        let mut position = vec![0_usize; self.records.len()];
        for (placed, written) in order.iter().enumerate() {
            let Some(slot) = position.get_mut(*written) else {
                bail!(
                    InvalidInput,
                    "a scenario ordered a record it never wrote"
                )
            };
            *slot = placed;
        }

        let mut counters = Vec::new();
        let mut starts = Vec::new();
        let mut start = 0_u32;
        for written in &order {
            let Some((_, body)) = self.records.get(*written) else {
                bail!(
                    InvalidInput,
                    "a scenario ordered a record it never wrote"
                )
            };
            let mut pcs = Vec::new();
            let mut pc = start;
            for raw in &body.raw {
                pcs.push(pc);
                let Some(next) = u32::try_from_usize(raw.operands.len())
                    .and_then(|operands| operands.checked_add(OPCODE_BYTES))
                    .and_then(|advance| pc.checked_add(advance))
                else {
                    bail!(InvalidInput, "a scenario body outgrew its counter")
                };
                pc = next;
            }
            pcs.push(pc);
            starts.push(start);
            start = pc;
            counters.push(pcs);
        }

        let mut image = Image::new(Some(record_number(&position, self.entry)?));
        for (placed, written) in order.iter().enumerate() {
            let (Some((name, body)), Some(pcs)) =
                (self.records.get(*written), counters.get(placed))
            else {
                bail!(
                    InvalidInput,
                    "a scenario ordered a record it never wrote"
                )
            };
            let mut records = Vec::new();
            for (index, raw) in body.raw.iter().enumerate() {
                let mut operands = raw.operands.clone();
                let Some(here) = pcs.get(index) else {
                    bail!(InvalidInput, "a scenario step has no counter")
                };
                let distance = match raw.reach {
                    Reach::Nowhere => None,
                    Reach::Step(step) => {
                        let Some(there) = pcs.get(step) else {
                            bail!(
                                InvalidInput,
                                "a scenario reaches a step it never wrote"
                            )
                        };
                        Some(i64::from(*there) - i64::from(*here))
                    }
                    Reach::Record(record) => {
                        let Some(there) = position
                            .get(record)
                            .and_then(|placed| starts.get(*placed))
                        else {
                            bail!(
                                InvalidInput,
                                "a scenario reaches a record it never wrote"
                            )
                        };
                        Some(i64::from(*there) - i64::from(*here))
                    }
                };
                if let Some(distance) = distance {
                    let Some(slot) = operands
                        .len()
                        .checked_sub(TARGET_BYTES)
                        .and_then(|at| operands.get_mut(at..at + TARGET_BYTES))
                    else {
                        bail!(
                            InvalidInput,
                            "a scenario reaches from a step with no target \
                             field"
                        )
                    };
                    let Some(distance) = i32::try_from(distance).ok() else {
                        bail!(
                            InvalidInput,
                            "a scenario reaches further than a target field \
                             can name"
                        )
                    };
                    slot.copy_from_slice(&distance.to_le_bytes());
                }
                let Some(advance) = u16::try_from_usize(operands.len())
                    .and_then(|operands| {
                        operands.checked_add(OPCODE_BYTES_U16)
                    })
                else {
                    bail!(InvalidInput, "a scenario step outgrew its advance")
                };
                let Ok(record) = InstructionRecord::new(
                    raw.opcode,
                    advance,
                    OPCODE_BYTES_U16,
                    operands,
                ) else {
                    bail!(InvalidInput, "a scenario wrote no operand schema")
                };
                records.push(record);
            }
            let Ok(stream) = InstructionStream::new(&records) else {
                bail!(InvalidInput, "a scenario wrote an unframable body")
            };
            image.push_function(Function::defined(
                name.as_str(),
                Linkage::Export,
                CallingConvention::Fast,
                Vec::new(),
                Vec::new(),
                1,
                stream,
                Vec::new(),
            ));
        }
        let Ok(section) = encode(&image) else {
            bail!(InvalidInput, "a scenario wrote an invalid image")
        };
        let Some(records) = u32::try_from_usize(self.records.len()) else {
            bail!(
                InvalidInput,
                "a scenario wrote more records than a header can name"
            )
        };
        let header = Header::new(
            SCENARIO_MEMORY_BYTES,
            Some(record_number(&position, self.entry)?),
            records,
            NO_SOURCES,
        );
        let Ok(container) =
            container::encode_container(header, &[], &[section])
        else {
            bail!(InvalidInput, "a scenario wrote an invalid container")
        };
        Ok(container)
    }
}

/// Answers the image record number one written record is placed at.
///
/// The order a scenario wrote its records in is not the order the format
/// admits, so every place that names a record by the scenario's own index
/// goes through this one lookup rather than indexing the map directly.
fn record_number(position: &[usize], written: usize) -> Result<u32> {
    let Some(placed) =
        position.get(written).copied().and_then(u32::try_from_usize)
    else {
        bail!(InvalidInput, "a scenario enters a record it never wrote")
    };
    Ok(placed)
}

fn copy_body(words: u32, turns: Option<u32>) -> Result<Body> {
    let mut body = Body::default();
    body.push_frame();
    body.stack_alloc(32);
    body.constant(1, SRC);
    body.constant(2, DST);
    let mut header = None;
    if turns.is_some() {
        body.constant(5, 0);
        body.constant(6, i64::from(TURNS));
        header = Some(body.branch_unless_less(5, 6, Reach::Step(0)));
    }
    for word in 0..words {
        let offset = word_offset(word)?;
        body.load(3, 1, offset);
        body.load(4, 1, offset);
        body.store(2, offset, 3);
        body.store(2, offset, 4);
    }
    if let Some(header) = header {
        body.add(5, 5, 1);
        let bottom = body.jump(Reach::Step(header));
        let exit = bottom + 1;
        body.patch(header, exit)?;
    }
    body.stack_free(32);
    body.pop_frame();
    body.ret();
    Ok(body)
}

/// Answers the byte offset of one machine word inside a scenario's buffer.
///
/// Refuses rather than wrapping: a scenario that named more words than a
/// signed displacement can reach would otherwise emit a load pointing behind
/// its own buffer, and the body would still assemble.
fn word_offset(word: u32) -> Result<i32> {
    let Some(offset) = word
        .checked_mul(WORD_BYTES)
        .and_then(|offset| i32::try_from(offset).ok())
    else {
        bail!(InvalidInput, "a scenario names a word past its own buffer")
    };
    Ok(offset)
}

fn stride_body(words: u32, outer: Option<u32>) -> Result<Body> {
    let mut body = Body::default();
    body.push_frame();
    body.stack_alloc(32);
    let mut outer_header = None;
    if outer.is_some() {
        body.constant(7, 0);
        body.constant(8, i64::from(TURNS));
        outer_header = Some(body.branch_unless_less(7, 8, Reach::Step(0)));
    }
    body.constant(1, SRC);
    body.constant(2, DST);
    body.constant(5, 0);
    body.constant(6, i64::from(words));
    let header = body.branch_unless_less(5, 6, Reach::Step(0));
    body.load(3, 1, 0);
    body.load(4, 1, 0);
    body.store(2, 0, 3);
    body.store(2, 0, 4);
    body.add(1, 1, 8);
    body.add(2, 2, 8);
    body.add(5, 5, 1);
    let bottom = body.jump(Reach::Step(header));
    body.patch(header, bottom + 1)?;
    if let Some(outer_header) = outer_header {
        body.add(7, 7, 1);
        let outer_bottom = body.jump(Reach::Step(outer_header));
        body.patch(outer_header, outer_bottom + 1)?;
    }
    body.stack_free(32);
    body.pop_frame();
    body.ret();
    Ok(body)
}

fn malloc_body(
    bytes: u32,
    zeroed: bool,
    turns: Option<u32>,
    allocator: usize,
) -> Result<Body> {
    let mut body = Body::default();
    body.push_frame();
    body.stack_alloc(16);
    body.read_frame(9);
    let mut header = None;
    if turns.is_some() {
        body.constant(5, 0);
        body.constant(6, i64::from(TURNS));
        header = Some(body.branch_unless_less(5, 6, Reach::Step(0)));
    }
    body.constant(1, i64::from(bytes));
    body.call_one(1, allocator);
    body.mov(2, 1);
    if zeroed {
        body.constant(3, 0);
        body.store(2, 0, 3);
    }
    body.store(9, 0, 2);
    if let Some(header) = header {
        body.add(5, 5, 1);
        let bottom = body.jump(Reach::Step(header));
        body.patch(header, bottom + 1)?;
    }
    body.stack_free(16);
    body.pop_frame();
    body.ret();
    Ok(body)
}

/// Every scenario, as the container bytes a backend compiles.
///
/// The names describe the shape each body exercises, so a failure names the
/// shape that stopped being compiled the way it is.
pub struct Scenario {
    /// The exported name this scenario mirrors.
    pub name: &'static str,
    /// The record the scenario's own body is given.
    pub record: u32,
    /// The container bytes a backend compiles.
    pub program: Vec<u8>,
}

fn guest(name: &'static str, body: Body) -> Result<Scenario> {
    let mut guest = Guest::default();

    let mut real = Body::default();
    real.constant(1, 64);
    real.ret();
    let real = guest.record(ALLOCATOR, real);

    let mut middle = Body::default();
    middle.call(real);
    middle.ret();
    let middle = guest.record("shape/allocator-middle", middle);

    let mut thunk = Body::default();
    thunk.call(middle);
    thunk.ret();
    guest.record(TRAMPOLINE, thunk);

    let mut empty = Body::default();
    empty.ret();
    guest.record(EMPTY, empty);

    let entry = guest.record(name, body);
    guest.enter(entry);
    let program = guest.build()?;
    let record = record_of(&guest, entry)?;
    Ok(Scenario {
        name,
        record,
        program,
    })
}

fn record_of(guest: &Guest, written: usize) -> Result<u32> {
    let mut order: Vec<usize> = (0..guest.records.len()).collect();
    order.sort_by_key(|written| {
        guest.records.get(*written).map(|(name, _)| name.clone())
    });
    let Some(placed) = order
        .iter()
        .position(|index| *index == written)
        .and_then(u32::try_from_usize)
    else {
        bail!(InvalidInput, "a scenario named a record it never wrote")
    };
    Ok(placed)
}

/// Every scenario this crate is tested and measured against.
pub fn all() -> Result<Vec<Scenario>> {
    let mut scenarios = Vec::new();

    let mut noop = Body::default();
    noop.ret();
    scenarios.push(guest("constant-return", noop)?);

    let mut yield_guest = Body::default();
    yield_guest.push_frame();
    yield_guest.nop();
    yield_guest.pop_frame();
    yield_guest.ret();
    scenarios.push(guest("host-call-zero-immediate", yield_guest)?);

    let mut yield_host = Body::default();
    yield_host.push_frame();
    yield_host.host_call(17);
    yield_host.pop_frame();
    yield_host.ret();
    scenarios.push(guest("host-timed-op-call", yield_host)?);

    scenarios.push(guest("copy-one-word", copy_body(1, None)?)?);
    scenarios.push(guest("copy-one-word-in-loop", copy_body(1, Some(TURNS))?)?);
    scenarios.push(guest("copy-one-cache-line", copy_body(8, None)?)?);
    scenarios.push(guest(
        "copy-one-cache-line-in-loop",
        copy_body(8, Some(TURNS))?,
    )?);
    scenarios.push(guest("copy-one-page", stride_body(512, None)?)?);
    scenarios.push(guest(
        "copy-one-page-in-loop",
        stride_body(512, Some(TURNS))?,
    )?);

    for (bytes, size) in [(0_u32, "0"), (8, "8"), (64, "64"), (4096, "4kib")] {
        for zeroed in [false, true] {
            for turns in [None, Some(TURNS)] {
                let allocator = if bytes == 0 { 3 } else { 2 };
                let body = malloc_body(bytes, zeroed, turns, allocator)?;
                let name = match (size, zeroed, turns.is_some()) {
                    ("0", false, false) => "allocate-zero-bytes-uninitialized",
                    ("0", false, true) => {
                        "allocate-zero-bytes-uninitialized-in-loop"
                    }
                    ("0", true, false) => "allocate-zero-bytes-zeroed",
                    ("0", true, true) => "allocate-zero-bytes-zeroed-in-loop",
                    ("8", false, false) => "allocate-one-word-uninitialized",
                    ("8", false, true) => {
                        "allocate-one-word-uninitialized-in-loop"
                    }
                    ("8", true, false) => "allocate-one-word-zeroed",
                    ("8", true, true) => "allocate-one-word-zeroed-in-loop",
                    ("64", false, false) => {
                        "allocate-one-cache-line-uninitialized"
                    }
                    ("64", false, true) => {
                        "allocate-one-cache-line-uninitialized-in-loop"
                    }
                    ("64", true, false) => "allocate-one-cache-line-zeroed",
                    ("64", true, true) => {
                        "allocate-one-cache-line-zeroed-in-loop"
                    }
                    (_, false, false) => "allocate-one-page-uninitialized",
                    (_, false, true) => {
                        "allocate-one-page-uninitialized-in-loop"
                    }
                    (_, true, false) => "allocate-one-page-zeroed",
                    (_, true, true) => "allocate-one-page-zeroed-in-loop",
                };
                scenarios.push(guest(name, body)?);
            }
        }
    }

    let mut regex_one = Body::default();
    regex_one.push_frame();
    regex_one.call(2);
    regex_one.pop_frame();
    regex_one.ret();
    scenarios.push(guest("host-call-result-returned", regex_one)?);

    let mut regex_two = Body::default();
    regex_two.push_frame();
    regex_two.stack_alloc(16);
    regex_two.call(2);
    regex_two.constant(1, SRC);
    regex_two.constant(5, 0);
    regex_two.constant(6, 4096);
    regex_two.constant(7, 0);
    let header = regex_two.branch_unless_less(5, 6, Reach::Step(0));
    regex_two.load_byte(3, 1, 0);
    regex_two.load_byte(4, 1, 0);
    let skip = regex_two.branch_unless(3, Reach::Step(0));
    regex_two.add(7, 7, 1);
    let landing = regex_two.here();
    regex_two.patch(skip, landing)?;
    regex_two.mov(4, 4);
    regex_two.add(1, 1, 1);
    regex_two.add(5, 5, 1);
    let bottom = regex_two.jump(Reach::Step(header));
    regex_two.patch(header, bottom + 1)?;
    regex_two.store(2, 0, 7);
    regex_two.stack_free(16);
    regex_two.pop_frame();
    regex_two.ret();
    scenarios.push(guest("host-call-then-scan", regex_two)?);

    let mut epipe_one = Body::default();
    epipe_one.push_frame();
    epipe_one.host_call(3);
    epipe_one.pop_frame();
    epipe_one.ret();
    scenarios.push(guest("host-call-handle-returned", epipe_one)?);

    let mut epipe_two = Body::default();
    epipe_two.push_frame();
    epipe_two.stack_alloc(16);
    epipe_two.constant(5, 0);
    epipe_two.constant(6, i64::from(TURNS));
    let header = epipe_two.branch_unless_less(5, 6, Reach::Step(0));
    epipe_two.host_call(3);
    epipe_two.host_call(2);
    epipe_two.add(5, 5, 1);
    let bottom = epipe_two.jump(Reach::Step(header));
    epipe_two.patch(header, bottom + 1)?;
    epipe_two.stack_free(16);
    epipe_two.pop_frame();
    epipe_two.ret();
    scenarios.push(guest("chained-host-calls", epipe_two)?);

    Ok(scenarios)
}

/// Answers the scenario one exported name mirrors.
pub fn named(name: &str) -> Result<Scenario> {
    let Some(scenario) =
        all()?.into_iter().find(|scenario| scenario.name == name)
    else {
        bail!(NotFound, "no scenario mirrors that guest body")
    };
    Ok(scenario)
}
