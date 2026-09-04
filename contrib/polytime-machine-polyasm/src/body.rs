//! Building one record's instruction stream, the way a frontend builds one.
//!
//! A body is emitted forward, with a branch naming a label and never a
//! byte, and the labels are bound once at the end. Nothing here knows what
//! any source language is: it is the encoding half, and it is one of the two
//! places in this crate that writes an operand byte.
//!
//! # Why there are two encoders here and not one
//!
//! They are driven from opposite directions and neither shape serves the
//! other. [`crate::emit`] is driven by a backend through
//! [`::polytime_core::machine::Machine`]: one directive at a time, targets
//! named as step ordinals the backend already counted, into a const-generic
//! arena, allocating nothing, because a machine can be hardware. This one is
//! driven by a frontend that is still lowering: it hands out labels before it
//! knows where they land, names a relocation against a *symbol* it has not
//! placed, and reorders nothing, and it may allocate, because a frontend
//! reading a source file already has a heap.
//!
//! What they share is where they end: both answer something
//! [`crate::image`] turns into a `.poly`, and both are validated by
//! [`InstructionStream::new`] before a byte of container is written.
//!
//! # Why the check is at the push and not only at the encoder
//!
//! [`Body::push`] refuses an operand shape the ISA has no room for at the
//! point the instruction is selected, naming the opcode. That is what makes
//! a wrong operand layout findable: the encoder would refuse the same body
//! later, but by then the selection that chose it is gone. It has caught two
//! encoding bugs that reading could not.
//!
//! This is where the design puts it. A frontend stops at PolyASM operations
//! and registers; encoding, instruction validation, register mapping, frame
//! layout and byte output are the machine's. So the LLVM frontend emits
//! through this rather than carrying a copy of it.

use ::alloc::{string::String, vec::Vec};
use ::polyasm_format::executable::{
    InstructionRecord, InstructionStream, Opcode, OperandSite,
    PACKED_REGISTER_BITS, PACKED_SHIFT_AMOUNT_MASK, Relocation, RelocationKind,
    RelocationTarget,
};
use ::polytime_core::Result;
use ::wasm_direct_core::{error::bail, primitive::Primitive};

use crate::consts::{DISPLACEMENT_BYTES, REGISTER_LIMIT};

/// One emitted instruction whose branch target may still be a label.
struct Pending {
    /// The named instruction this frame carries.
    opcode: Opcode,
    /// The operand bytes it is selected with, target bytes still zero.
    operands: Vec<u8>,
    /// Where its transfer's distance is to be written, if it has one.
    patch: Option<Patch>,
    /// Whether the body took this row back before it closed.
    ///
    /// A retracted row is still in this list because everything that names a
    /// row names it by the position it was pushed at — a bound label, a
    /// relocation's instruction — and removing an element would move every
    /// one of those. It contributes no bytes and becomes no record, so a
    /// label bound to it lands on the next row that does.
    retracted: bool,
}

/// Where a label's resolved displacement is written.
struct Patch {
    /// The operand byte the four-byte distance begins at.
    at: usize,
    /// The label whose landing the distance is measured to.
    label: usize,
}

/// One relocation named against an operand this body has not yet placed.
struct Site {
    /// Which emitted instruction carries the operand.
    instruction: usize,
    /// How the linker is to write the resolved value.
    kind: RelocationKind,
    /// The symbol the relocation names, kept for the emitted image.
    name: String,
    /// The operand byte within that instruction the value is written at.
    operand: usize,
    /// Which namespace the target lives in.
    target: RelocationTarget,
    /// The index within that namespace.
    target_index: u32,
    /// How far into the target the value points.
    target_offset: u32,
}

/// What one finished body answers with.
pub struct Emitted {
    /// The framed instruction stream, ready to become a record's code.
    pub stream: InstructionStream,
    /// Relocations resolved against the finished stream, offset-ascending.
    pub relocations: Vec<Relocation>,
}

/// What a fused frame-saving row carries.
///
/// The word is one value and not two: [`::polyasm_format::saved::carried`]
/// packs the frame's extent and the registers it preserves into a single
/// operand, and refuses the pairs that do not fit. So the caller has already
/// asked whether the fused spelling is available by the time it reaches here,
/// and what it hands over is that answer rather than the two halves.
pub struct PushFrameSave {
    /// The packed extent and preserved set, as the format spells it.
    pub carried: u32,
}

/// What a fused frame-restoring row carries.
///
/// Read exactly as [`PushFrameSave`], which it undoes.
pub struct PopFrameRestore {
    /// The packed extent and preserved set, as the format spells it.
    pub carried: u32,
}

/// One already-pushed row's four-byte word, written again.
///
/// # Why a body writes a word twice
///
/// A prologue states what the body promises its caller, and a body promises
/// exactly the callee-saved registers it destroys. Which those are is not
/// known while the prologue is being written — the first row of the body is
/// emitted before the register that decides the promise has been handed to
/// anything — so the frontend writes what it can and comes back.
///
/// The alternative is to select the body twice and tell the second selection
/// what the first destroyed, and that answers a promise about another body:
/// two selections of one function are not the same function twice. This is
/// one selection, read after it finished.
///
/// The word is four bytes and stays four bytes, so nothing this moves can
/// change where any other row lands.
pub struct FrameWord {
    /// Which pushed row is written again, as [`Body::position`] answered it.
    pub at: usize,
    /// The word that row is to carry instead of the one it was pushed with.
    pub carried: u32,
}

/// One already-pushed row the body takes back before it closes.
///
/// A prologue that promises nothing is a prologue with no row in it, and a
/// row carrying an empty promise is not the same thing: it is a step a
/// machine performs, and a leaf body that saves nothing and allocates nothing
/// pays two of them, one at each end. So the emptiness is answered by the
/// row's absence.
///
/// The row keeps its position and contributes nothing. See [`Pending`] for
/// why it is not removed.
pub struct Retracted {
    /// Which pushed row is taken back, as [`Body::position`] answered it.
    pub at: usize,
}

/// How far a row opens the stack.
///
/// This is a length in bytes and not a set of registers, which is the whole
/// reason it stands apart from [`PushFrameSave`]: one spelling used to carry
/// both through the same operand, and a call that handed a preserved mask
/// where an extent was meant encoded without complaint.
pub struct StackAlloc32 {
    /// How many bytes the frame grows by.
    pub bytes: u32,
}

/// How far a row closes the stack.
///
/// Read exactly as [`StackAlloc32`], which it undoes.
pub struct StackFree32 {
    /// How many bytes the frame shrinks by.
    pub bytes: u32,
}

/// A transfer taken when one register reads as true.
pub struct BrIf {
    /// The register whose reading decides whether the transfer is taken.
    pub condition: u8,
    /// The label the transfer lands on when it is taken.
    pub label: usize,
}

/// A transfer taken when one register reads as false.
///
/// The register and the label are named exactly as [`BrIf`] names them, and
/// the two rows differ only in which reading takes the transfer. They are two
/// methods rather than one carrying a sense, because a sense passed in is a
/// choice made at a call the encoder cannot check and the reader cannot see.
pub struct BrIfNot {
    /// The register whose reading decides whether the transfer is taken.
    pub condition: u8,
    /// The label the transfer lands on when it is taken.
    pub label: usize,
}

/// One record's instructions, in emission order.
pub struct Body {
    labels: Vec<Option<usize>>,
    operand_offset: u16,
    pending: Vec<Pending>,
    sites: Vec<Site>,
}

impl Body {
    /// Opens an empty body encoded at the given instruction pitch.
    #[inline]
    pub fn new(operand_offset: u16) -> Self {
        Self {
            labels: Vec::new(),
            operand_offset,
            pending: Vec::new(),
            sites: Vec::new(),
        }
    }

    /// Reserves a label a branch may name before its target is emitted.
    #[inline]
    pub fn label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }

    /// Binds a label to the next instruction emitted.
    #[inline]
    pub fn bind(&mut self, label: usize) -> Result<()> {
        match self.labels.get_mut(label) {
            None => bail!(InvalidInput, "no such label"),
            Some(slot) => {
                *slot = Some(self.pending.len());
                Ok(())
            }
        }
    }

    /// Appends one instruction, refusing an operand shape the ISA has no room
    /// for.
    ///
    /// The check is here, ahead of the encoder, because a wrong operand
    /// length is a mistake in the selection, and naming the opcode at the point
    /// it is chosen is what makes it findable. It has caught two encoding bugs
    /// that reading could not.
    fn push(
        &mut self,
        opcode: Opcode,
        operands: Vec<u8>,
        patch: Option<Patch>,
    ) -> Result<()> {
        let Some(advance) = u16::try_from(operands.len())
            .ok()
            .and_then(|len| len.checked_add(self.operand_offset))
        else {
            bail!(InvalidInput, "instruction operands overflow one frame");
        };
        let record = InstructionRecord {
            advance,
            opcode,
            operand_offset: self.operand_offset,
            operands,
        };
        if InstructionStream::try_encoded(::core::slice::from_ref(&record))
            .is_err()
        {
            bail!(
                InvalidInput,
                "no {opcode:?} carries {} operand bytes",
                record.operands.len()
            );
        }
        self.pending.push(Pending {
            opcode,
            operands: record.operands,
            patch,
            retracted: false,
        });
        Ok(())
    }

    /// Answers one register number, refusing anything the file cannot name.
    ///
    /// The limit is the machine's, so it is imported from there.
    #[inline]
    fn register(&self, register: u8) -> Result<u8> {
        if register >= REGISTER_LIMIT {
            bail!(InvalidInput, "register {register} is outside the file");
        }
        Ok(register)
    }

    /// Emits the row that opens a frame.
    #[inline]
    pub fn push_frame(&mut self) -> Result<()> {
        self.push(Opcode::PushFrame, Vec::new(), None)
    }

    /// Emits the row that closes a frame.
    #[inline]
    pub fn pop_frame(&mut self) -> Result<()> {
        self.push(Opcode::PopFrame, Vec::new(), None)
    }

    /// Emits the row that orders memory against every other thread.
    #[inline]
    pub fn atomic_fence(&mut self) -> Result<()> {
        self.push(Opcode::AtomicFence, Vec::new(), None)
    }

    /// Emits the row that ends the program where it stands.
    #[inline]
    pub fn trap(&mut self) -> Result<()> {
        self.push(Opcode::Trap, Vec::new(), None)
    }

    /// Emits the row that leaves the record for its caller.
    #[inline]
    pub fn ret(&mut self) -> Result<()> {
        self.push(Opcode::Ret, Vec::new(), None)
    }

    /// Emits an instruction naming a destination and a source.
    #[inline]
    pub fn binary(
        &mut self,
        opcode: Opcode,
        destination: u8,
        source: u8,
    ) -> Result<()> {
        let destination = self.register(destination)?;
        let source = self.register(source)?;
        self.push(opcode, [destination, source].into(), None)
    }

    /// Emits a three-register instruction in PolyASM's packed spelling.
    #[inline]
    pub fn packed(
        &mut self,
        opcode: Opcode,
        destination: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let destination = u16::from(self.register(destination)?);
        let left = u16::from(self.register(left)?);
        let right = u16::from(self.register(right)?);
        let bits = destination
            | (left << PACKED_REGISTER_BITS)
            | (right << (PACKED_REGISTER_BITS * 2));
        self.push(opcode, bits.to_le_bytes().into(), None)
    }

    /// Emits a register loaded with a 32-bit immediate.
    #[inline]
    pub fn constant32(&mut self, register: u8, value: i32) -> Result<()> {
        let register = self.register(register)?;
        let mut operands = Vec::with_capacity(5);
        operands.push(register);
        operands.extend_from_slice(&value.to_le_bytes());
        self.push(Opcode::Xconst32, operands, None)
    }

    /// Emits a register loaded with a 64-bit immediate.
    #[inline]
    pub fn constant64(&mut self, register: u8, value: i64) -> Result<()> {
        let register = self.register(register)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(register);
        operands.extend_from_slice(&value.to_le_bytes());
        self.push(Opcode::Xconst64, operands, None)
    }

    /// Emits a two-register instruction carrying a 32-bit immediate.
    pub fn binary_immediate(
        &mut self,
        opcode: Opcode,
        destination: u8,
        source: u8,
        immediate: u32,
    ) -> Result<()> {
        let destination = self.register(destination)?;
        let source = self.register(source)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(destination);
        operands.push(source);
        operands.extend_from_slice(&immediate.to_le_bytes());
        self.push(opcode, operands, None)
    }

    /// Emits a floating register loaded with a 32-bit pattern.
    #[inline]
    pub fn float32(&mut self, register: u8, bits: u32) -> Result<()> {
        let register = self.register(register)?;
        let mut operands = Vec::with_capacity(5);
        operands.push(register);
        operands.extend_from_slice(&bits.to_le_bytes());
        self.push(Opcode::FConst32, operands, None)
    }

    /// Emits a floating register loaded with a 64-bit pattern.
    #[inline]
    pub fn float64(&mut self, register: u8, bits: i64) -> Result<()> {
        let register = self.register(register)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(register);
        operands.extend_from_slice(&bits.to_le_bytes());
        self.push(Opcode::FConst64, operands, None)
    }

    /// Emits one atomic access.
    ///
    /// The operand shape follows the operation: a store observes no previous
    /// value and so names no destination, a load writes none and so names no
    /// source, and everything else names both.
    pub fn atomic(
        &mut self,
        opcode: Opcode,
        destination: Option<u8>,
        base: u8,
        offset: i32,
        source: Option<u8>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(7);
        if let Some(destination) = destination {
            operands.push(self.register(destination)?);
        }
        operands.push(self.register(base)?);
        operands.extend_from_slice(&offset.to_le_bytes());
        if let Some(source) = source {
            operands.push(self.register(source)?);
        }
        self.push(opcode, operands, None)
    }

    /// Emits a six-register instruction, which is a pair-wide operation.
    #[inline]
    pub fn senary(&mut self, opcode: Opcode, registers: [u8; 6]) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        for register in registers {
            operands.push(self.register(register)?);
        }
        self.push(opcode, operands, None)
    }

    /// Emits a three-register instruction in the unpacked spelling.
    #[inline]
    pub fn ternary(
        &mut self,
        opcode: Opcode,
        destination: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let destination = self.register(destination)?;
        let left = self.register(left)?;
        let right = self.register(right)?;
        self.push(opcode, [destination, left, right].into(), None)
    }

    /// Emits a three-register instruction carrying a constant lane order.
    ///
    /// The order is a hundred and twenty-eight bits and rides in the operands
    /// rather than in a register, which is what separates this schema from
    /// [`Body::ternary`]. It is written little end first, so the lowest lane's
    /// index is the first order byte, which is the reading
    /// [`::polyasm_format::executable`] makes of the same field.
    pub fn shuffle(
        &mut self,
        opcode: Opcode,
        destination: u8,
        left: u8,
        right: u8,
        order: u128,
    ) -> Result<()> {
        let destination = self.register(destination)?;
        let left = self.register(left)?;
        let right = self.register(right)?;
        let mut operands = Vec::with_capacity(3 + size_of::<u128>());
        operands.push(destination);
        operands.push(left);
        operands.push(right);
        operands.extend_from_slice(&order.to_le_bytes());
        self.push(opcode, operands, None)
    }

    /// Emits a two-register instruction carrying an unsigned byte immediate.
    #[inline]
    pub fn binary_byte(
        &mut self,
        opcode: Opcode,
        destination: u8,
        source: u8,
        immediate: u8,
    ) -> Result<()> {
        let destination = self.register(destination)?;
        let source = self.register(source)?;
        self.push(opcode, [destination, source, immediate].into(), None)
    }

    /// Emits a two-register instruction carrying a signed byte immediate.
    pub fn binary_signed_byte(
        &mut self,
        opcode: Opcode,
        destination: u8,
        source: u8,
        immediate: i8,
    ) -> Result<()> {
        let destination = self.register(destination)?;
        let source = self.register(source)?;
        self.push(
            opcode,
            [destination, source, immediate.cast_unsigned()].into(),
            None,
        )
    }

    /// Emits a three-register instruction carrying an unsigned byte
    /// immediate.
    ///
    /// The six lane insertions are this schema and nothing else is: a vector
    /// is written out of another vector, one scalar register and the index of
    /// the lane it lands in. The index rides in the instruction and never in a
    /// register, which is what separates this from [`Body::ternary`], and it
    /// is the last operand byte, which is what separates it from
    /// [`Body::binary_byte`] — the same field one register further along.
    ///
    /// That distance is the whole reason this stands apart rather than being
    /// reached by passing a fourth argument to the two-register spelling.
    /// [`::polyasm_format::executable::Opcode::operand_layout`] answers where
    /// a schema carries its lane, and the two schemas that carry one answer
    /// differently; a body that wrote the index one byte early would name a
    /// register by a lane number and a lane by whatever register the caller
    /// meant, and both readings decode.
    #[inline]
    pub fn ternary_byte(
        &mut self,
        opcode: Opcode,
        destination: u8,
        source: u8,
        value: u8,
        immediate: u8,
    ) -> Result<()> {
        let destination = self.register(destination)?;
        let source = self.register(source)?;
        let value = self.register(value)?;
        self.push(opcode, [destination, source, value, immediate].into(), None)
    }

    /// Emits a shift that names its amount in the instruction itself.
    #[inline]
    pub fn packed_shift(
        &mut self,
        opcode: Opcode,
        destination: u8,
        source: u8,
        amount: u8,
    ) -> Result<()> {
        let destination = u16::from(self.register(destination)?);
        let source = u16::from(self.register(source)?);
        let amount = u16::from(amount) & PACKED_SHIFT_AMOUNT_MASK;
        let bits = destination
            | (source << PACKED_REGISTER_BITS)
            | (amount << (PACKED_REGISTER_BITS * 2));
        self.push(opcode, bits.to_le_bytes().into(), None)
    }

    /// Emits the row that opens a frame and saves a register set at once.
    #[inline]
    pub fn push_frame_save(&mut self, row: PushFrameSave) -> Result<()> {
        self.push(
            Opcode::PushFrameSave,
            row.carried.to_le_bytes().into(),
            None,
        )
    }

    /// Emits the row that restores a register set and closes a frame at once.
    #[inline]
    pub fn pop_frame_restore(&mut self, row: PopFrameRestore) -> Result<()> {
        self.push(
            Opcode::PopFrameRestore,
            row.carried.to_le_bytes().into(),
            None,
        )
    }

    /// Answers the position the next row pushed will take.
    ///
    /// What [`FrameWord`] and [`Retracted`] name a row by. It is asked before
    /// the row is pushed rather than answered by the push, so that every
    /// emitter here keeps the one return type it has and a caller that wants
    /// no position pays nothing for one.
    #[inline]
    #[must_use]
    pub fn position(&self) -> usize {
        self.pending.len()
    }

    /// Writes one already-pushed row's four-byte word again.
    ///
    /// Refuses a position no row stands at, and refuses a row whose operands
    /// are not one four-byte word: a rewrite that changed an operand length
    /// would move every row after it, and every distance already measured
    /// against them.
    pub fn rewrite_frame_word(&mut self, row: FrameWord) -> Result<()> {
        let FrameWord { at, carried } = row;
        let Some(pending) = self.pending.get_mut(at) else {
            bail!(InvalidInput, "no row stands at {at}");
        };
        let written = carried.to_le_bytes();
        if pending.operands.len() != written.len() {
            bail!(
                InvalidInput,
                "the row at {at} carries {} operand bytes and not one word",
                pending.operands.len()
            );
        }
        pending.operands.copy_from_slice(&written);
        Ok(())
    }

    /// Takes one already-pushed row back.
    ///
    /// Refuses a position no row stands at. A row already taken back is taken
    /// back again without complaint, because the question the caller asked is
    /// whether the row is gone and it is.
    pub fn retract(&mut self, row: Retracted) -> Result<()> {
        let Retracted { at } = row;
        let Some(pending) = self.pending.get_mut(at) else {
            bail!(InvalidInput, "no row stands at {at}");
        };
        if pending.patch.is_some() {
            bail!(InvalidInput, "the row at {at} carries a transfer");
        }
        pending.retracted = true;
        Ok(())
    }

    /// Emits the row that grows the frame by a length in bytes.
    #[inline]
    pub fn stack_alloc32(&mut self, row: StackAlloc32) -> Result<()> {
        self.push(Opcode::StackAlloc32, row.bytes.to_le_bytes().into(), None)
    }

    /// Emits the row that shrinks the frame by a length in bytes.
    #[inline]
    pub fn stack_free32(&mut self, row: StackFree32) -> Result<()> {
        self.push(Opcode::StackFree32, row.bytes.to_le_bytes().into(), None)
    }

    /// Emits a load naming a destination, a base and a displacement.
    pub fn load(
        &mut self,
        opcode: Opcode,
        destination: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        let destination = self.register(destination)?;
        let base = self.register(base)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(destination);
        operands.push(base);
        operands.extend_from_slice(&displacement.to_le_bytes());
        self.push(opcode, operands, None)
    }

    /// Emits a store naming a base, a displacement and a value.
    ///
    /// PolyASM spells a store's value register last, after the address, and
    /// this is the only place that ordering is written down.
    pub fn store(
        &mut self,
        opcode: Opcode,
        base: u8,
        displacement: i32,
        value: u8,
    ) -> Result<()> {
        let base = self.register(base)?;
        let value = self.register(value)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(base);
        operands.extend_from_slice(&displacement.to_le_bytes());
        operands.push(value);
        self.push(opcode, operands, None)
    }

    /// Emits a four-register instruction.
    #[inline]
    pub fn quaternary(
        &mut self,
        opcode: Opcode,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
    ) -> Result<()> {
        let first = self.register(first)?;
        let second = self.register(second)?;
        let third = self.register(third)?;
        let fourth = self.register(fourth)?;
        self.push(opcode, [first, second, third, fourth].into(), None)
    }

    /// Emits the transfer that is always taken.
    #[inline]
    pub fn jump(&mut self, label: usize) -> Result<()> {
        self.push(
            Opcode::Jump,
            0_i32.to_le_bytes().into(),
            Some(Patch { at: 0, label }),
        )
    }

    /// Emits the transfer taken when one register reads as true.
    #[inline]
    pub fn br_if(&mut self, row: BrIf) -> Result<()> {
        let condition = self.register(row.condition)?;
        let mut operands = Vec::with_capacity(5);
        operands.push(condition);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(
            Opcode::BrIf,
            operands,
            Some(Patch {
                at: 1,
                label: row.label,
            }),
        )
    }

    /// Emits the transfer taken when one register reads as false.
    #[inline]
    pub fn br_if_not(&mut self, row: BrIfNot) -> Result<()> {
        let condition = self.register(row.condition)?;
        let mut operands = Vec::with_capacity(5);
        operands.push(condition);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(
            Opcode::BrIfNot,
            operands,
            Some(Patch {
                at: 1,
                label: row.label,
            }),
        )
    }

    /// Emits a register loaded with the address of a record.
    ///
    /// A function used as a value (a vtable slot, a callback, anything the
    /// guest calls through a pointer) is reached by the same relocation a
    /// direct call is, so the address is left to the linker rather than guessed
    /// at here.
    pub fn address_of_record(
        &mut self,
        register: u8,
        record: u32,
        name: &str,
    ) -> Result<()> {
        let instruction = self.pending.len();
        let register = self.register(register)?;
        let mut operands = Vec::with_capacity(5);
        operands.push(register);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(Opcode::Xpcadd, operands, None)?;
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::PcRelative32,
            name: name.into(),
            operand: 1,
            target: RelocationTarget::Function,
            target_index: record,
            target_offset: 0,
        });
        Ok(())
    }

    /// Emits a call through an address already in a register.
    #[inline]
    pub fn call_indirect(&mut self, callee: u8) -> Result<()> {
        let callee = self.register(callee)?;
        self.push(Opcode::CallIndirect, [callee].into(), None)
    }

    /// Emits a call bound to a record in this same image.
    ///
    /// The target is left to the linker through a relocation rather than
    /// computed, because a record's address is not known until placement.
    pub fn call_record(&mut self, record: u32, name: &str) -> Result<()> {
        let instruction = self.pending.len();
        self.push(Opcode::Call, 0_i32.to_le_bytes().into(), None)?;
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::PcRelative32,
            name: name.into(),
            operand: 0,
            target: RelocationTarget::Function,
            target_index: record,
            target_offset: 0,
        });
        Ok(())
    }

    /// Emits a host call naming one registered syscall.
    pub fn call_host(&mut self, id: u8, name: &str) -> Result<()> {
        let instruction = self.pending.len();
        self.push(Opcode::CallIndirectHost, [id].into(), None)?;
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::HostCall8,
            name: name.into(),
            operand: 0,
            target: RelocationTarget::Syscall,
            target_index: u32::from(id),
            target_offset: 0,
        });
        Ok(())
    }

    /// Emits a register loaded with the address of one data object.
    pub fn address_of(
        &mut self,
        register: u8,
        data: u32,
        name: &str,
        offset: u32,
    ) -> Result<()> {
        let instruction = self.pending.len();
        self.constant32(register, 0)?;
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::Absolute32,
            name: name.into(),
            operand: 1,
            target: RelocationTarget::Data,
            target_index: data,
            target_offset: offset,
        });
        Ok(())
    }

    /// Closes the body, binding every label and placing every relocation.
    ///
    /// A relocation is placed against the instruction it belongs to rather
    /// than against the byte its operand occupies, because that is what a
    /// pc-relative displacement is resolved against: the decoder adds what
    /// the linker wrote to the instruction's own program counter, so naming
    /// the operand instead would land every call short by the opcode width.
    pub fn finish(mut self) -> Result<Emitted> {
        let mut starts = Vec::with_capacity(self.pending.len() + 1);
        let mut placed = Vec::with_capacity(self.pending.len());
        let mut pc = 0_u32;
        let mut written = 0;
        for pending in &self.pending {
            starts.push(pc);
            if pending.retracted {
                placed.push(None);
                continue;
            }
            placed.push(Some(written));
            written += 1;
            let advance = u32::from(self.operand_offset)
                + u32::from_usize_or_max(pending.operands.len());
            match pc.checked_add(advance) {
                None => bail!(InvalidInput, "record code size overflows"),
                Some(next) => pc = next,
            }
        }
        starts.push(pc);
        for (index, pending) in self.pending.iter_mut().enumerate() {
            let Some(patch) = pending.patch.as_ref() else {
                continue;
            };
            let (at, label) = (patch.at, patch.label);
            let Some(Some(bound)) = self.labels.get(label).copied() else {
                bail!(InvalidInput, "branch names an unbound label");
            };
            let Some(target) = starts.get(bound).copied() else {
                bail!(InvalidInput, "branch names a target past the body");
            };
            let Some(origin) = starts.get(index).copied() else {
                bail!(InvalidInput, "branch sits past the body it is in");
            };
            let Some(displacement) = i64::from(target)
                .checked_sub(i64::from(origin))
                .and_then(|delta| i32::try_from(delta).ok())
            else {
                bail!(InvalidInput, "branch displacement does not fit");
            };
            let Some(slot) = at
                .checked_add(DISPLACEMENT_BYTES)
                .and_then(|end| pending.operands.get_mut(at..end))
            else {
                bail!(InvalidInput, "branch has no displacement operand");
            };
            slot.copy_from_slice(&displacement.to_le_bytes());
        }
        let mut records = Vec::with_capacity(self.pending.len());
        for pending in &self.pending {
            if pending.retracted {
                continue;
            }
            let operands = pending.operands.clone();
            let advance =
                self.operand_offset + u16::from_usize_or_max(operands.len());
            records.push(InstructionRecord {
                advance,
                opcode: pending.opcode,
                operand_offset: self.operand_offset,
                operands,
            });
        }
        let stream = match InstructionStream::try_encoded(&records) {
            Err(error) => bail!(InvalidData, "stream does not frame: {error}"),
            Ok(stream) => stream,
        };
        let mut relocations = Vec::with_capacity(self.sites.len());
        for site in &self.sites {
            let Some(Some(record)) = placed.get(site.instruction).copied()
            else {
                bail!(InvalidData, "relocation names a row the body took back");
            };
            let Some(offset) = stream.operand_wire_offset(OperandSite {
                instruction: record,
                operand: site.operand,
            }) else {
                bail!(InvalidData, "relocation names no emitted operand");
            };
            let Some(place) = starts.get(site.instruction).copied() else {
                bail!(InvalidData, "relocation names no emitted instruction");
            };
            relocations.push(Relocation {
                addend: 0,
                kind: site.kind,
                name: site.name.clone(),
                offset,
                place_offset: place,
                target: site.target,
                target_index: site.target_index,
                target_offset: site.target_offset,
            });
        }
        Ok(Emitted {
            stream,
            relocations,
        })
    }
}
