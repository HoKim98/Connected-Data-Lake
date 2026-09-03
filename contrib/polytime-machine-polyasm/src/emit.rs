//! What a body becomes when a backend directs one instruction at a time.
//!
//! A [`Machine`] is directed one step at a time and decides what each step is
//! written as. Here the target is PolyASM itself, so what a directive becomes
//! is one named instruction and the operand bytes its schema asks for: the
//! directive already carries the opcode tag, and the whole of selection is
//! filling the schema [`Opcode::operand_layout`] names. Nothing is
//! interpreted here and nothing is timed here.
//!
//! # What is written and what is not
//!
//! Every instruction is written as its opcode's own operand schema, read off
//! [`Opcode::operand_layout`], and the bytes go into a caller-sized arena this
//! machine is built with. What is **not** written is the canonical frame
//! header `polyasm-format` wraps each instruction in: that header's width is
//! that crate's constant and its only writer is
//! [`::polyasm_format::executable::InstructionStream`], which owns a `Vec`. A
//! machine can be hardware and hardware has no heap, so the framing stays where
//! the format is and this machine answers a [`Frame`] per instruction instead,
//! exactly the four fields
//! [`::polyasm_format::executable::InstructionRecord::new`] asks for.
//! [`crate::image`] is the half that may allocate and does the framing.
//!
//! # Where a target is written
//!
//! A transfer names the ordinal of a directed step, and the step it names may
//! not are directed yet. Each transfer therefore leaves four zero bytes
//! and a note of where they are; [`PolyasmMachine::close`] walks the notes and
//! writes each distance once every landing in the record is known. A call
//! leaves the same four bytes and a [`Called`], because one record cannot
//! know where another is placed and the distance is a linker's to write.
//!
//! # What the directive stream cannot carry back
//!
//! This machine is the identity case, and it needs naming where the
//! identity is not exact. Four directives arrive with less than the
//! instruction they came from carried: [`Machine::emit_trap`] loses its kind
//! and its program counter, because PolyASM's `Trap` has no operands;
//! [`Machine::emit_memory`] names a helper the instruction set has no opcode
//! for at all; a guarded access carries its displacement in an operand the
//! load and store directives do not carry; and no directive carries a
//! record's name. So a walk and a re-encode is semantically the same program
//! and not the same bytes, which is the whole argument for
//! [`crate::identity`] existing beside this.

use ::polyasm_format::{
    executable::{
        Opcode, OperandLayout, PACKED_REGISTER_BITS, PACKED_REGISTER_MASK,
    },
    ir::{Program, Step},
    register::numbers,
};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Instructions},
    environment::Environment,
    machine::{Emitter, Machine},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    consts::{OPCODE_TAG_BYTES, SCRATCH},
    select::{self, Selected},
};

/// One instruction this machine wrote, described the way the format asks.
///
/// The four fields are what
/// [`::polyasm_format::executable::InstructionRecord::new`] takes, so a
/// caller that may allocate hands these straight to the format's own encoder
/// and gets canonically framed bytes back.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The named instruction this frame carries.
    pub opcode: Opcode,
    /// How far one fetch of this instruction advances the program counter.
    pub advance: u16,
    /// How far into this instruction's advance its operands sit.
    pub operand_offset: u16,
    /// Where this instruction's operand bytes begin in the arena.
    pub operands: u32,
    /// How many operand bytes this instruction carries.
    pub operand_len: u16,
    /// The program counter this instruction is fetched at, within its record.
    pub pc: u32,
}

impl Frame {
    /// The frame that carries nothing, for an arena that has not been written.
    pub const EMPTY: Self = Self {
        opcode: Opcode::Nop,
        advance: 0,
        operand_offset: 0,
        operands: 0,
        operand_len: 0,
        pc: 0,
    };
}

/// One transfer whose landing is not known when it is written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fixup {
    /// Where the four target bytes sit in the arena.
    pub at: u32,
    /// The program counter the distance is measured from.
    pub origin: u32,
    /// The directed step the transfer reaches.
    pub step: u32,
}

impl Fixup {
    /// The note a slot holds before anything is written into it.
    ///
    /// Zero in every field, like [`Called::EMPTY`] and [`Opened::EMPTY`]: the
    /// arena is fixed and `fixup_count` says how much of it is live, so a
    /// slot past the count is never read and needs no value meaning
    /// "absent". A reserved ordinal here would be one, and anything that
    /// walked the array rather than the count would read it as a step this
    /// record transfers to.
    pub const EMPTY: Self = Self {
        at: 0,
        origin: 0,
        step: 0,
    };
}

/// One call whose record this machine cannot place.
///
/// A machine is opened one record at a time and a call names another, so the
/// distance between them is a linker's to write and not this machine's. It is
/// named for what it records (that a record is called) rather than
/// `Relocation`, because [`::polyasm_format::executable::Relocation`] is the
/// relocation the format carries and [`crate::image`] builds one of those from
/// this.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Called {
    /// Where the four target bytes sit in the arena.
    pub at: u32,
    /// The program counter the distance is measured from.
    pub origin: u32,
    /// The record the call enters.
    pub record: u32,
    /// The record the call is written in.
    pub within: u32,
}

impl Called {
    /// The note naming nothing.
    pub const EMPTY: Self = Self {
        at: 0,
        origin: 0,
        record: 0,
        within: 0,
    };
}

/// Where one record's instructions sit in the arena.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The record that is opened.
    pub record: u32,
    /// Index of its first frame.
    pub first: u32,
    /// How many frames it took.
    pub count: u32,
    /// How many operand bytes it took.
    pub bytes: usize,
    /// How far a fetch of the whole record advances the program counter.
    pub code_size: u32,
}

impl Opened {
    /// The record that is never opened.
    pub const EMPTY: Self = Self {
        record: 0,
        first: 0,
        count: 0,
        bytes: 0,
        code_size: 0,
    };
}

/// The machine PolyASM is, on the side that writes instructions.
///
/// Every buffer is a const-generic array, so this machine allocates nothing and
/// can be built wherever a `Machine` is asked for, including where there is no
/// heap to ask. `REGISTERS` is the guest file the trait carries, `CODE` bounds
/// every operand byte of every record together, and `STEPS` bounds the
/// instructions, landings, transfers, calls and records one emission may hold.
#[derive(Clone, Debug)]
pub struct PolyasmMachine<
    const REGISTERS: usize,
    const CODE: usize,
    const STEPS: usize,
> {
    options: crate::options::PolyasmMachineOptions,
    code: [u8; CODE],
    frames: [Frame; STEPS],
    /// The program counter each directed step of the open record landed on.
    ///
    /// `None` until [`PolyasmMachine::emit_label`] marks the step, because a
    /// counter of zero is a landing a real step takes (the first step of every
    /// record takes it), so a reserved ordinal here would be a landing this
    /// machine could not tell from an unmarked step, and one addition on a
    /// target would turn a real landing into an unmarked one.
    labels: [Option<u32>; STEPS],
    fixups: [Fixup; STEPS],
    relocations: [Called; STEPS],
    opened: [Opened; STEPS],
    linear: [u8; 0],
    registers: [u64; REGISTERS],
    written: usize,
    frame_count: usize,
    fixup_count: usize,
    relocation_count: usize,
    opened_count: usize,
    steps: u32,
    pc: u32,
    open: Option<u32>,
    record_frame: usize,
    record_byte: usize,
}

impl<const REGISTERS: usize, const CODE: usize, const STEPS: usize> Default
    for PolyasmMachine<REGISTERS, CODE, STEPS>
{
    #[inline]
    fn default() -> Self {
        Self::new(crate::options::PolyasmMachineOptions::default())
    }
}

impl<const REGISTERS: usize, const CODE: usize, const STEPS: usize>
    PolyasmMachine<REGISTERS, CODE, STEPS>
{
    /// Reads a machine that spells what `options` asks for.
    #[inline]
    pub const fn new(options: crate::options::PolyasmMachineOptions) -> Self {
        Self {
            options,
            code: [0; CODE],
            frames: [Frame::EMPTY; STEPS],
            labels: [None; STEPS],
            fixups: [Fixup::EMPTY; STEPS],
            relocations: [Called::EMPTY; STEPS],
            opened: [Opened::EMPTY; STEPS],
            linear: [],
            registers: [0; REGISTERS],
            written: 0,
            frame_count: 0,
            fixup_count: 0,
            relocation_count: 0,
            opened_count: 0,
            steps: 0,
            pc: 0,
            open: None,
            record_frame: 0,
            record_byte: 0,
        }
    }

    /// Answers every operand byte written, in the order it is written.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        self.code.get(..self.written).unwrap_or(&[])
    }

    /// Answers every instruction written, in the order it is written.
    #[inline]
    pub fn frames(&self) -> &[Frame] {
        self.frames.get(..self.frame_count).unwrap_or(&[])
    }

    /// Answers every call whose distance a linker still owes.
    #[inline]
    pub fn relocations(&self) -> &[Called] {
        self.relocations.get(..self.relocation_count).unwrap_or(&[])
    }

    /// Answers every record that is opened, in the order it is opened.
    #[inline]
    pub fn opened(&self) -> &[Opened] {
        self.opened.get(..self.opened_count).unwrap_or(&[])
    }

    /// Answers one instruction's operand bytes.
    #[inline]
    pub fn operands(&self, frame: &Frame) -> &[u8] {
        let Ok(start) = usize::try_from(frame.operands) else {
            return &[];
        };
        let end = start.saturating_add(usize::from(frame.operand_len));
        self.code.get(start..end).unwrap_or(&[])
    }

    /// Answers one record's instructions.
    #[inline]
    pub fn record(&self, record: u32) -> Option<&[Frame]> {
        let opened = self
            .opened()
            .iter()
            .find(|opened| opened.record == record)?;
        let first = usize::try_from(opened.first).ok()?;
        let count = usize::try_from(opened.count).ok()?;
        self.frames().get(first..first.checked_add(count)?)
    }

    /// Forgets everything written, keeping the policy it is built with.
    pub fn forget(&mut self) {
        self.written = 0;
        self.frame_count = 0;
        self.fixup_count = 0;
        self.relocation_count = 0;
        self.opened_count = 0;
        self.steps = 0;
        self.pc = 0;
        self.open = None;
        self.record_frame = 0;
        self.record_byte = 0;
    }

    /// Answers the policy this machine spells by.
    #[inline]
    pub const fn options(&self) -> &crate::options::PolyasmMachineOptions {
        &self.options
    }

    /// How far into an instruction's advance its operands sit.
    ///
    /// One wire tag stands before them, and the tag's width is the format's
    /// own: [`Opcode::tag`] answers it, so this is read off the format rather
    /// than restated here.
    #[inline]
    const fn operand_offset() -> u16 {
        OPCODE_TAG_BYTES
    }

    /// Answers the opcode this machine spells one step's operation with.
    ///
    /// The selection decision, and the only place this machine departs from
    /// the step it is handed. A constant has several spellings of equal
    /// meaning and unequal length, and which one is written is this machine's
    /// to choose; everything else is spelled as it arrived.
    fn chosen(&self, step: Step) -> Result<Opcode> {
        if !matches!(
            step.opcode,
            Opcode::Xconst8
                | Opcode::Xconst16
                | Opcode::Xconst32
                | Opcode::Xconst64
        ) {
            return Ok(step.opcode);
        }
        if self.options.special_constants {
            if step.immediate == 0 {
                return Ok(Opcode::Xzero);
            }
            if step.immediate == 1 {
                return Ok(Opcode::Xone);
            }
        }
        if self.options.narrow_constants {
            if i8::try_from(step.immediate).is_ok() {
                return Ok(Opcode::Xconst8);
            }
            if i16::try_from(step.immediate).is_ok() {
                return Ok(Opcode::Xconst16);
            }
            if i32::try_from(step.immediate).is_ok() {
                return Ok(Opcode::Xconst32);
            }
        }
        Ok(step.opcode)
    }

    /// Answers where one instruction of a selection begins, in bytes.
    ///
    /// Summed from the schemas rather than read from a table, which is what
    /// lets [`Machine::finish`] resolve a transfer without keeping a map
    /// beside the emits it is handed.
    fn offset_of(emits: &[Selected], upto: usize) -> Result<u32> {
        let Some(before) = emits.get(..upto) else {
            bail!(
                InvalidData,
                "a transfer reaches instruction {upto}, and the selection \
                 holds {}",
                emits.len()
            )
        };
        let mut offset = 0_u32;
        for emit in before {
            let opcode = emit.opcode()?;
            let Some(operands) = select::operand_bytes(opcode) else {
                bail!(
                    Unsupported,
                    "{opcode:?} carries an operand this machine does not \
                     spell yet"
                )
            };
            let taken =
                operands.saturating_add(usize::from(Self::operand_offset()));
            let Some(taken) = u32::try_from_usize(taken) else {
                bail!(InvalidData, "one instruction is wider than a record")
            };
            offset = offset.saturating_add(taken);
        }
        Ok(offset)
    }

    /// Answers how far one transfer reaches, in bytes.
    ///
    /// Measured from the first byte of the transfer to the first byte of the
    /// step it names, which is the distance PolyASM spells and the one
    /// [`Self::offset_of`] is walked twice to learn.
    fn distance(emits: &[Selected], from: usize, target: u32) -> Result<i32> {
        let here = Self::offset_of(emits, from)?;
        let there = Self::offset_of(emits, target.to_usize())?;
        let Ok(distance) = i32::try_from(i64::from(there) - i64::from(here))
        else {
            bail!(
                InvalidData,
                "a transfer reaches further than PolyASM spells"
            )
        };
        Ok(distance)
    }

    fn write(&mut self, opcode: Opcode, operands: &[u8]) -> Result<usize> {
        if self.open.is_none() {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        let start = self.written;
        let end = start.saturating_add(operands.len());
        let Some(room) = self.code.get_mut(start..end) else {
            bail!(OutOfMemory, "this machine holds no further operand byte")
        };
        room.copy_from_slice(operands);
        let Some(advance) = u16::try_from(operands.len())
            .ok()
            .and_then(|written| written.checked_add(Self::operand_offset()))
        else {
            bail!(OutOfMemory, "an instruction outgrew what an advance names")
        };
        let Some(slot) = self.frames.get_mut(self.frame_count) else {
            bail!(OutOfMemory, "this machine holds no further instruction")
        };
        *slot = Frame {
            opcode,
            advance,
            operand_offset: Self::operand_offset(),
            operands: operand_position(start)?,
            operand_len: advance.saturating_sub(Self::operand_offset()),
            pc: self.pc,
        };
        self.frame_count += 1;
        self.written = end;
        self.pc += u32::from(advance);
        Ok(start)
    }

    /// Counts one directed step, which is what a transfer's ordinal indexes.
    #[inline]
    fn stepped(&mut self) -> Result<()> {
        let Some(next) = self.steps.checked_add(1) else {
            bail!(OutOfMemory, "a record carries more steps than an ordinal")
        };
        self.steps = next;
        Ok(())
    }

    fn note(&mut self, at: usize, origin: u32, step: u32) -> Result<()> {
        let Some(slot) = self.fixups.get_mut(self.fixup_count) else {
            bail!(OutOfMemory, "this machine holds no further transfer")
        };
        *slot = Fixup {
            at: operand_position(at)?,
            origin,
            step,
        };
        self.fixup_count += 1;
        Ok(())
    }

    fn relocate(&mut self, at: usize, origin: u32, record: u32) -> Result<()> {
        let Some(within) = self.open else {
            bail!(InvalidInput, "a call arrived with no record open")
        };
        if self.relocation_count == STEPS {
            bail!(OutOfMemory, "this machine holds no further call")
        }
        let at = operand_position(at)?;
        let Some(slot) = self.relocations.get_mut(self.relocation_count) else {
            bail!(OutOfMemory, "this machine holds no further call")
        };
        *slot = Called {
            at,
            origin,
            record,
            within,
        };
        self.relocation_count += 1;
        Ok(())
    }

    /// Writes three registers into the packed halfword PolyASM reads them as.
    ///
    /// The packed form is the only place a register operand is narrower than
    /// the byte it arrived in, so it is the only place one can fail to fit.
    /// Rather than restate how many registers PolyASM carries (that number is
    /// the format's) this reads each field back out of what it packed and
    /// refuses the three that do not survive the round trip.
    fn packed(&self, registers: [u8; 3]) -> Result<u16> {
        let packed = u16::from(registers[0])
            | (u16::from(registers[1]) << PACKED_REGISTER_BITS)
            | (u16::from(registers[2]) << (2 * PACKED_REGISTER_BITS));
        let read = [
            unpacked_register(packed, 0)?,
            unpacked_register(packed, PACKED_REGISTER_BITS)?,
            unpacked_register(packed, PACKED_REGISTER_BITS * 2)?,
        ];
        if read != registers {
            bail!(
                InvalidInput,
                "a packed step names a register the halfword cannot hold"
            )
        }
        Ok(packed)
    }

    fn displacement(&self, offset: i64) -> Result<i32> {
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(
                InvalidInput,
                "an access is displaced further than PolyASM spells"
            )
        };
        Ok(displacement)
    }

    fn named(&self, operation: u32) -> Result<Opcode> {
        let Ok(tag) = u16::try_from(operation) else {
            bail!(InvalidInput, "a directive names no PolyASM opcode")
        };
        let Some(opcode) = Opcode::from_tag(tag) else {
            bail!(
                InvalidInput,
                "a directive names opcode {tag}, which PolyASM does not carry"
            )
        };
        Ok(opcode)
    }

    /// Writes one constant in the narrowest instruction that holds it.
    fn constant(&mut self, register: u8, value: u64) -> Result<()> {
        let signed = value.cast_signed();
        if self.options.special_constants && value == 0 {
            self.write(Opcode::Xzero, &[register])?;
            return Ok(());
        }
        if self.options.special_constants && value == 1 {
            self.write(Opcode::Xone, &[register])?;
            return Ok(());
        }
        let mut scratch = [0_u8; SCRATCH];
        scratch[0] = register;
        if self.options.narrow_constants {
            if let Ok(narrow) = i8::try_from(signed) {
                scratch[1] = narrow.cast_unsigned();
                self.write(Opcode::Xconst8, &scratch[..2])?;
                return Ok(());
            }
            if let Ok(narrow) = i16::try_from(signed) {
                scratch[1..3].copy_from_slice(&narrow.to_le_bytes());
                self.write(Opcode::Xconst16, &scratch[..3])?;
                return Ok(());
            }
            if let Ok(narrow) = i32::try_from(signed) {
                scratch[1..5].copy_from_slice(&narrow.to_le_bytes());
                self.write(Opcode::Xconst32, &scratch[..5])?;
                return Ok(());
            }
        }
        scratch[1..9].copy_from_slice(&signed.to_le_bytes());
        self.write(Opcode::Xconst64, &scratch[..9])?;
        Ok(())
    }
}

impl<const REGISTERS: usize, const CODE: usize, const STEPS: usize> Environment
    for PolyasmMachine<REGISTERS, CODE, STEPS>
{
    /// Answers what PolyASM can be spelled, not what a host can do.
    ///
    /// Three answers differ from [`Capabilities::POLYASM64`] and all three
    /// are spelling facts rather than preferences. There is no bulk memory
    /// instruction in the opcode registry, so a bulk step here is a call to
    /// the helper record the guest already carries. A bytecode target expands
    /// no copy in place, so every constant-length copy is declined. And every
    /// arithmetic family the ISA names has an immediate form beside its
    /// register form, so an immediate is folded rather than materialised.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            inline_copy_bytes: 0,
            instructions: Capabilities::POLYASM64
                .instructions
                .difference(Instructions::BULK_MEMORY)
                .union(Instructions::FOLD_IMMEDIATE),
            ..Capabilities::POLYASM64
        }
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Refuses to run what it wrote.
    ///
    /// This machine spells bytecode; stepping bytecode is the interpreting
    /// backend's whole subject and it reaches no machine to do it. Answering
    /// anything else here would make one crate both halves of the axis the
    /// two are split along.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "this machine emits PolyASM bytecode and never steps it"
        )
    }

    /// Refuses a host call, for the same reason it refuses to run.
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        bail!(
            Unsupported,
            "this machine emits PolyASM bytecode and serves no host call"
        )
    }
}

impl<const REGISTERS: usize, const CODE: usize, const STEPS: usize> Emitter
    for PolyasmMachine<REGISTERS, CODE, STEPS>
{
    /// One PolyASM instruction, named rather than encoded.
    ///
    /// This machine's target is PolyASM, so a selected instruction carries
    /// what a step carries. It is not the step itself: which opcode spells a
    /// constant is this machine's decision, and [`Selected`] is what that
    /// decision is.
    type Emit = Selected;

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    /// Selects the instruction one step becomes.
    ///
    /// The identity, except where this machine has a cheaper spelling for the
    /// same meaning: a constant of zero or one becomes `Xzero` or `Xone`, and
    /// one that fits in fewer bytes becomes the narrower `Xconst`. That is
    /// the whole of what selection means for a machine whose target is the
    /// source language, and it is why the identity path carries meaning
    /// through rather than bytes.
    ///
    /// Only the opcode is weighed here. Whether the operands fit the encoding
    /// is [`Machine::finish`]'s question, because that is where the encoding
    /// happens.
    ///
    /// A step names no lane order, so neither does this: the wide half stands
    /// beside the step in the program and [`Machine::region`] is where it is
    /// read. Everything a step does not carry keeps [`Selected`]'s empty
    /// value, which is what the update syntax below says out loud.
    fn select(&self, step: Step, into: &mut [Self::Emit]) -> Result<usize> {
        let opcode = self.chosen(step)?;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the instruction the step \
                 at {} becomes",
                step.pc
            )
        };
        *slot = Selected {
            operation: u32::from(opcode.tag()),
            registers: numbers(step.registers),
            immediate: step.immediate,
            auxiliary: step.auxiliary,
            target: step.target,
            pc: step.pc,
            ..Selected::default()
        };
        Ok(1)
    }

    /// Writes the bytes one selection becomes.
    ///
    /// An instruction is its opcode tag, little end first, followed by the
    /// operand bytes its schema names; a transfer's tail is the signed
    /// distance from its own first byte to the first byte of the step it
    /// reaches. That distance is why this walks the selection more than once:
    /// what lies between two instructions is not known while either of them
    /// is being encoded. It keeps no map beside the emits, because an
    /// instruction's length is decided by its opcode and its operands alone,
    /// so walking again reproduces the same offsets.
    fn finish(&self, emits: &[Self::Emit], into: &mut [u8]) -> Result<usize> {
        let mut written = 0_usize;
        for (index, emit) in emits.iter().enumerate() {
            let opcode = emit.opcode()?;
            let distance = match emit.target {
                Some(target) => Some(Self::distance(emits, index, target)?),
                None => None,
            };
            let mut operands = [0_u8; SCRATCH];
            let length = select::encode(emit, distance, &mut operands)?;
            let tag = opcode.tag().to_le_bytes();
            let end = written.saturating_add(tag.len()).saturating_add(length);
            let Some(room) = into.get_mut(written..end) else {
                bail!(
                    OutOfMemory,
                    "a record needs more bytes than the {} it is lent",
                    into.len()
                )
            };
            let Some((head, body)) = room.split_at_mut_checked(tag.len())
            else {
                bail!(InvalidData, "an instruction has no room for its opcode")
            };
            head.copy_from_slice(&tag);
            let Some(carried) = operands.get(..length) else {
                bail!(InvalidData, "an instruction spelled more than it holds")
            };
            body.copy_from_slice(carried);
            written = end;
        }
        Ok(written)
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "polyasm_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one is already open")
        }
        if self.opened_count == STEPS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        self.open = Some(record);
        self.record_frame = self.frame_count;
        self.record_byte = self.written;
        self.fixup_count = 0;
        self.steps = 0;
        self.pc = 0;
        self.labels = [None; STEPS];
        Ok(())
    }

    /// Writes every distance the record now knows and answers its length.
    ///
    /// A transfer wrote four zero bytes and a note of where they are, so
    /// this is where a forward landing stops being a promise.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "polyasm_close",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a record closed with none open")
        };
        for index in 0..self.fixup_count {
            let Some(fixup) = self.fixups.get(index).copied() else {
                bail!(InvalidData, "a transfer is noted at no slot at all")
            };
            let Some(landing) = usize::try_from(fixup.step)
                .ok()
                .and_then(|step| self.labels.get(step))
                .copied()
                .flatten()
            else {
                bail!(
                    InvalidData,
                    "a transfer reaches step {}, which is never marked",
                    fixup.step
                )
            };
            let distance = i64::from(landing) - i64::from(fixup.origin);
            let Ok(distance) = i32::try_from(distance) else {
                bail!(
                    InvalidData,
                    "a transfer reaches further than PolyASM spells"
                )
            };
            let Ok(at) = usize::try_from(fixup.at) else {
                bail!(InvalidData, "a transfer names bytes outside the record")
            };
            let distance = distance.to_le_bytes();
            let end = at.saturating_add(distance.len());
            let Some(room) = self.code.get_mut(at..end) else {
                bail!(
                    InvalidData,
                    "a transfer names bytes this machine never wrote"
                )
            };
            room.copy_from_slice(&distance);
        }
        let bytes = self.written - self.record_byte;
        let Some(slot) = self.opened.get_mut(self.opened_count) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        *slot = Opened {
            record,
            first: operand_position(self.record_frame)?,
            count: self
                .frame_count
                .checked_sub(self.record_frame)
                .and_then(|count| u32::try_from(count).ok())
                .ok_or_else(|| {
                    error!(InvalidData, "a record closed before it opened")
                })?,
            bytes,
            code_size: self.pc,
        };
        self.opened_count += 1;
        self.fixup_count = 0;
        Ok(bytes)
    }

    /// Writes the constant the tag names, which decides the register file.
    ///
    /// `FConst32` and `FConst64` place the same bits as `Xconst64` but in
    /// the floating file, so narrowing them the way an integer constant
    /// narrows would place a shorter integer spelling and leave the emitted
    /// bytes looking well formed. `Vconst128` names more bits than this
    /// directive carries and is refused here rather than truncated.
    #[inline]
    fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        let tag =
            <u32 as Primitive>::try_to_u16(operation).ok_or_else(|| {
                error!(Unsupported, "no PolyASM opcode names this constant")
            })?;
        let opcode = Opcode::from_tag(tag).ok_or_else(|| {
            error!(Unsupported, "no PolyASM opcode names this constant")
        })?;
        match opcode {
            Opcode::FConst32 | Opcode::FConst64 => {
                let narrow = u64::try_from(value).map_err(|_| {
                    error!(
                        Unsupported,
                        "no PolyASM float constant is that wide"
                    )
                })?;
                let mut scratch = [0_u8; SCRATCH];
                scratch[0] = register;
                scratch[1..9].copy_from_slice(&narrow.to_le_bytes());
                self.write(opcode, &scratch[..9])?;
            }
            _ => {
                let narrow = u64::try_from(value).map_err(|_| {
                    error!(Unsupported, "no PolyASM constant is that wide")
                })?;
                self.constant(register, narrow)?;
            }
        }
        self.stepped()
    }

    /// Writes the move the tag names, which decides the register file.
    ///
    /// `Fmov` and `Vmov` move the same two registers as `Xmov` but in the
    /// floating and vector files, so answering `Xmov` for all three would
    /// move the wrong eight bytes and leave the emitted bytes looking well
    /// formed. The tag is the only thing that separates them.
    #[inline]
    fn emit_move(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        let tag =
            <u32 as Primitive>::try_to_u16(operation).ok_or_else(|| {
                error!(Unsupported, "no PolyASM opcode names this move")
            })?;
        let opcode = Opcode::from_tag(tag).ok_or_else(|| {
            error!(Unsupported, "no PolyASM opcode names this move")
        })?;
        self.write(opcode, &[into, from])?;
        self.stepped()
    }

    /// Writes a two-operand step in whichever schema its opcode names.
    ///
    /// PolyASM packs the commonest three-register form into one halfword and
    /// spells the vector families as three plain bytes, so which of the two
    /// is written is the opcode's decision and not a preference.
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        match opcode.operand_layout() {
            OperandLayout::PackedRegisters | OperandLayout::PackedU6 => {
                let packed = self.packed([into, left, right])?;
                self.write(opcode, &packed.to_le_bytes())?;
            }
            OperandLayout::ThreeRegisters => {
                self.write(opcode, &[into, left, right])?;
            }
            _ => bail!(
                Unsupported,
                "{opcode:?} is not a two-operand step this machine writes"
            ),
        }
        self.stepped()
    }

    /// Folds an immediate into the instruction that carries one.
    ///
    /// PolyASM spells a narrow immediate and a wide one as different
    /// instructions, so which is written is the opcode's decision and this only
    /// fills the schema the opcode names. Nothing is declined here
    /// ([`Machine::capabilities`] already said this machine folds), so an
    /// opcode carrying no immediate, or one carrying an immediate too narrow
    /// for the value, is a directive that cannot be spelled and is refused.
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        let mut scratch = [0_u8; SCRATCH];
        scratch[0] = into;
        scratch[1] = left;
        let len = match opcode.operand_layout() {
            OperandLayout::TwoRegistersU8 => {
                let Ok(narrow) = u8::try_from(immediate) else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} carries one unsigned byte and is given \
                         {immediate}"
                    )
                };
                scratch[2] = narrow;
                3
            }
            OperandLayout::TwoRegistersI8 => {
                let Ok(narrow) = i8::try_from(immediate) else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} carries one signed byte and is given \
                         {immediate}"
                    )
                };
                scratch[2] = narrow.cast_unsigned();
                3
            }
            OperandLayout::TwoRegistersU32 => {
                let Ok(narrow) = u32::try_from(immediate) else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} carries four bytes and is given \
                         {immediate}"
                    )
                };
                scratch[2..6].copy_from_slice(&narrow.to_le_bytes());
                6
            }
            _ => bail!(
                Unsupported,
                "{opcode:?} carries no immediate this machine can fold"
            ),
        };
        let Some(operands) = scratch.get(..len) else {
            bail!(InvalidData, "an immediate wrote past its own operands")
        };
        self.write(opcode, operands)?;
        self.stepped()
    }

    /// Writes a load as its opcode's address schema: data, base, displacement.
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        if !matches!(opcode.operand_layout(), OperandLayout::AddressOffset) {
            bail!(
                Unsupported,
                "{opcode:?} is not a displaced load this machine writes"
            )
        }
        let displacement = self.displacement(offset)?;
        let mut scratch = [0_u8; SCRATCH];
        scratch[0] = into;
        scratch[1] = base;
        scratch[2..6].copy_from_slice(&displacement.to_le_bytes());
        self.write(opcode, &scratch[..6])?;
        self.stepped()
    }

    /// Writes a store as its opcode's address schema.
    ///
    /// A store names its base and displacement before the register it reads,
    /// which is the order the decoder takes them in and the reason this is
    /// not the load's schema with two operands swapped.
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        if !matches!(opcode.operand_layout(), OperandLayout::AddressOffset) {
            bail!(
                Unsupported,
                "{opcode:?} is not a displaced store this machine writes"
            )
        }
        let displacement = self.displacement(offset)?;
        let mut scratch = [0_u8; SCRATCH];
        scratch[0] = base;
        scratch[1..5].copy_from_slice(&displacement.to_le_bytes());
        scratch[5] = from;
        self.write(opcode, &scratch[..6])?;
        self.stepped()
    }

    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        let origin = self.pc;
        let at = self.write(Opcode::Jump, &[0; 4])?;
        self.note(at, origin, target)?;
        self.stepped()
    }

    /// Writes a branch in whichever comparison schema its opcode names.
    ///
    /// The tag carries the comparison, so the compare is never materialised
    /// into a register first: which operands are read is what the schema
    /// says, and an immediate form reads `immediate` where a register form
    /// reads `right`.
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        let origin = self.pc;
        let mut scratch = [0_u8; SCRATCH];
        let len = match opcode.operand_layout() {
            OperandLayout::RegisterTarget => {
                scratch[0] = left;
                5
            }
            OperandLayout::TwoRegistersTarget => {
                scratch[0] = left;
                scratch[1] = right;
                6
            }
            OperandLayout::RegisterImmediate8Target => {
                let Ok(narrow) = i8::try_from(immediate) else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} compares against one byte and is given \
                         {immediate}"
                    )
                };
                scratch[0] = left;
                scratch[1] = narrow.cast_unsigned();
                6
            }
            OperandLayout::RegisterImmediate32Target => {
                let Ok(narrow) = i32::try_from(immediate) else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} compares against four bytes and is \
                         given {immediate}"
                    )
                };
                scratch[0] = left;
                scratch[1..5].copy_from_slice(&narrow.to_le_bytes());
                9
            }
            _ => bail!(
                Unsupported,
                "{opcode:?} is not a branch this machine writes"
            ),
        };
        let Some(operands) = scratch.get(..len) else {
            bail!(InvalidData, "a transfer wrote past its own operands")
        };
        let at = self.write(opcode, operands)?;
        self.note(at + len - 4, origin, target)?;
        self.stepped()
    }

    /// Marks where the step a transfer names will be fetched.
    ///
    /// A label is not a step, so it advances no program counter and takes no
    /// ordinal. A label naming any step other than the one it stands before
    /// is refused here rather than discovered as a body that lands in the
    /// wrong place.
    fn emit_label(&mut self, step: u32) -> Result<()> {
        if self.open.is_none() {
            bail!(InvalidInput, "a label arrived with no record open")
        }
        if step != self.steps {
            bail!(
                InvalidInput,
                "a label names step {step} while standing before step {}",
                self.steps
            )
        }
        let Some(slot) = usize::try_from(step)
            .ok()
            .and_then(|step| self.labels.get_mut(step))
        else {
            bail!(OutOfMemory, "this machine holds no further landing")
        };
        *slot = Some(self.pc);
        Ok(())
    }

    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.write(Opcode::XmovFp, &[into])?;
        self.stepped()
    }

    /// Writes a call and leaves its distance to a linker.
    #[inline]
    fn emit_call(&mut self, record: u32, arguments: &[u8]) -> Result<()> {
        let spelling = match arguments.len() {
            0 => Opcode::Call,
            1 => Opcode::Call1,
            2 => Opcode::Call2,
            3 => Opcode::Call3,
            4 => Opcode::Call4,
            named => bail!(
                Unsupported,
                "PolyASM spells no call carrying {named} arguments"
            ),
        };
        let mut scratch = [0_u8; SCRATCH];
        let Some(room) = scratch.get_mut(..arguments.len()) else {
            bail!(OutOfMemory, "a call outran this machine's scratch")
        };
        room.copy_from_slice(arguments);
        let Some(operands) =
            scratch.get_mut(arguments.len()..arguments.len() + 4)
        else {
            bail!(OutOfMemory, "a call outran this machine's scratch")
        };
        operands.copy_from_slice(&[0; 4]);
        let Some(written) = scratch.get(..arguments.len() + 4) else {
            bail!(OutOfMemory, "a call outran this machine's scratch")
        };
        let origin = self.pc;
        let at = self.write(spelling, written)?;
        self.relocate(at, origin, record)?;
        self.stepped()
    }

    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        self.write(Opcode::CallIndirect, &[register])?;
        self.stepped()
    }

    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        let Ok(ordinal) = u8::try_from(ordinal) else {
            bail!(
                InvalidInput,
                "PolyASM names a host call in one byte and is given \
                 {ordinal}"
            )
        };
        self.write(Opcode::CallIndirectHost, &[ordinal])?;
        self.stepped()
    }

    /// Writes the opening of a frame as the pair PolyASM spells it in.
    ///
    /// `PushFrameSave` would fuse the two, and this machine does not write
    /// it: its four operand bytes are read back as two halfwords rather than
    /// as one count, so what the second halfword means is not something the
    /// opcode registry states. A machine writes what it can read back and
    /// nothing it has to guess at.
    #[inline]
    fn emit_frame_open(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        self.write(Opcode::PushFrame, &[])?;
        if bytes != 0 || !self.options.elide_empty_reservations {
            self.write(Opcode::StackAlloc32, &bytes.to_le_bytes())?;
        }
        self.stepped()
    }

    /// Writes the closing of a frame, mirroring what opened it.
    #[inline]
    fn emit_frame_close(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        if bytes != 0 || !self.options.elide_empty_reservations {
            self.write(Opcode::StackFree32, &bytes.to_le_bytes())?;
        }
        self.write(Opcode::PopFrame, &[])?;
        self.stepped()
    }

    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        let opcode = self.named(operation)?;
        if !matches!(opcode.operand_layout(), OperandLayout::TwoRegisters) {
            bail!(
                Unsupported,
                "{opcode:?} is not a one-operand step this machine writes"
            )
        }
        self.write(opcode, &[into, from])?;
        self.stepped()
    }

    /// Refuses a bulk step, because PolyASM names no instruction for one.
    ///
    /// The opcode registry carries no copy, move, set or compare, so the
    /// guest's helper records are what a bulk step becomes and a call is what
    /// reaches them. This machine says so through
    /// [`Machine::capabilities`], and a backend that directed one anyway is
    /// told here rather than handed a wrong instruction.
    #[inline]
    fn emit_memory(
        &mut self,
        helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "PolyASM spells no bulk step, so helper {helper} is a call"
        )
    }

    /// Declines every constant-length copy.
    ///
    /// Expanding one in place is a trade a machine makes when its own
    /// instructions are cheaper than a call. Bytecode has no such trade to
    /// make: every expanded step is another fetch for whatever steps it.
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

    /// Writes a vector step in whichever schema its opcode names.
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        match opcode.operand_layout() {
            OperandLayout::ThreeRegisters => {
                self.write(opcode, &[into, left, right])?;
            }
            OperandLayout::TwoRegisters => {
                self.write(opcode, &[into, left])?;
            }
            _ => bail!(
                Unsupported,
                "{opcode:?} is not a vector step this machine writes"
            ),
        }
        self.stepped()
    }

    /// Writes an atomic step in the schema its operation names.
    ///
    /// Which operands an atomic carries is the operation's own answer (a fence
    /// names none, a load names no source, a store names no destination), so it
    /// is read off [`::polyasm_format::executable::AtomicOperation`] rather
    /// than assumed.
    ///
    /// The displacement is written where the encoding puts it, between the
    /// base register and the source. A zero stood here while the directive
    /// carried no displacement to write, which re-spelled every atomic of a
    /// guest as one addressing its base, so a re-emitted image named a
    /// different location than the one it was read from.
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        if !matches!(opcode.operand_layout(), OperandLayout::Atomic) {
            bail!(
                Unsupported,
                "{opcode:?} is not an atomic step this machine writes"
            )
        }
        if opcode == Opcode::AtomicFence {
            self.write(opcode, &[])?;
            return self.stepped();
        }
        let Some(atomic) =
            ::polyasm_format::executable::AtomicOperation::from_opcode(opcode)
        else {
            bail!(Unsupported, "{opcode:?} names no atomic operation")
        };
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(
                InvalidInput,
                "an atomic carries a thirty-two bit displacement and is given                  {offset}"
            )
        };
        let mut scratch = [0_u8; SCRATCH];
        let mut len = 0;
        let spelled = atomic
            .names_destination()
            .then_some(into)
            .into_iter()
            .chain(::core::iter::once(base))
            .chain(displacement.to_le_bytes())
            .chain(atomic.names_source().then_some(operand));
        for byte in spelled {
            let Some(slot) = scratch.get_mut(len) else {
                bail!(
                    OutOfMemory,
                    "an atomic step names more operand bytes than this \
                     machine holds scratch for"
                )
            };
            *slot = byte;
            len += 1;
        }
        let Some(written) = scratch.get(..len) else {
            bail!(OutOfMemory, "an atomic step outran this machine's scratch")
        };
        self.write(opcode, written)?;
        self.stepped()
    }

    /// Writes a refusal.
    ///
    /// PolyASM's `Trap` carries no operand: which refusal it is and where it
    /// stood are the image's to record, not the instruction's, and inventing
    /// operands for them would be spelling an instruction the ISA has not
    /// got.
    #[inline]
    fn emit_trap(&mut self, _kind: u32, _pc: u32) -> Result<()> {
        self.write(Opcode::Trap, &[])?;
        self.stepped()
    }

    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.write(Opcode::Ret, &[])?;
        self.stepped()
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<
    P: Program + ?Sized,
    const REGISTERS: usize,
    const CODE: usize,
    const STEPS: usize,
> Machine<P> for PolyasmMachine<REGISTERS, CODE, STEPS>
{
    /// Selects one whole record, carrying each lane order across with it.
    ///
    /// The default walks the record's steps and calls
    /// [`Emitter::select`] on each, which is what this does too. What the
    /// default cannot do is the reason this is written out: a lane order is
    /// wider than a [`Step`] carries, so the format keeps it out of the step
    /// and answers it through [`Program::mask`], and a machine that only ever
    /// sees a step never learns it. A shuffle selected through the default
    /// would encode three registers and sixteen zero bytes, which is a lane
    /// order and never an absent one: every output lane takes the first
    /// source's first lane and nothing says so.
    ///
    /// Which emits are given the order is read from the emits themselves and
    /// not from the count, so a step this machine ever expands into several
    /// instructions gives the order to the one whose own schema names one.
    fn region(
        &self,
        program: &P,
        record: u32,
        into: &mut [Self::Emit],
    ) -> Result<usize> {
        let steps = program.steps(record);
        let mut written = 0_usize;
        for index in 0..steps {
            let Some(step) = program.step(record, index) else {
                bail!(
                    InvalidData,
                    "record {record} names {steps} steps and has no step \
                     {index}"
                )
            };
            let Some(rest) = into.get_mut(written..) else {
                bail!(
                    InvalidInput,
                    "a record is lent room for {written} emits and needs more"
                )
            };
            let count = Emitter::select(self, step, rest)?;
            let Some(selected) = rest.get_mut(..count) else {
                bail!(
                    InvalidData,
                    "a step answered {count} instructions and wrote fewer"
                )
            };
            for emit in selected {
                if matches!(
                    emit.opcode()?.operand_layout(),
                    OperandLayout::ThreeRegistersU128
                ) {
                    emit.mask = program.mask(record, index);
                }
            }
            written = written.saturating_add(count);
        }
        Ok(written)
    }

    /// One instruction per step, because this machine spells PolyASM.
    ///
    /// Exact rather than generous: every selection below answers one
    /// instruction, so a caller that lends this lends neither too little nor
    /// room that goes unwritten. A machine that expanded one step into
    /// several would answer the widest expansion here instead.
    #[inline]
    fn upper_bound(&self, program: &P, record: u32) -> usize {
        program.steps(record).to_usize()
    }
}

/// Answers one position in this machine's arenas as the index a frame keeps.
///
/// Every arena index this machine records is a `u32`, so a position past that
/// numbering is refused here rather than wrapping into one that names some
/// other instruction.
#[inline]
fn operand_position(at: usize) -> Result<u32> {
    u32::try_from(at).map_err(|_| {
        error!(OutOfMemory, "this machine outgrew what an index can name")
    })
}

/// Answers one register out of a packed-register halfword.
///
/// The mask is applied before the narrowing so the narrowing cannot lose
/// anything, and it refuses rather than truncating: a field wider than a
/// register number means the halfword is packed from registers PolyASM
/// cannot name.
#[inline]
fn unpacked_register(packed: u16, shift: u16) -> Result<u8> {
    u8::try_from((packed >> shift) & PACKED_REGISTER_MASK).map_err(|_| {
        error!(
            InvalidInput,
            "a packed step names a register the halfword \
               cannot hold"
        )
    })
}
