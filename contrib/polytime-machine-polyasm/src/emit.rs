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
//! [`Opcode::operand_layout`], and the bytes go into a caller-sized arena
//! this machine was built with. What is **not** written is the canonical
//! frame header `polyasm-format` wraps each instruction in: that header's
//! width is that crate's constant and its only writer is
//! [`::polyasm_format::executable::InstructionStream`], which owns a `Vec`.
//! A machine may be hardware and hardware has no heap, so the framing stays
//! where the format is and this machine answers a [`Frame`] per instruction
//! instead -- exactly the four fields
//! [`::polyasm_format::executable::InstructionRecord::new`] asks for.
//! [`crate::image`] is the half that may allocate and does the framing.
//!
//! # Where a target is written
//!
//! A transfer names the ordinal of a directed step, and the step it names may
//! not have been directed yet. Each transfer therefore leaves four zero bytes
//! and a note of where they are; [`PolyasmMachine::close`] walks the notes and
//! writes each distance once every landing in the record is known. A call
//! leaves the same four bytes and a [`Called`], because one record cannot
//! know where another was placed and the distance is a linker's to write.
//!
//! # What the directive stream cannot carry back
//!
//! This machine is the identity case, and it is worth naming where the
//! identity is not exact. Four directives arrive with less than the
//! instruction they came from carried: [`Machine::emit_trap`] loses its kind
//! and its program counter, because PolyASM's `Trap` has no operands;
//! [`Machine::emit_memory`] names a helper the instruction set has no opcode
//! for at all; a guarded access carries its displacement in an operand the
//! load and store directives do not carry; and no directive carries a
//! record's name. So a walk and a re-encode is semantically the same program
//! and not the same bytes, which is the whole argument for
//! [`crate::identity`] existing beside this.

use ::polyasm_format::executable::{
    Opcode, OperandLayout, PACKED_REGISTER_BITS, PACKED_REGISTER_MASK,
};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Instructions},
    environment::Environment,
    machine::Machine,
};
use ::wasm_direct_core::error::bail;

use crate::consts::SCRATCH;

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

/// One transfer whose landing was not known when it was written.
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
/// distance between them is a linker's to write and not this machine's. It
/// is named for what it records -- that a record was called -- rather than
/// `Relocation`, because [`::polyasm_format::executable::Relocation`] is the
/// relocation the format carries and [`crate::image`] builds one of those
/// from this.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Called {
    /// Where the four target bytes sit in the arena.
    pub at: u32,
    /// The program counter the distance is measured from.
    pub origin: u32,
    /// The record the call enters.
    pub record: u32,
    /// The record the call was written in.
    pub within: u32,
}

impl Called {
    /// The note that names nothing.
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
    /// The record that was opened.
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
    /// The record that was never opened.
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
/// Every buffer is a const-generic array, so this machine allocates nothing
/// and can be built wherever a `Machine` is asked for -- including where
/// there is no heap to ask. `REGISTERS` is the guest file the trait carries,
/// `CODE` bounds every operand byte of every record together, and `STEPS`
/// bounds the instructions, landings, transfers, calls and records one
/// emission may hold.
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
    /// counter of zero is a landing a real step takes -- the first step of
    /// every record takes it -- so a reserved ordinal here would be a
    /// landing this machine could not tell from an unmarked step, and one
    /// addition on a target would turn a real landing into an unmarked one.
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

    /// Answers every operand byte written, in the order it was written.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        self.code.get(..self.written).unwrap_or(&[])
    }

    /// Answers every instruction written, in the order it was written.
    #[inline]
    pub fn frames(&self) -> &[Frame] {
        self.frames.get(..self.frame_count).unwrap_or(&[])
    }

    /// Answers every call whose distance a linker still owes.
    #[inline]
    pub fn relocations(&self) -> &[Called] {
        self.relocations.get(..self.relocation_count).unwrap_or(&[])
    }

    /// Answers every record that was opened, in the order it was opened.
    #[inline]
    pub fn opened(&self) -> &[Opened] {
        self.opened.get(..self.opened_count).unwrap_or(&[])
    }

    /// Answers one instruction's operand bytes.
    #[inline]
    pub fn operands(&self, frame: &Frame) -> &[u8] {
        let start = frame.operands as usize;
        let end = start.saturating_add(frame.operand_len as usize);
        self.code.get(start..end).unwrap_or(&[])
    }

    /// Answers one record's instructions.
    #[inline]
    pub fn record(&self, record: u32) -> Option<&[Frame]> {
        let opened = self
            .opened()
            .iter()
            .find(|opened| opened.record == record)?;
        let first = opened.first as usize;
        self.frames().get(first..first + opened.count as usize)
    }

    /// Forgets everything written, keeping the policy it was built with.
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
        ::core::mem::size_of::<u16>() as u16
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
        let advance = Self::operand_offset() + operands.len() as u16;
        let Some(slot) = self.frames.get_mut(self.frame_count) else {
            bail!(OutOfMemory, "this machine holds no further instruction")
        };
        *slot = Frame {
            opcode,
            advance,
            operand_offset: Self::operand_offset(),
            operands: start as u32,
            operand_len: operands.len() as u16,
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
            at: at as u32,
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
        self.relocations[self.relocation_count] = Called {
            at: at as u32,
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
    /// Rather than restate how many registers PolyASM carries -- that number
    /// is the format's -- this reads each field back out of what it packed
    /// and refuses the three that do not survive the round trip.
    fn packed(&self, registers: [u8; 3]) -> Result<u16> {
        let packed = u16::from(registers[0])
            | (u16::from(registers[1]) << PACKED_REGISTER_BITS)
            | (u16::from(registers[2]) << (2 * PACKED_REGISTER_BITS));
        let read = [
            (packed & PACKED_REGISTER_MASK) as u8,
            ((packed >> PACKED_REGISTER_BITS) & PACKED_REGISTER_MASK) as u8,
            ((packed >> (2 * PACKED_REGISTER_BITS)) & PACKED_REGISTER_MASK)
                as u8,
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
        let signed = value as i64;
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
                scratch[1] = narrow as u8;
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

impl<const REGISTERS: usize, const CODE: usize, const STEPS: usize>
    Environment for PolyasmMachine<REGISTERS, CODE, STEPS>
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
            instructions: Instructions {
                bulk_memory: false,
                fold_immediate: true,
                ..Capabilities::POLYASM64.instructions
            },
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

impl<const REGISTERS: usize, const CODE: usize, const STEPS: usize>
    Machine for PolyasmMachine<REGISTERS, CODE, STEPS>
{
    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "polyasm_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one was already open")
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
    /// A transfer wrote four zero bytes and a note of where they were, so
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
                bail!(InvalidData, "a transfer was noted at no slot at all")
            };
            let Some(landing) =
                self.labels.get(fixup.step as usize).copied().flatten()
            else {
                bail!(
                    InvalidData,
                    "a transfer reaches step {}, which was never marked",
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
            let at = fixup.at as usize;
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
            first: self.record_frame as u32,
            count: (self.frame_count - self.record_frame) as u32,
            bytes,
            code_size: self.pc,
        };
        self.opened_count += 1;
        self.fixup_count = 0;
        Ok(bytes)
    }

    #[inline]
    fn emit_const(&mut self, register: u8, value: u64) -> Result<()> {
        self.constant(register, value)?;
        self.stepped()
    }

    #[inline]
    fn emit_move(&mut self, into: u8, from: u8) -> Result<()> {
        self.write(Opcode::Xmov, &[into, from])?;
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
    /// instructions, so which is written is the opcode's decision and this
    /// only fills the schema the opcode names. Nothing is declined here --
    /// [`Machine::capabilities`] already said this machine folds -- so an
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
                        "{opcode:?} carries one unsigned byte and was given \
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
                        "{opcode:?} carries one signed byte and was given \
                         {immediate}"
                    )
                };
                scratch[2] = narrow as u8;
                3
            }
            OperandLayout::TwoRegistersU32 => {
                let Ok(narrow) = u32::try_from(immediate) else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} carries four bytes and was given \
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
        self.write(opcode, &scratch[..len])?;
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
                        "{opcode:?} compares against one byte and was given \
                         {immediate}"
                    )
                };
                scratch[0] = left;
                scratch[1] = narrow as u8;
                6
            }
            OperandLayout::RegisterImmediate32Target => {
                let Ok(narrow) = i32::try_from(immediate) else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} compares against four bytes and was \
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
        let at = self.write(opcode, &scratch[..len])?;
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
        let Some(slot) = self.labels.get_mut(step as usize) else {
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
    fn emit_call(&mut self, record: u32) -> Result<()> {
        let origin = self.pc;
        let at = self.write(Opcode::Call, &[0; 4])?;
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
                "PolyASM names a host call in one byte and was given \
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
    fn emit_frame_open(&mut self, bytes: u32) -> Result<()> {
        self.write(Opcode::PushFrame, &[])?;
        if bytes != 0 || !self.options.elide_empty_reservations {
            self.write(Opcode::StackAlloc32, &bytes.to_le_bytes())?;
        }
        self.stepped()
    }

    /// Writes the closing of a frame, mirroring what opened it.
    #[inline]
    fn emit_frame_close(&mut self, bytes: u32) -> Result<()> {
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
    /// Which operands an atomic carries is the operation's own answer --
    /// a fence names none, a load names no source, a store names no
    /// destination -- so it is read off
    /// [`::polyasm_format::executable::AtomicOperation`] rather than assumed.
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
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
        let mut scratch = [0_u8; SCRATCH];
        let mut len = 0;
        let spelled = atomic
            .names_destination()
            .then_some(into)
            .into_iter()
            .chain(::core::iter::once(base))
            .chain(0_i32.to_le_bytes())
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
