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
//! identity is not exact. Three directives arrive with less than the
//! instruction they came from carried: [`Machine::emit_trap`] loses its kind
//! and its program counter, because PolyASM's `Trap` has no operands; a
//! guarded access carries its displacement in an operand the load and store
//! directives do not carry; and no directive carries a record's name. So a
//! walk and a re-encode is semantically the same program
//! and not the same bytes, which is the whole argument for
//! [`crate::identity`] existing beside this.

use ::polyasm_format::{
    access::GuardedRegisters,
    executable::{
        Opcode, PACKED_REGISTER_BITS, PACKED_REGISTER_MASK,
        PACKED_SHIFT_AMOUNT_MASK,
    },
    ir::Program,
    saved::{FrameSave, carried},
};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Instructions},
    environment::{Calling, Environment},
    machine::{Bounding, Emitter, Finishing, Machine, Selecting, Trapped},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    consts::{DISPLACEMENT_BYTES, NOTHING_RESERVED, OPCODE_TAG_BYTES, SCRATCH},
    rows::emitted_rows,
    select::{self, Selected},
};

/// One transfer whose distance is left to be written, and the step it
/// reaches.
///
/// The counter it is measured from and the step it names are both `u32`, so a
/// positional list let a call state the step where the origin belonged and
/// leave a distance measured from a step that is not the transfer's own.
#[derive(Copy, Clone, Debug)]
struct Noting {
    /// Where in the arena the distance bytes stand.
    at: usize,

    /// The program counter the distance is measured from.
    origin: u32,

    /// Which step of the record the transfer reaches.
    step: u32,
}

/// One call whose distance is left to the linker, and the record it enters.
///
/// Read exactly as [`Noting`] is: the counter and the record are one type.
#[derive(Copy, Clone, Debug)]
struct Relocating {
    /// Where in the arena the distance bytes stand.
    at: usize,

    /// The program counter the distance is measured from.
    origin: u32,

    /// Which record of the image the call enters.
    record: u32,
}

/// One register field read back out of a packed halfword.
///
/// Both halves are `u16`, so a positional pair let a caller shift the field's
/// position by the halfword and read the register numbered nought.
#[derive(Copy, Clone, Debug)]
struct Unpacking {
    /// The halfword the field is read out of.
    packed: u16,

    /// How far up the halfword the field begins.
    shift: u16,
}

/// One masked field read back out of a packed halfword.
///
/// Three `u16` halves, which is the widest a positional list of this shape
/// gets: the mask, the position and the halfword are mutually exchangeable
/// and each exchange reads a different number without saying so.
#[derive(Copy, Clone, Debug)]
struct UnpackingField {
    /// The halfword the field is read out of.
    packed: u16,

    /// How far up the halfword the field begins.
    shift: u16,

    /// The field's own mask, which is never a register's by default.
    mask: u16,
}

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
    /// Where this call's operand bytes begin in the arena.
    ///
    /// The first operand and not the four a linker fills, because a call that
    /// passes registers names them first and this is what identifies the
    /// instruction the note belongs to. Where inside those operands the
    /// distance sits is the row's own operand schema, and
    /// [`crate::image::envelope`] reads it there.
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

    /// Answers the opcode this machine spells one instruction's operation
    /// with.
    ///
    /// The selection decision, and the only place this machine departs from
    /// the instruction it is handed. A constant has several spellings of equal
    /// meaning and unequal length, and which one is written is this machine's
    /// to choose; everything else is spelled as it arrived.
    ///
    /// The two arguments are an opcode and a signed immediate and cannot be
    /// handed over the wrong way round, so they stand as they are rather than
    /// as a struct written for one call.
    fn chosen(&self, spelled: Opcode, immediate: i64) -> Result<Opcode> {
        if !matches!(
            spelled,
            Opcode::Xconst8
                | Opcode::Xconst16
                | Opcode::Xconst32
                | Opcode::Xconst64
        ) {
            return Ok(spelled);
        }
        if self.options.special_constants {
            if immediate == 0 {
                return Ok(Opcode::Xzero);
            }
            if immediate == 1 {
                return Ok(Opcode::Xone);
            }
        }
        if self.options.narrow_constants {
            if i8::try_from(immediate).is_ok() {
                return Ok(Opcode::Xconst8);
            }
            if i16::try_from(immediate).is_ok() {
                return Ok(Opcode::Xconst16);
            }
            if i32::try_from(immediate).is_ok() {
                return Ok(Opcode::Xconst32);
            }
        }
        Ok(spelled)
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

    #[inline]
    fn write(&mut self, opcode: Opcode, operands: &[u8]) -> Result<usize> {
        self.write_runs(opcode, &[operands], NOTHING_RESERVED)
    }

    /// Writes one instruction's operands as the runs its schema names.
    ///
    /// The runs rather than one slice, because most schemas wider than a byte
    /// per operand are a head of registers and a tail of one little-endian
    /// number, and one of them (a jump table) is wider than any fixed buffer
    /// a machine with no heap could hold. Assembling them here rather than in
    /// a scratch array is what lets a table of any length be written by a
    /// machine that allocates nothing.
    ///
    /// `reserved` is how many bytes past the runs are left zero for a
    /// distance nothing knows yet. They are part of the instruction's own
    /// operands, which is why they are written here and not left to a
    /// caller: an instruction whose length depended on when a distance
    /// arrived would give the instructions after it two program counters.
    fn write_runs(
        &mut self,
        opcode: Opcode,
        runs: &[&[u8]],
        reserved: usize,
    ) -> Result<usize> {
        if self.open.is_none() {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        let start = self.written;
        let mut at = start;
        for run in runs {
            let end = at.saturating_add(run.len());
            let Some(room) = self.code.get_mut(at..end) else {
                bail!(OutOfMemory, "this machine holds no further operand byte")
            };
            room.copy_from_slice(run);
            at = end;
        }
        let end = at.saturating_add(reserved);
        let Some(room) = self.code.get_mut(at..end) else {
            bail!(OutOfMemory, "this machine holds no further operand byte")
        };
        room.fill(0);
        let Some(advance) = u16::try_from_usize(end.saturating_sub(start))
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

    fn note(&mut self, noting: Noting) -> Result<()> {
        let Noting { at, origin, step } = noting;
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

    fn relocate(&mut self, relocating: Relocating) -> Result<()> {
        let Relocating { at, origin, record } = relocating;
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
            unpacked_register(Unpacking { packed, shift: 0 })?,
            unpacked_register(Unpacking {
                packed,
                shift: PACKED_REGISTER_BITS,
            })?,
            unpacked_register(Unpacking {
                packed,
                shift: PACKED_REGISTER_BITS * 2,
            })?,
        ];
        if read != registers {
            bail!(
                InvalidInput,
                "a packed step names a register the halfword cannot hold"
            )
        }
        Ok(packed)
    }

    /// Writes three registers into the packed halfword a shift reads.
    ///
    /// Two register fields and one shift amount, and the amount's field is
    /// wider than a register's: `PACKED_SHIFT_AMOUNT_MASK` leaves six bits
    /// where `PACKED_REGISTER_MASK` leaves five, because a shift of a
    /// sixty-four bit word names sixty-four positions and the file names
    /// thirty-two registers. Masking the amount as a register would have
    /// written every shift past thirty-one as some other shift.
    fn packed_shift(&self, registers: [u8; 2], by: u8) -> Result<u16> {
        let packed = u16::from(registers[0])
            | (u16::from(registers[1]) << PACKED_REGISTER_BITS)
            | (u16::from(by) << (2 * PACKED_REGISTER_BITS));
        let read = [
            unpacked_register(Unpacking { packed, shift: 0 })?,
            unpacked_register(Unpacking {
                packed,
                shift: PACKED_REGISTER_BITS,
            })?,
        ];
        let amount = unpacked_field(UnpackingField {
            packed,
            shift: PACKED_REGISTER_BITS * 2,
            mask: PACKED_SHIFT_AMOUNT_MASK,
        })?;
        if read != registers || amount != by {
            bail!(
                InvalidInput,
                "a shift names a register or an amount the halfword cannot \
                 hold"
            )
        }
        Ok(packed)
    }

    /// Writes one row whose operands are already the bytes the wire takes.
    fn row(&mut self, opcode: Opcode, operands: &[u8]) -> Result<()> {
        self.write(opcode, operands)?;
        self.stepped()
    }

}

impl<const REGISTERS: usize, const CODE: usize, const STEPS: usize> Environment
    for PolyasmMachine<REGISTERS, CODE, STEPS>
{
    /// Answers what PolyASM can be spelled, not what a host can do.
    ///
    /// Two answers differ from [`Capabilities::POLYASM64`] and both are
    /// spelling facts rather than preferences. A bytecode target expands no
    /// copy in place, so every constant-length copy is declined. And every
    /// arithmetic family the ISA names has an immediate form beside its
    /// register form, so an immediate is folded rather than materialised.
    ///
    /// A third answer stood here and no longer does. One capability bit
    /// claimed the counted runs for all four rows at once, and this machine
    /// cleared it on the ground that the registry named none of them. The
    /// registry names `MemoryCopy`, `MemoryMove`, `MemorySet` and
    /// `MemoryCompare`, and this machine answers each of the four with a
    /// method of its own, so there is nothing left for one bit to claim on
    /// their behalf: a machine that spells three of them and not the fourth
    /// says exactly that, at the three methods it wrote and the one it
    /// refused.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            inline_copy_bytes: None,
            instructions: Capabilities::POLYASM64
                .instructions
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
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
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

    ::polyasm_format::opcode_registry!(emitted_rows);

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
    /// A lane order travels in the row that names one, so a shuffle reaches
    /// this carrying its own order and nothing beside the instruction has to
    /// be consulted for it. Everything a row does not name keeps
    /// [`Selected`]'s empty value.
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { into, opcode } = selecting;
        let mut selected = select::flattened(opcode);
        let spelled = self.chosen(opcode.opcode(), selected.immediate)?;
        selected.operation = u32::from(spelled.tag());
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the instruction the step \
                 at {} becomes",
                selected.pc
            )
        };
        *slot = selected;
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
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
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

    /// Refuses a call of a record this container does not hold.
    ///
    /// One `.poly` container is one image, and every call this machine writes
    /// leaves a relocation against a record defined in it. A record placed on
    /// another machine is defined nowhere in what this writes, so writing the
    /// same `Call` would leave a distance the linker resolves against the
    /// wrong body, and PolyASM spells no handshake to write instead.
    fn emit_call_foreign(
        &mut self,
        called: ::polytime_core::machine::Called,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this machine writes one container, and record {} is placed on \
             {:?}",
            called.record,
            called.machine
        )
    }

    /// Writes a refusal.
    ///
    /// PolyASM's `Trap` carries no operand: which refusal it is and where it
    /// stood are the image's to record, not the instruction's, and inventing
    /// operands for them would be spelling an instruction the ISA has not
    /// got.
    #[inline]
    fn emit_trap(&mut self, _trapped: Trapped) -> Result<()> {
        self.row(Opcode::Trap, &[])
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
    /// One instruction per step, because this machine spells PolyASM.
    ///
    /// Exact rather than generous: every selection below answers one
    /// instruction, so a caller that lends this lends neither too little nor
    /// room that goes unwritten. A machine that expanded one step into
    /// several would answer the widest expansion here instead.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        let Bounding { program, record } = bounding;
        program.length(record).to_usize()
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
fn unpacked_register(unpacking: Unpacking) -> Result<u8> {
    unpacked_field(UnpackingField {
        packed: unpacking.packed,
        shift: unpacking.shift,
        mask: PACKED_REGISTER_MASK,
    })
}

/// Answers one masked field out of a packed halfword.
///
/// The mask is the field's own and never a register's by default: a shift
/// amount's field is six bits where a register's is five, and reading one
/// with the other's mask reads a different number without saying so.
#[inline]
fn unpacked_field(unpacking: UnpackingField) -> Result<u8> {
    let UnpackingField {
        packed,
        shift,
        mask,
    } = unpacking;
    u8::try_from((packed >> shift) & mask).map_err(|_| {
        error!(
            InvalidInput,
            "a packed step names a field the halfword cannot hold"
        )
    })
}
