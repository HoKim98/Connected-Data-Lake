//! What a body becomes when a backend directs one instruction at a time.
//!
//! A [`Machine`] is directed one step at a time and decides what each step is
//! written as. Here the target is PolyASM itself, so what a directive becomes
//! is one named instruction and the operand bytes its schema asks for: the
//! directive already carries the opcode tag, and the whole of selection is
//! filling the schema [`Opcode::operand_layout`] names. This machine
//! interprets nothing and times nothing.
//!
//! # What is written here and what is written elsewhere
//!
//! Every instruction is written as its opcode's own operand schema, read off
//! [`Opcode::operand_layout`], and the bytes go into a caller-sized arena this
//! machine is built with. The canonical frame header `polyasm-format` wraps
//! each instruction in is written **elsewhere**: that header's width is that
//! crate's constant and its one writer is
//! [`::polyasm_format::executable::InstructionStream`], which owns a `Vec`. A
//! machine is hardware as often as software and hardware has no heap, so the
//! framing stays where the format is and this machine answers a [`Frame`] per
//! instruction instead, exactly the four fields
//! [`::polyasm_format::executable::InstructionRecord::new`] asks for.
//! [`crate::image`] is the half that allocates and does the framing.
//!
//! # Where a target is written
//!
//! A transfer names the ordinal of a directed step, and the step it names is
//! often directed later. Each transfer therefore leaves four zero bytes and a
//! note of where they are; [`PolyasmMachine::close`] walks the notes and
//! writes each distance once every landing in the record is known. A call
//! leaves the same four bytes and a [`Called`], because one record stays
//! blind to where another is placed and the distance is a linker's to write.
//!
//! # What the directive stream carries and what it drops
//!
//! This machine is the identity case, and it names where a directive walk
//! departs from the identity. Three directives arrive with less than the
//! instruction they came from carried: [`Machine::emit_trap`] loses its kind
//! and its program counter, because PolyASM's `Trap` has zero operands; a
//! guarded access carries its displacement in an operand the load and store
//! directives leave out; and every directive leaves a record's name out. So a
//! directive walk and a re-encode is semantically the same program with
//! other bytes, which is why [`Machine::region`] takes the identity road
//! ([`crate::identity`]) for a program that carries its container.

use ::core::num::NonZeroU32;

use ::polyasm::property::{Architecture, Property};
use ::polyasm_format::{
    access::GuardedRegisters,
    executable::ApproximateDot,
    executable::{
        Opcode, PACKED_REGISTER_BITS, PACKED_SHIFT_AMOUNT_MASK, RelocationKind,
        RelocationTarget,
    },
    ir::{Program, Request, Site},
    saved::{FrameSave, carried},
};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Instructions},
    environment::{Calling, Environment},
    machine::{
        Bounding, Emitter, Finishing, Labeled, Machine, Regioning, Selecting,
        Trapped,
    },
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    body::PacketRow,
    consts::{DISPLACEMENT_BYTES, NOTHING_RESERVED, OPCODE_TAG_BYTES, SCRATCH},
    identity::passes_through,
    select::{self, Selected},
};

/// One transfer whose distance is left to be written, and the step it
/// reaches.
///
/// The counter it is measured from and the step it names are both `u32`, so a
/// positional list let a call state the step where the origin belonged and
/// leave a distance measured from a step other than the transfer's own.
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

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct AddressRelocation {
    pub(crate) at: u32,
    pub(crate) kind: RelocationKind,
    pub(crate) operand: usize,
    pub(crate) origin: u32,
    pub(crate) target: RelocationTarget,
    pub(crate) target_index: u32,
    pub(crate) target_offset: u32,
    pub(crate) within: u32,
}

impl AddressRelocation {
    const EMPTY: Self = Self {
        at: 0,
        kind: RelocationKind::Absolute32,
        operand: 0,
        origin: 0,
        target: RelocationTarget::Data,
        target_index: 0,
        target_offset: 0,
        within: 0,
    };
}

/// One instruction this machine wrote, described the way the format asks.
///
/// The four fields are what
/// [`::polyasm_format::executable::InstructionRecord::new`] takes, so a
/// caller that allocates hands these straight to the format's own encoder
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
    /// The frame that carries nothing, for an arena slot still unwritten.
    pub const EMPTY: Self = Self {
        opcode: Opcode::Nop,
        advance: 0,
        operand_offset: 0,
        operands: 0,
        operand_len: 0,
        pc: 0,
    };
}

/// One transfer whose landing is unknown when it is written.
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
    /// slot past the count stays unread and needs no value meaning "absent".
    /// A reserved ordinal here would be one, and anything that walked the
    /// array rather than the count would read it as a step this record
    /// transfers to.
    pub const EMPTY: Self = Self {
        at: 0,
        origin: 0,
        step: 0,
    };
}

/// One call whose record this machine leaves to the linker.
///
/// A machine is opened one record at a time and a call names another, so the
/// distance between them is a linker's to write. It is named for what it
/// records (that a record is called) rather than `Relocation`, because
/// [`::polyasm_format::executable::Relocation`] is the relocation the format
/// carries and [`crate::image`] builds one of those from this.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Called {
    /// Where this call's operand bytes begin in the arena.
    ///
    /// The first operand rather than the four a linker fills, because a call
    /// that passes registers names them first and this is what identifies the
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

/// The request a source marker attached to the currently emitted function.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Marked {
    pub(crate) record: u32,
    pub(crate) requested: Request,
    pub(crate) approximate_dot: Option<ApproximateDot>,
}

impl Marked {
    const EMPTY: Self = Self {
        record: 0,
        requested: Request::NONE,
        approximate_dot: None,
    };
}

impl Opened {
    /// The record that stays unopened.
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
/// builds wherever a `Machine` is asked for, including where there is no heap
/// to ask. `REGISTERS` is the guest file the trait carries, `CODE` bounds
/// every operand byte of every record together, and `STEPS` bounds the
/// instructions, landings, transfers, calls and records one emission holds.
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
    /// machine mistakes for an unmarked step, and one addition on a target
    /// would turn a real landing into an unmarked one.
    labels: [Option<u32>; STEPS],
    fixups: [Fixup; STEPS],
    relocations: [Called; STEPS],
    address_relocations: [AddressRelocation; STEPS],
    opened: [Opened; STEPS],
    marked: [Marked; STEPS],
    linear: [u8; 0],
    registers: [u64; REGISTERS],
    written: usize,
    frame_count: usize,
    fixup_count: usize,
    relocation_count: usize,
    address_relocation_count: usize,
    opened_count: usize,
    marked_count: usize,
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
            address_relocations: [AddressRelocation::EMPTY; STEPS],
            opened: [Opened::EMPTY; STEPS],
            marked: [Marked::EMPTY; STEPS],
            linear: [],
            registers: [0; REGISTERS],
            written: 0,
            frame_count: 0,
            fixup_count: 0,
            relocation_count: 0,
            address_relocation_count: 0,
            opened_count: 0,
            marked_count: 0,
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

    #[inline]
    pub(crate) fn address_relocations(&self) -> &[AddressRelocation] {
        self.address_relocations
            .get(..self.address_relocation_count)
            .unwrap_or(&[])
    }

    /// Answers every record that is opened, in the order it is opened.
    #[inline]
    pub fn opened(&self) -> &[Opened] {
        self.opened.get(..self.opened_count).unwrap_or(&[])
    }

    /// Attach one recognized value-level source marker to the currently open
    /// function body. The record identity comes from emission state, and the
    /// property and target come from the source marker's type arguments.
    pub fn mark_current<P, Arch>(&mut self) -> Result<()>
    where
        P: Property,
        Arch: Architecture,
    {
        let Some(record) = self.open else {
            bail!(InvalidInput, "a marked function must be open")
        };
        if let Some(existing) = self.marked[..self.marked_count]
            .iter_mut()
            .find(|marked| marked.record == record)
        {
            if existing.requested.architecture() != Some(Arch::REQUEST)
                || existing
                    .approximate_dot
                    .zip(P::APPROXIMATE_DOT)
                    .is_some_and(|(left, right)| left != right)
            {
                bail!(InvalidInput, "conflicting markers on one function")
            }
            existing.requested = Request::onto(
                existing.requested.property() | P::REQUEST,
                Arch::REQUEST,
            );
            existing.approximate_dot =
                existing.approximate_dot.or(P::APPROXIMATE_DOT);
            return Ok(());
        }
        let Some(slot) = self.marked.get_mut(self.marked_count) else {
            bail!(OutOfMemory, "more marked functions than machine steps")
        };
        *slot = Marked {
            record,
            requested: Request::onto(P::REQUEST, Arch::REQUEST),
            approximate_dot: P::APPROXIMATE_DOT,
        };
        self.marked_count += 1;
        Ok(())
    }

    pub(crate) fn marker_for(&self, record: u32) -> Option<Marked> {
        self.marked[..self.marked_count]
            .iter()
            .find(|marked| marked.record == record)
            .copied()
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
        self.address_relocation_count = 0;
        self.opened_count = 0;
        self.marked_count = 0;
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
            let opcode = emit.opcode();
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

    /// Writes one packet row through [`PacketRow::write`], the spelling every
    /// frontend shares, and steps past it.
    #[inline]
    fn packet(&mut self, row: PacketRow) -> Result<()> {
        let mut bytes = [0_u8; SCRATCH];
        let length = row.write(&mut bytes)?;
        let Some(spelled) = bytes.get(..length) else {
            bail!(OutOfMemory, "{:?} spells {length} bytes", row.opcode)
        };
        self.put(row.opcode, spelled)?;
        self.step()
    }

    /// Writes one instruction whose operands are `operand_bytes`, and
    /// answers where those bytes begin in the arena.
    #[inline]
    fn put(&mut self, opcode: Opcode, operand_bytes: &[u8]) -> Result<usize> {
        self.put_runs(opcode, &[operand_bytes], NOTHING_RESERVED)
    }

    /// Writes one instruction whose operands are `operand_runs` followed by
    /// `reserved_bytes` zero bytes a later pass fills, and answers where
    /// those bytes begin in the arena.
    #[inline]
    fn put_runs(
        &mut self,
        opcode: Opcode,
        operand_runs: &[&[u8]],
        reserved_bytes: usize,
    ) -> Result<usize> {
        let operand_len = operand_runs.iter().try_fold(
            reserved_bytes,
            |length, operand_run| {
                length.checked_add(operand_run.len()).ok_or_else(|| {
                    error!(
                        OutOfMemory,
                        "this machine holds no further operand byte"
                    )
                })
            },
        )?;
        let start = self.written;
        let end = start.checked_add(operand_len).ok_or_else(|| {
            error!(OutOfMemory, "this machine holds no further operand byte")
        })?;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "a directive arrived with no record open")
        })?;
        let mut operand_at = start;
        for operand_run in operand_runs {
            let run_end =
                operand_at.checked_add(operand_run.len()).ok_or_else(|| {
                    error!(
                        OutOfMemory,
                        "this machine holds no further operand byte"
                    )
                })?;
            self.code
                .get_mut(operand_at..run_end)
                .ok_or_else(|| {
                    error!(
                        OutOfMemory,
                        "this machine holds no further operand byte"
                    )
                })?
                .copy_from_slice(operand_run);
            operand_at = run_end;
        }
        self.code
            .get_mut(operand_at..end)
            .ok_or_else(|| {
                error!(
                    OutOfMemory,
                    "this machine holds no further operand byte"
                )
            })?
            .fill(0);
        let operand_len = u16::try_from(operand_len).map_err(|_| {
            error!(
                OutOfMemory,
                "an instruction outgrew what an operand length names"
            )
        })?;
        let advance =
            OPCODE_TAG_BYTES.checked_add(operand_len).ok_or_else(|| {
                error!(
                    OutOfMemory,
                    "an instruction outgrew what an advance names"
                )
            })?;
        let operands = u32::try_from(start).map_err(|_| {
            error!(OutOfMemory, "this machine outgrew what an index can name")
        })?;
        let slot = self.frames.get_mut(self.frame_count).ok_or_else(|| {
            error!(OutOfMemory, "this machine holds no further instruction")
        })?;
        *slot = Frame {
            opcode,
            advance,
            operand_offset: OPCODE_TAG_BYTES,
            operands,
            operand_len,
            pc: self.pc,
        };
        self.frame_count += 1;
        self.written = end;
        self.pc += u32::from(advance);
        Ok(start)
    }

    /// Leaves one transfer's distance for [`Machine::finish`] to write.
    #[inline]
    fn note(&mut self, noting: Noting) -> Result<()> {
        let Noting { at, origin, step } = noting;
        let slot = self.fixups.get_mut(self.fixup_count).ok_or_else(|| {
            error!(OutOfMemory, "this machine holds no further transfer")
        })?;
        *slot = Fixup {
            at: u32::try_from(at).map_err(|_| {
                error!(
                    OutOfMemory,
                    "this machine outgrew what an index can name"
                )
            })?,
            origin,
            step,
        };
        self.fixup_count += 1;
        Ok(())
    }

    /// Leaves one call's distance for the linker to write.
    #[inline]
    fn relocate(&mut self, relocating: Relocating) -> Result<()> {
        let Relocating { at, origin, record } = relocating;
        let within = self.open.ok_or_else(|| {
            error!(InvalidInput, "a call arrived with no record open")
        })?;
        let at = u32::try_from(at).map_err(|_| {
            error!(OutOfMemory, "this machine outgrew what an index can name")
        })?;
        let slot = self.relocations.get_mut(self.relocation_count).ok_or_else(
            || error!(OutOfMemory, "this machine holds no further call"),
        )?;
        *slot = Called {
            at,
            origin,
            record,
            within,
        };
        self.relocation_count += 1;
        Ok(())
    }

    /// Writes one address-forming instruction and the relocation that
    /// fills its address.
    #[inline]
    fn address(
        &mut self,
        opcode: Opcode,
        target: RelocationTarget,
        into: u8,
        target_index: u32,
        target_offset: u32,
    ) -> Result<()> {
        let within = self.open.ok_or_else(|| {
            error!(InvalidInput, "a directive arrived with no record open")
        })?;
        let origin = self.pc;
        let start = self.put_runs(
            opcode,
            &[
                &[into],
                &target_index.to_le_bytes(),
                &target_offset.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        let relocation = self
            .address_relocations
            .get_mut(self.address_relocation_count)
            .ok_or_else(|| {
                error!(
                    OutOfMemory,
                    "this machine holds no further address relocation"
                )
            })?;
        *relocation = AddressRelocation {
            at: operand_position(start)?,
            kind: RelocationKind::Absolute32,
            operand: 1,
            origin,
            target,
            target_index,
            target_offset,
            within,
        };
        self.address_relocation_count += 1;
        self.step()
    }

    /// Counts one directed step of the open record.
    #[inline]
    fn step(&mut self) -> Result<()> {
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }
}

impl<const REGISTERS: usize, const CODE: usize, const STEPS: usize> Environment
    for PolyasmMachine<REGISTERS, CODE, STEPS>
{
    /// Answers what PolyASM spells, apart from what a host does.
    ///
    /// Two answers differ from [`Capabilities::POLYASM64`] and both are
    /// spelling facts rather than preferences. A bytecode target expands no
    /// copy in place, so every constant-length copy is declined. And every
    /// arithmetic family the ISA names has an immediate form beside its
    /// register form, so an immediate is folded rather than materialised.
    ///
    /// The four counted runs, `MemoryCopy`, `MemoryMove`, `MemorySet` and
    /// `MemoryCompare`, each answer at a method of their own on this machine,
    /// so the answer for each stands at its method: a machine that spells
    /// three of them says exactly that, at the three methods it wrote and the
    /// one that answers an error.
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

    /// Answers an error: the device runs what this machine writes.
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

    /// Answers a host call with an error, as `enter` answers a run.
    #[inline]
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "this machine emits PolyASM bytecode and serves no host call"
        )
    }
}

/// Writes one operator row the way `Call1` is written: the descriptor
/// register and the record, under the row's own tag, so the image this
/// machine writes keeps every operator row a machine downstream answers.
/// Expanded over `polyasm_format::operator_table`.
macro_rules! operator_rows {
    ($($method:ident => $row:ident;)+) => {
        $(
            #[inline]
            fn $method(
                &mut self,
                row: &::polyasm_format::operands::carried::$row<'_>,
            ) -> Result<()> {
                let named = [row.argument0.register.number()];
                let origin = self.pc;
                let at = self.put_runs(Opcode::$row, &[&named], DISPLACEMENT_BYTES)?;
                self.relocate(Relocating {
                        at,
                        origin,
                        record: row.record,
                    })?;
                self.step()
            }

        )+
    };
}

impl<const REGISTERS: usize, const CODE: usize, const STEPS: usize> Emitter
    for PolyasmMachine<REGISTERS, CODE, STEPS>
{
    /// One PolyASM instruction, named rather than encoded.
    ///
    /// This machine's target is PolyASM, so a selected instruction carries
    /// what a step carries. It stands apart from the step itself: which
    /// opcode spells a constant is this machine's decision, and [`Selected`]
    /// is what that decision is.
    type Emit = Selected;

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value.
    const REGISTERS: usize = REGISTERS;

    ::polyasm_format::operator_table!(operator_rows);

    #[inline]
    fn emit_Nop(
        &mut self,
        row: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Nop { .. } = row;
        self.put(Opcode::Nop, &[])?;
        self.step()
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        row: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ret { .. } = row;
        self.put(Opcode::Ret, &[])?;
        self.step()
    }

    #[inline]
    fn emit_Call(
        &mut self,
        row: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        let origin = self.pc;
        let at = self.put_runs(Opcode::Call, &[], DISPLACEMENT_BYTES)?;
        self.relocate(Relocating {
            at,
            origin,
            record: row.record,
        })?;
        self.step()
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        row: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        let named = [row.argument0.register.number()];
        let origin = self.pc;
        let at = self.put_runs(Opcode::Call1, &[&named], DISPLACEMENT_BYTES)?;
        self.relocate(Relocating {
            at,
            origin,
            record: row.record,
        })?;
        self.step()
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        row: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        let named = [
            row.argument0.register.number(),
            row.argument1.register.number(),
        ];
        let origin = self.pc;
        let at = self.put_runs(Opcode::Call2, &[&named], DISPLACEMENT_BYTES)?;
        self.relocate(Relocating {
            at,
            origin,
            record: row.record,
        })?;
        self.step()
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        row: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        let named = [
            row.argument0.register.number(),
            row.argument1.register.number(),
            row.argument2.register.number(),
        ];
        let origin = self.pc;
        let at = self.put_runs(Opcode::Call3, &[&named], DISPLACEMENT_BYTES)?;
        self.relocate(Relocating {
            at,
            origin,
            record: row.record,
        })?;
        self.step()
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        row: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        let named = [
            row.argument0.register.number(),
            row.argument1.register.number(),
            row.argument2.register.number(),
            row.argument3.register.number(),
        ];
        let origin = self.pc;
        let at = self.put_runs(Opcode::Call4, &[&named], DISPLACEMENT_BYTES)?;
        self.relocate(Relocating {
            at,
            origin,
            record: row.record,
        })?;
        self.step()
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        row: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        self.put(Opcode::CallIndirect, &[row.target.register.number()])?;
        self.step()
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        row: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let origin = self.pc;
        let at = self.put_runs(Opcode::Jump, &[], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at,
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        let named = [row.condition.register.number()];
        let origin = self.pc;
        let at = self.put_runs(Opcode::BrIf, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        let named = [row.condition.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfNot, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXeq32, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXneq32, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXsgt32, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXsgteq32, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXugt32, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXugteq32, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXsgt64, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXsgteq64, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXugt64, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXugteq64, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXslt32, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXslteq32, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXult32, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXulteq32, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXeq64, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXneq64, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXslt64, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXslteq64, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXult64, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXulteq64, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXeq32I8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXeq32I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXneq32I8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let stepped = row.by.to_le_bytes();
        let compared = row.rhs.to_le_bytes();
        let named = head
            .len()
            .saturating_add(stepped.len())
            .saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::XaddBrIfXneq32I32,
            &[&head, &stepped, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.landing,
        })?;
        self.step()
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let stepped = row.by.to_le_bytes();
        let compared = row.rhs.to_le_bytes();
        let named = head
            .len()
            .saturating_add(stepped.len())
            .saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::XaddBrIfXneq64I32,
            &[&head, &stepped, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.landing,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXneq32I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXslt32I8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXslt32I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXsgt32I8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXsgt32I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXslteq32I8,
            &[&named],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXslteq32I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXsgteq32I8,
            &[&named],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXsgteq32I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXult32U8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXult32U32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXulteq32U8,
            &[&named],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXulteq32U32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXugt32U8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXugt32U32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXugteq32U8,
            &[&named],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXugteq32U32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXeq64I8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXeq64I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXneq64I8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXneq64I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXslt64I8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXslt64I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXsgt64I8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXsgt64I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXslteq64I8,
            &[&named],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXslteq64I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXsgteq64I8,
            &[&named],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXsgteq64I32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXult64U8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXult64U32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXulteq64U8,
            &[&named],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXulteq64U32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::BrIfXugt64U8, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXugt64U32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let named = [row.lhs.register.number(), row.rhs];
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXugteq64U8,
            &[&named],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let head = [row.lhs.register.number()];
        let compared = row.rhs.to_le_bytes();
        let named = head.len().saturating_add(compared.len());
        let origin = self.pc;
        let at = self.put_runs(
            Opcode::BrIfXugteq64U32,
            &[&head, &compared],
            DISPLACEMENT_BYTES,
        )?;
        self.note(Noting {
            at: at.saturating_add(named),
            origin,
            step: row.target,
        })?;
        self.step()
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::BrTable32;
        let arms = row.arms;
        let Some(count) = u32::try_from_usize(arms.len()) else {
            bail!(InvalidInput, "{opcode:?} names more arms than it counts");
        };
        arms.first().ok_or_else(|| {
            error!(InvalidInput, "{opcode:?} names no arm at all",)
        })?;
        let counted = count.to_le_bytes();
        let header = size_of::<u8>().saturating_add(counted.len());
        let Some(header_pc) = u32::try_from_usize(header) else {
            bail!(InvalidData, "{opcode:?} spells a header no counter holds");
        };
        let origin = self.pc;
        let at = self.put_runs(
            opcode,
            &[&[row.index.register.number()], &counted],
            DISPLACEMENT_BYTES.saturating_mul(arms.len()),
        )?;
        let arm_origin = origin
            .saturating_add(u32::from(Self::operand_offset()))
            .saturating_add(header_pc);
        for (index, arm) in arms.iter().enumerate() {
            let Some(step) = arm else {
                bail!(
                    InvalidData,
                    "{opcode:?} names arm {index} with no landing"
                );
            };
            let taken = DISPLACEMENT_BYTES.saturating_mul(index);
            let Some(reached) = u32::try_from_usize(taken) else {
                bail!(InvalidData, "{opcode:?} names more arms than it holds");
            };
            self.note(Noting {
                at: at.saturating_add(header).saturating_add(taken),
                origin: arm_origin.saturating_add(reached),
                step: *step,
            })?;
        }
        self.step()
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xmov,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        row: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        self.put(Opcode::Xzero, &[row.into.register.number()])?;
        self.step()
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        row: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        self.put(Opcode::Xone, &[row.into.register.number()])?;
        self.step()
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xconst8,
            &[&[row.into.register.number()], &row.immediate.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xconst16,
            &[&[row.into.register.number()], &row.immediate.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xconst32,
            &[&[row.into.register.number()], &row.immediate.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xconst64,
            &[&[row.into.register.number()], &row.immediate.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xadd32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xacc32U32,
            &[&[row.lhs.register.number()], &row.rhs.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xand32U32,
            &[&[row.lhs.register.number()], &row.rhs.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xand64U32,
            &[&[row.lhs.register.number()], &row.rhs.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xacc64U32,
            &[&[row.lhs.register.number()], &row.rhs.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xadd32U8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xadd32U32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xadd64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xadd64U8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xadd64U32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xmadd32,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
                row.addend.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xmadd64,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
                row.addend.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xsub32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xsub32U8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xsub32U32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xsub64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xsub64U8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xsub64U32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        row: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XMul32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xmul32S8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate.cast_unsigned(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xmul32S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        row: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XMul64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xmul64S8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate.cast_unsigned(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xmul64S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xctz32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xctz64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xclz32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xclz64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xpopcnt32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xpopcnt64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xrotl32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xrotl64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xrotr32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xrotr64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xshl32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xshr32S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xshr32U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xshl64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xshr64S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xshr64U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let source = row.from.register;
            let width = row.by;
            let packed = u16::from(destination.number())
                | (u16::from(source.number()) << PACKED_REGISTER_BITS)
                | (u16::from(width) << (2 * PACKED_REGISTER_BITS));
            let encoded_width = u8::try_from(
                (packed >> (2 * PACKED_REGISTER_BITS))
                    & PACKED_SHIFT_AMOUNT_MASK,
            )
            .map_err(|_| {
                error!(InvalidInput, "a low-bit width outgrew its packed field")
            })?;
            (encoded_width == width).then_some(packed).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a low-bit row names a width the halfword cannot hold"
                )
            })?
        };
        self.put(Opcode::Xlowbits32U6, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let source = row.from.register;
            let width = row.by;
            let packed = u16::from(destination.number())
                | (u16::from(source.number()) << PACKED_REGISTER_BITS)
                | (u16::from(width) << (2 * PACKED_REGISTER_BITS));
            let encoded_width = u8::try_from(
                (packed >> (2 * PACKED_REGISTER_BITS))
                    & PACKED_SHIFT_AMOUNT_MASK,
            )
            .map_err(|_| {
                error!(InvalidInput, "a low-bit width outgrew its packed field")
            })?;
            (encoded_width == width).then_some(packed).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a low-bit row names a width the halfword cannot hold"
                )
            })?
        };
        self.put(Opcode::Xlowbits64U6, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let source = row.from.register;
            let shift = row.by;
            let packed = u16::from(destination.number())
                | (u16::from(source.number()) << PACKED_REGISTER_BITS)
                | (u16::from(shift) << (2 * PACKED_REGISTER_BITS));
            let encoded_shift = u8::try_from(
                (packed >> (2 * PACKED_REGISTER_BITS))
                    & PACKED_SHIFT_AMOUNT_MASK,
            )
            .map_err(|_| {
                error!(InvalidInput, "a shift amount outgrew its packed field")
            })?;
            (encoded_shift == shift).then_some(packed).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a shift names an amount the halfword cannot hold"
                )
            })?
        };
        self.put(Opcode::Xshl32U6, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let source = row.from.register;
            let shift = row.by;
            let packed = u16::from(destination.number())
                | (u16::from(source.number()) << PACKED_REGISTER_BITS)
                | (u16::from(shift) << (2 * PACKED_REGISTER_BITS));
            let encoded_shift = u8::try_from(
                (packed >> (2 * PACKED_REGISTER_BITS))
                    & PACKED_SHIFT_AMOUNT_MASK,
            )
            .map_err(|_| {
                error!(InvalidInput, "a shift amount outgrew its packed field")
            })?;
            (encoded_shift == shift).then_some(packed).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a shift names an amount the halfword cannot hold"
                )
            })?
        };
        self.put(Opcode::Xshr32SU6, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let source = row.from.register;
            let shift = row.by;
            let packed = u16::from(destination.number())
                | (u16::from(source.number()) << PACKED_REGISTER_BITS)
                | (u16::from(shift) << (2 * PACKED_REGISTER_BITS));
            let encoded_shift = u8::try_from(
                (packed >> (2 * PACKED_REGISTER_BITS))
                    & PACKED_SHIFT_AMOUNT_MASK,
            )
            .map_err(|_| {
                error!(InvalidInput, "a shift amount outgrew its packed field")
            })?;
            (encoded_shift == shift).then_some(packed).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a shift names an amount the halfword cannot hold"
                )
            })?
        };
        self.put(Opcode::Xshr32UU6, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let source = row.from.register;
            let shift = row.by;
            let packed = u16::from(destination.number())
                | (u16::from(source.number()) << PACKED_REGISTER_BITS)
                | (u16::from(shift) << (2 * PACKED_REGISTER_BITS));
            let encoded_shift = u8::try_from(
                (packed >> (2 * PACKED_REGISTER_BITS))
                    & PACKED_SHIFT_AMOUNT_MASK,
            )
            .map_err(|_| {
                error!(InvalidInput, "a shift amount outgrew its packed field")
            })?;
            (encoded_shift == shift).then_some(packed).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a shift names an amount the halfword cannot hold"
                )
            })?
        };
        self.put(Opcode::Xshl64U6, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let source = row.from.register;
            let shift = row.by;
            let packed = u16::from(destination.number())
                | (u16::from(source.number()) << PACKED_REGISTER_BITS)
                | (u16::from(shift) << (2 * PACKED_REGISTER_BITS));
            let encoded_shift = u8::try_from(
                (packed >> (2 * PACKED_REGISTER_BITS))
                    & PACKED_SHIFT_AMOUNT_MASK,
            )
            .map_err(|_| {
                error!(InvalidInput, "a shift amount outgrew its packed field")
            })?;
            (encoded_shift == shift).then_some(packed).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a shift names an amount the halfword cannot hold"
                )
            })?
        };
        self.put(Opcode::Xshr64SU6, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let source = row.from.register;
            let shift = row.by;
            let packed = u16::from(destination.number())
                | (u16::from(source.number()) << PACKED_REGISTER_BITS)
                | (u16::from(shift) << (2 * PACKED_REGISTER_BITS));
            let encoded_shift = u8::try_from(
                (packed >> (2 * PACKED_REGISTER_BITS))
                    & PACKED_SHIFT_AMOUNT_MASK,
            )
            .map_err(|_| {
                error!(InvalidInput, "a shift amount outgrew its packed field")
            })?;
            (encoded_shift == shift).then_some(packed).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a shift names an amount the halfword cannot hold"
                )
            })?
        };
        self.put(Opcode::Xshr64UU6, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xneg32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xneg64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xeq64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xneq64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xslt64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xslteq64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xult64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xulteq64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xeq32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xneq32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xslt32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xslteq32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xsgt32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xsgteq32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xugt32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xugteq32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xsgt64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xsgteq64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xugt64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xugteq64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xult32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xulteq32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad8U32O32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad8S32O32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16LeU32O32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16LeS32O32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32LeO32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad64LeO32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore8O32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore16LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore32LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore64LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad8U32Z,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad8S32Z,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16LeU32Z,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16LeS32Z,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32LeZ,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad64LeZ,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore8Z,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore16LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore32LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore64LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad8U32G32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad8S32G32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad16LeU32G32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad16LeS32G32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad32LeG32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad64LeG32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore8G32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore16LeG32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore32LeG32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore64LeG32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad8U32G32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad8S32G32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad16LeU32G32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad16LeS32G32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad32LeG32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad64LeG32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore8G32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore16LeG32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore32LeG32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore64LeG32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        row: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PushFrame { .. } = row;
        self.put(Opcode::PushFrame, &[])?;
        self.step()
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        row: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PopFrame { .. } = row;
        self.put(Opcode::PopFrame, &[])?;
        self.step()
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        row: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        let opcode = Opcode::PushFrameSave;
        let extent = row.extent.map_or(0, NonZeroU32::get);
        let preserved = row.preserved;
        let Some(word) = carried(FrameSave {
            extent_bytes: extent,
            preserved_mask: preserved,
        }) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries an extent of {extent} beside the bank {preserved:#x}, and its word holds neither"
            );
        };
        self.put(opcode, &word.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        row: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        let opcode = Opcode::PopFrameRestore;
        let extent = row.extent.map_or(0, NonZeroU32::get);
        let preserved = row.preserved;
        let Some(word) = carried(FrameSave {
            extent_bytes: extent,
            preserved_mask: preserved,
        }) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries an extent of {extent} beside the bank {preserved:#x}, and its word holds neither"
            );
        };
        self.put(opcode, &word.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        row: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::StackAlloc32,
            &[&row.word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        row: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::StackFree32,
            &[&row.word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        row: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Zext8,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        row: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Zext16,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        row: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Zext32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        row: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Sext8,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        row: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Sext16,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        row: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Sext32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        row: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::XAbs32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        row: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::XAbs64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        row: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XDiv32S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        row: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XDiv64S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        row: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XDiv32U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        row: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XDiv64U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        row: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XRem32S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        row: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XRem64S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        row: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XRem32U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        row: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XRem64U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        row: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XBand32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xband32S8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate.cast_unsigned(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xband32S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        row: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XBand64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xband64S8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate.cast_unsigned(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xband64S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        row: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XBor32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xbor32S8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate.cast_unsigned(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xbor32S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        row: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XBor64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xbor64S8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate.cast_unsigned(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xbor64S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        row: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XBxor32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xbxor32S8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate.cast_unsigned(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xbxor32S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        row: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XBxor64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xbxor64S8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate.cast_unsigned(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Xbxor64S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        row: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::XBnot32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        row: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::XBnot64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xmin32U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xmin32S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xmax32U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xmax32S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xmin64U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xmin64S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xmax64U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xmax64S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        row: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::XSelect32,
            &[
                row.into.register.number(),
                row.condition.register.number(),
                row.if_true.register.number(),
                row.if_false.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        row: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::XSelect64,
            &[
                row.into.register.number(),
                row.condition.register.number(),
                row.if_true.register.number(),
                row.if_false.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        row: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let site = row.site;
        let _unwritten: u32 = site;
        self.put(Opcode::Trap, &[])?;
        self.step()
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        row: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        self.put(Opcode::CallIndirectHost, &[row.syscall])?;
        self.step()
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        row: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        let named = [row.into.register.number()];
        let origin = self.pc;
        let at =
            self.put_runs(Opcode::Xpcadd, &[&named], DISPLACEMENT_BYTES)?;
        self.note(Noting {
            at: at.saturating_add(named.len()),
            origin,
            step: row.address,
        })?;
        self.step()
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        row: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        self.put(Opcode::XmovFp, &[row.into.register.number()])?;
        self.step()
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        row: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        self.put(Opcode::XmovLr, &[row.into.register.number()])?;
        self.step()
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        row: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Bswap16,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        row: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Bswap32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        row: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Bswap64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xadd32UoverflowTrap, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Xadd64UoverflowTrap, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        row: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XMulHi64S, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        row: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::XMulHi64U, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xbmask32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xbmask64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16BeU32O32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16BeS32O32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32BeO32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad64BeO32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore16BeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore32BeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore64BeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fload32BeO32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fload64BeO32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fstore32BeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fstore64BeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fload32LeO32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fload64LeO32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fstore32LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fstore64LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fload32LeO64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fload64LeO64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fstore32LeO64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fstore64LeO64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fload32LeZ,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fload64LeZ,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fstore32LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Fstore64LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::Fload32LeG32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::Fload64LeG32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::Fstore32LeG32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::Fstore64LeG32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VLoad128O32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Vstore128LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VLoad128Z,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Vstore128LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::VLoad128G32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::Vstore128LeG32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fmov,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        row: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Vmov,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastIntFromFloat32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::BitcastIntFromFloat32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastIntFromFloat64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::BitcastIntFromFloat64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastFloatFromInt32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::BitcastFloatFromInt32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastFloatFromInt64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::BitcastFloatFromInt64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        row: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::FConst32,
            &[&[row.into.register.number()], &row.value.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        row: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::FConst64,
            &[&[row.into.register.number()], &row.immediate.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Feq32,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fneq32,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Flt32,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Flteq32,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Feq64,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fneq64,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Flt64,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Flteq64,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        row: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::FSelect32,
            &[
                row.into.register.number(),
                row.condition.register.number(),
                row.if_true.register.number(),
                row.if_false.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        row: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::FSelect64,
            &[
                row.into.register.number(),
                row.condition.register.number(),
                row.if_true.register.number(),
                row.if_false.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F32FromF64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F64FromF32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F32FromX32S,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F32FromX32U,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F32FromX64S,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F32FromX64U,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F64FromX32S,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F64FromX32U,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F64FromX64S,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F64FromX64U,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X32FromF32S,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X32FromF32U,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X32FromF64S,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X32FromF64U,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X64FromF32S,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X64FromF32U,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X64FromF64S,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X64FromF64U,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X32FromF32SSat,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X32FromF32USat,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X32FromF64SSat,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X32FromF64USat,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X64FromF32SSat,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X64FromF32USat,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X64FromF64SSat,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::X64FromF64USat,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        row: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::FCopySign32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        row: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::FCopySign64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fadd32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fsub32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fmul32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fdiv32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fmaximum32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fminimum32, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Ftrunc32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Ffloor32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fceil32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fnearest32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fsqrt32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fexp32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fexp64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fexp64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fexp64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Flog32(
        &mut self,
        row: &::polyasm_format::operands::carried::Flog32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Flog32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Flog64(
        &mut self,
        row: &::polyasm_format::operands::carried::Flog64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Flog64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fsin32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsin32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fsin32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fsin64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsin64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fsin64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fcos32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fcos32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fcos32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fcos64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fcos64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fcos64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Ftanh32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftanh32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Ftanh32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Ftanh64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftanh64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Ftanh64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Ferf32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ferf32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Ferf32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Ferf64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ferf64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Ferf64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fround32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fround32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fround32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fround64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fround64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fround64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fpow32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fpow32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fpow32,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fpow64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fpow64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fpow64,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F32FromF16(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF16<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F32FromF16,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F32FromBf16(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromBf16<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F32FromBf16,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F32FromF8E4m3(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF8E4m3<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F32FromF8E4m3,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F32FromF8E5m2(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF8E5m2<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F32FromF8E5m2,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F16FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F16FromF32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F16FromF32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Bf16FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::Bf16FromF32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Bf16FromF32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F8E4m3FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F8E4m3FromF32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F8E4m3FromF32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_F8E5m2FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F8E5m2FromF32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::F8E5m2FromF32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fneg32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fabs32,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fadd64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fsub64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fmul64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fdiv64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fmaximum64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let packed = {
            let destination = row.into.register;
            let lhs = row.lhs.register;
            let rhs = row.rhs.register;
            u16::from(destination.number())
                | (u16::from(lhs.number()) << PACKED_REGISTER_BITS)
                | (u16::from(rhs.number()) << (2 * PACKED_REGISTER_BITS))
        };
        self.put(Opcode::Fminimum64, &packed.to_le_bytes())?;
        self.step()
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Ftrunc64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Ffloor64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fceil64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fnearest64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fsqrt64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fneg64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Fabs64,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        row: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::Vconst128,
            &[&[row.into.register.number()], &row.value.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VLoad8x8SZ,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VLoad8x8UZ,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VLoad16x4LeSZ,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VLoad16x4LeUZ,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VLoad32x2LeSZ,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VLoad32x2LeUZ,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::XExtractV8x16,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::XExtractV16x8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::XExtractV32x4,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::XExtractV64x2,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        row: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::FExtractV32x4,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        row: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::FExtractV64x2,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.immediate,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VInsertX8,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.lane_source.register.number(),
                row.lane,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VInsertX16,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.lane_source.register.number(),
                row.lane,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VInsertX32,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.lane_source.register.number(),
                row.lane,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VInsertX64,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.lane_source.register.number(),
                row.lane,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VInsertF32,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.lane_source.register.number(),
                row.lane,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VInsertF64,
            &[
                row.into.register.number(),
                row.from.register.number(),
                row.lane_source.register.number(),
                row.lane,
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        row: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VShuffle,
            &[
                &[
                    row.into.register.number(),
                    row.lhs.register.number(),
                    row.rhs.register.number(),
                ],
                &row.mask.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xadd128,
            &[
                row.into_low.register.number(),
                row.into_high.register.number(),
                row.lhs_low.register.number(),
                row.lhs_high.register.number(),
                row.rhs_low.register.number(),
                row.rhs_high.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xsub128,
            &[
                row.into_low.register.number(),
                row.into_high.register.number(),
                row.lhs_low.register.number(),
                row.lhs_high.register.number(),
                row.rhs_low.register.number(),
                row.rhs_high.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xwidemul64S,
            &[
                row.into_low.register.number(),
                row.into_high.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::Xwidemul64U,
            &[
                row.into_low.register.number(),
                row.into_high.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicLoadI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicLoadI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicLoadI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicLoadI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicLoadI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicLoadI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicLoadI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicStoreI8,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicStoreI16Little,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicStoreI16Big,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicStoreI32Little,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicStoreI32Big,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicStoreI64Little,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicStoreI64Big,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicCompareAndSwapI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicCompareAndSwapI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<
            '_,
        >,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicCompareAndSwapI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicCompareAndSwapI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<
            '_,
        >,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicCompareAndSwapI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicCompareAndSwapI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<
            '_,
        >,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicCompareAndSwapI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAddI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAddI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAddI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAddI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAddI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAddI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAddI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSubI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSubI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSubI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSubI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSubI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSubI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSubI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAndI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAndI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAndI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAndI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAndI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAndI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicAndI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicNandI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicNandI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicNandI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicNandI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicNandI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicNandI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicNandI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicOrI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicOrI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicOrI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicOrI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicOrI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicOrI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicOrI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicXorI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicXorI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicXorI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicXorI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicXorI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicXorI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicXorI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicExchangeI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicExchangeI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicExchangeI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicExchangeI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicExchangeI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicExchangeI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicExchangeI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMinI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMinI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMinI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMinI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMinI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMinI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMinI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMaxI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMaxI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMaxI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMaxI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMaxI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMaxI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicSignedMaxI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMinI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<
            '_,
        >,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMinI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMinI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<
            '_,
        >,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMinI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMinI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<
            '_,
        >,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMinI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMinI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMaxI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<
            '_,
        >,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMaxI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMaxI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<
            '_,
        >,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMaxI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMaxI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<
            '_,
        >,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMaxI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::AtomicUnsignedMaxI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicFence { .. } = row;
        self.put(Opcode::AtomicFence, &[])?;
        self.step()
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorSplat8X128,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VectorLoadX128,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VectorStoreX128,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareEq8X128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorCompareEq8X128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorAndX128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorOrX128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorBitmask8X128,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorSwizzle8X128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftLeft8X128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorShiftLeft8X128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorShiftRightUnsigned8X128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<
            '_,
        >,
    ) -> Result<()> {
        self.put(
            Opcode::VectorShiftRightSigned8X128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VectorShuffle8X128,
            &[
                &[
                    row.into.register.number(),
                    row.lhs.register.number(),
                    row.rhs.register.number(),
                ],
                &row.mask.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareSlt8X128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorCompareSlt8X128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorCompareSlteq8X128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareUlt8X128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorCompareUlt8X128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorCompareUlteq8X128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorSplat8X256,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VectorLoadX256,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VectorStoreX256,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareEq8X256<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorCompareEq8X256,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorAndX256,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorOrX256,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorBitmask8X256,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorSwizzle8X256,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftLeft8X256<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorShiftLeft8X256,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorShiftRightUnsigned8X256,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<
            '_,
        >,
    ) -> Result<()> {
        self.put(
            Opcode::VectorShiftRightSigned8X256,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VectorShuffle8X256,
            &[
                &[
                    row.into.register.number(),
                    row.lhs.register.number(),
                    row.rhs.register.number(),
                ],
                &row.mask.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorSplat8X512,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VectorLoadX512,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VectorStoreX512,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareEq8X512<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorCompareEq8X512,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorAndX512,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorOrX512,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorBitmask8X512,
            &[row.into.register.number(), row.from.register.number()],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorSwizzle8X512,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftLeft8X512<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorShiftLeft8X512,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorShiftRightUnsigned8X512,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<
            '_,
        >,
    ) -> Result<()> {
        self.put(
            Opcode::VectorShiftRightSigned8X512,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::VectorShuffle8X512,
            &[
                &[
                    row.into.register.number(),
                    row.lhs.register.number(),
                    row.rhs.register.number(),
                ],
                &row.mask.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad8U32O64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad8S32O64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16LeU32O64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16LeS32O64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32LeO64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad64LeO64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore8O64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore16LeO64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore32LeO64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore64LeO64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad8U32G64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad8S32G64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad16LeU32G64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad16LeS32G64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad32LeG64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad64LeG64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore8G64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore16LeG64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore32LeG64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XStore64LeG64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&word.to_le_bytes(), &[row.value.register.number()]],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32LeS64O32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32LeS64Z,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad32LeS64G32;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad32LeS64G32Bne;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32LeS64O64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let opcode = Opcode::XLoad32LeS64G64;
        let displacement = row.displacement;
        let Ok(immediate) = u16::try_from(displacement) else {
            bail!(
                InvalidInput,
                "{opcode:?} carries sixteen bits beside its registers and is given {displacement}"
            );
        };
        let named = GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        };
        let Some(word) = named.into_word(immediate) else {
            bail!(
                InvalidInput,
                "{opcode:?} names a register the guarded word cannot hold"
            );
        };
        self.put_runs(
            opcode,
            &[&[row.value.register.number()], &word.to_le_bytes()],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32BeS64O32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::VectorXorX128,
            &[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad8U32X32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad8S32X32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16LeU32X32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16LeS32X32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32LeX32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad64LeX32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32LeS64X32,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore8X32,
            &[
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore16LeX32,
            &[
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore32LeX32,
            &[
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore64LeX32,
            &[
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad8U32X64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad8S32X64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16LeU32X64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad16LeS32X64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32LeX64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad64LeX64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XLoad32LeS64X64,
            &[
                &[row.value.register.number()],
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore8X64,
            &[
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore16LeX64,
            &[
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore32LeX64,
            &[
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        self.put_runs(
            Opcode::XStore64LeX64,
            &[
                &[row.base.register.number()],
                &[row.index.register.number()],
                &[row.scale],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            NOTHING_RESERVED,
        )?;
        self.step()
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::MemoryCopy,
            &[
                row.destination.register.number(),
                row.source.register.number(),
                row.count.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::MemoryMove,
            &[
                row.destination.register.number(),
                row.source.register.number(),
                row.count.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        row: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::MemorySet,
            &[
                row.destination.register.number(),
                row.fill.register.number(),
                row.count.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::MemoryCompare,
            &[
                row.answer.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
                row.count.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::MemoryCopy8,
            &[
                row.destination.register.number(),
                row.source.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::MemoryCopy64,
            &[
                row.destination.register.number(),
                row.source.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        row: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        self.address(
            Opcode::DataAddress,
            RelocationTarget::Data,
            row.into.register.number(),
            row.target_index,
            row.target_offset,
        )
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        row: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        self.address(
            Opcode::FunctionAddress,
            RelocationTarget::Function,
            row.into.register.number(),
            row.target_index,
            row.target_offset,
        )
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        row: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        self.put(
            Opcode::EpipeRunHost,
            &[
                row.answer.register.number(),
                row.return_slot.register.number(),
                row.command_pointer.register.number(),
                row.command_length.register.number(),
            ],
        )?;
        self.step()
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        self.put(Opcode::RuntimeWorkRead, &[row.answer.register.number()])?;
        self.step()
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        self.put(Opcode::RuntimeWorkAbort, &[row.target.register.number()])?;
        self.step()
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        self.put(Opcode::RuntimeWorkWake, &[row.target.register.number()])?;
        self.step()
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::RuntimeWorkWakeCurrent { .. } = row;
        self.put(Opcode::RuntimeWorkWakeCurrent, &[])?;
        self.step()
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketDataLoad8Abs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketDataLoad16BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketDataLoad32BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketDataLoad8Ind,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketDataLoad16BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketDataLoad32BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketMacLoad8Abs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketMacLoad16BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketMacLoad32BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketMacLoad8Ind,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketMacLoad16BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketMacLoad32BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad8Abs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad16BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad32BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad8Ind,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad16BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad32BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        row: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        let [low, high] = row.slot.index.to_le_bytes();
        self.put(Opcode::XSpill64, &[row.value.register.number(), low, high])?;
        self.step()
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        row: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        let [low, high] = row.slot.index.to_le_bytes();
        self.put(
            Opcode::XRestore64,
            &[row.answer.register.number(), low, high],
        )?;
        self.step()
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketDataStart,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketDataEnd,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.length),
            context: row.start.register,
            opcode: Opcode::PacketDataRange,
            operand: Some(row.end.register),
        })
    }

    /// Selects the instruction one step becomes.
    ///
    /// The identity, except where this machine has a cheaper spelling for the
    /// same meaning: a constant of zero or one becomes `Xzero` or `Xone`, and
    /// one that fits in fewer bytes becomes the narrower `Xconst`. That is
    /// the whole of what selection means for a machine whose target is the
    /// source language, and it is why the identity path carries meaning
    /// through rather than bytes.
    ///
    /// The opcode alone is weighed here. Whether the operands fit the
    /// encoding is [`Machine::finish`]'s question, because that is where the
    /// encoding happens.
    ///
    /// A lane order travels in the row that names one, so a shuffle reaches
    /// this carrying its own order and the instruction alone answers for it.
    /// Everything a row leaves unnamed keeps [`Selected`]'s empty value.
    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { into, opcode } = selecting;
        let mut selected = select::flattened(opcode);
        selected.operation = match selected.operation {
            Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64 => {
                if self.options.special_constants && selected.immediate == 0 {
                    Opcode::Xzero
                } else if self.options.special_constants
                    && selected.immediate == 1
                {
                    Opcode::Xone
                } else if self.options.narrow_constants
                    && i8::try_from(selected.immediate).is_ok()
                {
                    Opcode::Xconst8
                } else if self.options.narrow_constants
                    && i16::try_from(selected.immediate).is_ok()
                {
                    Opcode::Xconst16
                } else if self.options.narrow_constants
                    && i32::try_from(selected.immediate).is_ok()
                {
                    Opcode::Xconst32
                } else {
                    selected.operation
                }
            }
            operation => operation,
        };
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
    /// what lies between two instructions stays unknown while either of them
    /// is being encoded. It keeps no map beside the emits, because an
    /// instruction's length is decided by its opcode and its operands alone,
    /// so walking again reproduces the same offsets.
    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        let mut written = 0_usize;
        for (index, emit) in emits.iter().enumerate() {
            let opcode = emit.opcode();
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

    #[::wasm_direct_core::tracing::instrument(
        name = "polyasm_open",
        level = Level::INFO,
        fields(record = ?record),
        err(Display),
    )]
    #[inline]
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
    #[::wasm_direct_core::tracing::instrument(
        name = "polyasm_close",
        level = Level::INFO,
        err(Display),
    )]
    #[inline]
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

    /// Marks where the step a transfer names is fetched.
    ///
    /// A label is a mark between steps, so it advances no program counter and
    /// takes no ordinal. A label naming any step other than the one it stands
    /// before ends with an error here, ahead of a body that lands in the wrong
    /// place.
    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        let Labeled { step } = labeled;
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

    /// Stops with an error at a call of a record outside this container.
    ///
    /// One `.poly` container is one image, and every call this machine writes
    /// leaves a relocation against a record defined in it. A record placed on
    /// another machine is defined outside what this writes, so writing the
    /// same `Call` would leave a distance the linker resolves against the
    /// wrong body, and PolyASM spells no handshake to write instead.
    #[inline]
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

    /// Writes an error.
    ///
    /// PolyASM's `Trap` carries zero operands: which error it is and where it
    /// stood are the image's to record, and inventing operands for them would
    /// spell an instruction outside the ISA.
    #[inline]
    fn emit_trap(&mut self, _trapped: Trapped) -> Result<()> {
        self.put(Opcode::Trap, &[])?;
        self.step()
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
    /// Selects one whole record, on the identity road where the program
    /// carries its container.
    ///
    /// A program that answers [`Program::encoded`] spells every step exactly
    /// as its container does, so each step becomes the selection its own
    /// operands spell, [`select::flattened`], and keeps the spelling its
    /// frontend chose: bytes in, the same bytes out. Every other program
    /// walks [`Emitter::select`], which applies this machine's spelling
    /// choices.
    fn region(&self, regioning: Regioning<'_, P, Self::Emit>) -> Result<usize> {
        let Regioning {
            into,
            program,
            record,
        } = regioning;
        let identity = passes_through(program);
        let steps = program.length(record);
        let mut written = 0_usize;
        for index in 0..steps {
            let opcode =
                program.at(Site { record, index }).ok_or_else(|| {
                    error!(
                        InvalidData,
                        "record {record} names {steps} steps and has no step \
                     {index}"
                    )
                })?;
            let rest = into.get_mut(written..).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a record is lent room for {written} emits and needs more"
                )
            })?;
            written += if identity {
                let Some(slot) = rest.first_mut() else {
                    bail!(
                        InvalidInput,
                        "a record is lent room for {written} emits and needs \
                         more"
                    )
                };
                *slot = select::flattened(&opcode);
                1
            } else {
                self.select(Selecting {
                    into: rest,
                    opcode: &opcode,
                })?
            };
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
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        let Bounding { program, record } = bounding;
        program.length(record).to_usize()
    }
}

/// Answers one position in this machine's arenas as the index a frame keeps.
///
/// Every arena index this machine records is a `u32`, so a position past that
/// numbering ends with an error here rather than wrapping into one that names
/// some other instruction.
#[inline]
fn operand_position(at: usize) -> Result<u32> {
    u32::try_from(at).map_err(|_| {
        error!(OutOfMemory, "this machine outgrew what an index can name")
    })
}
