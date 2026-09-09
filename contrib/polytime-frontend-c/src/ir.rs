//! The intermediate representation this frontend builds, and the
//! [`Program`] reading of it.
//!
//! # Why it is columnar
//!
//! [`Program`] hands a [`Step`] over by value in both directions and never by
//! reference, and the point of that decision is that an implementor is free to
//! store its instructions in whatever shape suits it. A C frontend takes that
//! freedom: [`CIr`] stores one `Vec` per field of a step rather than one `Vec`
//! of steps. Two things follow. A plugin that only reads opcodes (a cost model,
//! a fuel charge, a survey of which instruction classes a unit reached) walks
//! one tightly packed `Vec<u16>` and touches none of the immediates or
//! registers beside it. And a program is one allocation per field for the whole
//! unit rather than one per record, which is what makes [`Program::commit`] a
//! single rebuild, with no shuffle of many small buffers.
//!
//! The trait costs nothing for this: a [`Step`] is a handful of machine words
//! and is built on the stack from six loads, which is the same work a `&mut
//! Step` would have cost the caller in dereferences.
//!
//! # What a program counter is here
//!
//! A `.poly` image gives every instruction a byte address, and every
//! [`Record::pc`], [`Step::pc`] and [`Record::code_size`] in that world is
//! counted in bytes. A frontend that never encodes has no byte addresses to
//! give, and inventing them would mean restating an operand encoding that
//! belongs to `polyasm-format`. So this implementation counts the same three
//! figures in **steps**: a step's `pc` is its position in the whole program,
//! a record's `pc` is its first step's position and its `code_size` is how
//! many steps it carries. The unit is consistent across all three, monotone
//! across records, and never overlaps, which is everything a machine laying
//! records out itself asks of them.
//!
//! Because a step's `pc` is not a byte address, it would be useless in the
//! refusal [`Step::pc`] exists to serve, so [`CIr::site`] maps one back to
//! the line and column of the C that produced it. The pc is the key and the
//! frontend keeps the map, which is the only arrangement that lets a stage
//! far below name a site in a language it has never read.

use ::alloc::{string::String, vec::Vec};
use ::polyasm_format::{
    SCHEMA_SLOTS,
    decode::{Fields, decoded},
    error::{Error, ErrorKind},
    executable::{Opcode, OperandLayout},
    ir::{Program, Record, Site as IrSite},
    operands::{Emitter, OpCode, carried},
    register::Register,
    result::Result,
};
use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive};

pub use crate::clang::Site;

use crate::consts::{
    MINIMUM_ALIGNMENT, NO_FRAME_BYTES, NO_STEPS, PADDING_BYTE,
};

/// What one record of a [`CIr`] is, apart from its steps.
///
/// The step columns hold every record's steps end to end in ordinal order,
/// so a record is a name and a window into them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Body {
    /// The linker name this record answers to.
    ///
    /// For C it is the function's own name and for C++ it is the mangled
    /// name, because that is the only spelling that tells two overloads
    /// apart and the only one that survives a namespace.
    pub name: String,

    /// The position of this record's first step in the step columns.
    pub first: u32,

    /// How many steps this record carries.
    pub steps: u32,

    /// How many bytes of frame this record allocates on entry.
    ///
    /// Carried because it is a property of the record that no step spells (the
    /// allocation is one `StackAlloc32` whose operand a plugin may rewrite),
    /// and because a test asserts on it directly.
    pub frame: u32,

    /// Whether this record's body reaches another record or a host call.
    pub calls: bool,
}

/// Where one step's jump table sits in [`CIr::arms`].
///
/// A start and a count, and no start whose leading arena slot carries
/// the count: the arms are `Option<u32>` now, and a count sharing that arena
/// would have to be read back out of an `Option` that is never absent, which
/// is a second unrepresentable state invented to store a number.
#[derive(Copy, Clone, Debug)]
struct Table {
    /// The position of this table's first arm in [`CIr::arms`].
    at: u32,

    /// How many arms this table carries.
    count: u32,
}

/// One insertion waiting for [`Program::commit`].
#[derive(Clone, Debug)]
struct Staged {
    site: IrSite,
    step: Step,
    arms: Vec<Option<u32>>,
}

/// One owned row in the C frontend's columnar program.
///
/// This is the owned counterpart of [`Fields`].  The only borrowed operand
/// in [`OpCode`] is a jump table's arms; those live in [`CIr::arms`] and are
/// attached separately.  Every other field is held here under the same name
/// the format's decoder reads, so reconstructing an instruction delegates to
/// [`decoded`] instead of restating any opcode's operand order.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Step {
    pub opcode: Opcode,
    pub registers: [Option<Register>; SCHEMA_SLOTS],
    pub immediate: i64,
    pub auxiliary: u32,
    pub step: i32,
    pub mask: u128,
    pub landing: Option<u32>,
    pub address: u32,
    pub target_index: u32,
    pub target_offset: u32,
    pub callee: Option<u32>,
    pub stated_site: u32,
}

impl Step {
    #[inline]
    const fn empty(opcode: Opcode) -> Self {
        Self {
            opcode,
            registers: [None; SCHEMA_SLOTS],
            immediate: 0,
            auxiliary: 0,
            step: 0,
            mask: 0,
            landing: None,
            address: 0,
            target_index: 0,
            target_offset: 0,
            callee: None,
            stated_site: 0,
        }
    }
}

/// Captures an owned row into the exact fields [`decoded`] reads back.
struct Capture {
    arms: Vec<Option<u32>>,
}

macro_rules! capture_operand {
    ($step:ident, $capture:ident, $value:expr, (register $slot:literal)) => {
        $step.registers[$slot] = Some($value.register);
    };
    ($step:ident, $capture:ident, $value:expr, (signed)) => {
        $step.immediate = i64::from($value);
    };
    ($step:ident, $capture:ident, $value:expr, (unsigned)) => {
        $step.auxiliary = u32::from($value);
    };
    ($step:ident, $capture:ident, $value:expr, (spill_slot)) => {
        $step.auxiliary = u32::from($value.index);
    };
    ($step:ident, $capture:ident, $value:expr, (step)) => {
        $step.step = $value;
    };
    ($step:ident, $capture:ident, $value:expr, (extent)) => {
        $step.immediate = $value.map_or(0, |extent| i64::from(extent.get()));
    };
    ($step:ident, $capture:ident, $value:expr, (wide)) => {
        $step.mask = $value;
    };
    ($step:ident, $capture:ident, $value:expr, (target)) => {
        $step.landing = Some($value);
    };
    ($step:ident, $capture:ident, $value:expr, (record)) => {
        $step.landing = Some($value);
    };
    ($step:ident, $capture:ident, $value:expr, (address)) => {
        $step.address = $value;
    };
    ($step:ident, $capture:ident, $value:expr, (target_index)) => {
        $step.target_index = $value;
    };
    ($step:ident, $capture:ident, $value:expr, (target_offset)) => {
        $step.target_offset = $value;
    };
    ($step:ident, $capture:ident, $value:expr, (arms)) => {
        $capture.arms.extend_from_slice($value);
    };
    ($step:ident, $capture:ident, $value:expr, (pc)) => {
        $step.stated_site = $value;
    };
}

macro_rules! capture_row {
    ([$($carried:tt)*] $name:ident [$($banks:tt)*] [#[inline]]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        #[allow(unused_variables)]
        #[inline]
        fn $name(
            &mut self,
            operands: &carried::$name<'_>,
        ) -> Self::Answer {
            let mut step = Step::empty(Opcode::$name);
            $(capture_operand!(step, self, operands.$parameter, $source);)*
            step.callee = if ::polyasm_format::transfer::calls_direct(
                step.opcode,
            ) {
                step.landing
            } else {
                None
            };
            step
        }
    };
}

macro_rules! capture_rows {
    ($($row:tt)*) => {
        ::polyasm_format::operand_signatures!([capture_row] $($row)*);
    };
}

impl Emitter for Capture {
    type Answer = Step;

    ::polyasm_format::opcode_registry!(capture_rows);
}

#[inline]
fn captured(opcode: &OpCode<'_>) -> (Step, Vec<Option<u32>>) {
    let mut capture = Capture { arms: Vec::new() };
    let step = capture.emit(opcode);
    (step, capture.arms)
}

/// One PolyASM program built from C or C++ source.
///
/// Every field of a step is its own column; see the module documentation for
/// why.
#[derive(Clone, Debug, Default)]
pub struct CIr {
    /// The record a run of this program begins at, absent until the lowering
    /// finds one.
    entry: Option<u32>,
    bodies: Vec<Body>,
    opcodes: Vec<u16>,
    registers: Vec<Option<Register>>,
    immediates: Vec<i64>,
    auxiliaries: Vec<u32>,
    steps: Vec<i32>,
    masks: Vec<u128>,
    addresses: Vec<u32>,
    target_indices: Vec<u32>,
    target_offsets: Vec<u32>,
    callees: Vec<Option<u32>>,
    stated_sites: Vec<u32>,
    /// Where each step's transfer goes, absent for a step that transfers
    /// nowhere and for one whose forward branch has not been patched yet.
    targets: Vec<Option<u32>>,
    lines: Vec<u32>,
    columns: Vec<u32>,
    /// Where each step's source site begins, as a byte offset into the unit.
    ///
    /// Carried rather than reconstructed because a step that is
    /// rewritten still came from somewhere, and a site rebuilt without it
    /// would have to name some byte, which is a fabricated answer wearing
    /// the shape of a real one.
    offsets: Vec<u32>,
    /// Whether each step is written in the unit being translated rather than
    /// in something it included, for the same reason [`CIr::offsets`] is
    /// carried.
    mains: Vec<bool>,
    /// Where each step's jump table sits in [`CIr::arms`], absent for a step
    /// that carries no table.
    arms_at: Vec<Option<Table>>,
    /// Every jump table's arms, laid end to end and found through
    /// [`CIr::arms_at`].
    ///
    /// An arm is an `Option` because a switch slot no case claimed and no
    /// default covers reaches nothing, which has to be told apart from an
    /// arm reaching step zero.
    arms: Vec<Option<u32>>,
    constants: Vec<u8>,
    staged: Vec<Staged>,
}

impl CIr {
    /// Answers an empty program entered at `entry`.
    #[inline]
    #[must_use]
    pub fn new(entry: u32) -> Self {
        Self {
            entry: Some(entry),
            ..Self::default()
        }
    }

    /// Opens one record and answers its ordinal.
    ///
    /// Steps pushed after this belong to it until the next record is opened,
    /// which is why a program is built one record at a time and never
    /// interleaved.
    pub fn open(&mut self, name: String) -> Result<u32> {
        let (Some(ordinal), Some(first)) = (
            u32::try_from_usize(self.bodies.len()),
            u32::try_from_usize(self.opcodes.len()),
        ) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        self.bodies.push(Body {
            name,
            first,
            steps: NO_STEPS,
            frame: NO_FRAME_BYTES,
            calls: false,
        });
        Ok(ordinal)
    }

    /// Appends one step to the record opened last and answers its index in
    /// that record.
    ///
    /// # Errors
    ///
    /// Answers `Err` where no record is opened. A lowering that emits
    /// before opening a record is a defect in the lowering rather than in the
    /// source unit, and the caller carries a `Result`, so the defect
    /// arrives as a refusal, with no unwind through a frontend that
    /// has no unwinder.
    pub(crate) fn push(&mut self, step: Step, site: Site) -> Result<u32> {
        let Some(body) = self.bodies.last_mut() else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        let index = body.steps;
        body.steps += 1;
        self.opcodes.push(step.opcode.tag());
        self.registers.extend_from_slice(&step.registers);
        self.immediates.push(step.immediate);
        self.auxiliaries.push(step.auxiliary);
        self.steps.push(step.step);
        self.masks.push(step.mask);
        self.addresses.push(step.address);
        self.target_indices.push(step.target_index);
        self.target_offsets.push(step.target_offset);
        self.callees.push(step.callee);
        self.stated_sites.push(step.stated_site);
        self.targets.push(step.landing);
        self.lines.push(site.line);
        self.columns.push(site.column);
        self.offsets.push(site.offset);
        self.mains.push(site.main);
        self.arms_at.push(None);
        Ok(index)
    }

    /// Appends one fully typed instruction selected by the C lowering.
    ///
    /// The format's per-opcode operand structs are captured before the
    /// columnar write, so no caller supplies a raw opcode beside positional
    /// fields.  A jump table's borrowed arms are copied into this program's
    /// own arena in the same operation.
    pub(crate) fn push_opcode(
        &mut self,
        opcode: &OpCode<'_>,
        site: Site,
    ) -> Result<u32> {
        let (step, arms) = captured(opcode);
        let table =
            matches!(step.opcode.operand_layout(), OperandLayout::JumpTable);
        let index = self.push(step, site)?;
        if table {
            self.attach_table(index, &arms)?;
        }
        Ok(index)
    }

    /// Gives the step at `index` of the record opened last a jump table.
    ///
    /// The arms are copied into one flat buffer shared by the whole program
    /// and the step keeps only where they start, so a table costs a step no
    /// more storage than any other step and reading one allocates nothing.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the index names no step of the open record.
    pub fn attach_table(
        &mut self,
        index: u32,
        arms: &[Option<u32>],
    ) -> Result<()> {
        let Some(body) = self.bodies.last() else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        if index >= body.steps {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let (Some(at), Some(count), Some(slot)) = (
            u32::try_from_usize(self.arms.len()),
            u32::try_from_usize(arms.len()),
            body.first.checked_add(index),
        ) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        let Some(cell) = self.arms_at.get_mut(slot.to_usize()) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        self.arms.extend_from_slice(arms);
        *cell = Some(Table { at, count });
        Ok(())
    }

    /// Rewrites the transfer target of one step of the record opened last.
    ///
    /// Emission runs forward and a branch is written before the step it
    /// reaches exists, so every forward transfer is emitted with
    /// absent and patched here once its target is known.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the index names no step of the open record.
    pub fn patch(&mut self, index: u32, target: u32) -> Result<()> {
        let Some(body) = self.bodies.last() else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        if index >= body.steps {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let Some(cell) = body
            .first
            .checked_add(index)
            .and_then(|position| self.targets.get_mut(position.to_usize()))
        else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        *cell = Some(target);
        Ok(())
    }

    /// Rewrites one arm of the jump table on a step of the open record.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the index names no step, or where the step
    /// carries no table with that arm.
    pub fn patch_arm(
        &mut self,
        index: u32,
        arm: u32,
        target: u32,
    ) -> Result<()> {
        let Some(body) = self.bodies.last() else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        if index >= body.steps {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let Some(Some(table)) = body
            .first
            .checked_add(index)
            .and_then(|position| self.arms_at.get(position.to_usize()))
            .copied()
        else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        if arm >= table.count {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let Some(cell) = table
            .at
            .checked_add(arm)
            .and_then(|slot| self.arms.get_mut(slot.to_usize()))
        else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        *cell = Some(target);
        Ok(())
    }

    /// Answers how many steps the record opened last carries.
    #[inline]
    #[must_use]
    pub fn pending(&self) -> u32 {
        self.bodies.last().map_or(0, |body| body.steps)
    }

    /// Says how many bytes of frame the record opened last allocates.
    #[inline]
    pub fn set_frame(&mut self, frame: u32) {
        if let Some(body) = self.bodies.last_mut() {
            body.frame = frame;
        }
    }

    /// Says that the record opened last reaches a call.
    #[inline]
    pub fn set_calls(&mut self, calls: bool) {
        if let Some(body) = self.bodies.last_mut() {
            body.calls = calls;
        }
    }

    /// Says which record a run of this program begins at.
    #[inline]
    pub fn set_entry(&mut self, entry: u32) {
        self.entry = Some(entry);
    }

    /// Appends bytes to the program's read-only data and answers where they
    /// landed.
    pub fn intern(&mut self, bytes: &[u8], align: u32) -> Result<u32> {
        let align = Ord::max(align, MINIMUM_ALIGNMENT).to_usize();
        while self.constants.len() % align != 0 {
            self.constants.push(PADDING_BYTE);
        }
        let Some(at) = u32::try_from_usize(self.constants.len()) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        self.constants.extend_from_slice(bytes);
        Ok(at)
    }

    /// Answers what one record of this program is.
    #[inline]
    #[must_use]
    pub fn body(&self, ordinal: u32) -> Option<&Body> {
        self.bodies.get(ordinal.to_usize())
    }

    /// Answers every record of this program, in ordinal order.
    #[inline]
    #[must_use]
    pub fn bodies(&self) -> &[Body] {
        &self.bodies
    }

    /// Answers the ordinal of the record answering to one name.
    #[must_use]
    #[inline]
    pub fn ordinal(&self, name: &str) -> Option<u32> {
        self.bodies
            .iter()
            .position(|body| body.name == name)
            .and_then(u32::try_from_usize)
    }

    /// Answers where in the source the step at one program counter is
    /// written.
    ///
    /// This is the half of [`Step::pc`] that a source frontend owns: the pc
    /// is a step's position in this program and means nothing to a reader of
    /// the C, and this turns it back into something the guest can be shown.
    #[must_use]
    pub fn site(&self, pc: u32) -> Option<Site> {
        let position = pc.to_usize();
        Some(Site {
            line: *self.lines.get(position)?,
            column: *self.columns.get(position)?,
            offset: *self.offsets.get(position)?,
            main: *self.mains.get(position)?,
        })
    }

    /// Answers the record one program counter falls in.
    #[must_use]
    #[inline]
    pub fn holder(&self, pc: u32) -> Option<u32> {
        self.bodies
            .iter()
            .position(|body| {
                pc >= body.first
                    && body
                        .first
                        .checked_add(body.steps)
                        .is_some_and(|end| pc < end)
            })
            .and_then(u32::try_from_usize)
    }

    /// Gathers one step out of the parallel arrays it is stored in.
    ///
    /// The fields live in separate vectors rather than one vector of `Step`,
    /// because a plugin walking opcodes touches only that array and a rewrite
    /// touches only the fields it changes. The cost is paid here, where a step
    /// is reassembled on demand.
    ///
    /// Every array is indexed through `get`, so a position past any one of them
    /// answers `None` rather than panicking, the arrays are grown together, but
    /// nothing in the type system says so.
    fn read(&self, position: usize) -> Option<Step> {
        let tag = *self.opcodes.get(position)?;
        let opcode = Opcode::from_tag(tag)?;
        let start = position * SCHEMA_SLOTS;
        let registers = self.registers.get(start..start + SCHEMA_SLOTS)?;
        let carried: [Option<Register>; SCHEMA_SLOTS] =
            registers.try_into().ok()?;
        Some(Step {
            opcode,
            registers: carried,
            immediate: *self.immediates.get(position)?,
            auxiliary: *self.auxiliaries.get(position)?,
            step: *self.steps.get(position)?,
            mask: *self.masks.get(position)?,
            landing: *self.targets.get(position)?,
            address: *self.addresses.get(position)?,
            target_index: *self.target_indices.get(position)?,
            target_offset: *self.target_offsets.get(position)?,
            callee: *self.callees.get(position)?,
            stated_site: *self.stated_sites.get(position)?,
        })
    }

    /// Scatters one step back across the same arrays.
    ///
    /// The only caller resolves the position through
    /// [`CIr::position`], so a slot that is not there means the arrays have
    /// fallen out of step with each other. That is a defect in this file and
    /// not something the source unit did, and it arrives as a refusal because
    /// a frontend has no unwinder to raise it through.
    ///
    /// # Errors
    ///
    /// Answers `Err` where any one of the arrays is shorter than `position`.
    fn write(&mut self, position: usize, step: Step) -> Result<()> {
        let start = position * SCHEMA_SLOTS;
        let (
            Some(opcode),
            Some(registers),
            Some(immediate),
            Some(auxiliary),
            Some(by),
            Some(mask),
            Some(address),
            Some(target_index),
            Some(target_offset),
            Some(callee),
            Some(stated_site),
            Some(target),
        ) = (
            self.opcodes.get_mut(position),
            self.registers.get_mut(start..start + SCHEMA_SLOTS),
            self.immediates.get_mut(position),
            self.auxiliaries.get_mut(position),
            self.steps.get_mut(position),
            self.masks.get_mut(position),
            self.addresses.get_mut(position),
            self.target_indices.get_mut(position),
            self.target_offsets.get_mut(position),
            self.callees.get_mut(position),
            self.stated_sites.get_mut(position),
            self.targets.get_mut(position),
        )
        else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        *opcode = step.opcode.tag();
        registers.copy_from_slice(&step.registers);
        *immediate = step.immediate;
        *auxiliary = step.auxiliary;
        *by = step.step;
        *mask = step.mask;
        *address = step.address;
        *target_index = step.target_index;
        *target_offset = step.target_offset;
        *callee = step.callee;
        *stated_site = step.stated_site;
        *target = step.landing;
        Ok(())
    }

    /// Turns a record-relative step index into an absolute one.
    ///
    /// Steps are stored end to end across records, so a record knows where it
    /// starts and how many steps it has. Checking `index` against that count
    /// here is what lets every caller index the arrays without repeating
    /// the check.
    #[inline]
    fn position(&self, record: u32, index: u32) -> Option<usize> {
        let body = self.bodies.get(record.to_usize())?;
        if index >= body.steps {
            return None;
        }
        Some(body.first.checked_add(index)?.to_usize())
    }
}

/// Answers the record one step enters, by ordinal.
///
/// This lowering knows every callee's ordinal when it emits the call and
/// writes it into the immediate, so the ordinal is recovered by reading that
/// field back. Written once and read by both the accessor and every site that
/// builds a step, so a step handed to this program carries the same answer a
/// reader takes out of it.
pub(crate) fn entered(opcode: Opcode, immediate: i64) -> Option<u32> {
    if !::polyasm_format::transfer::calls_direct(opcode) {
        return None;
    }
    u32::try_from(immediate).ok()
}

impl Program for CIr {
    /// The record a run of this program begins at, as the lowering recorded
    /// it, or `None` where it recorded none.
    #[inline]
    fn entry(&self) -> Option<u32> {
        self.entry
    }

    /// How many records are lowered.
    ///
    /// [`CIr::open`] is the only way a record enters this program and it
    /// refuses once the count would leave the `u32` numbering, so the length
    /// is proven to fit here rather than converted with a check that could
    /// not fail.
    #[inline]
    fn records(&self) -> u32 {
        // SAFETY: `CIr::open` refuses past the `u32` numbering, so the body
        // count cannot exceed what a `u32` names.
        unsafe { u32::from_usize_unchecked(self.bodies.len()) }
    }

    /// One record's shape, or `None` where the ordinal names none.
    fn record(&self, ordinal: u32) -> Option<Record> {
        let body = self.bodies.get(ordinal.to_usize())?;
        Some(Record {
            ordinal,
            steps: body.steps,
            pc: body.first,
            code_size: body.steps,
            answers: None,
        })
    }

    /// One record's name, empty where the ordinal names no record.
    ///
    /// Empty, because a name is used for diagnosis, and a
    /// diagnostic that panics is worse than one that says nothing.
    #[inline]
    fn record_name(&self, ordinal: u32) -> &str {
        self.bodies
            .get(ordinal.to_usize())
            .map_or("", |body| body.name.as_str())
    }

    /// How many steps one record carries, asked without the rest of the record
    /// because a walk asks it once per record and once per step.
    #[inline]
    fn length(&self, record: u32) -> u32 {
        self.bodies
            .get(record.to_usize())
            .map_or(NO_STEPS, |body| body.steps)
    }

    /// One typed instruction, assembled by the format's own schema reader.
    fn at(&self, site: IrSite) -> Option<OpCode<'_>> {
        let position = self.position(site.record, site.index)?;
        let step = self.read(position)?;
        let arms = match self.arms_at.get(position).copied().flatten() {
            Some(table) => {
                let start = table.at.to_usize();
                let end = start.checked_add(table.count.to_usize())?;
                self.arms.get(start..end)?
            }
            None => &[],
        };
        decoded(&Fields {
            opcode: step.opcode,
            registers: step.registers,
            immediate: step.immediate,
            auxiliary: step.auxiliary,
            step: step.step,
            mask: step.mask,
            landing: step.landing,
            address: step.address,
            target_index: step.target_index,
            target_offset: step.target_offset,
            arms,
            site: step.stated_site,
        })
        .ok()
    }

    /// Answers the record one call step enters.
    ///
    /// This lowering has no relocation to resolve: it knows every callee's
    /// ordinal when it emits the call and writes it into the immediate, so this
    /// reads it back. That is exactly why the accessor exists, with no
    /// rule that callees live in some particular field, the field a frontend
    /// used is the frontend's business, and this is where it says so.
    #[inline]
    fn callee(&self, site: IrSite) -> Option<u32> {
        let position = self.position(site.record, site.index)?;
        *self.callees.get(position)?
    }

    /// Source-built rows count their counter in steps.
    #[inline]
    fn counter(&self, site: IrSite) -> Option<u32> {
        u32::try_from_usize(self.position(site.record, site.index)?)
    }

    /// Writes one step over another in place.
    ///
    /// Replacement never changes a step count, so every index a walk holds and
    /// every branch target in the record stays valid. That is why this is
    /// separate from [`Program::stage`], which cannot promise it.
    #[inline]
    fn replace(&mut self, site: IrSite, opcode: &OpCode<'_>) -> Result<()> {
        let Some(position) = self.position(site.record, site.index) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        let (step, arms) = captured(opcode);
        self.write(position, step)?;
        let Some(slot) = self.arms_at.get_mut(position) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        if matches!(step.opcode.operand_layout(), OperandLayout::JumpTable) {
            let (Some(at), Some(count)) = (
                u32::try_from_usize(self.arms.len()),
                u32::try_from_usize(arms.len()),
            ) else {
                return Err(Error::module(ErrorKind::InvalidSection));
            };
            self.arms.extend_from_slice(&arms);
            *slot = Some(Table { at, count });
        } else {
            *slot = None;
        }
        Ok(())
    }

    /// The read-only data the lowering placed, borrowed because nothing below
    /// rewrites it.
    #[inline]
    fn constants(&self) -> &[u8] {
        &self.constants
    }

    /// Records an insertion without performing it.
    ///
    /// `index` may equal the record's step count, appending after the last step
    /// is a legal insertion, which is why the bound is `>` and not `>=` as it
    /// is in [`CIr::position`].
    ///
    /// Nothing moves until [`Program::commit`], so a walk in progress keeps
    /// every index it holds. This implementation can grow, so it accepts; a
    /// fixed-arena one refuses here instead.
    fn stage(&mut self, site: IrSite, opcode: &OpCode<'_>) -> Result<()> {
        let Some(body) = self.bodies.get(site.record.to_usize()) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        if site.index > body.steps {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let (step, arms) = captured(opcode);
        self.staged.push(Staged { site, step, arms });
        Ok(())
    }

    /// Applies every staged insertion and repairs the program around it.
    ///
    /// Rebuilds rather than shifting in place: an insertion moves every later
    /// step in every array and changes the meaning of every branch target
    /// past it, so building the new arrays alongside and then swapping is
    /// both simpler and the only way the source indices stay readable while
    /// the destination ones are computed.
    ///
    /// Returning early when nothing is staged is what makes committing a
    /// program with no insertions free, which every non-rewriting plugin
    /// relies on.
    fn commit(&mut self) -> Result<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        let staged = ::core::mem::take(&mut self.staged);
        let mut rebuilt = Self {
            entry: self.entry,
            bodies: Vec::with_capacity(self.bodies.len()),
            constants: ::core::mem::take(&mut self.constants),
            arms: ::core::mem::take(&mut self.arms),
            ..Self::default()
        };
        let mut moved: Vec<Vec<u32>> = Vec::with_capacity(self.bodies.len());
        for (ordinal, body) in self.bodies.iter().enumerate() {
            let (Some(ordinal), Some(first)) = (
                u32::try_from_usize(ordinal),
                u32::try_from_usize(rebuilt.opcodes.len()),
            ) else {
                return Err(Error::module(ErrorKind::InvalidSection));
            };
            let mut places = Vec::with_capacity(body.steps.to_usize() + 1);
            let mut carried = Body {
                name: body.name.clone(),
                first,
                steps: NO_STEPS,
                frame: body.frame,
                calls: body.calls,
            };
            for index in 0..=body.steps {
                let Some(at) = body.first.checked_add(index) else {
                    return Err(Error::module(ErrorKind::InvalidSection));
                };
                for entry in &staged {
                    if entry.site.record == ordinal && entry.site.index == index
                    {
                        let site = self.site_of(at);
                        let arms = if matches!(
                            entry.step.opcode.operand_layout(),
                            OperandLayout::JumpTable
                        ) {
                            let (Some(at), Some(count)) = (
                                u32::try_from_usize(rebuilt.arms.len()),
                                u32::try_from_usize(entry.arms.len()),
                            ) else {
                                return Err(Error::module(
                                    ErrorKind::InvalidSection,
                                ));
                            };
                            rebuilt.arms.extend_from_slice(&entry.arms);
                            Some(Table { at, count })
                        } else {
                            None
                        };
                        rebuilt.carry(&mut carried, entry.step, site, arms);
                    }
                }
                if index == body.steps {
                    places.push(carried.steps);
                    break;
                }
                places.push(carried.steps);
                let position = at.to_usize();
                let (Some(step), Some(arms)) =
                    (self.read(position), self.arms_at.get(position).copied())
                else {
                    return Err(Error::module(ErrorKind::InvalidSection));
                };
                rebuilt.carry(&mut carried, step, self.site_of(at), arms);
            }
            rebuilt.bodies.push(carried);
            moved.push(places);
        }
        rebuilt.repair(&moved)?;
        *self = rebuilt;
        Ok(())
    }
}

impl CIr {
    /// Drops every step that does nothing and repairs the program around it.
    ///
    /// [`Program`] has no removal, and for a good reason: a step count that
    /// changed under a walk would make every index a plugin holds wrong at
    /// once, so the trait's own spelling for deleting a step is writing
    /// [`Opcode::Nop`] over it. That leaves the complement to the implementor,
    /// and this is it, the same repair [`Program::commit`] performs, run in the
    /// other direction.
    ///
    /// A transfer that named a dropped step is pointed at the first
    /// surviving step after it, which is where control would have arrived
    /// anyway. Called once, by the frontend, before the program is handed
    /// over; nothing below ever needs it, because nothing below is allowed
    /// to invalidate an index.
    ///
    /// # Errors
    ///
    /// Answers `Err` where a step cannot be read back, which cannot happen
    /// for a program this crate built.
    pub fn compact(&mut self) -> Result<()> {
        if !self.opcodes.iter().any(|tag| *tag == Opcode::Nop.tag()) {
            return Ok(());
        }
        let mut rebuilt = Self {
            entry: self.entry,
            bodies: Vec::with_capacity(self.bodies.len()),
            constants: ::core::mem::take(&mut self.constants),
            arms: ::core::mem::take(&mut self.arms),
            ..Self::default()
        };
        let mut moved: Vec<Vec<u32>> = Vec::with_capacity(self.bodies.len());
        for body in &self.bodies {
            let Some(first) = u32::try_from_usize(rebuilt.opcodes.len()) else {
                return Err(Error::module(ErrorKind::InvalidSection));
            };
            let mut places = Vec::with_capacity(body.steps.to_usize() + 1);
            let mut carried = Body {
                name: body.name.clone(),
                first,
                steps: NO_STEPS,
                frame: body.frame,
                calls: body.calls,
            };
            for index in 0..body.steps {
                places.push(carried.steps);
                let Some(at) = body.first.checked_add(index) else {
                    return Err(Error::module(ErrorKind::InvalidSection));
                };
                let position = at.to_usize();
                if self.opcodes.get(position).copied()
                    == Some(Opcode::Nop.tag())
                {
                    continue;
                }
                let (Some(step), Some(arms)) =
                    (self.read(position), self.arms_at.get(position).copied())
                else {
                    return Err(Error::module(ErrorKind::InvalidSection));
                };
                rebuilt.carry(&mut carried, step, self.site_of(at), arms);
            }
            places.push(carried.steps);
            rebuilt.bodies.push(carried);
            moved.push(places);
        }
        rebuilt.repair(&moved)?;
        *self = rebuilt;
        Ok(())
    }

    /// The source site one step came from, for diagnostics after a rewrite.
    fn site_of(&self, position: u32) -> Site {
        let position = position.to_usize();
        Site {
            line: self.lines.get(position).copied().unwrap_or_default(),
            column: self.columns.get(position).copied().unwrap_or_default(),
            offset: self.offsets.get(position).copied().unwrap_or_default(),
            main: self.mains.get(position).copied().unwrap_or_default(),
        }
    }

    /// Appends one step to the program being rebuilt, carrying its site and
    /// arms with it.
    ///
    /// Every array is extended together here, which is what keeps them the same
    /// length, the invariant [`CIr::write`] indexes on without checking.
    fn carry(
        &mut self,
        body: &mut Body,
        step: Step,
        site: Site,
        arms: Option<Table>,
    ) {
        body.steps += 1;
        self.opcodes.push(step.opcode.tag());
        self.registers.extend_from_slice(&step.registers);
        self.immediates.push(step.immediate);
        self.auxiliaries.push(step.auxiliary);
        self.steps.push(step.step);
        self.masks.push(step.mask);
        self.addresses.push(step.address);
        self.target_indices.push(step.target_index);
        self.target_offsets.push(step.target_offset);
        self.callees.push(step.callee);
        self.stated_sites.push(step.stated_site);
        self.targets.push(step.landing);
        self.lines.push(site.line);
        self.columns.push(site.column);
        self.offsets.push(site.offset);
        self.mains.push(site.main);
        self.arms_at.push(arms);
    }

    /// Rewrites every intra-record target to where its step ended up.
    ///
    /// `moved` maps old step index to new, per record, and is built during the
    /// rebuild rather than derived afterwards: once the arrays are rebuilt the
    /// old positions are gone, and a target repaired from the new layout
    /// alone would have nothing to be repaired against.
    ///
    /// This is why insertion is the implementation's job and no
    /// plugin's, only the implementation knows how it spells a target.
    ///
    /// # Errors
    ///
    /// Answers `Err` where a transfer named a step `moved` has no new
    /// position for. That is a broken rewrite and not a transfer to nowhere:
    /// the map is built from the same walk that rebuilt the arrays, so every
    /// step it covers has an entry, and a target outside it means the two
    /// disagree about what the program is. An earlier form wrote the absent
    /// spelling into the target, which turned a rebuild bug into a branch
    /// that silently fell through.
    fn repair(&mut self, moved: &[Vec<u32>]) -> Result<()> {
        for (ordinal, places) in moved.iter().enumerate() {
            let Some(body) = self.bodies.get(ordinal) else {
                continue;
            };
            let first = body.first.to_usize();
            let steps = body.steps.to_usize();
            for position in first..first + steps {
                let Some(tag) = self.opcodes.get(position).copied() else {
                    return Err(Error::module(ErrorKind::InvalidSection));
                };
                let Some(opcode) = Opcode::from_tag(tag) else {
                    return Err(Error::module(ErrorKind::InvalidSection));
                };
                let Some(held) = self.targets.get_mut(position) else {
                    return Err(Error::module(ErrorKind::InvalidSection));
                };
                if !::polyasm_format::transfer::calls_direct(opcode)
                    && let Some(target) = *held
                {
                    let Some(moved) = places.get(target.to_usize()).copied()
                    else {
                        return Err(Error::module(ErrorKind::InvalidSection));
                    };
                    *held = Some(moved);
                }
                let Some(Some(table)) = self.arms_at.get(position).copied()
                else {
                    continue;
                };
                for arm in 0..table.count {
                    let Some(slot) =
                        table.at.checked_add(arm).map(ShortPrimitive::to_usize)
                    else {
                        return Err(Error::module(ErrorKind::InvalidSection));
                    };
                    let Some(held) = self.arms.get_mut(slot) else {
                        return Err(Error::module(ErrorKind::InvalidSection));
                    };
                    let Some(target) = *held else {
                        continue;
                    };
                    let Some(moved) = places.get(target.to_usize()).copied()
                    else {
                        return Err(Error::module(ErrorKind::InvalidSection));
                    };
                    *held = Some(moved);
                }
            }
        }
        Ok(())
    }
}
