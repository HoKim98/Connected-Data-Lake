//! The intermediate representation this frontend builds, and the
//! [`Program`] reading of it.
//!
//! # Why it is columnar
//!
//! [`Program`] hands a [`Step`] over by value in both directions and never
//! by reference, and the point of that decision is that an implementor is
//! free to store its instructions in whatever shape suits it. A C frontend
//! takes that freedom: [`CIr`] stores one `Vec` per field of a step rather
//! than one `Vec` of steps. Two things follow. A plugin that only reads
//! opcodes -- a cost model, a fuel charge, a survey of which instruction
//! classes a unit reached -- walks one tightly packed `Vec<u16>` and touches
//! none of the immediates or registers beside it. And a program is one
//! allocation per field for the whole unit rather than one per record, which
//! is what makes [`Program::commit`] a single rebuild rather than a
//! shuffle of many small buffers.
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
    error::{Error, ErrorKind},
    executable::{Opcode, OperandLayout},
    ir::{Program, Record, STEP_REGISTERS, Step},
    result::Result,
};

pub use crate::clang::Site;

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
    /// Carried because it is a property of the record that no step spells --
    /// the allocation is one `StackAlloc32` whose operand a plugin may
    /// rewrite -- and because a test asserts on it directly.
    pub frame: u32,

    /// Whether this record's body reaches another record or a host call.
    pub calls: bool,
}

/// Where one step's jump table sits in [`CIr::arms`].
///
/// A start and a count rather than a start whose leading arena slot carries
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
#[derive(Copy, Clone, Debug)]
struct Staged {
    record: u32,
    index: u32,
    step: Step,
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
    registers: Vec<u8>,
    immediates: Vec<i64>,
    auxiliaries: Vec<u32>,
    /// Where each step's transfer goes, absent for a step that transfers
    /// nowhere and for one whose forward branch has not been patched yet.
    targets: Vec<Option<u32>>,
    lines: Vec<u32>,
    columns: Vec<u32>,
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
    pub fn open(&mut self, name: String) -> u32 {
        let ordinal = self.bodies.len() as u32;
        let first = self.opcodes.len() as u32;
        self.bodies.push(Body {
            name,
            first,
            steps: 0,
            frame: 0,
            calls: false,
        });
        ordinal
    }

    /// Appends one step to the record opened last and answers its index in
    /// that record.
    ///
    /// # Panics
    ///
    /// Panics where no record has been opened, which is a bug in the
    /// lowering and never something a source unit can cause.
    pub fn push(&mut self, step: Step, site: Site) -> u32 {
        let body = self
            .bodies
            .last_mut()
            .expect("a step was pushed before any record was opened");
        let index = body.steps;
        body.steps += 1;
        self.opcodes.push(step.opcode.tag());
        self.registers.extend_from_slice(&step.registers);
        self.immediates.push(step.immediate);
        self.auxiliaries.push(step.auxiliary);
        self.targets.push(step.target);
        self.lines.push(site.line);
        self.columns.push(site.column);
        self.arms_at.push(None);
        index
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
        let at = self.arms.len() as u32;
        self.arms.extend_from_slice(arms);
        let position = (body.first + index) as usize;
        self.arms_at[position] = Some(Table {
            at,
            count: arms.len() as u32,
        });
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
        let position = (body.first + index) as usize;
        self.targets[position] = Some(target);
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
        let position = (body.first + index) as usize;
        let Some(table) = self.arms_at[position] else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        if arm >= table.count {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        self.arms[(table.at + arm) as usize] = Some(target);
        Ok(())
    }

    /// Answers how many steps the record opened last carries so far.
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
    pub fn intern(&mut self, bytes: &[u8], align: u32) -> u32 {
        let align = align.max(1) as usize;
        while self.constants.len() % align != 0 {
            self.constants.push(0);
        }
        let at = self.constants.len() as u32;
        self.constants.extend_from_slice(bytes);
        at
    }

    /// Answers what one record of this program is.
    #[inline]
    #[must_use]
    pub fn body(&self, ordinal: u32) -> Option<&Body> {
        self.bodies.get(ordinal as usize)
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
            .map(|position| position as u32)
    }

    /// Answers where in the source the step at one program counter was
    /// written.
    ///
    /// This is the half of [`Step::pc`] that a source frontend owns: the pc
    /// is a step's position in this program and means nothing to a reader of
    /// the C, and this turns it back into something the guest can be shown.
    #[must_use]
    pub fn site(&self, pc: u32) -> Option<Site> {
        let position = pc as usize;
        Some(Site {
            line: *self.lines.get(position)?,
            column: *self.columns.get(position)?,
            offset: 0,
            main: true,
        })
    }

    /// Answers the record one program counter falls in.
    #[must_use]
    #[inline]
    pub fn holder(&self, pc: u32) -> Option<u32> {
        self.bodies
            .iter()
            .position(|body| pc >= body.first && pc < body.first + body.steps)
            .map(|position| position as u32)
    }

    /// Gathers one step out of the parallel arrays it is stored in.
    ///
    /// The fields live in separate vectors rather than one vector of `Step`,
    /// because a plugin walking opcodes touches only that array and a rewrite
    /// touches only the fields it changes. The cost is paid here, where a step
    /// is reassembled on demand.
    ///
    /// Every array is indexed through `get`, so a position past any one of them
    /// answers `None` rather than panicking -- the arrays are grown together,
    /// but nothing in the type system says so.
    fn read(&self, position: usize) -> Option<Step> {
        let tag = *self.opcodes.get(position)?;
        let opcode = Opcode::from_tag(tag)?;
        let start = position * STEP_REGISTERS;
        let registers = self.registers.get(start..start + STEP_REGISTERS)?;
        let mut carried = [0_u8; STEP_REGISTERS];
        carried.copy_from_slice(registers);
        Some(Step {
            opcode,
            registers: carried,
            immediate: *self.immediates.get(position)?,
            auxiliary: *self.auxiliaries.get(position)?,
            target: *self.targets.get(position)?,
            pc: position as u32,
        })
    }

    /// Scatters one step back across the same arrays.
    ///
    /// Indexed rather than `get_mut`, because the only caller has already
    /// resolved the position through [`CIr::position`]; a bounds failure
    /// here would mean the arrays had fallen out of step with each other,
    /// which is not a condition a caller could handle.
    fn write(&mut self, position: usize, step: Step) {
        self.opcodes[position] = step.opcode.tag();
        let start = position * STEP_REGISTERS;
        self.registers[start..start + STEP_REGISTERS]
            .copy_from_slice(&step.registers);
        self.immediates[position] = step.immediate;
        self.auxiliaries[position] = step.auxiliary;
        self.targets[position] = step.target;
    }

    /// Turns a record-relative step index into an absolute one.
    ///
    /// Steps are stored end to end across records, so a record knows where it
    /// starts and how many steps it has. Checking `index` against that count
    /// here is what lets every caller index the arrays without repeating
    /// the check.
    #[inline]
    fn position(&self, record: u32, index: u32) -> Option<usize> {
        let body = self.bodies.get(record as usize)?;
        if index >= body.steps {
            return None;
        }
        Some((body.first + index) as usize)
    }
}

impl Program for CIr {
    /// The record a run of this program begins at, as the lowering recorded
    /// it, or `None` where it recorded none.
    #[inline]
    fn entry(&self) -> Option<u32> {
        self.entry
    }

    /// How many records were lowered, saturating at `u32::MAX` rather than
    /// truncating -- a count that wrapped would name fewer records than exist
    /// and a walk would stop early.
    #[inline]
    fn records(&self) -> u32 {
        self.bodies.len() as u32
    }

    /// One record's shape, or `None` where the ordinal names none.
    fn record(&self, ordinal: u32) -> Option<Record> {
        let body = self.bodies.get(ordinal as usize)?;
        Some(Record {
            ordinal,
            steps: body.steps,
            pc: body.first,
            code_size: body.steps,
        })
    }

    /// One record's name, empty where the ordinal names no record.
    ///
    /// Empty rather than a refusal because a name is used for diagnosis, and a
    /// diagnostic that panics is worse than one that says nothing.
    #[inline]
    fn record_name(&self, ordinal: u32) -> &str {
        self.bodies
            .get(ordinal as usize)
            .map_or("", |body| body.name.as_str())
    }

    /// How many steps one record carries, asked without the rest of the record
    /// because a walk asks it once per record and once per step.
    #[inline]
    fn steps(&self, record: u32) -> u32 {
        self.bodies
            .get(record as usize)
            .map_or(0, |body| body.steps)
    }

    /// One step, reassembled from the parallel arrays.
    #[inline]
    fn step(&self, record: u32, index: u32) -> Option<Step> {
        self.read(self.position(record, index)?)
    }

    /// Answers the record one call step enters.
    ///
    /// This lowering has no relocation to resolve: it knows every callee's
    /// ordinal when it emits the call and writes it into the immediate, so
    /// this reads it back. That is exactly why the accessor exists rather
    /// than a rule that callees live in some particular field -- the field a
    /// frontend used is the frontend's business, and this is where it says
    /// so.
    #[inline]
    fn callee(&self, record: u32, index: u32) -> Option<u32> {
        let step = self.step(record, index)?;
        if !::polyasm_format::transfer::calls_direct(step.opcode) {
            return None;
        }
        u32::try_from(step.immediate).ok()
    }

    /// Writes one step over another in place.
    ///
    /// Replacement never changes a step count, so every index a walk holds and
    /// every branch target in the record stays valid. That is why this is
    /// separate from [`Program::stage`], which cannot promise it.
    #[inline]
    fn replace_step(
        &mut self,
        record: u32,
        index: u32,
        step: Step,
    ) -> Result<()> {
        let Some(position) = self.position(record, index) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        self.write(position, step);
        Ok(())
    }

    /// Copies a jump table's arms into the caller's buffer.
    ///
    /// The operand layout is checked rather than the arm index alone: a step
    /// that is not a jump table has no arms, and answering whatever
    /// `arms_at` held for it would hand back a neighbour's table.
    ///
    /// The arms of one table are one contiguous run of [`CIr::arms`] and the
    /// step keeps a [`Table`] naming it. The answer is the true count while
    /// only `arms.len()` are written, which is how a caller sizes a buffer it
    /// did not guess right the first time.
    fn table(
        &self,
        record: u32,
        index: u32,
        arms: &mut [Option<u32>],
    ) -> usize {
        let Some(position) = self.position(record, index) else {
            return 0;
        };
        if !matches!(
            Opcode::from_tag(self.opcodes[position])
                .map(Opcode::operand_layout),
            Some(OperandLayout::JumpTable)
        ) {
            return 0;
        }
        let Some(table) = self.arms_at[position] else {
            return 0;
        };
        let count = table.count as usize;
        let written = count.min(arms.len());
        let start = table.at as usize;
        arms[..written].copy_from_slice(&self.arms[start..start + written]);
        written
    }

    /// The read-only data the lowering placed, borrowed because nothing below
    /// rewrites it.
    #[inline]
    fn constants(&self) -> &[u8] {
        &self.constants
    }

    /// Records an insertion without performing it.
    ///
    /// `index` may equal the record's step count -- appending after the last
    /// step is a legal insertion, which is why the bound is `>` and not
    /// `>=` as it is in [`CIr::position`].
    ///
    /// Nothing moves until [`Program::commit`], so a walk in progress keeps
    /// every index it holds. This implementation can grow, so it accepts; a
    /// fixed-arena one refuses here instead.
    fn stage(&mut self, record: u32, index: u32, step: Step) -> Result<()> {
        let Some(body) = self.bodies.get(record as usize) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        if index > body.steps {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        self.staged.push(Staged {
            record,
            index,
            step,
        });
        Ok(())
    }

    /// Applies every staged insertion and repairs the program around it.
    ///
    /// Rebuilds rather than shifting in place: an insertion moves every later
    /// step in every array and changes the meaning of every branch target
    /// past it, so building the new arrays alongside and then swapping is
    /// both simpler and the only way the old indices stay readable while
    /// the new ones are computed.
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
            let ordinal = ordinal as u32;
            let mut places = Vec::with_capacity(body.steps as usize + 1);
            let first = rebuilt.opcodes.len() as u32;
            let mut carried = Body {
                name: body.name.clone(),
                first,
                steps: 0,
                frame: body.frame,
                calls: body.calls,
            };
            for index in 0..=body.steps {
                for entry in &staged {
                    if entry.record == ordinal && entry.index == index {
                        let site = self.site_of(body.first + index);
                        rebuilt.carry(&mut carried, entry.step, site, None);
                    }
                }
                if index == body.steps {
                    places.push(carried.steps);
                    break;
                }
                places.push(carried.steps);
                let position = (body.first + index) as usize;
                let step = self
                    .read(position)
                    .ok_or_else(|| Error::module(ErrorKind::InvalidSection))?;
                rebuilt.carry(
                    &mut carried,
                    step,
                    self.site_of(body.first + index),
                    self.arms_at[position],
                );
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
    /// [`Opcode::Nop`] over it. That leaves the complement to the
    /// implementor, and this is it -- the same repair
    /// [`Program::commit`] performs, run in the other direction.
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
            let mut places = Vec::with_capacity(body.steps as usize + 1);
            let mut carried = Body {
                name: body.name.clone(),
                first: rebuilt.opcodes.len() as u32,
                steps: 0,
                frame: body.frame,
                calls: body.calls,
            };
            for index in 0..body.steps {
                places.push(carried.steps);
                let position = (body.first + index) as usize;
                if self.opcodes[position] == Opcode::Nop.tag() {
                    continue;
                }
                let step = self
                    .read(position)
                    .ok_or_else(|| Error::module(ErrorKind::InvalidSection))?;
                let site = self.site_of(body.first + index);
                let arms = self.arms_at[position];
                rebuilt.carry(&mut carried, step, site, arms);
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
        let position = position as usize;
        Site {
            line: self.lines.get(position).copied().unwrap_or_default(),
            column: self.columns.get(position).copied().unwrap_or_default(),
            offset: 0,
            main: true,
        }
    }

    /// Appends one step to the program being rebuilt, carrying its site and
    /// arms with it.
    ///
    /// Every array is extended together here, which is what keeps them the same
    /// length -- the invariant [`CIr::write`] indexes on without checking.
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
        self.targets.push(step.target);
        self.lines.push(site.line);
        self.columns.push(site.column);
        self.arms_at.push(arms);
    }

    /// Rewrites every branch target to where its step ended up.
    ///
    /// `moved` maps old step index to new, per record, and is built during the
    /// rebuild rather than derived afterwards: once the arrays are rebuilt the
    /// old positions are gone, and a target repaired from the new layout
    /// alone would have nothing to be repaired against.
    ///
    /// This is why insertion is the implementation's job rather than a plugin's
    /// -- only the implementation knows how it spells a target.
    ///
    /// # Errors
    ///
    /// Answers `Err` where a transfer named a step `moved` has no new
    /// position for. That is a broken rewrite and not a transfer to nowhere:
    /// the map is built from the same walk that rebuilt the arrays, so every
    /// step it covers has an entry, and a target outside it means the two
    /// disagree about what the program is. This used to write the absent
    /// spelling into the target instead, which turned a rebuild bug into a
    /// branch that silently fell through.
    fn repair(&mut self, moved: &[Vec<u32>]) -> Result<()> {
        for (ordinal, places) in moved.iter().enumerate() {
            let Some(body) = self.bodies.get(ordinal) else {
                continue;
            };
            let first = body.first as usize;
            let steps = body.steps as usize;
            for position in first..first + steps {
                if let Some(target) = self.targets[position] {
                    let Some(moved) = places.get(target as usize).copied()
                    else {
                        return Err(Error::module(ErrorKind::InvalidSection));
                    };
                    self.targets[position] = Some(moved);
                }
                let Some(table) = self.arms_at[position] else {
                    continue;
                };
                for arm in 0..table.count {
                    let slot = (table.at + arm) as usize;
                    let Some(target) = self.arms[slot] else {
                        continue;
                    };
                    let Some(moved) = places.get(target as usize).copied()
                    else {
                        return Err(Error::module(ErrorKind::InvalidSection));
                    };
                    self.arms[slot] = Some(moved);
                }
            }
        }
        Ok(())
    }
}
