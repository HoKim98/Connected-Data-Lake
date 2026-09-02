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
    ir::{NO_STEP, Program, Record, STEP_REGISTERS, Step},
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
    entry: u32,
    bodies: Vec<Body>,
    opcodes: Vec<u16>,
    registers: Vec<u8>,
    immediates: Vec<i64>,
    auxiliaries: Vec<u32>,
    targets: Vec<u32>,
    lines: Vec<u32>,
    columns: Vec<u32>,
    arms_at: Vec<u32>,
    arms: Vec<u32>,
    constants: Vec<u8>,
    staged: Vec<Staged>,
}

impl CIr {
    /// Answers an empty program entered at `entry`.
    #[inline]
    #[must_use]
    pub fn new(entry: u32) -> Self {
        Self {
            entry,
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
        self.arms_at.push(NO_STEP);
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
    pub fn attach_table(&mut self, index: u32, arms: &[u32]) -> Result<()> {
        let Some(body) = self.bodies.last() else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        if index >= body.steps {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let at = self.arms.len() as u32;
        self.arms.push(arms.len() as u32);
        self.arms.extend_from_slice(arms);
        let position = (body.first + index) as usize;
        self.arms_at[position] = at;
        Ok(())
    }

    /// Rewrites the transfer target of one step of the record opened last.
    ///
    /// Emission runs forward and a branch is written before the step it
    /// reaches exists, so every forward transfer is emitted with
    /// [`NO_STEP`] and patched here once its target is known.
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
        self.targets[position] = target;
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
        let at = self.arms_at[position];
        if at == NO_STEP {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let count = self.arms[at as usize];
        if arm >= count {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        self.arms[(at + 1 + arm) as usize] = target;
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
        self.entry = entry;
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

    fn write(&mut self, position: usize, step: Step) {
        self.opcodes[position] = step.opcode.tag();
        let start = position * STEP_REGISTERS;
        self.registers[start..start + STEP_REGISTERS]
            .copy_from_slice(&step.registers);
        self.immediates[position] = step.immediate;
        self.auxiliaries[position] = step.auxiliary;
        self.targets[position] = step.target;
    }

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
    #[inline]
    fn entry(&self) -> u32 {
        self.entry
    }

    #[inline]
    fn records(&self) -> u32 {
        self.bodies.len() as u32
    }

    fn record(&self, ordinal: u32) -> Option<Record> {
        let body = self.bodies.get(ordinal as usize)?;
        Some(Record {
            ordinal,
            steps: body.steps,
            pc: body.first,
            code_size: body.steps,
        })
    }

    #[inline]
    fn record_name(&self, ordinal: u32) -> &str {
        self.bodies
            .get(ordinal as usize)
            .map_or("", |body| body.name.as_str())
    }

    #[inline]
    fn steps(&self, record: u32) -> u32 {
        self.bodies.get(record as usize).map_or(0, |body| body.steps)
    }

    #[inline]
    fn step(&self, record: u32, index: u32) -> Option<Step> {
        self.read(self.position(record, index)?)
    }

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

    fn table(&self, record: u32, index: u32, arms: &mut [u32]) -> usize {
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
        let at = self.arms_at[position];
        if at == NO_STEP {
            return 0;
        }
        let count = self.arms[at as usize] as usize;
        let written = count.min(arms.len());
        let start = at as usize + 1;
        arms[..written].copy_from_slice(&self.arms[start..start + written]);
        written
    }

    #[inline]
    fn constants(&self) -> &[u8] {
        &self.constants
    }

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
                        rebuilt.carry(
                            &mut carried,
                            entry.step,
                            site,
                            NO_STEP,
                        );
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
        rebuilt.repair(&moved);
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
        rebuilt.repair(&moved);
        *self = rebuilt;
        Ok(())
    }

    fn site_of(&self, position: u32) -> Site {
        let position = position as usize;
        Site {
            line: self.lines.get(position).copied().unwrap_or_default(),
            column: self.columns.get(position).copied().unwrap_or_default(),
            offset: 0,
            main: true,
        }
    }

    fn carry(&mut self, body: &mut Body, step: Step, site: Site, arms: u32) {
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

    fn repair(&mut self, moved: &[Vec<u32>]) {
        for (ordinal, places) in moved.iter().enumerate() {
            let Some(body) = self.bodies.get(ordinal) else {
                continue;
            };
            let first = body.first as usize;
            let steps = body.steps as usize;
            for position in first..first + steps {
                let target = self.targets[position];
                if target != NO_STEP {
                    self.targets[position] = places
                        .get(target as usize)
                        .copied()
                        .unwrap_or(NO_STEP);
                }
                let at = self.arms_at[position];
                if at == NO_STEP {
                    continue;
                }
                let count = self.arms[at as usize] as usize;
                for arm in 0..count {
                    let slot = at as usize + 1 + arm;
                    let target = self.arms[slot];
                    self.arms[slot] = places
                        .get(target as usize)
                        .copied()
                        .unwrap_or(NO_STEP);
                }
            }
        }
    }
}
