//! The step form on both sides of [`Program`].
//!
//! [`Bodies`] is what every pass in this crate reads, and this file is the
//! only place it meets the trait the pipeline is written against. It answers
//! the trait, so anything downstream may take an opened program as an
//! `&dyn Program`; and it is built from the trait, so a backend can walk a
//! program a frontend never encoded.
//!
//! # Why the second direction is the one that matters
//!
//! A backend that takes `&[u8]` is not a backend that takes PolyASM. It is a
//! backend that takes a `.poly` file, and a frontend that holds its own
//! representation has to serialise into one before anything downstream will
//! look at it, which is exactly the round trip [`Program::encoded`] exists to
//! let a pipeline skip. [`Bodies::from_ir`] is the other end of that: an
//! implementor answers steps and this reads them, so `.rs -> IR -> backend` and
//! `.poly -> IR -> backend` are one path with two beginnings rather than two
//! paths.
//!
//! # What is lost and what is not
//!
//! Nothing a pass reads is lost. A [`Step`] here carries what a
//! [`::polyasm_format::ir::Step`] carries, plus three fields the passes own
//! (whether the step survived, whether anything lands on it, and where its jump
//! table sits), and all three are derived rather than read, because they are
//! decisions this crate makes and not facts the program stated.

use crate::consts::TABLE_ARMS;

use ::alloc::vec::Vec;
use ::polyasm_format::{
    error::{Error, ErrorKind},
    ir::{Program, Record, Step as IrStep},
    result::Result as FormatResult,
};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use crate::analysis::steps::{Bodies, Body, Step};

impl Bodies {
    /// Reads one program out of whatever implements the trait.
    ///
    /// Ordinals are `0..records()`, which is what the trait's own
    /// [`Program::record`] is indexed by. An ordinal that names no record is
    /// skipped rather than refused: a program with a gap in its numbering is
    /// one this crate can still shape.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "open_bodies_from_ir",
        level = tracing::Level::INFO,
        skip(program),
        err(Display),
    ))]
    pub fn from_ir(program: &(impl Program + ?Sized)) -> Result<Self> {
        let mut opened = Self::empty(program.entry(), program.constants());
        let mut arms = [None; TABLE_ARMS];
        let mut calls: Vec<(u32, u32)> = Vec::new();
        for ordinal in 0..program.records() {
            let Some(record) = program.record(ordinal) else {
                continue;
            };
            let first = opened.step_count()?;
            let steps = program.steps(ordinal);
            let name = opened.push_name(program.record_name(ordinal))?;
            for index in 0..steps {
                let Some(step) = program.step(ordinal, index) else {
                    bail!(
                        InvalidData,
                        "a record ends before the count it answered"
                    )
                };
                let written = program.table(ordinal, index, &mut arms);
                if written == TABLE_ARMS {
                    bail!(
                        InvalidData,
                        "a jump table carries more arms than one read holds"
                    )
                }
                for arm in arms.iter_mut().take(written) {
                    *arm = program_target(*arm, first, steps);
                }
                let Some(spelled) = arms.get(..written) else {
                    bail!(
                        InvalidData,
                        "a jump table outran the read that holds it"
                    )
                };
                let table = opened.push_table(spelled)?;
                let mask = opened
                    .push_mask(step.opcode, program.mask(ordinal, index))?;
                if let Some(callee) = program.callee(ordinal, index) {
                    calls.push((opened.step_count()?, callee));
                }
                let Some(table_len) = u32::try_from_usize(written) else {
                    bail!(
                        OutOfMemory,
                        "a jump table carries more arms than the numbering \
                         can name"
                    )
                };
                opened.push_step(Step {
                    opcode: step.opcode,
                    regs: widened(step.registers),
                    immediate: step.immediate,
                    aux: step.auxiliary,
                    target: program_target(step.target, first, steps),
                    table,
                    table_len,
                    mask,
                    live: true,
                    landed: false,
                    pc: step.pc,
                })?;
            }
            let Some(count) = opened
                .step_count()?
                .checked_sub(first)
                .filter(|count| *count != u32::ZERO)
            else {
                bail!(InvalidData, "a defined record carries no step at all")
            };
            let Some(name_len) =
                u32::try_from_usize(program.record_name(ordinal).len())
            else {
                bail!(OutOfMemory, "a record name outgrew the numbering")
            };
            opened.push_body(Body {
                record: record.ordinal,
                name,
                name_len,
                first,
                count,
                pc: record.pc,
                code_size: record.code_size,
                frame_elided: false,
            })?;
        }
        for (at, callee) in calls {
            let Some(body) = opened.body_named(callee) else {
                bail!(InvalidData, "a call names a record this program has not")
            };
            let first = body.first;
            let Some(step) = opened.steps_mut().get_mut(at.to_usize()) else {
                bail!(
                    InvalidData,
                    "a call is noted at a step that is not there"
                )
            };
            step.target = Some(first);
        }
        Ok(opened)
    }

    /// Answers the body standing at one position of this program.
    ///
    /// A position and not a name. [`Program::records`] answers how many
    /// bodies there are and every method of that trait taking an ordinal is
    /// indexed by `0..records()`, so this is the lookup those methods use.
    ///
    /// One function served both questions once, and it searched by name while
    /// being called with a position. The two agree only while an image
    /// numbers its records densely from zero, and a real guest does not: the
    /// same image opened from bytes carried five thousand five hundred and
    /// eighty-two bodies and opened again through this trait carried five
    /// thousand five hundred and seventy-six. Six records were not lost by a
    /// pass. They were never looked up, because a walk over positions asked
    /// for names.
    fn body_at(&self, position: u32) -> Option<&Body> {
        self.bodies().get(position.to_usize())
    }

    /// Answers the body one record *name* belongs to.
    ///
    /// The name the image gave a record, which is what a call carries and
    /// what [`Body::record`] holds. It is a search and not an index because
    /// nothing says an image numbers its records in the order it writes them,
    /// and the one time that was assumed is the paragraph above.
    fn body_named(&self, record: u32) -> Option<&Body> {
        self.bodies().iter().find(|body| body.record == record)
    }
}

impl Bodies {
    /// Answers the record one step enters, by the *name* the image gave it.
    ///
    /// A transfer here is a program-wide step index, so a call names
    /// the callee's first step and this is the lookup back to the record that
    /// owns it. A call landing anywhere but a body's own first step answers
    /// `None`, because entering a body part-way through is a jump.
    ///
    /// A name and not a position, and [`Bodies::from_ir`] reads it back
    /// through [`Bodies::body_named`] for that reason. The two are the same
    /// number only while an image numbers its records densely from zero, and
    /// the whole of the defect this pair of lookups was split over is that
    /// one function answered both questions.
    fn entered(&self, step: &Step) -> Option<u32> {
        if !::polyasm_format::transfer::calls_direct(step.opcode) {
            return None;
        }
        let target = step.target?;
        self.bodies()
            .iter()
            .find(|held| held.first == target)
            .map(|held| held.record)
    }
}

impl Program for Bodies {
    #[inline]
    fn entry(&self) -> Option<u32> {
        Bodies::entry(self)
    }

    #[inline]
    fn records(&self) -> u32 {
        // SAFETY: `Bodies::push_body` is the only way a body enters this
        // arena and it refuses once the count would leave the `u32`
        // numbering, so the length is proven to fit here by construction.
        unsafe { u32::from_usize_unchecked(self.bodies().len()) }
    }

    fn record(&self, ordinal: u32) -> Option<Record> {
        let body = self.body_at(ordinal)?;
        Some(Record {
            ordinal: body.record,
            steps: body.count,
            pc: body.pc,
            code_size: body.code_size,
        })
    }

    fn record_name(&self, ordinal: u32) -> &str {
        let Some(body) = self.body_at(ordinal) else {
            return "";
        };
        ::core::str::from_utf8(self.name(body)).unwrap_or("")
    }

    fn steps(&self, record: u32) -> u32 {
        self.body_at(record).map_or(0, |body| body.count)
    }

    fn step(&self, record: u32, index: u32) -> Option<IrStep> {
        let body = self.body_at(record)?;
        if index >= body.count {
            return None;
        }
        let step = self
            .steps()
            .get(body.first.checked_add(index)?.to_usize())?;
        Some(IrStep {
            opcode: step.opcode,
            registers: narrowed(step.regs),
            immediate: step.immediate,
            auxiliary: step.aux,
            mask: Bodies::mask_of(self, step),
            target: if ::polyasm_format::transfer::calls_direct(step.opcode) {
                None
            } else {
                local_target(step.target, body.first, body.count)
            },
            callee: self.entered(step),
            pc: step.pc,
        })
    }

    /// Answers the record one call step enters.
    ///
    /// A delegation, so this and the `callee` a step carries are one
    /// resolution read two ways. Two walks of the body table would be two
    /// statements of what a call enters, and a machine reading one while a
    /// plugin read the other would be told two things about one step.
    fn callee(&self, record: u32, index: u32) -> Option<u32> {
        let body = self.body_at(record)?;
        if index >= body.count {
            return None;
        }
        let at = body.first.checked_add(index)?.to_usize();
        self.entered(self.steps().get(at)?)
    }

    /// Writes one step back over the one at that index.
    ///
    /// What a pass owns is not written back: liveness, landings and the jump
    /// table stay as this crate left them, because a plugin that could clear a
    /// step's liveness by writing a step over it would be undoing a pass
    /// through a door meant for rewriting one instruction.
    ///
    /// The target is rebased, because the one handed in is an index into the
    /// record and the one held is an index into the flat array. A direct call
    /// keeps the destination it holds, since the trait drops a callee
    /// rather than carrying it in [`IrStep::target`]; and a replacement that
    /// turns some other step into a direct call is refused, because there is
    /// no field on the step for the record it would enter and a call whose
    /// destination is inherited from a branch reaches the wrong body.
    fn replace_step(
        &mut self,
        record: u32,
        index: u32,
        step: IrStep,
    ) -> FormatResult<()> {
        let Some(body) = self.body_at(record) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        if index >= body.count {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let (first, count) = (body.first, body.count);
        let Some(at) = first.checked_add(index).map(ShortPrimitive::to_usize)
        else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        let Some(held) = self.steps_mut().get_mut(at) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        let calls = ::polyasm_format::transfer::calls_direct(step.opcode);
        if calls && !::polyasm_format::transfer::calls_direct(held.opcode) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        held.opcode = step.opcode;
        held.regs = widened(step.registers);
        held.immediate = step.immediate;
        held.aux = step.auxiliary;
        if !calls {
            held.target = program_target(step.target, first, count);
        }
        held.pc = step.pc;
        Ok(())
    }

    /// Refuses to stage an insertion.
    ///
    /// This form exists to be rewritten in place: every index a pass holds and
    /// every `target` in the program is an index into one flat array, so a step
    /// inserted anywhere moves every index after it. That repair belongs to
    /// whatever owns the array, and this crate deliberately does not do it, a
    /// pass that means to add work writes it over a `Nop` the frontend left,
    /// and a plugin that cannot is told so here rather than being half-applied.
    fn stage(
        &mut self,
        _record: u32,
        _index: u32,
        _step: IrStep,
    ) -> FormatResult<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    #[inline]
    fn commit(&mut self) -> FormatResult<()> {
        Ok(())
    }

    fn table(
        &self,
        record: u32,
        index: u32,
        arms: &mut [Option<u32>],
    ) -> usize {
        let Some(body) = self.body_at(record) else {
            return 0;
        };
        if index >= body.count {
            return 0;
        }
        let Some(step) = body
            .first
            .checked_add(index)
            .and_then(|at| self.steps().get(at.to_usize()))
        else {
            return 0;
        };
        let read = Bodies::table(self, step);
        let written = read.len().min(arms.len());
        for (slot, arm) in arms.iter_mut().zip(read).take(written) {
            *slot = local_target(*arm, body.first, body.count);
        }
        written
    }

    /// Answers the wide immediate one step carries, out of the mask arena.
    ///
    /// A delegation to [`Bodies::mask_of`], so this and the accessor a walk
    /// reaches through are one reading of the arena. Answering zero stood
    /// here while nothing kept the value, and every machine below saw a byte
    /// shuffle whose mask made all sixteen output lanes read the first
    /// source's first lane, which is a mask and not an absence.
    #[inline]
    fn mask(&self, record: u32, index: u32) -> u128 {
        let Some(body) = self.body_at(record) else {
            return 0;
        };
        if index >= body.count {
            return 0;
        }
        let Some(step) = body
            .first
            .checked_add(index)
            .and_then(|at| self.steps().get(at.to_usize()))
        else {
            return 0;
        };
        Bodies::mask_of(self, step)
    }

    #[inline]
    fn constants(&self) -> &[u8] {
        self.data()
    }
}

/// Rebases a program-wide step index onto the record that holds it.
///
/// This crate holds every target as an index into one flat array of steps,
/// and [`IrStep::target`] is an index *into the record*, so a target leaving
/// this type has the record's own start subtracted. Handing the flat index
/// straight through names a step of some other record, and every pass that
/// follows a branch through the trait follows it somewhere else entirely.
///
/// Anything that cannot be rebased answers `None`: no target at all, one
/// below the record's start, or one at or past its last step. Those are the
/// same three refusals `polytime-core` makes when it builds its own view of a
/// program, and the two have to agree or one program read two ways would
/// disagree with itself.
fn local_target(target: Option<u32>, first: u32, count: u32) -> Option<u32> {
    let local = target?.checked_sub(first)?;
    (local < count).then_some(local)
}

/// Rebases a record-local step index into the flat array this crate holds.
///
/// The inverse of [`local_target`], for the direction where the trait is read
/// and never answered. A local index at or past the record's own step count
/// names no step of that record, so it answers `None` rather than the step of
/// whichever record happens to follow it.
fn program_target(local: Option<u32>, first: u32, count: u32) -> Option<u32> {
    let local = local?;
    (local < count).then_some(())?;
    first.checked_add(local)
}

/// Answers a register array the trait's width in this crate's width.
///
/// The trait carries [`::polyasm_format::ir::STEP_REGISTERS`] and this crate
/// carries six. Where the two agree this is a copy; where they do not, the
/// registers past the narrower one are dropped, and a step that named one is
/// refused by the walk rather than silently renamed.
fn widened(
    registers: [::polyasm_format::register::Register;
        ::polyasm_format::ir::STEP_REGISTERS],
) -> [u8; 6] {
    let mut answer = [0_u8; 6];
    for (into, from) in answer.iter_mut().zip(registers.iter()) {
        *into = from.number();
    }
    answer
}

/// Answers this crate's register array in the trait's width.
fn narrowed(
    registers: [u8; 6],
) -> [::polyasm_format::register::Register; ::polyasm_format::ir::STEP_REGISTERS]
{
    let mut answer = [::polyasm_format::register::Register::ZERO;
        ::polyasm_format::ir::STEP_REGISTERS];
    for (into, from) in answer.iter_mut().zip(registers.iter()) {
        *into = ::polyasm_format::register::Register::new(*from);
    }
    answer
}
