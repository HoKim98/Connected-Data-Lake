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

use ::alloc::vec::Vec;
use ::polyasm_format::{
    decode::{Fields, decoded},
    error::{Error, ErrorKind},
    ir::{Program, Record, Site},
    operands::OpCode,
    result::Result as FormatResult,
};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use crate::analysis::steps::{
    Bodies, Body, Masking, Opening, Step, Window, program_target,
};

impl Bodies {
    /// Reads one program out of whatever implements the trait.
    ///
    /// Ordinals are `0..records()`, which is what the trait's own
    /// [`Program::record`] is indexed by. An ordinal that names no record is
    /// skipped rather than refused: a program with a gap in its numbering is
    /// one this crate can still shape.
    ///
    /// # A step begins blank and its own row fills it
    ///
    /// [`Program::at`] hands over one row, and a row states exactly the
    /// operands its schema names. So a step opens with every operand field
    /// empty and [`read`] writes the ones this row states, which is the same
    /// order [`Bodies::open`] reads bytes in: that door also starts a step at
    /// no registers, no immediate and no landing, and lets the schema decide
    /// what is filled. A field neither door fills holds the same nothing on
    /// both sides, which is what makes the two answer one form.
    ///
    /// The three arena indices are the exception and are written straight
    /// after, out of what the row carried beside itself — a wide immediate
    /// and a jump table go to arenas rather than into the step, and where
    /// they went is not known until they are in.
    ///
    /// A row whose schema names no landing keeps none, and the one row that
    /// makes that a statement rather than a formality is `Xpcadd`: it reads
    /// `(target)` and the number is a relocated address, so a door that took
    /// it for a landing would open every such step as a transfer to the first
    /// step of its own record. [`crate::schema::Schema::names_a_landing`] is
    /// the crate's one answer to that and is asked here and in
    /// [`Program::at`] both, so the two doors cannot part over it.
    ///
    /// # The counter is the one thing this door cannot read
    ///
    /// One row of five hundred and twenty-eight states its own counter:
    /// `Trap`, whose schema names `(pc)` because a refusal has to name the
    /// place it is written. The other five hundred and twenty-seven do not,
    /// and no method of [`Program`] answers a per-step counter — [`Record`]
    /// carries the counter a record *begins* at and how far the whole of it
    /// advances, and nothing between. So a step opened through this door
    /// carries the counter its row states and no other, and a machine reading
    /// [`Step::pc`] off it is reading what the trait said rather than what
    /// the image did.
    ///
    /// That is a question about the trait and not about this crate, and it is
    /// the one thing that separates the two doors on a program that came from
    /// an image. It stands with `polyasm-format`.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "open_bodies_from_ir",
        level = tracing::Level::INFO,
        skip(program),
        err(Display),
    ))]
    pub fn from_ir(program: &(impl Program + ?Sized)) -> Result<Self> {
        let mut opened = Self::empty(Opening {
            entry: program.entry(),
            data: program.constants(),
        });
        let mut calls: Vec<(u32, u32)> = Vec::new();
        for ordinal in 0..program.records() {
            let Some(record) = program.record(ordinal) else {
                continue;
            };
            let first = opened.step_count()?;
            let steps = program.length(ordinal);
            let name = opened.push_name(program.record_name(ordinal))?;
            let held = Window {
                first,
                count: steps,
            };
            for index in 0..steps {
                let site = Site {
                    record: ordinal,
                    index,
                };
                let Some(opcode) = program.at(site) else {
                    bail!(
                        InvalidData,
                        "a record ends before the count it answered"
                    )
                };
                let mut carried = Carried {
                    mask: 0,
                    arms: &[],
                    callee: None,
                };
                let mut step = Step {
                    opcode: opcode.opcode(),
                    regs: Default::default(),
                    immediate: 0,
                    aux: 0,
                    target_index: 0,
                    target_offset: 0,
                    step: 0,
                    target: None,
                    address: 0,
                    address_resolved: false,
                    table: 0,
                    table_len: 0,
                    mask: 0,
                    live: true,
                    landed: false,
                    pc: 0,
                };
                self::read(Reading {
                    carried: &mut carried,
                    held: &mut step,
                    opcode: &opcode,
                    window: held,
                })?;
                step.address_resolved =
                    step.opcode == ::polyasm_format::executable::Opcode::Xpcadd;
                if let Some(address) = program.linked_address(site) {
                    step.address = address;
                    step.address_resolved = true;
                }
                if let Some(counter) = program.counter(site) {
                    step.pc = counter;
                }
                if !crate::schema::schema(step.opcode).names_a_landing {
                    step.target = None;
                }
                let Some(table_len) = u32::try_from_usize(carried.arms.len())
                else {
                    bail!(
                        OutOfMemory,
                        "a jump table carries more arms than the numbering \
                         can name"
                    )
                };
                step.table = opened.push_table(carried.arms)?;
                step.table_len = table_len;
                step.mask = opened.push_mask(&Masking {
                    opcode: step.opcode,
                    value: carried.mask,
                })?;
                if let Some(callee) = carried.callee {
                    calls.push((opened.step_count()?, callee));
                }
                opened.push_step(step)?;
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
                answers: record.answers,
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

    /// Answers how many steps of one body are still standing.
    ///
    /// **What this door states a record's length as.** A pass marks a step
    /// dead and leaves it in the arena, because every index a pass holds and
    /// every target in the program is an index into one flat array. That is
    /// this crate's own arrangement and no part of what the trait says: a
    /// consumer reading a record reads the rows the record has, and a row
    /// that was removed is not one of them.
    ///
    /// Stating the arena count instead is what made one image opened, shaped
    /// and reopened come back with every removed row alive again — and the
    /// passes then decided against a form nothing had asked for.
    fn living(&self, body: &Body) -> Option<u32> {
        let window = self.steps().get(Bodies::range(body))?;
        u32::try_from(window.iter().filter(|step| step.live).count()).ok()
    }

    /// Answers where in the arena one body's `index`th standing step sits.
    ///
    /// The one place this door turns a site into an arena index, so the
    /// numbering [`Bodies::living`] states and the numbering every accessor
    /// reads cannot part. Three accessors kept the arithmetic themselves and
    /// a fourth would have made four statements of one numbering.
    fn standing(&self, body: &Body, index: u32) -> Option<usize> {
        let range = Bodies::range(body);
        let offset = self
            .steps()
            .get(range.clone())?
            .iter()
            .enumerate()
            .filter(|(_, step)| step.live)
            .map(|(offset, _)| offset)
            .nth(usize::try_from(index).ok()?)?;
        range.start.checked_add(offset)
    }

    /// Answers which standing step of one body an arena index names.
    ///
    /// The inverse of [`Bodies::standing`], and the reading a landing is
    /// stated in. A target that names a step a pass removed answers the
    /// ordinal of the first standing step at or after it, which is where the
    /// transfer arrives once the removed rows are not written.
    fn ordinal(&self, body: &Body, at: u32) -> Option<u32> {
        let range = Bodies::range(body);
        let at = usize::try_from(at).ok()?;
        range.contains(&at).then_some(())?;
        let window = self.steps().get(range.start..at)?;
        u32::try_from(window.iter().filter(|step| step.live).count()).ok()
    }

    /// Answers where every standing step of one body sits in the arena.
    ///
    /// [`Bodies::standing`] answered one at a time and the one caller that
    /// needs the whole list holds a mutable borrow of the arena while it
    /// reads it, which is why the list is taken first and read after.
    fn stands(&self, body: &Body) -> Option<Vec<u32>> {
        let window = self.steps().get(Bodies::range(body))?;
        window
            .iter()
            .enumerate()
            .filter(|(_, step)| step.live)
            .map(|(offset, _)| {
                u32::try_from(offset)
                    .ok()
                    .and_then(|offset| body.first.checked_add(offset))
            })
            .collect()
    }
}

/// Answers the record a direct call enters, and nothing for any other row.
///
/// The guard is the whole of what this adds to [`Bodies::entered`], and it is
/// here rather than there because "does this row call at all" is the caller's
/// question: the resolution answers where a call goes, and a row that makes
/// no call has nowhere for it to go rather than a broken destination. Both
/// readers of a callee ask through this, so the guard is stated once as well.
///
/// The record is the **name** the image gave it, which is what a call carries
/// and what [`Body::record`] holds — never the position it sits at.
/// [`Bodies::from_ir`] resolves it back through [`Bodies::body_named`] for
/// that reason: the two are the same number only while an image numbers its
/// records densely from zero, and one function answering both questions is
/// the whole of the defect that pair of lookups was split over.
fn called(named: &Calling<'_>) -> Option<u32> {
    let &Calling { bodies, step } = named;
    if !::polyasm_format::transfer::calls_direct(step.opcode) {
        return None;
    }
    bodies.entered(step).ok()
}

/// One step, held against the program whose records it may enter.
#[derive(Copy, Clone, Debug)]
struct Calling<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The step that may be a direct call.
    step: &'a Step,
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
            steps: self.living(body)?,
            pc: body.pc,
            code_size: body.code_size,
            answers: body.answers,
        })
    }

    fn record_name(&self, ordinal: u32) -> &str {
        let Some(body) = self.body_at(ordinal) else {
            return "";
        };
        ::core::str::from_utf8(self.name(body)).unwrap_or("")
    }

    fn length(&self, record: u32) -> u32 {
        self.body_at(record)
            .and_then(|body| self.living(body))
            .unwrap_or_default()
    }

    /// Answers one row, operands and all, out of the step held at a site.
    ///
    /// The arena lends its jump table straight through, which is the whole of
    /// why [`Bodies::table`] holds arms record-local: an `OpCode` borrows for
    /// exactly one row, so whatever it hands over has to already be in the
    /// numbering the trait states landings in. Rebasing here would make new
    /// values and `&self` has nowhere to put them.
    ///
    /// One landing field serves both a transfer's target and a call's record,
    /// because [`Fields`] carries one number for the two sources.
    /// [`Bodies::entered`] answers the record and is asked first, so a
    /// self-recursive call — whose target sits inside its own body and would
    /// rebase into a perfectly plausible step ordinal — is read as the call
    /// it is. Which of the two a row wants is the row's own schema's answer
    /// and is never asked here.
    ///
    /// **A row that names a landing this arena cannot resolve is refused.**
    /// Fifty-two rows read it and four hundred and seventy-six do not; what
    /// one of the latter is handed is never looked at, for the same reason
    /// [`Step::mask`] holds an arena length for a row that carries no wide
    /// immediate. [`Fields::landing`] now carries the absence itself, so the
    /// refusal here and the refusal the format makes on the read are the same
    /// statement made twice rather than a number invented once.
    ///
    /// **A row that names a wide constant this arena cannot resolve is
    /// refused the same way.** [`Bodies::mask_of`] answers `Option<u128>`
    /// because zero is a shuffle's own lawful constant and cannot also mean
    /// there is none, and the refusal above is what keeps an unresolved one
    /// from reaching the format as a number. What a row naming no wide
    /// constant is handed here is never read — the row's schema says so —
    /// and it is a placed value only because [`Fields::mask`] is a bare
    /// `u128`. When that field carries its own absence, as
    /// [`Fields::landing`] already does, this refusal and this placement both
    /// go away.
    ///
    /// **The relocated address is its own field and no longer the landing.**
    /// [`Step::address`] is handed over as it stands, the way an immediate is,
    /// because nothing here resolves it: both doors read it out of the bytes a
    /// linker wrote. It needs no refusal for the same reason — a decoder that
    /// walked a row always has the number, and a row that names none never
    /// looks.
    ///
    /// `None` where the site names no step, and also where the registry
    /// refuses to assemble the row — an operand the arena holds that does not
    /// fit the width its row declares for it. The trait answers one `Option`
    /// for both, so a caller sees a step it cannot have rather than a wrong
    /// one.
    fn at(&self, site: Site) -> Option<OpCode<'_>> {
        let body = self.body_at(site.record)?;
        let at = self.standing(body, site.index)?;
        let step = self.steps().get(at)?;
        let landing = self::called(&Calling { bodies: self, step })
            .or_else(|| self.ordinal(body, step.target?));
        if crate::schema::schema(step.opcode).names_a_landing
            && landing.is_none()
        {
            return None;
        }
        let carried = self.mask_of(step);
        if crate::analysis::steps::carries_mask(step.opcode)
            && carried.is_none()
        {
            return None;
        }
        self::decoded(&Fields {
            opcode: step.opcode,
            registers: step.regs,
            immediate: step.immediate,
            auxiliary: step.aux,
            mask: carried.unwrap_or_default(),
            landing,
            address: step.address,
            target_index: step.target_index,
            target_offset: step.target_offset,
            step: step.step,
            arms: self.table(step),
            site: step.pc,
        })
        .ok()
    }

    /// Answers the record one call step enters.
    ///
    /// A delegation, so this and the callee a step carries are one resolution
    /// read two ways. Two walks of the body table would be two statements of
    /// what a call enters, and a machine reading one while a plugin read the
    /// other would be told two things about one step.
    fn callee(&self, site: Site) -> Option<u32> {
        let body = self.body_at(site.record)?;
        let at = self.standing(body, site.index)?;
        self::called(&Calling {
            bodies: self,
            step: self.steps().get(at)?,
        })
    }

    /// Answers the counter the image gave one step.
    ///
    /// [`Step::pc`] straight, and no sum over the rows before it. This arena
    /// reads its counters out of the encoded frames and keeps them on the
    /// steps, so the number a body's fifth step answers here is the number the
    /// guest was written against — not [`Record::pc`] plus anything, which is
    /// a figure no walk over rows can reach because how far one step advances
    /// the counter is a field of the frame and not a property of the opcode.
    ///
    /// The passes do not move it. Dropping every step around one leaves this
    /// answering where the guest put it, which is what a refusal has to name,
    /// and it is why the field is read here rather than derived from a
    /// position in the arena that every pass changes.
    fn counter(&self, site: Site) -> Option<u32> {
        let body = self.body_at(site.record)?;
        let at = self.standing(body, site.index)?;
        Some(self.steps().get(at)?.pc)
    }

    fn linked_address(&self, site: Site) -> Option<u32> {
        let body = self.body_at(site.record)?;
        let at = self.standing(body, site.index)?;
        let step = self.steps().get(at)?;
        step.address_resolved.then_some(step.address)
    }

    /// Writes one step back over the one at that index.
    ///
    /// What a pass owns is not written back: liveness, landings and the jump
    /// table stay as this crate left them, because a plugin that could clear a
    /// step's liveness by writing a step over it would be undoing a pass
    /// through a door meant for rewriting one instruction.
    ///
    /// The target is rebased, because the one handed in is an index into the
    /// record and the one held is an index into the flat array.
    ///
    /// Which field of a step each operand lands in is read off the row's own
    /// **sources**, one arm per source and none per row, so a row added to
    /// the registry is written back without a word here. Three sources have
    /// no field to land in and every one of them refuses rather than being
    /// dropped: a wide constant and a table's landings live in arenas this
    /// door does not reach, and a record is what a call enters rather than
    /// something a step holds — a replacement that turned some other step
    /// into a call would inherit a branch's destination and reach the wrong
    /// body.
    fn replace(&mut self, site: Site, opcode: &OpCode<'_>) -> FormatResult<()> {
        let Some(body) = self.body_at(site.record) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        let window = Window {
            first: body.first,
            count: body.count,
        };
        let (Some(at), Some(stands)) =
            (self.standing(body, site.index), self.stands(body))
        else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        let Some(held) = self.steps_mut().get_mut(at) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        let prior = (held.opcode, held.target_index, held.target_offset);
        held.opcode = opcode.opcode();
        self::written(Writing {
            held,
            opcode,
            window,
        })?;
        if prior != (held.opcode, held.target_index, held.target_offset) {
            held.address_resolved =
                held.opcode == ::polyasm_format::executable::Opcode::Xpcadd;
        }
        // The row handed in states its landing in the numbering this door
        // answers, which counts the standing steps; `written` rebased it
        // against the arena, which still holds the removed ones. The two part
        // by exactly the rows a pass took out, so the arena index is taken
        // from the same list `Program::at` states landings in.
        let Some(held) = self.steps_mut().get_mut(at) else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        let Some(landing) = held.target else {
            return Ok(());
        };
        let Some(ordinal) = landing
            .checked_sub(window.first)
            .and_then(|ordinal| usize::try_from(ordinal).ok())
        else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        let Some(rebased) = stands.get(ordinal).copied() else {
            return Err(Error::module(ErrorKind::InvalidSection));
        };
        held.target = Some(rebased);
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
    fn stage(&mut self, _site: Site, _opcode: &OpCode<'_>) -> FormatResult<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    #[inline]
    fn commit(&mut self) -> FormatResult<()> {
        Ok(())
    }

    #[inline]
    fn constants(&self) -> &[u8] {
        self.data()
    }
}

/// What one row hands over that a [`Step`] has no field for.
///
/// Three sources, and every one of them lands in an arena or in a second
/// resolution rather than in the step itself: a wide immediate, a jump
/// table's arms, and the record a direct call enters. Named fields and not a
/// tuple, because two of the three are numbers and the third is a slice, and
/// the wide immediate and the callee would otherwise be told apart by
/// position alone.
struct Carried<'a> {
    /// The hundred-and-twenty-eight-bit immediate the row names.
    ///
    /// What a row that names none leaves here is never stored:
    /// [`Bodies::push_mask`] asks the registry before it pushes, exactly as
    /// [`Bodies::mask_of`] asks it before it indexes.
    mask: u128,

    /// The landings a jump table holds, record-local.
    ///
    /// Borrowed from the program being read, and pushed into this arena in
    /// the numbering it arrives in, because that is the numbering
    /// [`Bodies::table`] holds and the numbering [`Program::at`] lends back.
    arms: &'a [Option<u32>],

    /// The record a direct call enters, absent where the row is no call.
    ///
    /// An ordinal and not a step, so it cannot be resolved until every body
    /// is in: a call names a record and the record's first step is not known
    /// while the record is still being read.
    callee: Option<u32>,
}

/// One instruction being read into a fresh step and what stands beside it.
///
/// A struct and not four arguments. `held` and `window` are the two the order
/// mattered most for: the call site's own name for the record window is
/// `held`, so an argument list put one binding called `held` in the slot
/// meant for the other, and both slots would still have type-checked on the
/// day either type became the other's.
struct Reading<'a, 'reader> {
    /// The arenas and second resolutions the row hands over.
    carried: &'reader mut Carried<'a>,
    /// The step the row is read into.
    held: &'reader mut Step,
    /// The row being read.
    opcode: &'reader OpCode<'a>,
    /// The record the row stands in, which every landing is rebased against.
    window: Window,
}

/// One instruction being written back over the step already at a site.
///
/// A struct for the reason [`Reading`] is one, and separate from it because
/// this door reaches no arena: three of the format's sources have nowhere to
/// land here and every one of them refuses.
struct Writing<'a, 'writer> {
    /// The step being written over.
    held: &'writer mut Step,
    /// The row being written.
    opcode: &'writer OpCode<'a>,
    /// The record the row stands in, which every landing is rebased against.
    window: Window,
}

/// Reads one operand into the field of a step, or the arena, that holds it.
///
/// The source column of [`::polyasm_format::signature`], read the way in.
/// One rule per source and none per row, so a row joining the registry is
/// read without a word here.
///
/// Every source lands somewhere and none is dropped. That is what separates
/// this from [`written_operand`], which refuses three of them: a plugin
/// rewriting one instruction in place may not reach the arenas or turn a step
/// into a call, and a door reading a whole program has to carry all three or
/// it is reading a different program from the one it was handed.
///
/// `(address)` and `(target)` land in the same field of a step and are read
/// two different ways, which is the whole reason the format split them. A
/// target is a displacement and is rebased against the record that spells it;
/// an address is what a linker already resolved and is carried through
/// untouched. Rebasing one would turn `Xpcadd`'s address into a step ordinal
/// of its own body, and the rebasing refuses loudly for an address that lands
/// outside the record — so the row that took a record's address was read as a
/// transfer to somewhere or refused outright, depending only on how far away
/// the linker had put it.
macro_rules! read_operand {
    ($held:ident $carried:ident $window:ident $c:ident $p:ident (spill_slot)) => {
        $held.aux = u32::from($c.$p.index);
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident
        (register $slot:literal)) => {
        $held.regs[$slot] = Some($c.$p.register);
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident (signed)) => {
        $held.immediate = i64::from($c.$p);
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident
        (unsigned)) => {
        $held.aux = u32::from($c.$p);
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident (extent)) => {
        $held.immediate =
            i64::from($c.$p.map_or(0, ::core::num::NonZeroU32::get));
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident (step)) => {
        $held.step = $c.$p;
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident (pc)) => {
        $held.pc = $c.$p;
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident (target)) => {
        let Some(landing) =
            self::program_target($crate::analysis::steps::Rebasing {
                index: Some($c.$p),
                window: $window,
            })
        else {
            bail!(
                InvalidData,
                "a transfer lands outside the record that makes it"
            )
        };
        $held.target = Some(landing);
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident (address)) => {
        $held.address = $c.$p;
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident
        (target_index)) => {
        $held.target_index = $c.$p;
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident
        (target_offset)) => {
        $held.target_offset = $c.$p;
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident (record)) => {
        $carried.callee = Some($c.$p);
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident (wide)) => {
        $carried.mask = $c.$p;
    };
    ($held:ident $carried:ident $window:ident $c:ident $p:ident (arms)) => {
        $carried.arms = $c.$p;
    };
}

/// Reads one row's operands, off that row's own signature.
macro_rules! read_row {
    ([$held:ident $carried:ident $window:ident $c:ident] $name:ident
        [$($banks:tt)*]
        [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),*]) => {{
        $(read_operand!($held $carried $window $c $parameter $source);)*
        Ok(())
    }};
}

/// Reads every row of the registry, one match arm each.
macro_rules! reading {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        /// Reads one instruction into a fresh step and what stands beside it.
        ///
        /// One arm per registry row and no `_`, so a row added to the
        /// registry is a compile error here rather than a step opened with
        /// every operand of the row it names left blank.
        fn read(reading: Reading<'_, '_>) -> Result<()> {
            let Reading {
                carried,
                held,
                opcode,
                window,
            } = reading;
            match opcode {
                $(OpCode::$name(_row) =>
                    ::polyasm_format::operand_signature! {
                        [read_row] [held carried window _row] [$banks]
                        $name $layout $(($named))?
                        $([$family $($declared)*])?
                    },)+
            }
        }
    };
}

::polyasm_format::opcode_registry!(reading);

/// Writes one instruction's operands over the step held at a site.
///
/// One arm per **source** and none per row. `polyasm-format` says which field
/// of a decoded step each operand was read into, and this says which field of
/// a held step it is written back to, so a row joining the registry is
/// written back without a word here.
///
/// Three sources refuse rather than being dropped. A wide constant and a
/// table's landings live in arenas this door does not reach, and a record is
/// what a call *enters* rather than something a step holds: a replacement
/// that turned some other step into a call would inherit a branch's
/// destination and reach the wrong body. Dropping any of the three would let
/// a plugin believe it had rewritten a shuffle's mask while the mask stood.
///
/// Every arm **answers** a [`FormatResult`] rather than returning out of the
/// row that expanded it. The refusing three used to expand to `return`, which
/// made the row's own trailing `Ok(())` dead code in exactly the eleven
/// registry rows that carry one of the three — `Call`, `Call1` through
/// `Call4`, `BrTable32`, `Vconst128`, `VShuffle`, and `VectorShuffle8X128`,
/// `X256` and `X512` — and those eleven expansions were the eleven
/// `unreachable expression` warnings this file carried. In all eleven the
/// refusing source is the row's **last** operand, so answering instead of
/// returning writes back exactly what returning wrote back and refuses on
/// exactly the same rows.
macro_rules! written_operand {
    ($held:ident $window:ident $c:ident $p:ident (spill_slot)) => {{
        $held.aux = u32::from($c.$p.index);
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (register $slot:literal)) => {{
        $held.regs[$slot] = Some($c.$p.register);
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (signed)) => {{
        $held.immediate = i64::from($c.$p);
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (unsigned)) => {{
        $held.aux = u32::from($c.$p);
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (extent)) => {{
        $held.immediate =
            i64::from($c.$p.map_or(0, ::core::num::NonZeroU32::get));
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (step)) => {{
        $held.step = $c.$p;
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (pc)) => {{
        $held.pc = $c.$p;
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (target)) => {{
        $held.target =
            self::program_target($crate::analysis::steps::Rebasing {
                index: Some($c.$p),
                window: $window,
            });
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (address)) => {{
        $held.address = $c.$p;
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (target_index)) => {{
        $held.target_index = $c.$p;
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (target_offset)) => {{
        $held.target_offset = $c.$p;
        Ok(())
    }};
    ($held:ident $window:ident $c:ident $p:ident (record)) => {
        Err(Error::module(ErrorKind::InvalidSection))
    };
    ($held:ident $window:ident $c:ident $p:ident (wide)) => {
        Err(Error::module(ErrorKind::InvalidSection))
    };
    ($held:ident $window:ident $c:ident $p:ident (arms)) => {
        Err(Error::module(ErrorKind::InvalidSection))
    };
}

/// Writes one row's operands, read off that row's own signature.
///
/// The row's answer is the first refusal any of its operands answered, held
/// by [`Result::and`], which takes the earlier `Err` and otherwise takes the
/// later answer. `and` is not lazy, so every operand of the row is written
/// whether or not one before it refused — which is what the `return` this
/// replaced already did, since the opcode itself is written over the step
/// before any operand is read.
macro_rules! written_row {
    ([$held:ident $window:ident $c:ident] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),*]) => {{
        let answered: FormatResult<()> = Ok(());
        $(
            let answered = answered
                .and(written_operand!($held $window $c $parameter $source));
        )*
        answered
    }};
}

/// Writes every row of the registry, one match arm each.
macro_rules! writing {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        /// Writes one instruction over the step held at a site.
        ///
        /// One arm per registry row and no `_`, so a row added to the
        /// registry is a compile error here rather than a replacement that
        /// silently changed nothing.
        fn written(writing: Writing<'_, '_>) -> FormatResult<()> {
            let Writing {
                held,
                opcode,
                window,
            } = writing;
            match opcode {
                $(OpCode::$name(_carried) =>
                    ::polyasm_format::operand_signature! {
                        [written_row] [held window _carried] [$banks]
                        $name $layout $(($named))?
                        $([$family $($declared)*])?
                    },)+
            }
        }
    };
}

::polyasm_format::opcode_registry!(writing);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Capabilities, Counting,
        analysis::{
            recording::{Directive, RecordingMachine},
            steps::{Rewriting, Rewritten},
        },
        rows::Issue,
        walk::{self, Shape},
    };
    use ::polyasm_format::{
        bank::IntegerFile,
        executable::Opcode,
        ir::Attributes,
        operands::carried,
        register::{Banked, Register},
    };

    struct RelocationProgram;

    impl Program for RelocationProgram {
        fn entry(&self) -> Option<u32> {
            Some(0)
        }

        fn records(&self) -> u32 {
            1
        }

        fn record(&self, ordinal: u32) -> Option<Record> {
            (ordinal == 0).then_some(Record {
                ordinal,
                steps: 2,
                pc: 0,
                code_size: 20,
                answers: Some(0),
            })
        }

        fn record_name(&self, ordinal: u32) -> &str {
            if ordinal == 0 { "relocations" } else { "" }
        }

        fn attributes(&self, _record: u32) -> Attributes {
            Attributes::NONE
        }

        fn length(&self, record: u32) -> u32 {
            if record == 0 { 2 } else { 0 }
        }

        fn at(&self, site: Site) -> Option<OpCode<'_>> {
            if site.record != 0 {
                return None;
            }
            match site.index {
                0 => Some(OpCode::DataAddress(carried::DataAddress {
                    into: Banked {
                        register: Register::R2,
                        file: IntegerFile,
                    },
                    target_index: 17,
                    target_offset: 29,
                })),
                1 => Some(OpCode::FunctionAddress(carried::FunctionAddress {
                    into: Banked {
                        register: Register::R4,
                        file: IntegerFile,
                    },
                    target_index: 31,
                    target_offset: 43,
                })),
                _ => None,
            }
        }

        fn callee(&self, _site: Site) -> Option<u32> {
            None
        }

        fn counter(&self, site: Site) -> Option<u32> {
            (site.record == 0 && site.index < 2).then_some(site.index)
        }

        fn replace(
            &mut self,
            _site: Site,
            _opcode: &OpCode<'_>,
        ) -> FormatResult<()> {
            Err(Error::module(ErrorKind::InvalidSection))
        }

        fn stage(
            &mut self,
            _site: Site,
            _opcode: &OpCode<'_>,
        ) -> FormatResult<()> {
            Err(Error::module(ErrorKind::InvalidSection))
        }

        fn commit(&mut self) -> FormatResult<()> {
            Ok(())
        }

        fn constants(&self) -> &[u8] {
            &[]
        }
    }

    #[test]
    fn relocation_coordinates_survive_read_write_rewrite_and_issue() {
        let mut bodies = Bodies::from_ir(&RelocationProgram)
            .expect("relocation rows open through the analysis IR");

        let Some(OpCode::DataAddress(data)) = Program::at(
            &bodies,
            Site {
                record: 0,
                index: 0,
            },
        ) else {
            panic!("the data relocation changed rows")
        };
        assert_eq!(data.target_index, 17);
        assert_eq!(data.target_offset, 29);

        let Some(OpCode::FunctionAddress(function)) = Program::at(
            &bodies,
            Site {
                record: 0,
                index: 1,
            },
        ) else {
            panic!("the function relocation changed rows")
        };
        assert_eq!(function.target_index, 31);
        assert_eq!(function.target_offset, 43);

        let replaced = OpCode::DataAddress(carried::DataAddress {
            into: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            target_index: 101,
            target_offset: 202,
        });
        Program::replace(
            &mut bodies,
            Site {
                record: 0,
                index: 0,
            },
            &replaced,
        )
        .expect("the data relocation writes back");

        bodies.rewrite(&Rewriting {
            index: 1,
            into: Rewritten {
                opcode: Opcode::FunctionAddress,
                regs: [Some(Register::R5), None, None, None, None, None],
                immediate: 0,
                aux: 0,
                target_index: 303,
                target_offset: 404,
                step: 0,
            },
        });

        let data_step = &bodies.steps()[0];
        let data_issue = Issue {
            opcode: data_step.opcode,
            registers: data_step.regs,
            immediate: data_step.immediate,
            aux: data_step.aux,
            target_index: data_step.target_index,
            target_offset: data_step.target_offset,
            step: data_step.step,
            wide: None,
            site: data_step.pc,
            target: None,
            record: None,
            address: data_step.address,
        };
        assert_eq!(crate::rows::operand!(data_issue[u32](target_index)), 101,);
        assert_eq!(crate::rows::operand!(data_issue[u32](target_offset)), 202,);

        let function_step = &bodies.steps()[1];
        let function_issue = Issue {
            opcode: function_step.opcode,
            registers: function_step.regs,
            immediate: function_step.immediate,
            aux: function_step.aux,
            target_index: function_step.target_index,
            target_offset: function_step.target_offset,
            step: function_step.step,
            wide: None,
            site: function_step.pc,
            target: None,
            record: None,
            address: function_step.address,
        };
        assert_eq!(
            crate::rows::operand!(function_issue[u32](target_index)),
            303,
        );
        assert_eq!(
            crate::rows::operand!(function_issue[u32](target_offset)),
            404,
        );

        let mut recorder = RecordingMachine::<32>::default();
        recorder.capabilities = Capabilities::NATIVE;
        let mut scratch: Vec<(u32, Shape)> = Vec::new();
        let body = &bodies.bodies()[0];
        walk::direct(walk::Directing {
            bodies: &bodies,
            body,
            plugin: &(),
            machine: &mut recorder,
            scratch: &mut scratch,
            placed: &[],
            here: 0,
            forwarding: true,
            widening: true,
            turning: true,
            ending: true,
        })
        .expect("both relocation rows issue through the walk");

        assert_eq!(
            recorder.record(0),
            Some(
                [
                    Directive::DataAddress(
                        ::polyasm_format::operands::DataAddress {
                            into: Banked {
                                register: Register::R3,
                                file: IntegerFile
                            },
                            target_index: 101,
                            target_offset: 202,
                        }
                    ),
                    Directive::FunctionAddress(
                        ::polyasm_format::operands::FunctionAddress {
                            into: Banked {
                                register: Register::R5,
                                file: IntegerFile
                            },
                            target_index: 303,
                            target_offset: 404,
                        }
                    ),
                ]
                .as_slice(),
            ),
        );
    }

    struct DedicatedHostProgram;

    impl Program for DedicatedHostProgram {
        fn entry(&self) -> Option<u32> {
            Some(0)
        }

        fn records(&self) -> u32 {
            1
        }

        fn record(&self, ordinal: u32) -> Option<Record> {
            (ordinal == 0).then_some(Record {
                ordinal,
                steps: 6,
                pc: 0,
                code_size: 32,
                answers: Some(0),
            })
        }

        fn record_name(&self, ordinal: u32) -> &str {
            if ordinal == 0 { "dedicated-host" } else { "" }
        }

        fn attributes(&self, _record: u32) -> Attributes {
            Attributes::NONE
        }

        fn length(&self, record: u32) -> u32 {
            if record == 0 { 6 } else { 0 }
        }

        fn at(&self, site: Site) -> Option<OpCode<'_>> {
            if site.record != 0 {
                return None;
            }
            let integer = |register| Banked {
                register,
                file: IntegerFile,
            };
            match site.index {
                0 => Some(OpCode::EpipeRunHost(carried::EpipeRunHost {
                    answer: integer(Register::R0),
                    return_slot: integer(Register::R1),
                    command_pointer: integer(Register::R2),
                    command_length: integer(Register::R3),
                })),
                1 => Some(OpCode::RuntimeWorkRead(carried::RuntimeWorkRead {
                    answer: integer(Register::R4),
                })),
                2 => {
                    Some(OpCode::RuntimeWorkAbort(carried::RuntimeWorkAbort {
                        target: integer(Register::R5),
                    }))
                }
                3 => Some(OpCode::RuntimeWorkWake(carried::RuntimeWorkWake {
                    target: integer(Register::R6),
                })),
                4 => Some(OpCode::RuntimeWorkWakeCurrent(
                    carried::RuntimeWorkWakeCurrent {},
                )),
                5 => Some(OpCode::Ret(carried::Ret {})),
                _ => None,
            }
        }

        fn callee(&self, _site: Site) -> Option<u32> {
            None
        }

        fn counter(&self, site: Site) -> Option<u32> {
            (site.record == 0 && site.index < 6).then_some(site.index)
        }

        fn replace(
            &mut self,
            _site: Site,
            _opcode: &OpCode<'_>,
        ) -> FormatResult<()> {
            Err(Error::module(ErrorKind::InvalidSection))
        }

        fn stage(
            &mut self,
            _site: Site,
            _opcode: &OpCode<'_>,
        ) -> FormatResult<()> {
            Err(Error::module(ErrorKind::InvalidSection))
        }

        fn commit(&mut self) -> FormatResult<()> {
            Ok(())
        }

        fn constants(&self) -> &[u8] {
            &[]
        }
    }

    #[test]
    fn dedicated_host_rows_keep_independent_shapes_and_calls() {
        let bodies = Bodies::from_ir(&DedicatedHostProgram)
            .expect("dedicated host rows open through the analysis IR");
        let body = &bodies.bodies()[0];
        let mut plan: Vec<(u32, Shape)> = Vec::new();
        walk::plan(walk::Planning {
            bodies: &bodies,
            body,
            plugin: &(),
            capabilities: &Capabilities::NATIVE,
            plan: &mut plan,
            ending: true,
        })
        .expect("dedicated host rows each acquire a shape");

        assert_eq!(
            plan.iter().map(|(_, shape)| *shape).collect::<Vec<_>>(),
            [
                Shape::EpipeRunHost,
                Shape::RuntimeWorkRead,
                Shape::RuntimeWorkAbort,
                Shape::RuntimeWorkWake,
                Shape::RuntimeWorkWakeCurrent,
                Shape::Return,
            ],
        );
        for step in &bodies.window(body)[..5] {
            assert!(step.transfers());
            assert!(!step.reads_target());
        }
        let demands = walk::demands(&walk::Demanding {
            bodies: &bodies,
            body,
            plugin: &(),
            requested: Attributes::NONE,
        });
        assert!(
            demands
                .needs
                .contains(::polytime_core::placement::Needs::HOST_CALL)
        );
        assert!(
            !demands
                .needs
                .contains(::polytime_core::placement::Needs::INDIRECT_CALL)
        );

        let mut recorder = RecordingMachine::<32> {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        let mut scratch: Vec<(u32, Shape)> = Vec::new();
        walk::direct(walk::Directing {
            bodies: &bodies,
            body,
            plugin: &(),
            machine: &mut recorder,
            scratch: &mut scratch,
            placed: &[],
            here: 0,
            forwarding: true,
            widening: true,
            turning: true,
            ending: true,
        })
        .expect("dedicated host rows issue independently");
        assert_eq!(
            recorder
                .record(0)
                .expect("the dedicated host record was recorded")
                .iter()
                .filter_map(|directive| match directive {
                    Directive::Directed { opcode, .. } => Some(*opcode),
                    Directive::DataAddress(..) => Some(Opcode::DataAddress),
                    Directive::FunctionAddress(..) =>
                        Some(Opcode::FunctionAddress),
                    Directive::Label { .. }
                    | Directive::Foreign { .. }
                    | Directive::Trap { .. }
                    | Directive::PacketDataLoad8Abs(..)
                    | Directive::PacketDataLoad16BeAbs(..)
                    | Directive::PacketDataLoad32BeAbs(..)
                    | Directive::PacketDataLoad8Ind(..)
                    | Directive::PacketDataLoad16BeInd(..)
                    | Directive::PacketDataLoad32BeInd(..)
                    | Directive::PacketMacLoad8Abs(..)
                    | Directive::PacketMacLoad16BeAbs(..)
                    | Directive::PacketMacLoad32BeAbs(..)
                    | Directive::PacketMacLoad8Ind(..)
                    | Directive::PacketMacLoad16BeInd(..)
                    | Directive::PacketMacLoad32BeInd(..)
                    | Directive::PacketNetworkLoad8Abs(..)
                    | Directive::PacketNetworkLoad16BeAbs(..)
                    | Directive::PacketNetworkLoad32BeAbs(..)
                    | Directive::PacketNetworkLoad8Ind(..)
                    | Directive::PacketNetworkLoad16BeInd(..)
                    | Directive::PacketNetworkLoad32BeInd(..)
                    | Directive::PacketDataStart(..)
                    | Directive::PacketDataEnd(..)
                    | Directive::XSpill64(..)
                    | Directive::XRestore64(..)
                    | Directive::PacketDataRange(..) => None,
                })
                .collect::<Vec<_>>(),
            [
                Opcode::EpipeRunHost,
                Opcode::RuntimeWorkRead,
                Opcode::RuntimeWorkAbort,
                Opcode::RuntimeWorkWake,
                Opcode::RuntimeWorkWakeCurrent,
                Opcode::Ret,
            ],
        );

        let mut counter = Counting {
            capabilities: Capabilities::NATIVE,
            ..Default::default()
        };
        let mut counted_scratch: Vec<(u32, Shape)> = Vec::new();
        let counted = walk::direct(walk::Directing {
            bodies: &bodies,
            body,
            plugin: &(),
            machine: &mut counter,
            scratch: &mut counted_scratch,
            placed: &[],
            here: 0,
            forwarding: true,
            widening: true,
            turning: true,
            ending: true,
        })
        .expect("dedicated host rows are counted independently");
        assert_eq!(counted, 6);
        assert_eq!(counter.directives(), 6);
    }
}
