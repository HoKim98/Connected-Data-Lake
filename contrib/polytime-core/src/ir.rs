//! One finished `.poly` container, read as the [`Program`] it spells.
//!
//! # Why it is shared
//!
//! A frontend that produces a container is the common case, not a
//! special one: selection lays out the frame, allocates the register set and
//! emits through `polyasm-format`'s own encoders, so by the time a translation
//! finishes the bytes exist. The design names exactly that case (such a
//! frontend answers a type that wraps the bytes), and every frontend in that
//! position needs the same type. It lives here rather than in any one of them
//! because a second copy would be a second reading of the container format, and
//! the two would drift.
//!
//! This crate is where it costs nothing to put: it depends on
//! `polyasm-format` for the container and on this crate's own `portable` for
//! the loader, and every frontend depends on this crate, so no frontend
//! takes a new dependency to reach it.
//!
//! # Why it links
//!
//! A transfer's target is a relocation until it is linked, so an unlinked
//! record carrying a call decodes to nothing a reader can follow. Linking is
//! therefore part of answering a program rather than something a loader adds
//! afterwards, and it is why an image that names no entry is refused here, the
//! same refusal a loader would raise later and further from the cause.
//!
//! The link and the decode are the loader's own, so what this answers is what
//! the runtime would see, and no second opinion about it. That is the
//! whole reason the type belongs beside the loader's crate graph and not
//! inside a frontend.
//!
//! # Why it also holds the decoded form
//!
//! A plugin reads steps and a placement reads records, and neither should pay
//! to decode a container the image build decodes once. So the bytes are kept
//! for the identity path and the linked, decoded form is kept beside them for
//! everyone else. Decoding happens once, when the image is built, rather than
//! on every query.
//!
//! # Why it refuses to be rewritten
//!
//! The steps here are a reading of bytes that are laid out: a record's
//! program counters, its `code_size` and every relocation in it are settled
//! when the container is encoded. Inserting a step would invalidate all three,
//! and this type has no way to re-encode. The design provides for that (a
//! fixed-arena implementation refuses at [`Program::stage`]), so a rewriting
//! plugin meets a refusal, and never an image that is half rewritten.

use crate::portable::{decode::decode, link::link};
use ::alloc::{string::String, vec::Vec};
use ::polyasm_format::{
    error::{Error, ErrorKind},
    ir::{Program, Record, STEP_REGISTERS, Step},
    register::Register,
    result::Result as WireResult,
};
use ::wasm_direct_core::primitive::Primitive;

use crate::Result;

/// One finished PolyASM image, as bytes and as the program they spell.
#[derive(Clone, Debug, Default)]
pub struct Image {
    /// The container exactly as it is encoded.
    ///
    /// Kept whole rather than rebuilt on demand because this is the identity
    /// path: a PolyASM machine takes these bytes unchanged.
    bytes: Vec<u8>,

    /// The read-only data the linker placed.
    constants: Vec<u8>,

    /// The record a run of this image begins at, absent where the container
    /// header named no entry.
    entry: Option<u32>,

    /// Where each record's steps begin in [`Image::steps`].
    ///
    /// Held beside the records because [`Record`] carries a program counter
    /// and no index, and a reader asking for one step should not have
    /// to search for the record that holds it.
    firsts: Vec<u32>,

    /// The linker name of each record, in ordinal order.
    names: Vec<String>,

    /// Every record, in ordinal order.
    records: Vec<Record>,

    /// Every record's steps, end to end in ordinal order.
    steps: Vec<Step>,

    /// The record each call step enters, parallel to [`Image::steps`].
    ///
    /// Held apart from the step for the reason [`Program::callee`] exists at
    /// all: a target is an index within its own record, so a destination that
    /// leaves the record has nowhere to sit in a [`Step`] and is dropped by
    /// the decode that narrows it. This is where it is kept instead, so a
    /// machine walking this image can still spell a call.
    callees: Vec<Option<u32>>,

    /// The jump-table arms each step names, parallel to [`Image::steps`],
    /// as indices *within the record that holds the step*.
    ///
    /// Held apart from the step because a table is the one operand whose
    /// length belongs to the program rather than to the opcode, and folding
    /// it into [`Step`] would make every step as large as the widest table.
    ///
    /// Rebased by [`local_target`] on the way in, for the same reason
    /// [`Step::target`] is: the decoder resolves an arm to a program-wide
    /// index, and handing that straight through would name a step of some
    /// other record. An arm that cannot be rebased is `None`.
    tables: Vec<Vec<Option<u32>>>,

    /// The wide immediate each step carries, parallel to [`Image::steps`].
    ///
    /// Held apart from the step for the reason the tables are: a lane order
    /// is a hundred and twenty-eight bits and three rows of the registry
    /// carry one, so widening [`Step`] to hold it would cost every step in
    /// every program the width of an operand almost none of them name.
    ///
    /// A step whose schema names no order keeps zero here and is never asked:
    /// zero is a lane order and not an absence, so what tells the two apart
    /// is the schema and never the value.
    masks: Vec<u128>,
}

/// Rebases a resolved program-wide step index onto the record that holds it.
///
/// [`Step::target`] is an index *into the record*, not into the program, so a
/// transfer decoded as an absolute index has to have the record's own start
/// subtracted before it is stored. Handing the absolute index straight through
/// names a step in some other record, and every plugin that follows a branch
/// would follow it to the wrong place.
///
/// Anything that cannot be rebased answers `None`: no resolution at all, a
/// target below the record's start, or one past its last step. Those are the
/// same three refusals `polytime-portable` makes when it builds its own view,
/// and the two must agree or a program read through this type would disagree
/// with the same program read through the loader.
fn local_target(resolved: Option<u32>, first: u32, count: u32) -> Option<u32> {
    let local = resolved?.checked_sub(first)?;
    (local < count).then_some(local)
}

impl Image {
    /// Reads one finished container back into the program it spells.
    ///
    /// The linking and decoding are the loader's own, so what this answers is
    /// what the runtime would see, and no second opinion about it.
    ///
    /// The envelope is read the loader's way too, which it was not. Taking the
    /// payload and looking for a section table in it reads only a container
    /// whose payload begins with that table, and a source-language artifact
    /// writes its domain records ahead of it; every guest a real compilation
    /// produced was therefore refused here as `InvalidData` while the loader
    /// opened the same bytes. That is the second opinion the sentence above
    /// says there is none of, and it was three lines below the sentence.
    ///
    /// `heap_end` is the extent the heap boundary records are placed against,
    /// and it is asked for rather than assumed for the same reason
    /// `Runtime::image` asks for it: the two names are placed by a linker and
    /// nobody else knows what they are placed against. It was `None` here,
    /// and `None` is not a permissive default but a refusal: an image
    /// carrying either boundary record is turned away, which is every image a
    /// frontend of this tree emits for a guest that reaches its allocator.
    /// The read-back this constructor exists for therefore refused exactly the
    /// modules it was written to walk, and said `invalid data` while doing it.
    ///
    /// A caller that lends no memory still knows the extent it compiled
    /// against, and that is what it hands: a frontend states
    /// `options.memory_bytes`, which is the linear memory the image it just
    /// wrote asks for. That is not the header's own claim being trusted --
    /// nothing here reads `Header::memory_bytes` -- it is the caller stating
    /// what it built, which is the one thing it can answer for.
    ///
    /// An image carrying no boundary record is placed the same either way,
    /// so a caller that has genuinely nothing to state may still say so.
    pub fn new(bytes: Vec<u8>, heap_end: Option<u64>) -> Result<Self> {
        let Ok(crate::portable::container::ExecutableContainer {
            header,
            sections,
        }) = crate::portable::container::decode(&bytes)
        else {
            refuse!(InvalidData, "not a container")
        };
        let linked = match link(&sections, header, heap_end) {
            Err(error) => {
                refuse!(InvalidData, "the image does not link: {error}")
            }
            Ok(linked) => linked,
        };
        let raw = linked.functions;
        let constants = linked.data;
        let program = match decode(&raw) {
            Err(error) => {
                refuse!(InvalidData, "the image does not decode: {error}")
            }
            Ok(program) => program,
        };

        let mut image = Self {
            constants,
            entry: header.entry(),
            ..Self::default()
        };
        for held in &raw {
            let ordinal = held.record;
            let Some(function) = program.function_by_record(ordinal) else {
                refuse!(InvalidData, "a record decoded to no body");
            };
            let Ok(first) = u32::try_from(image.steps.len()) else {
                refuse!(
                    OutOfMemory,
                    "an image carries more steps than a program"
                );
            };
            let count = function.count;
            for step in 0..count {
                let Some(decoded) = function
                    .first
                    .checked_add(step)
                    .and_then(|at| program.at(at))
                else {
                    refuse!(
                        InvalidData,
                        "a record names a step it has not got"
                    );
                };
                let mut registers = [Register::ZERO; STEP_REGISTERS];
                for (slot, value) in
                    registers.iter_mut().zip(decoded.regs.iter())
                {
                    *slot = Register::new(*value);
                }
                let callee = program.callee(ordinal, step);
                image.steps.push(Step {
                    opcode: decoded.opcode,
                    registers,
                    immediate: decoded.immediate,
                    auxiliary: decoded.aux,
                    mask: decoded.mask,
                    target: local_target(
                        decoded.target_index,
                        function.first,
                        function.count,
                    ),
                    callee,
                    pc: decoded.pc,
                });
                image.tables.push(
                    decoded
                        .targets
                        .iter()
                        .map(|arm| {
                            local_target(
                                Some(*arm),
                                function.first,
                                function.count,
                            )
                        })
                        .collect(),
                );
                image.masks.push(decoded.mask);
                image.callees.push(callee);
            }
            image.records.push(Record {
                ordinal,
                steps: count,
                pc: held.start,
                code_size: held.code_size,
            });
            image.firsts.push(first);
            image.names.push(held.name.clone());
        }
        image.bytes = bytes;
        Ok(image)
    }

    /// Answers where one record's steps begin.
    #[inline]
    fn first(&self, record: u32) -> Option<usize> {
        usize::try_from(record)
            .ok()
            .and_then(|record| self.firsts.get(record))
            .and_then(|first| usize::try_from(*first).ok())
    }
}

impl Program for Image {
    /// Answers the record the image is entered through.
    #[inline]
    fn entry(&self) -> Option<u32> {
        self.entry
    }

    /// Answers how many records the image defines.
    #[inline]
    fn records(&self) -> u32 {
        u32::from_usize_or_max(self.records.len())
    }

    /// Answers one record by ordinal.
    #[inline]
    fn record(&self, ordinal: u32) -> Option<Record> {
        usize::try_from(ordinal)
            .ok()
            .and_then(|ordinal| self.records.get(ordinal))
            .copied()
    }

    /// Answers one record's linker name.
    ///
    /// An ordinal past the end answers the empty name rather than refusing,
    /// because a name is used for diagnosis and a diagnostic that panics is
    /// worse than one that says nothing.
    #[inline]
    fn record_name(&self, ordinal: u32) -> &str {
        usize::try_from(ordinal)
            .ok()
            .and_then(|ordinal| self.names.get(ordinal))
            .map(String::as_str)
            .unwrap_or_default()
    }

    /// Answers how many steps one record carries.
    #[inline]
    fn steps(&self, record: u32) -> u32 {
        self.record(record)
            .map(|held| held.steps)
            .unwrap_or_default()
    }

    /// Answers one step of one record.
    fn step(&self, record: u32, index: u32) -> Option<Step> {
        let first = self.first(record)?;
        let count = self.record(record)?.steps;
        if index >= count {
            return None;
        }
        let index = usize::try_from(index).ok()?;
        self.steps.get(first.checked_add(index)?).copied()
    }

    /// Answers the record one call step enters.
    ///
    /// Read off the table the decode filled when this image is built, so it
    /// costs one index and agrees with every other answer here by
    /// construction. A step that is not a call, and an index naming no step,
    /// both answer `None`.
    #[inline]
    fn callee(&self, record: u32, index: u32) -> Option<u32> {
        let first = self.first(record)?;
        let count = self.record(record)?.steps;
        if index >= count {
            return None;
        }
        let index = usize::try_from(index).ok()?;
        self.callees
            .get(first.checked_add(index)?)
            .copied()
            .flatten()
    }

    /// Refuses to replace a step.
    ///
    /// The bytes are laid out, so every program counter and relocation in
    /// them is settled; this type cannot re-encode and will not pretend to.
    /// The refusal is `LimitExceeded` because that is what a fixed arena has
    /// to say: there is no room, and there never will be.
    #[inline]
    fn replace_step(
        &mut self,
        _record: u32,
        _index: u32,
        _step: Step,
    ) -> WireResult<()> {
        Err(Error::module(ErrorKind::LimitExceeded))
    }

    /// Refuses to stage a step, for the same reason as
    /// [`Program::replace_step`].
    #[inline]
    fn stage(
        &mut self,
        _record: u32,
        _index: u32,
        _step: Step,
    ) -> WireResult<()> {
        Err(Error::module(ErrorKind::LimitExceeded))
    }

    /// Answers `Ok`, because nothing is ever staged.
    #[inline]
    fn commit(&mut self) -> WireResult<()> {
        Ok(())
    }

    /// Copies the jump-table arms one step names, answering how many there
    /// are.
    fn table(
        &self,
        record: u32,
        index: u32,
        arms: &mut [Option<u32>],
    ) -> usize {
        let Some(first) = self.first(record) else {
            return 0;
        };
        let Ok(index) = usize::try_from(index) else {
            return 0;
        };
        let Some(held) = first
            .checked_add(index)
            .and_then(|offset| self.tables.get(offset))
        else {
            return 0;
        };
        let taken = held.len().min(arms.len());
        let (Some(destination), Some(source)) =
            (arms.get_mut(..taken), held.get(..taken))
        else {
            return 0;
        };
        destination.copy_from_slice(source);
        held.len()
    }

    /// Answers the wide immediate one step carries.
    ///
    /// Read off the column the decode filled when this image is built, the
    /// way the jump-table arms beside it are, so the answer costs one index
    /// and agrees with the bytes by construction.
    ///
    /// An index naming no step answers zero, which is the same answer a step
    /// whose schema names no order gives. That is not the two being confused:
    /// a step naming no order is never asked, so the only reader who sees
    /// this zero is one asking about a step that does not exist.
    #[inline]
    fn mask(&self, record: u32, index: u32) -> u128 {
        let Some(first) = self.first(record) else {
            return 0;
        };
        let Ok(index) = usize::try_from(index) else {
            return 0;
        };
        first
            .checked_add(index)
            .and_then(|at| self.masks.get(at))
            .copied()
            .unwrap_or(0)
    }

    /// Answers the read-only data the image carries.
    #[inline]
    fn constants(&self) -> &[u8] {
        &self.constants
    }

    /// Answers the container unchanged.
    ///
    /// This is the identity path: a PolyASM machine takes these bytes without
    /// walking a single step, and that the path exists is what shows the trait
    /// carries the whole program, and no summary of it.
    #[inline]
    fn encoded(&self) -> Option<&[u8]> {
        Some(&self.bytes)
    }
}
