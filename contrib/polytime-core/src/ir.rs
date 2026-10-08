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
//! afterwards, and it is why an image that names no entry is stopped here, the
//! same stop a loader would raise later and further from the cause.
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
//! # Why it stays as written
//!
//! The steps here are a reading of bytes that are laid out: a record's
//! program counters, its `code_size` and every relocation in it are settled
//! when the container is encoded. Inserting a step would invalidate all three,
//! and this type has no way to re-encode. The design provides for that (a
//! fixed-arena implementation stops at [`Program::stage`]), so a rewriting
//! plugin meets a stop, and never an image that is half rewritten.

use crate::portable::{
    decode::decode,
    link::{Linkable, link},
};
use ::alloc::vec::Vec;
use ::polyasm_format::{
    error::{Error, ErrorKind},
    ir::{Attributes, Program, Record, Request, Site},
    operands::OpCode,
    result::Result as WireResult,
};
use ::wasm_direct_core::error::bail;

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
    ///
    /// The one answer the decoded program cannot give: a decoded program is
    /// entered wherever its lifecycle table says, and the single entry is a
    /// claim the container header makes about the whole file.
    entry: Option<u32>,

    /// The linked, decoded form of the same bytes.
    ///
    /// Every record question is answered from here and from nowhere else.
    /// Records, names, step counts and callees were each kept a second time
    /// beside this, rebuilt at construction from the very program that
    /// already answered them, and a second copy of an answer is a second
    /// answer: the copy indexed records by position and so read the wrong
    /// body for any image whose record numbers were not dense, while the
    /// program beside it read the right one.
    program: crate::portable::decode::Program,
}

/// One encoded container, and the extent it was built against.
///
/// The bytes and the extent stood as two parameters, and the extent is an
/// `Option<u64>` whose absence is a stop rather than a default, so a
/// caller that left it off did not get a permissive reading — it got an
/// image turned away. Named at the call, the omission is a field nobody
/// wrote and the compiler says so.
pub struct LinkedBytes {
    /// The container exactly as it is encoded.
    pub bytes: Vec<u8>,

    /// The extent the heap boundary records are placed against, and nothing
    /// where the caller states none.
    pub heap_end: Option<u64>,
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
    /// produced was therefore stopped here as `InvalidData` while the loader
    /// opened the same bytes. That is the second opinion the sentence above
    /// says there is none of, and it was three lines below the sentence.
    ///
    /// `heap_end` is the extent the heap boundary records are placed against,
    /// and it is asked for rather than assumed for the same reason
    /// `Runtime::image` asks for it: the two names are placed by a linker and
    /// nobody else knows what they are placed against. It was `None` here,
    /// and `None` is not a permissive default but a stop: an image
    /// carrying either boundary record is turned away, which is every image a
    /// frontend of this tree emits for a guest that reaches its allocator.
    /// The read-back this constructor exists for therefore stopped exactly the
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
    pub fn try_linked(image: LinkedBytes) -> Result<Self> {
        let LinkedBytes { bytes, heap_end } = image;
        let crate::portable::container::ExecutableContainer {
            header,
            sections,
        } = match crate::portable::container::decode(&bytes) {
            Err(error) => bail!(
                InvalidData,
                "the image is not a container: {error}, over {} bytes",
                bytes.len()
            ),
            Ok(container) => container,
        };
        let linked = match link(Linkable {
            sections: &sections,
            header,
            heap_end,
        }) {
            Err(error) => {
                bail!(InvalidData, "the image does not link: {error}")
            }
            Ok(linked) => linked,
        };
        let raw = linked.functions;
        let constants = linked.data;
        let program = match decode(&raw) {
            Err(error) => {
                bail!(InvalidData, "the image does not decode: {error}")
            }
            Ok(program) => program,
        };

        for held in &raw {
            if program.record(held.record).is_none() {
                bail!(InvalidData, "a record decoded to no body");
            }
        }
        Ok(Self {
            bytes,
            constants,
            entry: header.entry,
            program,
        })
    }
}

impl Program for Image {
    /// Answers the record the image is entered through.
    #[inline]
    fn entry(&self) -> Option<u32> {
        self.entry
    }

    /// Answers one past the highest record number the image defines.
    ///
    /// Named through the trait for the reason [`Program::at`] below is: the
    /// decoded program answers a walk of its records under this name too, and
    /// the short call reaches the iterator rather than the count.
    #[inline]
    fn records(&self) -> u32 {
        Program::records(&self.program)
    }

    /// Answers one record by ordinal.
    #[inline]
    fn record(&self, ordinal: u32) -> Option<Record> {
        self.program.record(ordinal)
    }

    /// Answers one record's linker name.
    ///
    /// An ordinal naming no body answers the empty name rather than stopping,
    /// because a name is used for diagnosis and a diagnostic that panics is
    /// worse than one that says nothing.
    #[inline]
    fn record_name(&self, ordinal: u32) -> &str {
        self.program.record_name(ordinal)
    }

    /// Answers what one record claims of itself.
    ///
    /// Forwarded, because the claims are the byte at offset 5 of the record
    /// and the decoded program read them with the rest of it. Answering
    /// `Attributes::NONE` here instead would say every image claims nothing,
    /// which is the one thing an image that carries a request cannot be made
    /// to say.
    ///
    /// The value is half of an offload *request*: whoever produced the image
    /// wrote it and whoever holds the file may rewrite it, so a stage
    /// deciding where a record runs may use this to narrow which machines are
    /// worth considering and may never use it as evidence that the record
    /// satisfies anything. The other half is the target, which
    /// [`Program::request`] answers.
    #[inline]
    fn attributes(&self, record: u32) -> Attributes {
        self.program.attributes(record)
    }

    /// Answers the whole offload request one record carries.
    ///
    /// Forwarded, for the reason [`Program::attributes`] above is forwarded
    /// and with one more: the default this overrides is
    /// `Request::claiming(self.attributes(record))`, which answers the claims
    /// and **no target**. This type holds a decoded container, every record
    /// of which spells its request in two bytes, so taking the default here
    /// would drop the target byte the loader already read. A guest that wrote
    /// `offload::<Accelerator, arch::Npu, _>` would then arrive at a backend
    /// as a claim of `ACCELERATOR` asking for nowhere, and the machine the
    /// guest named would be indistinguishable from every other accelerator.
    ///
    /// Both halves are the producer's own word and neither is evidence. A
    /// stage reads this to decide which machines are worth asking and reads
    /// its own walk to decide whether one accepts the record.
    #[inline]
    fn request(&self, record: u32) -> Request {
        self.program.request(record)
    }

    /// Answers how many steps one record carries.
    #[inline]
    fn length(&self, record: u32) -> u32 {
        self.program.length(record)
    }

    /// Answers one row of one record.
    ///
    /// Named through the trait, because the decoded program also answers a
    /// flat program-wide index under this name and a call written the short
    /// way reaches that one: it takes a number where this takes a site, and a
    /// record ordinal would have been read as an instruction index.
    #[inline]
    fn at(&self, site: Site) -> Option<OpCode<'_>> {
        Program::at(&self.program, site)
    }

    /// Answers the record one call step enters.
    ///
    /// A step that is not a call, and an index naming no step, both answer
    /// `None`.
    #[inline]
    fn callee(&self, site: Site) -> Option<u32> {
        self.program.callee(site)
    }

    /// Answers the counter the image gave one step.
    ///
    /// Forwarded, because this type holds a decoded program and that program
    /// kept the counter it read each step at. Answering `None` here instead
    /// would say the image gave its steps none, which is the one thing this
    /// type cannot say.
    #[inline]
    fn counter(&self, site: Site) -> Option<u32> {
        self.program.counter(site)
    }

    /// Stops a step replacement.
    ///
    /// The bytes are laid out, so every program counter and relocation in
    /// them is settled; this type cannot re-encode and will not pretend to.
    /// The stop is `LimitExceeded` because that is what a fixed arena has
    /// to say: there is no room, and there never will be.
    #[inline]
    fn replace(&mut self, _site: Site, _opcode: &OpCode<'_>) -> WireResult<()> {
        Err(Error::module(ErrorKind::LimitExceeded))
    }

    /// Stops a staged step, for the same reason as
    /// [`Program::replace`].
    #[inline]
    fn stage(&mut self, _site: Site, _opcode: &OpCode<'_>) -> WireResult<()> {
        Err(Error::module(ErrorKind::LimitExceeded))
    }

    /// Answers `Ok`, because nothing is ever staged.
    #[inline]
    fn commit(&mut self) -> WireResult<()> {
        Ok(())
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
