//! One finished `.poly` container, read as the [`Program`] it spells.
//!
//! # Why it is shared
//!
//! A frontend that produces a container is the common case: selection lays
//! out the frame, allocates the register set and emits through
//! `polyasm-format`'s own encoders, so by the time a translation finishes the
//! bytes exist. The design names exactly that case (such a frontend answers a
//! type that wraps the bytes), and every frontend in that position needs the
//! same type. It lives here rather than in any one of them because a second
//! copy would be a second reading of the container format, and the two would
//! drift.
//!
//! This crate is where it costs nothing to put: it depends on
//! `polyasm-format` for the container and on this crate's own `portable` for
//! the loader, and every frontend depends on this crate, so no frontend
//! takes a new dependency to reach it.
//!
//! # Why it links
//!
//! A transfer's target is a relocation until it is linked, so an unlinked
//! record carrying a call decodes to nothing a reader follows. Linking is
//! therefore part of answering a program rather than something a loader adds
//! afterwards, and it is why an image that names no entry is stopped here, the
//! same stop a loader would raise later and further from the cause.
//!
//! The link and the decode are the loader's own, so what this answers is what
//! the runtime sees, with one opinion about it. That is the whole reason the
//! type belongs beside the loader's crate graph and outside every frontend.
//!
//! # Why it also holds the decoded form
//!
//! A plugin reads steps and a placement reads records, and neither should pay
//! to decode a container the image build decodes once. So the bytes are kept
//! for the identity path and the linked, decoded form is kept beside them for
//! everyone else. Decoding happens once, when the image is built, rather than
//! on every query.
//!
//! # Why it holds the header and the linked tables
//!
//! A runtime that runs the image reads more than the program: the guest's
//! memory length from the header, and the imports, the data image, the read
//! only ranges, the work table and the addressed function starts from the
//! link. The image keeps the header and the whole linked image beside the
//! program, so this is the one reading of a `.poly`, and a runtime asks it
//! rather than linking the same bytes a second time.
//!
//! # Why it stays as written
//!
//! The steps here are a reading of bytes that are laid out: a record's
//! program counters, its `code_size` and every relocation in it are settled
//! when the container is encoded. Inserting a step would break all three,
//! and this type keeps the encoding as written. The design provides for that
//! (a fixed-arena implementation stops at [`Program::stage`]), so a rewriting
//! plugin meets a stop, and every image stays whole.

use ::alloc::vec::Vec;
use ::core::ops::Range;
use ::polyasm_format::{
    Header,
    error::{Error, ErrorKind},
    executable::AbiParam,
    ir::{Attributes, Program, Record, Request, Site},
    operands::OpCode,
    result::Result as WireResult,
    syscall::{Id, PointerWidth},
    work::Table,
};
use ::wasm_direct_core::error::bail;

use crate::{
    Result,
    portable::{
        decode::{self, decode_linked},
        link::{Linkable, LinkedImage, RawFunction, link},
    },
};

/// One finished PolyASM image, as bytes and as the program they spell.
#[derive(Clone, Debug)]
pub struct Image {
    /// The container exactly as it is encoded.
    ///
    /// Kept whole rather than rebuilt on demand because this is the identity
    /// path: a PolyASM machine takes these bytes unchanged.
    bytes: Vec<u8>,

    /// The container header, which is where the guest's memory length and
    /// the record a run begins at are said.
    ///
    /// The entry is the one answer the decoded program lacks: a decoded
    /// program is entered wherever its lifecycle table says, and the single
    /// entry is a claim the container header makes about the whole file.
    header: Header,

    /// The relocated image: data, entry, imports, bodies at their counters,
    /// the work table and the addressed function starts.
    linked: LinkedImage,

    /// The linked, decoded form of the same bytes.
    ///
    /// Every record question is answered from here and from nowhere else.
    /// Records, names, step counts and callees live in this program alone:
    /// a second copy of an answer is a second answer, and a copy indexed by
    /// position reads the wrong body for any image whose record numbers are
    /// sparse, while this program reads the right one.
    program: decode::Program,
}

/// One encoded container, and the extent it was built against.
///
/// The bytes and the extent travel together, and the extent is an
/// `Option<u64>` whose absence is a stop rather than a default, so a caller
/// that leaves it off gets an image turned away. Named at the call, the
/// omission is a field nobody wrote and the compiler says so.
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
    /// The envelope is read the loader's way too. Taking the payload and
    /// looking for a section table in it reads only a container whose payload
    /// begins with that table, and a source-language artifact writes its
    /// domain records ahead of it; the loader's reading opens both, so every
    /// guest a real compilation produces opens here exactly as the loader
    /// opens it.
    ///
    /// `heap_end` is the extent the heap boundary records are placed against,
    /// and it is asked for rather than assumed for the same reason
    /// `Runtime::polyasm` asks for it: the two names are placed by a linker and
    /// the caller alone knows what they are placed against. `None` is a stop
    /// rather than a permissive default: an image carrying either boundary
    /// record is turned away, which is every image a frontend of this tree
    /// emits for a guest that reaches its allocator, so a read-back states
    /// the extent.
    ///
    /// A caller that lends no memory still knows the extent it compiled
    /// against, and that is what it hands: a frontend states
    /// `options.memory_bytes`, which is the linear memory the image it just
    /// wrote asks for. That is the caller stating what it built, which is the
    /// one thing it answers for, and the header's own claim stays unread:
    /// nothing here reads `Header::memory_bytes`.
    ///
    /// An image carrying no boundary record is placed the same either way,
    /// so a caller that has genuinely nothing to state says so with `None`.
    pub fn try_linked(image: LinkedBytes) -> Result<Self> {
        let LinkedBytes { bytes, heap_end } = image;
        let crate::portable::container::ExecutableContainer {
            header,
            sections,
        } = match crate::portable::container::decode(&bytes) {
            Err(error) => bail!(
                InvalidData,
                "the image holds no container: {error}, over {} bytes",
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
                bail!(InvalidData, "the image fails to link: {error}")
            }
            Ok(linked) => linked,
        };
        let program = match decode_linked(&linked) {
            Err(error) => {
                bail!(InvalidData, "the image fails to decode: {error}")
            }
            Ok(program) => program,
        };

        for held in &linked.functions {
            if program.record(held.record).is_none() {
                bail!(InvalidData, "a record decoded to no body");
            }
        }
        for id in program.host_calls() {
            if !linked.imports.contains(&id) {
                bail!(
                    InvalidData,
                    "the image reaches host operation {id:?} outside its \
                     imports"
                );
            }
        }
        Ok(Self {
            bytes,
            header,
            linked,
            program,
        })
    }

    /// Answers every function start a relocation resolved to: the complete
    /// set of program counters an indirect call names.
    #[inline]
    pub fn addressed(&self) -> &[u32] {
        &self.linked.addressed
    }

    /// Answers the guest data image, at the offsets the guest addresses it by.
    ///
    /// A caller copies these bytes into the reservation an ahead-of-time guest
    /// runs in: the image addresses its memory by absolute constant, so the
    /// bytes go where the linker put them.
    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.linked.data
    }

    /// Answers every function record the link placed, each with its name,
    /// its request and its bytes at their counters.
    #[inline]
    pub fn functions(&self) -> &[RawFunction] {
        &self.linked.functions
    }

    /// Answers the container header.
    #[inline]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// Answers every host operation this image reaches for.
    ///
    /// Read by a caller that decides whether the environment it is about to
    /// run the guest in serves it, before the guest is entered.
    #[inline]
    pub fn imports(&self) -> &[Id] {
        &self.linked.imports
    }

    /// Answers the work lifecycle table, where the image publishes one.
    ///
    /// `None` for an image compiled as a plain program, which publishes no
    /// table; `Some` with zero works for an image that publishes an empty
    /// one.
    #[inline]
    pub const fn lifecycle(&self) -> Option<&Table> {
        self.linked.lifecycle.as_ref()
    }

    /// Answers the relocated image whole.
    #[inline]
    pub const fn linked(&self) -> &LinkedImage {
        &self.linked
    }

    /// Answers how many bytes of linear memory the guest asks for.
    ///
    /// Read from the container header rather than from the data image,
    /// because a guest that reserves memory it leaves uninitialised asks for
    /// more than its data occupies.
    #[inline]
    pub const fn memory_bytes(&self) -> u64 {
        self.header.memory_bytes
    }

    /// Answers the width every guest address of this image is spelled at.
    #[inline]
    pub const fn pointer_width(&self) -> PointerWidth {
        self.linked.pointer_width
    }

    /// Answers the record table a walk indexes.
    ///
    /// Borrowed, so one image serves every walk over it.
    #[inline]
    pub const fn program(&self) -> &decode::Program {
        &self.program
    }

    /// Answers every byte range of the data image that stays read-only.
    #[inline]
    pub fn read_only(&self) -> &[Range<usize>] {
        &self.linked.read_only
    }
}

impl Program for Image {
    /// Answers the record the image is entered through.
    #[inline]
    fn entry(&self) -> Option<u32> {
        self.header.entry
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

    #[inline]
    fn parameters(&self, record: u32) -> Option<&[AbiParam]> {
        self.program.parameters(record)
    }

    #[inline]
    fn returns(&self, record: u32) -> Option<&[AbiParam]> {
        self.program.returns(record)
    }

    /// Answers what one record claims of itself.
    ///
    /// Forwarded, because the claims are the byte at offset 5 of the record
    /// and the decoded program read them with the rest of it. Answering
    /// `Attributes::NONE` here instead would say every image claims nothing,
    /// which contradicts every image that carries a request.
    ///
    /// The value is half of an offload *request*: whoever produced the image
    /// wrote it and whoever holds the file rewrites it at will, so a stage
    /// deciding where a record runs uses this to narrow which machines are
    /// worth considering and reads the record's own walk for whether it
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
    /// Both halves are the producer's own word and carry zero trust. A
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
    /// A step other than a call, and an index naming no step, both answer
    /// `None`.
    #[inline]
    fn callee(&self, site: Site) -> Option<u32> {
        self.program.callee(site)
    }

    /// Answers the counter the image gave one step.
    ///
    /// Forwarded, because this type holds a decoded program and that program
    /// kept the counter it read each step at. Answering `None` here instead
    /// would say the image gave its steps none, which contradicts the bytes
    /// this type holds.
    #[inline]
    fn counter(&self, site: Site) -> Option<u32> {
        self.program.counter(site)
    }

    /// Answers the address the linker placed into one address row.
    ///
    /// Forwarded, because this type holds the program decoded from the
    /// linked image and that program marked every row the linker resolved.
    /// Answering `None` here instead would say the image resolved none of
    /// its data and function addresses, and a walk entering through this
    /// door (the stepping lane's shape) would stop at the first one.
    #[inline]
    fn linked_address(&self, site: Site) -> Option<u32> {
        self.program.linked_address(site)
    }

    /// Stops a step replacement.
    ///
    /// The bytes are laid out, so every program counter and relocation in
    /// them is settled; this type keeps the encoding as written. The stop is
    /// `LimitExceeded` because that is what a fixed arena says: the arena is
    /// full, and it stays full.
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
        &self.linked.data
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
