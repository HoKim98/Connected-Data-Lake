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
/// `Option<u64>` whose absence is a refusal rather than a default, so a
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
    pub fn try_linked(image: LinkedBytes) -> Result<Self> {
        let LinkedBytes { bytes, heap_end } = image;
        let crate::portable::container::ExecutableContainer {
            header,
            sections,
        } = match crate::portable::container::decode(&bytes) {
            Err(error) => refuse!(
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

        for held in &raw {
            if program.record(held.record).is_none() {
                refuse!(InvalidData, "a record decoded to no body");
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
    /// An ordinal naming no body answers the empty name rather than refusing,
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

    /// Refuses to replace a step.
    ///
    /// The bytes are laid out, so every program counter and relocation in
    /// them is settled; this type cannot re-encode and will not pretend to.
    /// The refusal is `LimitExceeded` because that is what a fixed arena has
    /// to say: there is no room, and there never will be.
    #[inline]
    fn replace(&mut self, _site: Site, _opcode: &OpCode<'_>) -> WireResult<()> {
        Err(Error::module(ErrorKind::LimitExceeded))
    }

    /// Refuses to stage a step, for the same reason as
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

#[cfg(test)]
mod tests {
    use ::alloc::{string::ToString, vec, vec::Vec};
    use ::polyasm_format::{
        Container, Header, encode_container,
        executable::{
            self, AbiParam, CallingConvention, DefinedFunction,
            Function as ExecutableFunction, Image as ExecutableImage,
            InstructionRecord, InstructionStream, Linkage, Opcode, ScalarType,
        },
        ir::{Architecture, Request},
    };

    use super::*;

    /// The extent the boundary records are placed against.
    ///
    /// Stated rather than left absent, because absent is a refusal and every
    /// container below has to reach the decode this file's tests are about.
    const HEAP_END: u64 = 0x1_0000;

    /// One defined body that answers a constant, under `name`.
    ///
    /// Two steps and nothing else: what these tests read is a field of the
    /// record header, so the body is the smallest one the encoder verifies.
    fn body(name: &str) -> ExecutableFunction {
        ExecutableFunction::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: name.to_string(),
            params: Vec::new(),
            relocations: Vec::new(),
            returns: vec![AbiParam::normal(ScalarType::I32)],
            stream: InstructionStream::try_encoded(&[
                InstructionRecord {
                    advance: 2,
                    opcode: Opcode::Xone,
                    operand_offset: 1,
                    operands: vec![0],
                },
                InstructionRecord {
                    advance: 1,
                    opcode: Opcode::Ret,
                    operand_offset: 1,
                    operands: Vec::new(),
                },
            ])
            .expect("the fixture stream declares its own advance"),
        })
    }

    /// One container of two bodies, the first carrying `asked` and the second
    /// carrying nothing.
    ///
    /// The second body is what makes the first readable: a loader that
    /// answered one request for every record would pass a test that read only
    /// the marked one.
    fn container(asked: Request) -> Vec<u8> {
        let mut image = ExecutableImage::empty(Some(0));
        image.push_function(body("marked"));
        image.push_function(body("plain"));
        assert!(
            image.request_offload("marked", asked),
            "the fixture defines a body under this name",
        );
        let section = executable::encode(&image)
            .expect("the fixture image verifies");
        encode_container(Container {
            domain: &[],
            header: Header {
                memory_bytes: 1,
                entry: Some(0),
                function_count: 2,
                source_count: 0,
            },
            sections: ::core::slice::from_ref(&section),
        })
        .expect("the fixture container encodes")
    }

    /// A loaded image answers the whole request its records carry.
    ///
    /// The gate on [`Program::request`] being overridden here. The default
    /// this type would otherwise inherit answers
    /// `Request::claiming(self.attributes(record))`, so a record that named
    /// `arch::Npu` would reach a backend as a request for nowhere and the
    /// machine the guest asked for would be gone. Both halves are asserted,
    /// and the unmarked record beside it is asserted to carry neither.
    ///
    /// What this proves is the loader's forwarding, over a container
    /// `polyasm-format`'s own encoder wrote. Whether a compilation writes
    /// these bytes is a question about the compiler's object path and is not
    /// under test here.
    #[test]
    fn a_loaded_image_answers_the_target_its_record_names() {
        let asked = Request::onto(Attributes::ACCELERATOR, Architecture::Npu);
        let image = Image::try_linked(LinkedBytes {
            bytes: container(asked),
            heap_end: Some(HEAP_END),
        })
        .expect("the fixture container loads");

        assert_eq!(Program::records(&image), 2);
        assert_eq!(image.record_name(0), "marked");
        assert_eq!(image.record_name(1), "plain");

        assert_eq!(
            image.request(0),
            asked,
            "the loaded image dropped a half of the request its record \
             carries",
        );
        assert_eq!(image.request(0).architecture(), Some(Architecture::Npu));
        assert_eq!(image.attributes(0), Attributes::ACCELERATOR);

        assert_eq!(
            image.request(1),
            Request::NONE,
            "a record that asked for nothing was answered the request of the \
             record beside it",
        );
        assert_eq!(image.attributes(1), Attributes::NONE);
    }

    /// A request of claims alone keeps naming no target through the loader.
    ///
    /// The other direction of the same forwarding: the override must not
    /// invent a target for a producer that named none, because a target
    /// invented here is a request no guest wrote arriving at a host that
    /// cannot tell the difference.
    #[test]
    fn a_loaded_image_invents_no_target_for_a_record_that_named_none() {
        let asked = Request::claiming(Attributes::STATIC_MEMORY);
        let image = Image::try_linked(LinkedBytes {
            bytes: container(asked),
            heap_end: Some(HEAP_END),
        })
        .expect("the fixture container loads");

        assert_eq!(image.request(0), asked);
        assert_eq!(image.request(0).architecture(), None);
        assert_eq!(image.attributes(0), Attributes::STATIC_MEMORY);
    }

    /// A record naming a target and claiming nothing arrives whole.
    ///
    /// The half a reader is likeliest to lose, because the claims are what
    /// `Demands::requested` carries and a forwarding written against that
    /// field alone answers `Request::NONE` here.
    #[test]
    fn a_loaded_image_answers_a_target_a_record_names_without_claims() {
        let asked = Request::onto(Attributes::NONE, Architecture::Npu);
        let image = Image::try_linked(LinkedBytes {
            bytes: container(asked),
            heap_end: Some(HEAP_END),
        })
        .expect("the fixture container loads");

        assert_eq!(image.request(0), asked);
        assert_eq!(image.request(0).architecture(), Some(Architecture::Npu));
        assert_eq!(image.attributes(0), Attributes::NONE);
        assert!(
            !image.request(0).is_none(),
            "a record naming a target was read as one asking for nothing",
        );
    }
}
