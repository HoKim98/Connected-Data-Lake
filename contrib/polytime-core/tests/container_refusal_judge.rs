//! Gates that the container boundary says why it turned a `.poly` down.
//!
//! The boundary reads two candidate payload layouts and used to answer one
//! category with no sentence at all, so a caller holding the refusal knew
//! which file it had read and nothing of what either reader had objected to.
//! Two readers spent hours arriving by arithmetic and `gdb` at a coordinate
//! the boundary had held and dropped.
//!
//! # Why a canary stands beside each denominator
//!
//! A gate that only asserts `Err` passes just as well when the boundary has
//! gone back to refusing in silence, so every refusing gate here asserts the
//! *sentence*: the closed name of which refusal answered, and the cause's own
//! words inside the final line. [`a_silent_refusal_is_caught`] is what proves
//! the predicate those gates share can answer "no": it hands the predicate a
//! refusal built with no cause on it and requires the predicate to reject it.
//! Without that gate, a predicate that had started answering "yes" to
//! everything would carry every other gate here green.
//!
//! # The two facts that were one
//!
//! A payload whose envelope declares source records cannot open with a
//! section table, so that layout is never read; a payload whose envelope
//! declares none is read and may still be rejected. Both were `None`.
//! [`unread_section_table_is_named_as_unread`] and
//! [`read_section_table_is_named_as_refused`] hold the two apart, because it
//! was exactly their folding that made a real artifact's refusal count a
//! layout nothing had touched among the layouts that had said no.

use polyasm::{
    ALWAYS_CAPABILITY_MASK, Definition, Function, Instruction, Module,
    Register, Source, SourceLanguage, ValueType,
    polyasm_format::{
        Header, Section,
        container::{Container, encode_container},
        executable::{
            self, AbiParam, CallingConvention, DefinedFunction,
            Function as ExecutableFunction, Image, InstructionRecord,
            InstructionStream, Linkage, Opcode as ExecutableOpcode, ScalarType,
        },
    },
};
use polytime_core::portable::{
    container::{ContainerRefusal, SectionTableCandidate, decode},
    error::{Error, ErrorKind},
};

/// Whether one refusal carries a cause a reader can act on.
///
/// Both halves are asked for, because they are what went missing separately:
/// the value that says which refusal answered, and the line that a log or a
/// panic actually shows a human. A refusal that holds the first and prints
/// none of it is as silent as one that holds neither.
fn names_a_cause(error: &Error) -> bool {
    error.container().is_some() && error.to_string().contains(", because ")
}

/// One section a real image would carry, so a payload is not empty.
fn executable_section() -> Section {
    let mut image = Image::empty(Some(0));
    image.push_function(ExecutableFunction::defined(DefinedFunction {
        alignment: 1,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: String::from("entry"),
        params: Vec::new(),
        returns: vec![AbiParam::normal(ScalarType::I32)],
        relocations: Vec::new(),
        stream: InstructionStream::try_encoded(&[
            InstructionRecord {
                advance: 2,
                opcode: ExecutableOpcode::Xone,
                operand_offset: 1,
                operands: vec![0],
            },
            InstructionRecord {
                advance: 1,
                opcode: ExecutableOpcode::Ret,
                operand_offset: 1,
                operands: vec![],
            },
        ])
        .expect("two records encode into one stream"),
    }));
    executable::encode(&image).expect("the image encodes into one section")
}

/// One module that carries a source record, a body and a section.
///
/// The source record is what makes the envelope declare `source_count` above
/// zero, which is the whole condition under which the section-table layout is
/// never consulted. A positive gate over this shape is what says that "never
/// consulted" is not itself a refusal.
fn module_with_a_source() -> Module {
    let mut module = Module {
        entry: Some(0),
        functions: Vec::new(),
        memory_bytes: 1,
        sections: Vec::new(),
        sources: Vec::new(),
    };
    let source = module
        .push_source(Source {
            contents: b"pub fn entry() -> i32 { 1 }".to_vec(),
            language: SourceLanguage::Rust,
            path: String::from("entry.rs"),
        })
        .expect("a fresh module has room for one source");
    let mut function = Function::defined(Definition {
        code: vec![
            Instruction {
                opcode: polyasm::Opcode::Const,
                ty: ValueType::I32,
                dst: Register::named(0),
                src0: None,
                src1: None,
                immediate: 1,
            },
            Instruction {
                opcode: polyasm::Opcode::Return,
                ty: ValueType::I32,
                dst: None,
                src0: Register::named(0),
                src1: None,
                immediate: 0,
            },
        ],
        name: String::from("entry"),
        params: Vec::new(),
        registers: vec![ValueType::I32],
        result: Some(ValueType::I32),
    });
    assert!(
        function.push_always_partition(ALWAYS_CAPABILITY_MASK),
        "a fresh body takes one always partition",
    );
    function.set_source(Some(source));
    module
        .push_function(function)
        .expect("a fresh module has room for one function");
    module.push_section(executable_section());
    module
}

/// The denominator: a payload that opens with source records is accepted.
///
/// This is the shape every real compilation writes, and it is the shape whose
/// section-table layout is never consulted, so it is also what says the
/// unconsulted layout is not counted as a rejection on the accepting side.
#[test]
fn source_domain_payload_is_accepted() {
    let built = module_with_a_source();
    let bytes = polyasm::encode(&built).expect("the module encodes");
    let read = match decode(&bytes) {
        Ok(read) => read,
        Err(error) => {
            panic!(
                "{} bytes carrying source records were refused: {error}",
                bytes.len()
            )
        }
    };

    assert_eq!(
        read.sections, built.sections,
        "the accepted sections differ from the encoded ones",
    );
    assert_ne!(
        read.header.source_count, 0,
        "the fixture must declare source records for this gate to mean \
         anything, and it declared none",
    );
}

/// The denominator: a payload that is a bare section table is accepted.
///
/// The transitional layout has no domain records at all, so the section-table
/// candidate is the one that answers. Both candidates agree here, which is
/// what keeps the conflict refusal from firing on a well-formed image.
#[test]
fn section_table_payload_is_accepted() {
    let section = executable_section();
    let bytes = encode_container(Container {
        domain: &[],
        header: Header {
            entry: None,
            function_count: 0,
            memory_bytes: 1,
            source_count: 0,
        },
        sections: core::slice::from_ref(&section),
    })
    .expect("a bare section table encodes");
    let read = match decode(&bytes) {
        Ok(read) => read,
        Err(error) => {
            panic!(
                "{} bytes of a bare section table were refused: {error}",
                bytes.len()
            )
        }
    };

    assert_eq!(
        read.sections,
        [section],
        "the accepted sections differ from the encoded one",
    );
}

/// The canary: bytes that are no envelope say so with the reader's words.
///
/// The envelope is the first of the four refusals, and it answered the same
/// bare category as the other three. It now carries what the wire-format
/// reader said, so a truncated file and a payload whose two layouts disagree
/// are no longer the same value.
#[test]
fn envelope_refusal_names_the_wire_reader() {
    let error = decode(&[]).expect_err("no bytes are no envelope");
    let sentence = error.to_string();

    assert!(
        names_a_cause(&error),
        "an envelope refusal said only {sentence}",
    );
    let ContainerRefusal::Envelope { error: wire } =
        error.container().expect("the refusal names what it read")
    else {
        panic!(
            "no bytes were refused as something other than an envelope: {sentence}"
        )
    };
    assert!(
        sentence.contains(&wire.to_string()),
        "the final line {sentence} drops what the wire reader said, {wire}",
    );
}

/// The canary: an image that occupies no memory says which claim refused it.
#[test]
fn empty_memory_refusal_names_itself() {
    let section = executable_section();
    let bytes = encode_container(Container {
        domain: &[],
        header: Header {
            entry: None,
            function_count: 0,
            memory_bytes: 0,
            source_count: 0,
        },
        sections: core::slice::from_ref(&section),
    })
    .expect("an envelope claiming no memory encodes");
    let error =
        decode(&bytes).expect_err("an image occupying no memory is refused");
    let sentence = error.to_string();

    assert!(
        names_a_cause(&error),
        "an empty-memory refusal said only {sentence}",
    );
    assert_eq!(
        error.container(),
        Some(ContainerRefusal::NoMemory),
        "an image occupying no memory was refused as {sentence}",
    );
}

/// The canary: a layout nothing read is named as one nothing read.
///
/// The envelope declares one source record, so the section-table layout is
/// not consulted, and the payload is four bytes, which is fewer than one
/// source record's header, so the source-domain layout is consulted and
/// refuses. That is the exact pair a real artifact hit with fifty-six source
/// records, where both were counted as "answered nothing" and the reader went
/// looking for a fault in a layout no reader had touched.
#[test]
fn unread_section_table_is_named_as_unread() {
    let bytes = encode_container(Container {
        domain: &[],
        header: Header {
            entry: None,
            function_count: 0,
            memory_bytes: 1,
            source_count: 1,
        },
        sections: &[],
    })
    .expect("an envelope declaring one absent source encodes");
    let error = decode(&bytes)
        .expect_err("a source record that is not there is refused");
    let sentence = error.to_string();

    assert!(
        names_a_cause(&error),
        "a two-candidate refusal said only {sentence}",
    );
    let ContainerRefusal::Neither(neither) =
        error.container().expect("the refusal names what it read")
    else {
        panic!("both candidates failed and the refusal said {sentence}")
    };
    assert_eq!(
        neither.section_table,
        SectionTableCandidate::NotConsulted { source_count: 1 },
        "a layout nothing consulted was reported as {sentence}",
    );
    assert!(
        sentence.contains(&neither.source_domain.to_string()),
        "the final line {sentence} drops the cause's own coordinate, {}",
        neither.source_domain,
    );
    assert!(
        sentence.contains(&neither.section_table.to_string()),
        "the final line {sentence} drops why the second layout was skipped",
    );
}

/// The canary: a layout that was read and said no is named as refusing.
///
/// One byte of domain records stands where the envelope declares none, so the
/// section-table reader is consulted, reads a count of zero and then finds a
/// byte after the table it has no name for; the source-domain reader is
/// consulted for the one body the envelope declares and runs out of payload.
/// Both refusals are the boundary's to report, and each carries the reader's
/// own words.
#[test]
fn read_section_table_is_named_as_refused() {
    let bytes = encode_container(Container {
        domain: &[0],
        header: Header {
            entry: None,
            function_count: 1,
            memory_bytes: 1,
            source_count: 0,
        },
        sections: &[],
    })
    .expect("an envelope over one unclaimed byte encodes");
    let error = decode(&bytes)
        .expect_err("a payload no layout reads through is refused");
    let sentence = error.to_string();

    assert!(
        names_a_cause(&error),
        "a two-candidate refusal said only {sentence}",
    );
    let ContainerRefusal::Neither(neither) =
        error.container().expect("the refusal names what it read")
    else {
        panic!("both candidates failed and the refusal said {sentence}")
    };
    let SectionTableCandidate::Refused { error: wire } = neither.section_table
    else {
        panic!("a consulted layout was reported as unconsulted: {sentence}")
    };
    assert!(
        sentence.contains(&wire.to_string()),
        "the final line {sentence} drops what the section reader said, {wire}",
    );
    assert!(
        sentence.contains(&neither.source_domain.to_string()),
        "the final line {sentence} drops what the domain reader said, {}",
        neither.source_domain,
    );
}

/// The canary the other canaries rest on: a refusal with no cause is caught.
///
/// Every gate above passes through [`names_a_cause`], so a predicate that had
/// silently begun answering "yes" to everything would carry all of them green
/// while the boundary went back to saying nothing. This hands it the shape the
/// boundary used to build for all four of its refusals — a category, and not
/// one word — and requires it to say no. A zero from this judge is a zero it
/// has proved it can distinguish from a pass.
#[test]
fn a_silent_refusal_is_caught() {
    let silent = Error::in_module(ErrorKind::InvalidModule);
    let sentence = silent.to_string();

    assert!(
        !names_a_cause(&silent),
        "a refusal carrying no cause was accepted as one that names it: \
         {sentence}",
    );
    assert!(
        silent.container().is_none(),
        "a refusal built with no cause reported one: {sentence}",
    );
    assert!(
        !sentence.contains(", because "),
        "a refusal carrying no cause still wrote a reason: {sentence}",
    );
}

/// The canary that holds the origin on: a refusal names the line that refused.
///
/// The four refusals share one category, so the coordinate in this tree is
/// what tells them apart for a reader who has only the line. It is read from
/// the source and never written by hand, so no refusal can be given the wrong
/// one, and this is what says none of them lost it.
#[test]
fn every_refusal_names_the_line_that_refused() {
    let error = decode(&[]).expect_err("no bytes are no envelope");
    let origin = error.origin().expect("the refusal names where it refused");
    let sentence = error.to_string();

    assert!(
        origin.file().ends_with("container.rs"),
        "an envelope refusal was traced to {} rather than to the container \
         boundary",
        origin.file(),
    );
    assert!(
        sentence.contains(origin.file()),
        "the final line {sentence} drops the place that refused",
    );
}
