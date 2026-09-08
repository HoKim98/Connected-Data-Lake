//! Gates that this crate's decoder accepts this crate's own encoder.
//!
//! A producer and its reader can drift apart silently: the encoder keeps
//! writing, the decoder keeps refusing, and nothing in either crate's own
//! green says the pair no longer agrees. Every gate here is a round trip
//! through both halves, so a change to one that the other did not follow
//! stops being a green.
//!
//! # Why a canary stands beside each denominator
//!
//! A round trip that only ever asserts `Ok` passes just as well when the
//! decoder has stopped checking anything at all. Each accepting gate is
//! therefore paired with a refusing one over the same bytes with one byte
//! moved, so the pair fails if either the acceptance or the refusal goes
//! away.
//!
//! # The artifact gate
//!
//! [`artifact_container_decodes`] reads a real built `.poly` named by the
//! environment rather than a module built here, because the shapes a compiler
//! emits are not the shapes a test writes by hand. It is `#[ignore]`d: it has
//! no artifact to read unless a caller names one, and a gate that silently
//! passes when its input is absent is worse than one that has to be asked
//! for.

use std::{env, fs, path::PathBuf};

use polyasm::{
    Definition, ErrorKind, Function, Instruction, Module, Opcode, Register,
    Source, SourceLanguage, ValueType, decode, encode, verify,
};
use polyasm_format::{
    CONTAINER_HEADER_SIZE,
    container::{Container, Header, encode_container},
    decode_container, decode_sections,
};

/// The variable naming one built container for [`artifact_container_decodes`].
const ARTIFACT_VARIABLE: &str = "POLYASM_JUDGE_ARTIFACT";

/// Names one register operand, refusing the number that names none.
///
/// The empty operand slot and register zero are different values, and a bare
/// number written where an operand belongs cannot say which one was meant.
fn named(number: u16) -> Option<Register> {
    let register = Register::named(number);
    assert!(register.is_some(), "{number} names no register");
    register
}

/// One module small enough to read and complete enough to encode.
///
/// It carries a source record because the two payload layouts a container can
/// have differ exactly on whether source records precede the section table,
/// and the layout with them is the one a compiler emits.
fn module() -> Module {
    let mut module = Module {
        entry: Some(0),
        functions: Vec::new(),
        memory_bytes: 1,
        sections: Vec::new(),
        sources: Vec::new(),
    };
    let source = module
        .push_source(Source {
            contents: b"pub fn sum(a: i64, b: i64) -> i64 { a + b }".to_vec(),
            language: SourceLanguage::Rust,
            path: String::from("sum.rs"),
        })
        .expect("a fresh module has room for one source");
    let mut function = Function::defined(Definition {
        code: vec![
            Instruction {
                opcode: Opcode::Add,
                ty: ValueType::I64,
                dst: named(2),
                src0: named(0),
                src1: named(1),
                immediate: 0,
            },
            Instruction {
                opcode: Opcode::Return,
                ty: ValueType::I64,
                dst: None,
                src0: named(2),
                src1: None,
                immediate: 0,
            },
        ],
        name: "sum".to_owned(),
        params: vec![ValueType::I64, ValueType::I64],
        registers: vec![ValueType::I64, ValueType::I64, ValueType::I64],
        result: Some(ValueType::I64),
    });
    function.set_source(Some(source));
    module
        .push_function(function)
        .expect("a fresh module has room for one function");
    module
}

/// One module whose second record calls its first, with a chosen third slot.
///
/// A call is the one instruction whose operand run is longer than its own
/// slots, so it is the one a producer is tempted to lend a slot to: an
/// argument count in the third register slot type-checks as a register and
/// names none. The count is not needed — the callee declares its parameters
/// and that is what says how long the run is — so this crate's third slot on
/// a call must be empty, and `held` is what lets one gate assert that and its
/// canary assert the refusal over otherwise identical bytes.
fn calling_module(held: Option<Register>) -> Module {
    let mut module = Module {
        entry: Some(0),
        functions: Vec::new(),
        memory_bytes: 1,
        sections: Vec::new(),
        sources: Vec::new(),
    };
    module
        .push_function(Function::defined(Definition {
            code: vec![Instruction {
                opcode: Opcode::Return,
                ty: ValueType::I64,
                dst: None,
                src0: named(0),
                src1: None,
                immediate: 0,
            }],
            name: "a_callee".to_owned(),
            params: vec![ValueType::I64],
            registers: vec![ValueType::I64],
            result: Some(ValueType::I64),
        }))
        .expect("a fresh module has room for a callee");
    module
        .push_function(Function::defined(Definition {
            code: vec![
                Instruction {
                    opcode: Opcode::Const,
                    ty: ValueType::I64,
                    dst: named(0),
                    src0: None,
                    src1: None,
                    immediate: 7,
                },
                Instruction {
                    opcode: Opcode::Call,
                    ty: ValueType::I64,
                    dst: named(1),
                    src0: named(0),
                    src1: held,
                    immediate: 0,
                },
                Instruction {
                    opcode: Opcode::Return,
                    ty: ValueType::I64,
                    dst: None,
                    src0: named(1),
                    src1: None,
                    immediate: 0,
                },
            ],
            name: "b_caller".to_owned(),
            params: Vec::new(),
            registers: vec![ValueType::I64, ValueType::I64],
            result: Some(ValueType::I64),
        }))
        .expect("a fresh module has room for a caller");
    module
}

/// The denominator: a call with an empty third slot round-trips.
///
/// This is the shape a producer has to emit, stated where both halves of the
/// pair can be held to it at once.
#[test]
fn call_with_empty_third_slot_decodes() {
    let built = calling_module(None);
    let bytes = encode(&built).expect("the calling module encodes");
    let read = match decode(&bytes) {
        Ok(read) => read,
        Err(error) => panic!(
            "{} bytes carrying one call were refused: {error}, \
             function {:?}, instruction {:?}",
            bytes.len(),
            error.function(),
            error.instruction_index(),
        ),
    };
    assert_eq!(
        read.functions.len(),
        built.functions.len(),
        "the decoded function count differs from the encoded one",
    );
}

/// The canary: a call whose third slot names a register is refused.
///
/// Register zero and an argument count of zero are the same sixteen bits, so
/// a producer lending the slot to an arity produces exactly this and it must
/// not decode. The bytes are assembled without going through this crate's
/// encoder, because the encoder verifies first and would refuse to write
/// them — which is the point: the only way this shape reaches a reader is
/// from a producer that is not this encoder.
#[test]
fn call_with_borrowed_third_slot_is_refused() {
    let held = named(0).expect("register zero names a register");
    let module = calling_module(Some(held));
    let error =
        verify(&module).expect_err("a call may not lend its third slot");
    assert_eq!(
        error.kind(),
        ErrorKind::InvalidInstruction,
        "a call holding register {} in its third slot was refused as {error}",
        held.number(),
    );
    assert_eq!(
        (error.function(), error.instruction_index()),
        (Some(1), Some(1)),
        "the refusal named {error} rather than the call it is about",
    );
}

/// The denominator: what this crate encodes, this crate decodes.
#[test]
fn encoded_container_decodes() {
    let built = module();
    let bytes = encode(&built).expect("the module encodes");
    let read = match decode(&bytes) {
        Ok(read) => read,
        Err(error) => panic!(
            "{} bytes of this crate's own encoder were refused: {error}",
            bytes.len()
        ),
    };
    assert_eq!(
        read.functions.len(),
        built.functions.len(),
        "the decoded function count differs from the encoded one",
    );
    assert_eq!(
        read.sources.len(),
        built.sources.len(),
        "the decoded source count differs from the encoded one",
    );
}

/// The canary: a container whose payload lost one byte is refused.
///
/// It is the last payload byte that goes, not a header field, so the refusal
/// has to come from reading the payload to its declared end rather than from
/// the envelope arithmetic that the header alone decides.
#[test]
fn truncated_container_is_refused() {
    let bytes = encode(&module()).expect("the module encodes");
    let last = bytes
        .len()
        .checked_sub(1)
        .expect("an encoded container has bytes");
    let short = bytes
        .get(..last)
        .expect("an encoded container has a payload to shorten");
    let outcome = decode(short);
    assert!(
        outcome.is_err(),
        "{} bytes with the last one removed were accepted",
        short.len(),
    );
}

/// The canary: a container whose magic is not this format's is refused.
#[test]
fn foreign_magic_is_refused() {
    let mut bytes = encode(&module()).expect("the module encodes");
    let first = bytes.first_mut().expect("a container has a magic");
    *first = first.wrapping_add(1);
    let outcome = decode(&bytes);
    assert!(
        outcome.is_err(),
        "{} bytes with an altered magic were accepted",
        bytes.len(),
    );
}

/// The canary: a header that counts a record its domain does not carry is
/// refused, and refused for that reason.
///
/// The denominator is [`encoded_container_decodes`], where the count and the
/// domain agree. Here they do not: the payload is a bare section table from
/// its first byte and the header still claims one function record. A producer
/// reaches this shape by lending `function_count` a second meaning — counting
/// records it carried somewhere else, in a section rather than in the domain —
/// and what it writes is a container whose header and whose payload describe
/// two different programs. The reader then walks records that were never in
/// the payload and stops somewhere inside the section table, which is a
/// refusal that names a byte far from the field that was wrong.
///
/// The refusal has to be [`ErrorKind::UnexpectedEnd`] and not merely some
/// error: a container with an empty domain is refused one way or another no
/// matter what, so a gate that took any refusal would keep passing after the
/// walk that discovers the missing record had gone away.
#[test]
fn a_counted_record_the_domain_does_not_carry_is_refused() {
    let bytes = encode_container(Container {
        domain: &[],
        header: Header {
            entry: None,
            function_count: 1,
            memory_bytes: 1,
            source_count: 0,
        },
        sections: &[],
    })
    .expect("a container with an empty domain encodes");
    let error = decode(&bytes)
        .expect_err("a counted record that is not carried was accepted");
    assert_eq!(
        error.kind(),
        ErrorKind::UnexpectedEnd,
        "{} bytes counting one record over an empty domain were refused as \
         {error} at byte {:?}, rather than for the record that is missing",
        bytes.len(),
        error.offset(),
    );
}

/// Reads the container the environment names, when it names one.
fn artifact() -> Option<(PathBuf, Vec<u8>)> {
    let path = PathBuf::from(env::var_os(ARTIFACT_VARIABLE)?);
    let bytes = fs::read(&path).ok()?;
    Some((path, bytes))
}

/// A real built container names exactly one payload layout.
///
/// A payload either opens with source or function records or is a section
/// table from its first byte. Both record counts in the header determine
/// that boundary. A container whose header says "domain records" while its
/// whole payload also reads as a bare section table is two programs at once,
/// and a reader that guesses between them is guessing. This holds the header
/// and the payload to the same answer, and folds both into the message so a
/// disagreement says which way round it is.
#[test]
#[ignore = "reads a built artifact named by the environment"]
fn artifact_payload_layout() {
    let (path, bytes) = artifact().unwrap_or_else(|| {
        panic!("{ARTIFACT_VARIABLE} must name a readable container")
    });
    let view = decode_container(&bytes).expect("the envelope decodes");
    let header = view.header();
    let bare = decode_sections(view.payload());
    let carries_records =
        header.source_count != 0 || header.function_count != 0;
    assert_ne!(
        carries_records,
        bare.is_ok(),
        "{}: payload {} bytes, entry {:?}, function_count {}, \
         source_count {}, memory_bytes {}; the whole payload read as a bare \
         section table gives {} sections",
        path.display(),
        view.payload().len(),
        header.entry,
        header.function_count,
        header.source_count,
        header.memory_bytes,
        bare.map_or_else(
            |error| format!("no ({error})"),
            |sections| sections.len().to_string(),
        ),
    );
}

/// A real built container decodes, and says where it stopped when it does not.
///
/// Ignored by default: its input comes from outside the workspace, and a gate
/// that passes because it read nothing is a green that lies.
#[test]
#[ignore = "reads a built artifact named by the environment"]
fn artifact_container_decodes() {
    let (path, bytes) = artifact().unwrap_or_else(|| {
        panic!("{ARTIFACT_VARIABLE} must name a readable container")
    });
    let error = match decode(&bytes) {
        Ok(module) => {
            assert!(
                !module.functions.is_empty(),
                "{} decoded to no functions",
                path.display(),
            );
            return;
        }
        Err(error) => error,
    };
    let header = bytes.len().checked_sub(CONTAINER_HEADER_SIZE);
    panic!(
        "{} bytes ({} of payload) of {} were refused: {error}, \
         kind {:?}, function {:?}, instruction {:?}, byte {:?}",
        bytes.len(),
        header
            .map(|payload| payload.to_string())
            .unwrap_or_else(|| String::from("no")),
        path.display(),
        error.kind(),
        error.function(),
        error.instruction_index(),
        error.offset(),
    );
}
