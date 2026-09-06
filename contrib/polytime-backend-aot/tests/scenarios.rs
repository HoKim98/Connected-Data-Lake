//! What taking every record at once decides.
//!
//! Every assertion here is about what the ahead-of-time layer itself decided
//! over a PolyASM image: which call sites it bound, which it left
//! trampolined, and what the object it writes reads back as. Nothing here
//! times anything, and nothing asserts on an emitted byte: what a directive
//! becomes is the machine's and is tested where the machine lives.

use ::polyasm_format::{
    Container, Header, Section, encode_container,
    executable::{
        CallingConvention, DefinedFunction, Function, Image, InstructionRecord,
        InstructionStream, Linkage, Opcode, OperandSite, Relocation,
        RelocationKind, RelocationTarget, SyscallFunction,
        encode as encode_executable,
    },
    register::Register,
    syscall,
};
use ::polytime_backend_aot::{
    AheadOfTime, JitBackend, Reacher, decode_image,
    object::{self, Edge, Placed as PlacedBody},
    options::AotBackendOptions,
};
use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive};

const ALPHA: u32 = 0;
const BETA: u32 = 1;

/// How wide a call's frame is, header and operands together.
const CALL_FRAME: u16 = 6;

/// How wide a host call's frame is, header and its one operand together.
const HOST_CALL_FRAME: u16 = 3;

/// How wide the dedicated ePipe host operation's four named registers are.
const EPIPE_RUN_HOST_FRAME: u16 = 6;

/// How wide a runtime operation carrying one named register is.
const RUNTIME_REGISTER_FRAME: u16 = 3;

/// How wide a return's frame is, which is its header and nothing else.
const RETURN_FRAME: u16 = 2;

/// How far into any frame this format's operands begin.
const OPERAND_OFFSET: u16 = 2;

/// How many bytes a program-counter-relative displacement occupies.
const DISPLACEMENT_BYTES: usize = 4;

/// The first operand byte of the first framed instruction of a body.
const FIRST_OPERAND: OperandSite = OperandSite {
    instruction: 0,
    operand: 0,
};

/// A body that calls one record and returns.
fn call_to() -> Vec<InstructionRecord> {
    vec![
        InstructionRecord {
            advance: CALL_FRAME,
            opcode: Opcode::Call,
            operand_offset: OPERAND_OFFSET,
            operands: vec![0; DISPLACEMENT_BYTES],
        },
        InstructionRecord {
            advance: RETURN_FRAME,
            opcode: Opcode::Ret,
            operand_offset: OPERAND_OFFSET,
            operands: Vec::new(),
        },
    ]
}

/// What a relocation over a body's first operand is named by.
struct Binding {
    kind: RelocationKind,
    name: String,
    target: RelocationTarget,
    target_index: u32,
}

fn defined(
    name: &str,
    records: Vec<InstructionRecord>,
    binding: Option<Binding>,
) -> Function {
    let stream =
        InstructionStream::try_encoded(&records).expect("the body frames");
    let relocations = match binding {
        None => Vec::new(),
        Some(binding) => {
            let offset = stream
                .operand_wire_offset(FIRST_OPERAND)
                .expect("the first operand is placed");
            vec![Relocation {
                addend: 0,
                kind: binding.kind,
                name: binding.name,
                offset,
                place_offset: 0,
                target: binding.target,
                target_index: binding.target_index,
                target_offset: 0,
            }]
        }
    };
    Function::defined(DefinedFunction {
        alignment: 1,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: name.to_owned(),
        params: Vec::new(),
        relocations,
        returns: Vec::new(),
        stream,
    })
}

/// Builds a program whose first record calls the second and whose second keeps
/// one unrelated generic host relocation beside the five dedicated ePipe and
/// runtime instructions.
fn program() -> Vec<u8> {
    let host = syscall::by_id(syscall::Id::ClockWallClockNowRaw.to_byte())
        .expect("the unrelated clock operation is registered");
    let beta_body = vec![
        InstructionRecord {
            advance: HOST_CALL_FRAME,
            opcode: Opcode::CallIndirectHost,
            operand_offset: OPERAND_OFFSET,
            operands: vec![host.id().to_byte()],
        },
        InstructionRecord {
            advance: EPIPE_RUN_HOST_FRAME,
            opcode: Opcode::EpipeRunHost,
            operand_offset: OPERAND_OFFSET,
            operands: vec![
                Register::R0.number(),
                Register::R1.number(),
                Register::R2.number(),
                Register::R3.number(),
            ],
        },
        InstructionRecord {
            advance: RUNTIME_REGISTER_FRAME,
            opcode: Opcode::RuntimeWorkRead,
            operand_offset: OPERAND_OFFSET,
            operands: vec![Register::R4.number()],
        },
        InstructionRecord {
            advance: RUNTIME_REGISTER_FRAME,
            opcode: Opcode::RuntimeWorkAbort,
            operand_offset: OPERAND_OFFSET,
            operands: vec![Register::R5.number()],
        },
        InstructionRecord {
            advance: RUNTIME_REGISTER_FRAME,
            opcode: Opcode::RuntimeWorkWake,
            operand_offset: OPERAND_OFFSET,
            operands: vec![Register::R6.number()],
        },
        InstructionRecord {
            advance: RETURN_FRAME,
            opcode: Opcode::RuntimeWorkWakeCurrent,
            operand_offset: OPERAND_OFFSET,
            operands: Vec::new(),
        },
        InstructionRecord {
            advance: RETURN_FRAME,
            opcode: Opcode::Ret,
            operand_offset: OPERAND_OFFSET,
            operands: Vec::new(),
        },
    ];
    let gamma_body = vec![InstructionRecord {
        advance: RETURN_FRAME,
        opcode: Opcode::Ret,
        operand_offset: OPERAND_OFFSET,
        operands: Vec::new(),
    }];

    let mut image = Image::empty(Some(ALPHA));
    image.push_function(defined(
        "alpha",
        call_to(),
        Some(Binding {
            kind: RelocationKind::PcRelative32,
            name: "beta".to_owned(),
            target: RelocationTarget::Function,
            target_index: BETA,
        }),
    ));
    image.push_function(defined(
        "beta",
        beta_body,
        Some(Binding {
            kind: RelocationKind::HostCall8,
            name: host.name().to_owned(),
            target: RelocationTarget::Syscall,
            target_index: u32::from(host.id().to_byte()),
        }),
    ));
    image.push_function(defined("gamma", gamma_body, None));
    image.push_function(Function::syscall(SyscallFunction {
        call_conv: CallingConvention::SystemV,
        name: host.name().to_owned(),
        params: host
            .params()
            .iter()
            .map(|slot| {
                slot.at(::polyasm_format::syscall::PointerWidth::Bits64)
            })
            .collect(),
        returns: host
            .returns()
            .iter()
            .map(|slot| {
                slot.at(::polyasm_format::syscall::PointerWidth::Bits64)
            })
            .collect(),
        syscall_id: host.id().to_byte(),
    }));

    let section = encode_executable(&image).expect("the image encodes");
    let sections: [Section; 1] = [section];
    let header = Header {
        entry: Some(ALPHA),
        function_count: u32::try_from_usize(image.functions().len())
            .expect("a fixture is shorter than an ordinal"),
        memory_bytes: 1,
        source_count: 0,
    };
    encode_container(Container {
        domain: &[],
        header,
        sections: &sections,
    })
    .expect("the container encodes")
}

#[test]
fn the_backend_names_its_policy_and_not_a_target() {
    let backend = AheadOfTime::default();

    assert_eq!(backend.name(), "eager");
    assert_eq!(backend.triple(), backend.options().triple.as_str());
}

#[test]
fn bytes_that_are_not_a_program_are_refused() {
    assert!(decode_image(b"not a container").is_err());
}

#[test]
fn a_call_naming_a_record_in_the_image_loses_its_trampoline() {
    let backend = AheadOfTime::default();
    let image = decode_image(&program()).expect("the image decodes");
    let edges = backend.edges(&image).expect("the call graph reads");

    assert_eq!(edges.len(), 2, "{edges:?} has two call sites");
    let bound: Vec<&Edge> =
        edges.iter().filter(|edge| edge.is_bound()).collect();
    assert_eq!(bound.len(), 1, "{edges:?} bound the record call");
    assert_eq!(bound[0].caller, ALPHA, "{bound:?}");
    assert_eq!(bound[0].callee, Some(BETA), "{bound:?}");
}

#[test]
fn dedicated_epipe_and_runtime_rows_do_not_borrow_a_syscall_edge() {
    let backend = AheadOfTime::default();
    let image = decode_image(&program()).expect("the image decodes");
    let beta = &image.functions()[BETA.to_usize()];
    let opcodes: Vec<Opcode> = beta
        .instructions()
        .map(|instruction| instruction.opcode())
        .collect();

    assert_eq!(
        opcodes,
        vec![
            Opcode::CallIndirectHost,
            Opcode::EpipeRunHost,
            Opcode::RuntimeWorkRead,
            Opcode::RuntimeWorkAbort,
            Opcode::RuntimeWorkWake,
            Opcode::RuntimeWorkWakeCurrent,
            Opcode::Ret,
        ],
        "each dedicated role remains its own instruction"
    );

    let edges = backend.edges(&image).expect("the call graph reads");
    let trampolines: Vec<&Edge> =
        edges.iter().filter(|edge| !edge.is_bound()).collect();
    assert_eq!(
        trampolines.len(),
        1,
        "only the unrelated clock syscall owns a generic edge"
    );
    assert_eq!(trampolines[0].caller, BETA, "the clock call is in beta");
}

#[test]
fn refusing_to_bind_leaves_every_call_site_trampolined() {
    let mut options = AotBackendOptions::default();
    options.bind_direct_calls = false;
    let backend = AheadOfTime::new(JitBackend::default(), options);
    let image = decode_image(&program()).expect("the image decodes");
    let edges = backend.edges(&image).expect("the call graph reads");

    assert!(
        edges.iter().all(|edge| edge.callee.is_none()),
        "{edges:?} is the lazy shape"
    );
}

#[test]
fn the_object_reads_back_what_was_written_into_it() {
    let backend = AheadOfTime::default();
    let image = decode_image(&program()).expect("the image decodes");
    let edges = backend.edges(&image).expect("the call graph reads");
    let records = [
        PlacedBody {
            length: 16,
            offset: 64,
            record: ALPHA,
        },
        PlacedBody {
            length: 32,
            offset: 80,
            record: BETA,
        },
    ];
    let mut object = vec![0_u8; 4096];
    let written = object::write(
        backend.options().object_version,
        &records,
        &edges,
        64,
        48,
        &mut object,
    )
    .expect("the index is written");
    let shape =
        object::shape(&object[..written]).expect("the object reads back");

    assert_eq!(shape.version, backend.options().object_version, "{shape:?}");
    assert_eq!(shape.records, records, "{shape:?}");
    assert_eq!(shape.edges, edges, "{shape:?}");
    assert_eq!(shape.bound(), 1, "{shape:?} bound the record call");
    assert_eq!(shape.trampolines(), 1, "{shape:?} kept the host call");
    assert_eq!(shape.record(BETA), Some(records[1]), "{shape:?}");
}

#[test]
fn bytes_that_are_not_an_object_are_refused() {
    assert!(object::shape(b"nope").is_err());
    assert!(object::shape(&[0_u8; 64]).is_err());
}

#[test]
fn an_object_buffer_that_cannot_hold_the_index_is_refused() {
    let mut object = [0_u8; 8];

    assert!(object::write(1, &[], &[], 0, 0, &mut object).is_err());
}
