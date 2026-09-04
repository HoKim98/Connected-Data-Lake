//! What taking every record at once produces.
//!
//! The composition under test is the one the pipeline is made of: an
//! ahead-of-time backend over a lazy one, walking a PolyASM image and directing
//! a machine that emits for this host. Every assertion here is about what the
//! ahead-of-time layer itself decided. That every record is opened rather than
//! only the one that would be entered, that a record entered afterwards has
//! nothing left to open, and that a call naming a record present in the image
//! lost its trampoline.
//!
//! Nothing here times anything, and nothing asserts on a byte: what a
//! directive becomes is the machine's and is tested where the machine lives.

use ::polyasm_format::{
    Header, Section, encode_container,
    executable::{
        CallingConvention, DefinedFunction, Function, Image,
        InstructionRecord, InstructionStream, Linkage, Opcode, Relocation,
        RelocationKind, RelocationTarget, SyscallFunction,
        encode as encode_executable,
    },
    syscall,
};
use ::polytime_backend_aot::{
    AheadOfTime, Capabilities, JitBackend, Reach, Reacher, decode_image,
    object::{self, Edge, Placed as PlacedBody},
    options::AotBackendOptions,
};
use ::polytime_machine_host::{
    NativeMachine,
    encode::Entry,
    native::{Pending, Placed},
    options::NativeMachineOptions,
};
use ::wasm_direct_core::primitive::Primitive;

/// The register file width every record here is walked against.
///
/// Thirty-two is the widest file the PolyASM record format can name, so the
/// walk is never the thing that runs a body out of registers.
const REGISTERS: usize = 32;

const ALPHA: u32 = 0;
const BETA: u32 = 1;
const GAMMA: u32 = 2;

/// Every slice the emitting machine writes into.
///
/// The machine allocates nothing, so a caller lends it every buffer. Holding
/// them in one place is what lets a test hand the same machine to two walks
/// and compare what each left behind.
struct Room {
    code: Vec<u8>,
    map: Vec<Entry>,
    placed: Vec<Placed>,
    pending: Vec<Pending>,
    linear: Vec<u8>,
}

impl Room {
    fn new() -> Self {
        Self {
            code: vec![0; 1 << 20],
            map: vec![Entry::EMPTY; 1 << 14],
            placed: vec![Placed::EMPTY; 64],
            pending: vec![Pending::EMPTY; 64],
            linear: Vec::new(),
        }
    }

    fn machine(&mut self) -> NativeMachine<'_, REGISTERS> {
        NativeMachine::new(
            NativeMachineOptions::default(),
            Capabilities::default(),
            &mut self.code,
            &mut self.map,
            &mut self.placed,
            &mut self.pending,
            &mut self.linear,
        )
    }
}

fn call_to(record: u32) -> (Vec<InstructionRecord>, u32) {
    let call = InstructionRecord::new(Opcode::Call, 6, 2, vec![0; 4])
        .expect("a call frames");
    let ret = InstructionRecord::new(Opcode::Ret, 2, 2, Vec::new())
        .expect("a return frames");
    (vec![call, ret], record)
}

fn defined(
    name: &str,
    records: Vec<InstructionRecord>,
    relocation: Option<(RelocationKind, RelocationTarget, String, u32)>,
) -> Function {
    let stream = InstructionStream::new(&records).expect("the body frames");
    let relocations = match relocation {
        None => Vec::new(),
        Some((kind, target, symbol, index)) => {
            let offset = stream
                .operand_wire_offset(0, 0)
                .expect("the first operand is placed");
            vec![Relocation::new(
                offset, 0, kind, target, symbol, 0, index, 0,
            )]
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

/// Builds a program whose first record calls the second and whose second
/// calls a host operation, so one call binds and one cannot.
fn program() -> Vec<u8> {
    let host = syscall::DESCRIPTORS
        .iter()
        .find(|descriptor| {
            descriptor.name() == "wasm-direct::interface::e-pipe::run-host-raw"
        })
        .expect("the host operation is registered");
    let (alpha_body, _) = call_to(BETA);
    let beta_body = vec![
        InstructionRecord::new(
            Opcode::CallIndirectHost,
            3,
            2,
            vec![host.id().to_byte()],
        )
        .expect("a host call frames"),
        InstructionRecord::new(Opcode::Ret, 2, 2, Vec::new())
            .expect("a return frames"),
    ];
    let gamma_body = vec![
        InstructionRecord::new(Opcode::Ret, 2, 2, Vec::new())
            .expect("a return frames"),
    ];

    let mut image = Image::new(Some(ALPHA));
    image.push_function(defined(
        "alpha",
        alpha_body,
        Some((
            RelocationKind::PcRelative32,
            RelocationTarget::Function,
            "beta".into(),
            BETA,
        )),
    ));
    image.push_function(defined(
        "beta",
        beta_body,
        Some((
            RelocationKind::HostCall8,
            RelocationTarget::Syscall,
            host.name().into(),
            u32::from(host.id().to_byte()),
        )),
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
    let header = Header::new(
        1,
        Some(ALPHA),
        u32::try_from_usize(image.functions().len())
            .expect("a fixture is shorter than an ordinal"),
        0,
    );
    encode_container(header, &[], &sections).expect("the container encodes")
}

/// Walks one program eagerly and answers what the machine is left holding.
fn opened(options: AotBackendOptions, reach: Reach) -> (usize, Vec<u32>) {
    let backend = AheadOfTime::new(JitBackend::default(), options);
    let program = program();
    let mut room = Room::new();
    let mut machine = room.machine();
    let count = backend
        .reach(&program, reach, &(), &mut machine)
        .expect("the program is walked");
    let records = machine
        .placed()
        .iter()
        .map(|placed| placed.record)
        .collect();
    (count, records)
}

#[test]
fn the_backend_names_its_policy_and_not_a_target() {
    let backend = AheadOfTime::default();

    assert_eq!(backend.name(), "eager");
    assert_eq!(backend.triple(), backend.options().triple.as_str());
}

#[test]
fn every_record_is_opened_and_not_only_the_one_that_would_be_entered() {
    let (count, records) = opened(AotBackendOptions::default(), Reach::Loaded);

    assert_eq!(count, 3, "one pass per defined record");
    assert!(records.contains(&ALPHA), "{records:?}");
    assert!(records.contains(&BETA), "{records:?}");
    assert!(records.contains(&GAMMA), "{records:?}");
}

#[test]
fn a_record_entered_afterwards_has_nothing_left_to_open() {
    let (count, records) =
        opened(AotBackendOptions::default(), Reach::Entered(BETA));

    assert_eq!(count, 0, "eagerness means entry opens nothing");
    assert!(records.is_empty(), "{records:?}");
}

#[test]
fn an_image_with_more_records_than_allowed_is_refused() {
    let mut options = AotBackendOptions::default();
    options.record_capacity = 1;
    let backend = AheadOfTime::new(JitBackend::default(), options);
    let program = program();
    let mut room = Room::new();
    let mut machine = room.machine();

    assert!(
        Reacher::reach::<_, _>(
            &backend,
            &program,
            Reach::Loaded,
            &(),
            &mut machine,
        )
        .is_err(),
        "three records do not fit in one"
    );
}

#[test]
fn bytes_that_are_not_a_program_are_refused() {
    let backend = AheadOfTime::default();
    let mut room = Room::new();
    let mut machine = room.machine();

    assert!(
        Reacher::reach::<_, _>(
            &backend,
            b"not a container",
            Reach::Loaded,
            &(),
            &mut machine,
        )
        .is_err()
    );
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
