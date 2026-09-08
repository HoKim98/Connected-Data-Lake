//! Packet effects survive Rust, LLVM optimization, the container and execution.

#![feature(const_trait_impl)]

use std::{fs, path::PathBuf, process::Command};

use polyasm_format::{
    decode_container, decode_sections,
    executable::{self, Opcode, OperandLayout},
    register::Register,
};
use polytime_backend_interpret::{
    Environment, InterpretBackend, InterpretOptions, Reach,
};
use polytime_backend_jit::analysis::{Bodies, ShapeOptions};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    environment::Calling,
    packet::{
        Context, ContextAddress, Fragment, Identity, Lookup, Storage,
        StorageAddress, StorageOffset,
    },
    portable::{
        abi::REGISTER_SET_WIDTH,
        link::{Linkable, link},
    },
};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

const CONTEXT: ContextAddress = ContextAddress {
    value: 0x8123_4567_89ab_cdef,
};
const STORAGE: StorageAddress = StorageAddress {
    value: 0x7654_3210_8000_0000,
};
const BYTES: &[u8] = &[0xf1, 0xe2, 0xd3, 0xc4, 0xb5, 0xa6, 0x97, 0x88];
const TAIL: &[u8] = &[0x79, 0x6a, 0x5b, 0x4c];
const FRAGMENTS: &[Fragment<'static>] = &[Fragment {
    offset: StorageOffset { bytes: 8 },
    storage: Storage {
        address: StorageAddress {
            value: 0x2222_0000_0000_0000,
        },
        bytes: TAIL,
    },
}];
const PACKET: Context<'static> = Context {
    identity: Identity { value: 73 },
    address: CONTEXT,
    storage: Storage {
        address: STORAGE,
        bytes: BYTES,
    },
    data_start: StorageOffset { bytes: 6 },
    network_start: StorageOffset { bytes: 8 },
    mac_start: Some(StorageOffset { bytes: 2 }),
    fragments: FRAGMENTS,
};
const OBSERVED: usize = 4096;
const MEMORY: usize = 65536;

#[cfg(feature = "tracing")]
struct Refusals(std::sync::Mutex<fs::File>);

#[cfg(feature = "tracing")]
impl tracing::Subscriber for Refusals {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::WARN
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(
        &self,
        _: &tracing::span::Id,
        _: &tracing::span::Id,
    ) {
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        use std::{fmt::Write as _, io::Write as _};
        struct Fields(String);
        impl tracing::field::Visit for Fields {
            fn record_debug(
                &mut self,
                _: &tracing::field::Field,
                value: &dyn std::fmt::Debug,
            ) {
                let _recorded = writeln!(self.0, "{value:?}");
            }
        }
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        let _written = self.0.lock().unwrap().write_all(fields.0.as_bytes());
    }
}

struct Lent {
    packet: Option<Context<'static>>,
    registers: [u64; REGISTER_SET_WIDTH],
    linear: Vec<u8>,
    lookups: usize,
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            packet: Some(PACKET),
            registers: [0; REGISTER_SET_WIDTH],
            linear: vec![0; MEMORY],
            lookups: 0,
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: MEMORY as u64,
                stack_base: 32768,
                stack_bytes: 16384,
                max_access_bytes: 8,
                read_only_bytes: 0,
            },
            ..Default::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        panic!("a packet instruction must never call a host binding")
    }

    fn packet(&mut self, lookup: Lookup) -> Option<Context<'_>> {
        self.lookups += 1;
        (lookup.address == CONTEXT).then_some(self.packet).flatten()
    }
}

struct Lower<'source> {
    source: &'source str,
    level: u8,
}

fn lower(input: Lower<'_>) -> Vec<u8> {
    let options = LlvmFrontendOptions {
        entry: String::new(),
        opt_level: input.level,
        stub_unlowerable: false,
        memory_bytes: MEMORY as u64,
        ..Default::default()
    };
    LlvmFrontend::new(options)
        .image(input.source.as_bytes())
        .expect("packet IR lowers")
}

struct Run<'input> {
    bytes: &'input [u8],
    entry: &'input str,
    arguments: &'input [(Register, u64)],
    packet: Option<Context<'static>>,
    shape: ShapeOptions,
}

fn run(input: Run<'_>) -> Lent {
    try_run(input).expect("packet program executes")
}

fn try_run(input: Run<'_>) -> Result<Lent> {
    let bodies = Bodies::open(input.bytes).unwrap();
    let record = bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == input.entry.as_bytes())
        .unwrap_or_else(|| panic!("{} exists", input.entry))
        .record;
    let container = decode_container(input.bytes).unwrap();
    let sections = decode_sections(container.payload()).unwrap();
    let linked = link(Linkable {
        sections: &sections,
        header: container.header(),
        heap_end: None,
    })
    .unwrap();
    assert!(linked.data.len() < OBSERVED);
    let mut lent = Lent {
        packet: input.packet,
        ..Default::default()
    };
    lent.linear[..linked.data.len()].copy_from_slice(&linked.data);
    for &(register, value) in input.arguments {
        lent.registers[usize::from(register.number())] = value;
    }
    InterpretBackend::new(InterpretOptions {
        shape: input.shape,
        ..Default::default()
    })
    .perform(&bodies, Reach::Entered(record), &mut lent)?;
    Ok(lent)
}

fn instructions(bytes: &[u8], entry: &str) -> Vec<Opcode> {
    let container = decode_container(bytes).unwrap();
    let sections = decode_sections(container.payload()).unwrap();
    let mut opcodes = Vec::new();
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        assert!(
            image.functions().iter().all(|function| !function
                .name()
                .starts_with("__polyasm_packet_"))
        );
        for function in image
            .functions()
            .iter()
            .filter(|function| function.name() == entry)
        {
            opcodes.extend(
                function
                    .instructions()
                    .map(|instruction| instruction.opcode()),
            );
        }
    }
    assert!(!opcodes.is_empty(), "{entry} is present");
    opcodes
}

#[test]
fn absolute_displacement_and_unused_access_are_not_calls() {
    let source = r#"
        target triple = "wasm64-unknown-unknown"
        declare i64 @__polyasm_packet_data_load8_abs(ptr, i32)
        define i64 @access(ptr %packet, ptr %observed) {
            store i64 11, ptr %observed
            %unused = call i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 -2147483648)
            store i64 22, ptr %observed
            ret i64 91
        }
    "#;
    for level in [0, 3] {
        let bytes = lower(Lower { source, level });
        let selected = instructions(&bytes, "access");
        assert_eq!(
            selected
                .iter()
                .filter(|opcode| **opcode == Opcode::PacketDataLoad8Abs)
                .count(),
            1
        );
        assert!(!selected.contains(&Opcode::PushFrameSave));
        let bodies = Bodies::open(&bytes).unwrap();
        let body = bodies
            .bodies()
            .iter()
            .find(|body| bodies.name(body) == b"access")
            .unwrap();
        assert_eq!(
            bodies
                .window(body)
                .iter()
                .find(|step| step.opcode == Opcode::PacketDataLoad8Abs)
                .unwrap()
                .immediate,
            i64::from(i32::MIN)
        );
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let lent = run(Run {
                bytes: &bytes,
                entry: "access",
                arguments: &[
                    (Register::R0, CONTEXT.value),
                    (Register::R1, OBSERVED as u64),
                ],
                packet: Some(PACKET),
                shape,
            });
            assert_eq!(lent.registers[0], 0);
            assert_eq!(
                u64::from_le_bytes(
                    lent.linear[OBSERVED..OBSERVED + 8].try_into().unwrap()
                ),
                11
            );
        }
    }
}

#[test]
fn packet_range_is_one_effectful_canonical_predicate() {
    let source = r#"
        target triple = "wasm64-unknown-unknown"
        declare ptr @__polyasm_packet_data_start(ptr)
        declare ptr @__polyasm_packet_data_end(ptr)
        declare i1 @__polyasm_packet_data_range(ptr, ptr, i32) nounwind
        define i64 @prefix_two(ptr %packet) {
            %start = call ptr @__polyasm_packet_data_start(ptr %packet)
            %end = call ptr @__polyasm_packet_data_end(ptr %packet)
            %fits = call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 2) nounwind
            %answer = zext i1 %fits to i64
            ret i64 %answer
        }
        define i64 @prefix_three(ptr %packet) {
            %start = call ptr @__polyasm_packet_data_start(ptr %packet)
            %end = call ptr @__polyasm_packet_data_end(ptr %packet)
            %fits = call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 3) nounwind
            %answer = zext i1 %fits to i64
            ret i64 %answer
        }
        define void @unused_range(ptr %start, ptr %end) nounwind {
            %unused = call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 -1) nounwind
            ret void
        }
    "#;
    for level in [0, 3] {
        let bytes = lower(Lower { source, level });
        for (entry, expected) in [("prefix_two", 1), ("prefix_three", 0)] {
            let selected = instructions(&bytes, entry);
            assert_eq!(
                selected
                    .iter()
                    .filter(|opcode| **opcode == Opcode::PacketDataRange)
                    .count(),
                1,
                "{entry}, O{level}: {selected:?}"
            );
            let lent = run(Run {
                bytes: &bytes,
                entry,
                arguments: &[(Register::R0, CONTEXT.value)],
                packet: Some(PACKET),
                shape: ShapeOptions::default(),
            });
            assert_eq!(lent.registers[0], expected, "{entry}, O{level}");
        }
        let selected = instructions(&bytes, "unused_range");
        assert_eq!(
            selected
                .iter()
                .filter(|opcode| **opcode == Opcode::PacketDataRange)
                .count(),
            1,
            "unused range was erased at O{level}: {selected:?}"
        );
        assert!(!selected.iter().any(|opcode| matches!(
            opcode.operand_layout(),
            OperandLayout::Record
                | OperandLayout::OneRegisterRecord
                | OperandLayout::TwoRegistersRecord
                | OperandLayout::ThreeRegistersRecord
                | OperandLayout::FourRegistersRecord
                | OperandLayout::RegisterIndirect
                | OperandLayout::SyscallId
        )));
        let bodies = Bodies::open(&bytes).unwrap();
        let body = bodies
            .bodies()
            .iter()
            .find(|body| bodies.name(body) == b"unused_range")
            .unwrap();
        assert_eq!(
            bodies
                .window(body)
                .iter()
                .find(|step| step.opcode == Opcode::PacketDataRange)
                .unwrap()
                .aux,
            u32::MAX
        );
    }
}

#[test]
fn malformed_packet_contracts_are_refused_before_optimization() {
    let declarations = [
        "declare i32 @__polyasm_packet_data_load8_abs(ptr, i32)",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i64)",
        "declare i64 @__polyasm_packet_data_load8_abs(i64, i32)",
        "declare i64 @__polyasm_packet_data_load8_ind(ptr, i32)",
        "declare i64 @__polyasm_packet_data_end(ptr)",
        "declare ptr @__polyasm_packet_data_end(ptr, ...)",
        "declare ptr @__polyasm_packet_data_end(ptr addrspace(1))",
        "declare i64 @__polyasm_packet_unknown(ptr, i64)",
        "define i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 %offset) { ret i64 7 }",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) nounwind",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) noreturn",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) memory(none)",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) memory(read)",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) willreturn",
        "declare i64 @__polyasm_packet_data_load8_abs(ptr, i32) speculatable",
        "declare i64 @__polyasm_packet_data_range(ptr, ptr, i32)",
        "declare i1 @__polyasm_packet_data_range(ptr, i64, i32)",
        "declare i1 @__polyasm_packet_data_range(ptr, ptr, i64)",
        "declare i1 @__polyasm_packet_data_range(ptr, ptr, i32, i32)",
        "declare i1 @__polyasm_packet_data_range(ptr, ptr, i32) memory(none)",
        "declare i1 @__polyasm_packet_data_range(ptr, ptr, i32) memory(read)",
        "declare i1 @__polyasm_packet_data_range(ptr, ptr, i32) noreturn",
        "declare i1 @__polyasm_packet_data_range(ptr, ptr, i32) willreturn",
        "declare i1 @__polyasm_packet_data_range(ptr, ptr, i32) speculatable",
        "declare i1 @__polyasm_packet_data_range(ptr, ptr, i32, ...)",
        "declare i1 @__polyasm_packet_data_range(ptr addrspace(1), ptr, i32)",
        "declare i1 @__polyasm_packet_data_range(ptr, ptr addrspace(1), i32)",
        "define i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 %length) { ret i1 true }",
    ];
    for declaration in declarations {
        let source = format!(
            "target triple = \"wasm64-unknown-unknown\"\n{declaration}\ndefine i64 @entry() {{ ret i64 0 }}"
        );
        for level in [0, 3] {
            let options = LlvmFrontendOptions {
                entry: "entry".into(),
                opt_level: level,
                ..Default::default()
            };
            assert!(
                LlvmFrontend::new(options).image(source.as_bytes()).is_err(),
                "{declaration}, O{level}"
            );
        }
    }
    for body in [
        "define i64 @entry(ptr %packet, i32 %offset) { %answer = call i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 %offset) ret i64 %answer }",
        "define i64 @entry(ptr %packet) { %answer = call i32 @__polyasm_packet_data_load8_abs(ptr %packet, i32 0) ret i64 0 }",
        "define i64 @entry(ptr %packet) { %answer = call i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 0) nounwind ret i64 0 }",
        "define i64 @entry(ptr %packet) nounwind { %answer = call i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 0) ret i64 0 }",
        "define i64 @child(ptr %packet) { %answer = call i64 @__polyasm_packet_data_load8_abs(ptr %packet, i32 0) ret i64 0 } define i64 @entry(ptr %packet) nounwind { %answer = call i64 @child(ptr %packet) ret i64 %answer }",
    ] {
        let source = format!(
            "target triple = \"wasm64-unknown-unknown\"\ndeclare i64 @__polyasm_packet_data_load8_abs(ptr, i32)\n{body}"
        );
        for level in [0, 3] {
            let options = LlvmFrontendOptions {
                entry: "entry".into(),
                opt_level: level,
                ..Default::default()
            };
            assert!(
                LlvmFrontend::new(options).image(source.as_bytes()).is_err(),
                "{body}, O{level}"
            );
        }
    }
    let source = "target triple = \"wasm64-unknown-unknown\"\ndeclare i1 @__polyasm_packet_data_range(ptr, ptr, i32) nounwind\ndefine i1 @entry(ptr %start, ptr %end, i32 %length) nounwind { %answer = call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 %length) nounwind ret i1 %answer }";
    assert!(LlvmFrontend::default().image(source.as_bytes()).is_err());
    for call in [
        "call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 undef)",
        "call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 poison)",
        "call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i64 4294967296)",
        "call i64 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 14)",
        "call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 14) memory(none)",
        "call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 14) memory(read)",
        "call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 14) speculatable",
    ] {
        let source = format!(
            "target triple = \"wasm64-unknown-unknown\"\ndeclare i1 @__polyasm_packet_data_range(ptr, ptr, i32)\ndefine i64 @entry(ptr %start, ptr %end) {{ %answer = {call} ret i64 0 }}"
        );
        for level in [0, 3] {
            assert!(
                LlvmFrontend::new(LlvmFrontendOptions {
                    opt_level: level,
                    ..Default::default()
                })
                .image(source.as_bytes())
                .is_err(),
                "{call}, O{level}"
            );
        }
    }
    for body in [
        "define ptr @entry() { ret ptr @__polyasm_packet_data_range }",
        "@escaped = global ptr @__polyasm_packet_data_range\ndefine i64 @entry() { ret i64 0 }",
        "@aliased = alias i1 (ptr, ptr, i32), ptr @__polyasm_packet_data_range\ndefine i1 @entry(ptr %start, ptr %end) { %answer = call i1 @aliased(ptr %start, ptr %end, i32 14) ret i1 %answer }",
        "define i1 @entry(ptr %end) { %answer = call i1 @__polyasm_packet_data_range(ptr @__polyasm_packet_data_range, ptr %end, i32 14) ret i1 %answer }",
        "define void @entry(ptr %start, ptr %end) memory(none) { %answer = call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 14) ret void }",
        "define void @entry(ptr %start, ptr %end) speculatable { %answer = call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 14) ret void }",
        "define void @entry(ptr %start, ptr %end) memory(read) { call void @child(ptr %start, ptr %end) ret void } define void @child(ptr %start, ptr %end) { %answer = call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 14) ret void }",
        "define void @entry(ptr %start, ptr %end) { call void @child(ptr %start, ptr %end) memory(none) ret void } define void @child(ptr %start, ptr %end) { %answer = call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 14) ret void }",
        "@alias = alias void (ptr, ptr), ptr @child\ndefine void @entry(ptr %start, ptr %end) { call void @alias(ptr %start, ptr %end) memory(none) ret void } define void @child(ptr %start, ptr %end) { %answer = call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 14) ret void }",
    ] {
        let source = format!(
            "target triple = \"wasm64-unknown-unknown\"\ndeclare i1 @__polyasm_packet_data_range(ptr, ptr, i32)\n{body}"
        );
        for level in [0, 3] {
            assert!(
                LlvmFrontend::new(LlvmFrontendOptions {
                    opt_level: level,
                    ..Default::default()
                })
                .image(source.as_bytes())
                .is_err(),
                "{body}, O{level}"
            );
        }
    }
    let source = "target triple = \"wasm32-unknown-unknown\"\ndeclare ptr @__polyasm_packet_data_start(ptr)\ndefine ptr @entry(ptr %packet) { %answer = call ptr @__polyasm_packet_data_start(ptr %packet) ret ptr %answer }";
    assert!(LlvmFrontend::default().image(source.as_bytes()).is_err());
    let source = "target datalayout = \"e-p:32:32\"\ntarget triple = \"wasm64-unknown-unknown\"\ndeclare i1 @__polyasm_packet_data_range(ptr, ptr, i32)\ndefine i1 @entry(ptr %start, ptr %end) { %answer = call i1 @__polyasm_packet_data_range(ptr %start, ptr %end, i32 14) ret i1 %answer }";
    assert!(LlvmFrontend::default().image(source.as_bytes()).is_err());
}

struct Operation {
    name: &'static str,
    opcode: Opcode,
    origin: usize,
    width: usize,
    indirect: bool,
}

fn operations() -> [Operation; 18] {
    [
        Operation {
            name: "packet_data_load8_abs_probe",
            opcode: Opcode::PacketDataLoad8Abs,
            origin: 6,
            width: 1,
            indirect: false,
        },
        Operation {
            name: "packet_data_load8_ind_probe",
            opcode: Opcode::PacketDataLoad8Ind,
            origin: 6,
            width: 1,
            indirect: true,
        },
        Operation {
            name: "packet_data_load16be_abs_probe",
            opcode: Opcode::PacketDataLoad16BeAbs,
            origin: 6,
            width: 2,
            indirect: false,
        },
        Operation {
            name: "packet_data_load16be_ind_probe",
            opcode: Opcode::PacketDataLoad16BeInd,
            origin: 6,
            width: 2,
            indirect: true,
        },
        Operation {
            name: "packet_data_load32be_abs_probe",
            opcode: Opcode::PacketDataLoad32BeAbs,
            origin: 6,
            width: 4,
            indirect: false,
        },
        Operation {
            name: "packet_data_load32be_ind_probe",
            opcode: Opcode::PacketDataLoad32BeInd,
            origin: 6,
            width: 4,
            indirect: true,
        },
        Operation {
            name: "packet_mac_load8_abs_probe",
            opcode: Opcode::PacketMacLoad8Abs,
            origin: 2,
            width: 1,
            indirect: false,
        },
        Operation {
            name: "packet_mac_load8_ind_probe",
            opcode: Opcode::PacketMacLoad8Ind,
            origin: 2,
            width: 1,
            indirect: true,
        },
        Operation {
            name: "packet_mac_load16be_abs_probe",
            opcode: Opcode::PacketMacLoad16BeAbs,
            origin: 2,
            width: 2,
            indirect: false,
        },
        Operation {
            name: "packet_mac_load16be_ind_probe",
            opcode: Opcode::PacketMacLoad16BeInd,
            origin: 2,
            width: 2,
            indirect: true,
        },
        Operation {
            name: "packet_mac_load32be_abs_probe",
            opcode: Opcode::PacketMacLoad32BeAbs,
            origin: 2,
            width: 4,
            indirect: false,
        },
        Operation {
            name: "packet_mac_load32be_ind_probe",
            opcode: Opcode::PacketMacLoad32BeInd,
            origin: 2,
            width: 4,
            indirect: true,
        },
        Operation {
            name: "packet_network_load8_abs_probe",
            opcode: Opcode::PacketNetworkLoad8Abs,
            origin: 8,
            width: 1,
            indirect: false,
        },
        Operation {
            name: "packet_network_load8_ind_probe",
            opcode: Opcode::PacketNetworkLoad8Ind,
            origin: 8,
            width: 1,
            indirect: true,
        },
        Operation {
            name: "packet_network_load16be_abs_probe",
            opcode: Opcode::PacketNetworkLoad16BeAbs,
            origin: 8,
            width: 2,
            indirect: false,
        },
        Operation {
            name: "packet_network_load16be_ind_probe",
            opcode: Opcode::PacketNetworkLoad16BeInd,
            origin: 8,
            width: 2,
            indirect: true,
        },
        Operation {
            name: "packet_network_load32be_abs_probe",
            opcode: Opcode::PacketNetworkLoad32BeAbs,
            origin: 8,
            width: 4,
            indirect: false,
        },
        Operation {
            name: "packet_network_load32be_ind_probe",
            opcode: Opcode::PacketNetworkLoad32BeInd,
            origin: 8,
            width: 4,
            indirect: true,
        },
    ]
}

/// This runs the actual compiler rather than substituting external packet
/// bindings. The metadata must match the selected compiler's packet core.
#[test]
#[ignore = "requires POLYTIME_PACKET_LLVM_RUSTC, POLYTIME_PACKET_LLVM_METADATA and POLYTIME_PACKET_LLVM_OUTPUT"]
fn actual_rust_packet_instructions_execute_after_both_llvm_levels() {
    let variable = |name| {
        PathBuf::from(
            std::env::var_os(name)
                .unwrap_or_else(|| panic!("{name} must be set")),
        )
    };
    let compiler = variable("POLYTIME_PACKET_LLVM_RUSTC");
    let metadata = variable("POLYTIME_PACKET_LLVM_METADATA");
    let output = variable("POLYTIME_PACKET_LLVM_OUTPUT");
    fs::create_dir_all(&output).unwrap();
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/packet.rs");
    let logical: Vec<u8> = BYTES.iter().chain(TAIL).copied().collect();
    let mut executions = 0;
    for rust_level in [0, 3] {
        let llvm = output.join(format!("packet-o{rust_level}.ll"));
        let compiled = Command::new(&compiler)
            .arg(&source)
            .args([
                "--edition=2024",
                "--crate-type=rlib",
                "--target=polyasm64-unknown-unknown",
                "-Zcodegen-backend=llvm",
                "-Cpanic=abort",
                "-Ccodegen-units=1",
                "--emit=llvm-ir",
            ])
            .arg(format!("-Copt-level={rust_level}"))
            .arg(format!(
                "--extern=core={}",
                metadata.join("libcore.rmeta").display()
            ))
            .arg(format!(
                "--extern=compiler_builtins={}",
                metadata.join("libcompiler_builtins.rmeta").display()
            ))
            .arg(format!("-Ldependency={}", metadata.display()))
            .arg("-o")
            .arg(&llvm)
            .env("TMPDIR", &output)
            .output()
            .unwrap();
        fs::write(
            output.join(format!("packet-o{rust_level}-compiler.log")),
            &compiled.stderr,
        )
        .unwrap();
        assert!(
            compiled.status.success(),
            "actual Rust compiler: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let ir = fs::read_to_string(&llvm).unwrap();
        for frontend_level in [0, 3] {
            let bytes = lower(Lower {
                source: &ir,
                level: frontend_level,
            });
            fs::write(
                output.join(format!(
                    "packet-rust{rust_level}-frontend{frontend_level}.poly"
                )),
                &bytes,
            )
            .unwrap();
            for operation in operations() {
                let selected = instructions(&bytes, operation.name);
                assert_eq!(
                    selected
                        .iter()
                        .filter(|opcode| **opcode == operation.opcode)
                        .count(),
                    1,
                    "{}: {selected:?}",
                    operation.name
                );
                assert!(
                    !selected.iter().any(|opcode| matches!(
                        opcode.operand_layout(),
                        OperandLayout::Record
                            | OperandLayout::OneRegisterRecord
                            | OperandLayout::TwoRegistersRecord
                            | OperandLayout::ThreeRegistersRecord
                            | OperandLayout::FourRegistersRecord
                            | OperandLayout::RegisterIndirect
                            | OperandLayout::SyscallId
                    )),
                    "{}: {selected:?}",
                    operation.name
                );
                let offsets: &[i64] = if operation.indirect {
                    &[
                        -9,
                        -1,
                        0,
                        3,
                        0x1_0000_0001,
                        -0x1_0000_0001,
                        i64::MIN,
                        i64::MAX,
                    ]
                } else {
                    &[-1]
                };
                for &offset in offsets {
                    let expected = (operation.origin as i64)
                        .checked_add(offset)
                        .and_then(|start| usize::try_from(start).ok())
                        .and_then(|start| {
                            start
                                .checked_add(operation.width)
                                .and_then(|end| logical.get(start..end))
                        })
                        .map(|bytes| {
                            bytes.iter().fold(0_u64, |value, byte| {
                                (value << 8) | u64::from(*byte)
                            })
                        })
                        .unwrap_or(0);
                    for shape in
                        [ShapeOptions::inert(), ShapeOptions::default()]
                    {
                        let lent = run(Run {
                            bytes: &bytes,
                            entry: operation.name,
                            arguments: &[
                                (Register::R0, CONTEXT.value),
                                (Register::R1, offset as u64),
                            ],
                            packet: Some(PACKET),
                            shape,
                        });
                        assert_eq!(
                            lent.registers[0], expected,
                            "{}, offset {offset}, rust O{rust_level}, frontend O{frontend_level}",
                            operation.name
                        );
                        executions += 1;
                    }
                }
                if operation.name.starts_with("packet_mac_") {
                    let lent = run(Run {
                        bytes: &bytes,
                        entry: operation.name,
                        arguments: &[
                            (Register::R0, CONTEXT.value),
                            (Register::R1, 0),
                        ],
                        packet: Some(Context {
                            mac_start: None,
                            ..PACKET
                        }),
                        shape: ShapeOptions::default(),
                    });
                    assert_eq!(lent.registers[0], 0);
                    executions += 1;
                }
            }
            for (entry, opcode) in [
                ("packet_data_start_probe", Opcode::PacketDataStart),
                ("packet_data_end_probe", Opcode::PacketDataEnd),
            ] {
                assert_eq!(
                    instructions(&bytes, entry)
                        .iter()
                        .filter(|selected| **selected == opcode)
                        .count(),
                    1
                );
            }
            for (entry, expected) in [
                ("packet_data_start_probe", STORAGE.value + 6),
                ("packet_data_end_probe", STORAGE.value + 8),
                ("minimum_displacement", 0),
                ("maximum_displacement", 0),
            ] {
                for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                    let lent = run(Run {
                        bytes: &bytes,
                        entry,
                        arguments: &[(Register::R0, CONTEXT.value)],
                        packet: Some(PACKET),
                        shape,
                    });
                    assert_eq!(lent.registers[0], expected, "{entry}");
                    executions += 1;
                }
            }
            for (entry, argument, answer, observed) in [
                ("unused", -1_i64, 91, 22),
                ("unused", 0x1_0000_0001, 0, 11),
                ("nested", -1, 77, 33),
                ("nested", 0x1_0000_0001, 0, 11),
                ("conditional", 0, 91, 22),
                ("conditional", 1, 0, 11),
                ("repeated", 0, 91, 22),
                ("discarded", 0, 91, 22),
            ] {
                for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                    let lent = run(Run {
                        bytes: &bytes,
                        entry,
                        arguments: &[
                            (Register::R0, CONTEXT.value),
                            (Register::R1, OBSERVED as u64),
                            (Register::R2, argument as u64),
                        ],
                        packet: Some(PACKET),
                        shape,
                    });
                    assert_eq!(
                        lent.registers[0], answer,
                        "{entry}, input {argument}, rust O{rust_level}, frontend O{frontend_level}"
                    );
                    assert_eq!(
                        u64::from_le_bytes(
                            lent.linear[OBSERVED..OBSERVED + 8]
                                .try_into()
                                .unwrap()
                        ),
                        observed,
                        "{entry}, rust O{rust_level}, frontend O{frontend_level}"
                    );
                    if entry == "repeated" {
                        assert_eq!(lent.lookups, 2);
                    }
                    if entry == "discarded" {
                        assert_eq!(lent.lookups, 20);
                    }
                    executions += 1;
                }
            }
        }
    }
    fs::write(output.join("execution-results.json"), format!("{{\"rust_levels\":[0,3],\"frontend_levels\":[0,3],\"packet_opcodes\":20,\"executions\":{executions},\"passed\":{executions},\"host_packet_bindings\":0}}\n")).unwrap();
}

/// Links the actual Rust entry graphs and their freestanding panic boundary.
/// Only unreachable definitions are discarded: no instruction optimization
/// precedes the frontend's selected level. The original compiler IR is kept.
#[test]
#[ignore = "requires POLYTIME_PACKET_LLVM_RUSTC, POLYTIME_PACKET_RANGE_LLVM_IR_DIR and POLYTIME_PACKET_RANGE_OUTPUT"]
fn actual_rust_packet_prefix_preserves_proofs_across_calls_and_spills() {
    let compiler = PathBuf::from(
        std::env::var_os("POLYTIME_PACKET_LLVM_RUSTC")
            .expect("matching actual Rust compiler"),
    );
    let input = PathBuf::from(
        std::env::var_os("POLYTIME_PACKET_RANGE_LLVM_IR_DIR")
            .expect("actual compiler IR directory"),
    );
    let output = PathBuf::from(
        std::env::var_os("POLYTIME_PACKET_RANGE_OUTPUT")
            .expect("packet range output directory"),
    );
    fs::create_dir_all(&output).unwrap();
    let mut executions = 0;
    #[cfg(feature = "tracing")]
    let _listener =
        tracing::subscriber::set_default(Refusals(std::sync::Mutex::new(
            fs::File::create(output.join("refusals.log")).unwrap(),
        )));
    let mut failures = Vec::new();
    for layout in ["default", "layout-1", "layout-17"] {
        let metadata = input.join(layout);
        let runtime = output.join(format!("{layout}-runtime.ll"));
        let compiled = Command::new(&compiler)
            .arg(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/packet_range_runtime.rs"),
            )
            .args([
                "--edition=2024",
                "--crate-type=rlib",
                "--target=polyasm64-unknown-unknown",
                "-Zcodegen-backend=llvm",
                "-Cpanic=abort",
                "-Copt-level=0",
                "--emit=llvm-ir",
            ])
            .arg(format!(
                "--extern=core={}",
                metadata.join("libcore.rmeta").display()
            ))
            .arg(format!(
                "--extern=compiler_builtins={}",
                metadata.join("libcompiler_builtins.rmeta").display()
            ))
            .arg(format!("-Ldependency={}", metadata.display()))
            .arg("-o")
            .arg(&runtime)
            .env("TMPDIR", &output)
            .output()
            .unwrap();
        fs::write(
            output.join(format!("{layout}-runtime.log")),
            &compiled.stderr,
        )
        .unwrap();
        assert!(
            compiled.status.success(),
            "runtime compiles: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        for rust_level in [0, 3] {
            let original =
                input.join(layout).join(format!("range-o{rust_level}.ll"));
            let linked =
                output.join(format!("{layout}-rust{rust_level}-linked.ll"));
            let program =
                output.join(format!("{layout}-rust{rust_level}-program.ll"));
            let linking = Command::new("llvm-link-21")
                .arg("-S")
                .arg(&original)
                .arg(&runtime)
                .arg("-o")
                .arg(&linked)
                .output()
                .unwrap();
            assert!(
                linking.status.success(),
                "Rust runtime links: {}",
                String::from_utf8_lossy(&linking.stderr)
            );
            let pruning = Command::new("opt-21")
                .args([
                    "-S", "-passes=internalize,globaldce",
                    "-internalize-public-api-list=range_zero,range_header,range_high_bit,range_maximum,range_filter,range_nested,range_window_spill,range_pointer_spill,range_unused,range_twice,range_conditional,range_boolean_spill,range_stores",
                ])
                .arg(&linked).arg("-o").arg(&program).output().unwrap();
            assert!(
                pruning.status.success(),
                "entry graphs link: {}",
                String::from_utf8_lossy(&pruning.stderr)
            );
            let ir = fs::read_to_string(&program).unwrap();
            assert!(ir.contains("@__polyasm_packet_data_range"));
            for frontend_level in [0, 3] {
                let bytes = lower(Lower {
                    source: &ir,
                    level: frontend_level,
                });
                fs::write(
                    output.join(format!(
                        "{layout}-rust{rust_level}-frontend{frontend_level}.poly"
                    )),
                    &bytes,
                )
                .unwrap();
                let bodies = Bodies::open(&bytes).unwrap();
                for (entry, length, count) in [
                    ("range_zero", 0, 1),
                    ("range_header", 14, 1),
                    ("range_high_bit", 0x8000_0000, 1),
                    ("range_maximum", u32::MAX, 1),
                    ("range_unused", 14, 1),
                    ("range_twice", 14, 2),
                ] {
                    let body = bodies
                        .bodies()
                        .iter()
                        .find(|body| bodies.name(body) == entry.as_bytes())
                        .unwrap();
                    let ranges: Vec<_> = bodies
                        .window(body)
                        .iter()
                        .filter(|step| step.opcode == Opcode::PacketDataRange)
                        .collect();
                    assert_eq!(ranges.len(), count, "{entry}");
                    assert!(ranges.iter().all(|step| step.aux == length));
                }
                for ether_type in [[8, 0], [0x86, 0xdd], [8, 6]] {
                    let mut storage = [0_u8; 64];
                    storage[12..14].copy_from_slice(&ether_type);
                    let storage: &'static [u8] = Box::leak(Box::new(storage));
                    for length in [0, 13, 14, 15, 64] {
                        let packet = Context {
                            data_start: StorageOffset { bytes: 0 },
                            network_start: StorageOffset { bytes: 0 },
                            mac_start: None,
                            fragments: &[],
                            storage: Storage {
                                address: STORAGE,
                                bytes: &storage[..length],
                            },
                            ..PACKET
                        };
                        let fits = u64::from(length >= 14);
                        let read = if fits == 0 {
                            1
                        } else {
                            u64::from(ether_type[0])
                                + u64::from(ether_type[1])
                                + 3
                        };
                        let filtered = if fits == 0 || ether_type == [8, 0] {
                            1
                        } else {
                            2
                        };
                        for (entry, argument, expected) in [
                            ("range_zero", 0, 1),
                            ("range_header", 0, fits),
                            ("range_high_bit", 0, 0),
                            ("range_maximum", 0, 0),
                            ("range_filter", 0, filtered),
                            ("range_nested", 0, read),
                            ("range_window_spill", 0, read),
                            ("range_pointer_spill", 0, read),
                            ("range_unused", 0, 29),
                            ("range_twice", 0, 29),
                            ("range_conditional", 0, 7),
                            ("range_conditional", 1, fits),
                            (
                                "range_boolean_spill",
                                0,
                                if fits == 0 { 17 } else { 29 },
                            ),
                            (
                                "range_stores",
                                OBSERVED as u64,
                                if fits == 0 { 17 } else { 29 },
                            ),
                        ] {
                            for (shaping, shape) in [
                                ("inert", ShapeOptions::inert()),
                                ("default", ShapeOptions::default()),
                            ] {
                                let result = try_run(Run {
                                    bytes: &bytes,
                                    entry,
                                    arguments: &[
                                        (Register::R0, CONTEXT.value),
                                        (Register::R1, argument),
                                    ],
                                    packet: Some(packet),
                                    shape,
                                });
                                let lent = match result {
                                    Ok(lent) => lent,
                                    Err(error) => {
                                        failures.push(format!("{entry}, {ether_type:?}, length {length}, {layout}, rust O{rust_level}, frontend O{frontend_level}, shape {shaping}: {error:?}"));
                                        continue;
                                    }
                                };
                                assert_eq!(
                                    lent.registers[0], expected,
                                    "{entry}, {ether_type:?}, length {length}, {layout}, rust O{rust_level}, frontend O{frontend_level}"
                                );
                                if entry == "range_stores" {
                                    assert_eq!(
                                        u64::from_le_bytes(
                                            lent.linear[OBSERVED..OBSERVED + 8]
                                                .try_into()
                                                .unwrap()
                                        ),
                                        29
                                    );
                                }
                                if entry == "range_conditional" && argument == 0
                                {
                                    assert_eq!(lent.lookups, 0);
                                }
                                executions += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    fs::write(
        output.join("execution-results.json"),
        format!("{{\"layouts\":[\"default\",\"layout-1\",\"layout-17\"],\"rust_levels\":[0,3],\"frontend_levels\":[0,3],\"shape_levels\":[\"inert\",\"default\"],\"executions\":{},\"passed\":{executions},\"failed\":{},\"failures\":{failures:?},\"host_packet_bindings\":0}}\n", executions + failures.len(), failures.len()),
    )
    .unwrap();
    assert!(
        failures.is_empty(),
        "{} packet range executions failed; see execution-results.json",
        failures.len()
    );
}
