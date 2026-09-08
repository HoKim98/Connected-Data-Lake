//! Packet instructions execute against borrowed packet storage, across calls.

mod fixture;

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, InterpretOptions, Ran, Reach,
};
use polytime_backend_jit::analysis::{Bodies, ShapeOptions};
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    machine::Emitter,
    packet::{
        Context, ContextAddress, Fragment, Identity, Lookup, Storage,
        StorageAddress, StorageOffset,
    },
};

use fixture::{Body, Guest, OPERAND_OFFSET};

const CONTEXT: ContextAddress = ContextAddress {
    value: 0x8123_4567_89ab_cdef,
};
const STORAGE: StorageAddress = StorageAddress {
    value: 0x7654_3210_8000_0000,
};
const BYTES: &[u8] = &[0xf1, 0xe2, 0xd3, 0xc4, 0xb5, 0xa6, 0x97, 0x88];
const FRAGMENTS: &[Fragment<'static>] = &[
    Fragment {
        offset: StorageOffset { bytes: 8 },
        storage: Storage {
            address: StorageAddress {
                value: 0x5555_0000_0000_0000,
            },
            bytes: &[0x79],
        },
    },
    Fragment {
        offset: StorageOffset { bytes: 9 },
        storage: Storage {
            address: StorageAddress {
                value: 0x2222_0000_0000_0000,
            },
            bytes: &[0x6a, 0x5b, 0x4c],
        },
    },
];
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

struct Lent<'a> {
    packet: Option<Context<'a>>,
    packet_after_call: Option<Context<'a>>,
    registers: [u64; polyasm_format::executable::REGISTER_SET_WIDTH],
    linear: [u8; fixture::LINEAR_BYTES],
    host_calls: usize,
}

impl Default for Lent<'_> {
    fn default() -> Self {
        let mut registers = [0; polyasm_format::executable::REGISTER_SET_WIDTH];
        registers[usize::from(Register::R6.number())] = CONTEXT.value;
        registers[usize::from(Register::R7.number())] = 0xaabb_ccdd_eeff_0011;
        registers[usize::from(Register::R9.number())] = u64::MAX;
        Self {
            packet: Some(PACKET),
            packet_after_call: None,
            registers,
            linear: [0x55; fixture::LINEAR_BYTES],
            host_calls: 0,
        }
    }
}

impl Environment for Lent<'_> {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: fixture::LINEAR_BYTES as u64,
                stack_base: fixture::STACK_BASE,
                stack_bytes: fixture::STACK_BYTES,
                max_access_bytes: fixture::MAX_ACCESS_BYTES,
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
        self.host_calls += 1;
        if let Some(packet) = self.packet_after_call.take() {
            self.packet = Some(packet);
        }
        self.linear[0] = 0xff;
        Ok(0)
    }

    fn packet(&mut self, lookup: Lookup) -> Option<Context<'_>> {
        // Return the environment's response directly so a mismatched response
        // can also exercise the interpreter's context-identity check.
        (lookup.address == CONTEXT).then_some(self.packet).flatten()
    }
}

struct Case {
    opcode: OpCode<'static>,
    expected: u64,
}

/// These inputs are compiled from Rust by both the standalone and multi-record
/// Cranelift packet fixtures. Requiring their paths keeps this integration
/// check explicit when the compiler build is not installed.
#[test]
#[ignore = "requires POLYTIME_FIRST_SWITCH_POLY and POLYTIME_LATER_SWITCH_POLY"]
fn compiled_rust_switches_preserve_full_width_inputs_and_record_landings() {
    for (variable, function, later) in [
        ("POLYTIME_FIRST_SWITCH_POLY", "polyasm_entry", false),
        ("POLYTIME_LATER_SWITCH_POLY", "packet_switch", true),
    ] {
        let path = std::env::var_os(variable)
            .unwrap_or_else(|| panic!("{variable} must name compiled Rust"));
        let bytes = std::fs::read(path).unwrap();
        let opened = Bodies::open(&bytes).unwrap();
        let reopened = Bodies::from_ir(&opened).unwrap();
        for bodies in [&opened, &reopened] {
            let body = bodies
                .bodies()
                .iter()
                .find(|body| bodies.name(body) == function.as_bytes())
                .expect("the actual Rust switch is present");
            assert_eq!(body.first > 0, later);
            assert!(bodies.window(body).iter().any(|step| {
                step.opcode == polyasm_format::executable::Opcode::BrTable32
            }));
            for input in [
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                9,
                0x7fff_ffff,
                0x8000_0000,
                0xffff_ffff,
                0x1_0000_0000,
                0x1_0000_0001,
                0x7fff_ffff_ffff_ffff,
                0x8000_0000_0000_0000,
                u64::MAX,
            ] {
                let expected =
                    BYTES[if input < 6 { input as usize } else { 6 }];
                for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                    let mut lent = Lent {
                        packet: Some(Context {
                            data_start: StorageOffset { bytes: 0 },
                            fragments: &[],
                            ..PACKET
                        }),
                        ..Default::default()
                    };
                    lent.registers[usize::from(Register::R0.number())] =
                        CONTEXT.value;
                    lent.registers[usize::from(Register::R1.number())] = input;
                    InterpretBackend::new(InterpretOptions {
                        shape,
                        ..Default::default()
                    })
                    .perform(bodies, Reach::Entered(body.record), &mut lent)
                    .unwrap();
                    assert_eq!(
                        lent.registers[usize::from(Register::R0.number())],
                        u64::from(expected),
                        "{function}, input {input:#018x}"
                    );
                    assert_eq!(lent.host_calls, 0);
                }
            }
        }
    }
}

fn cases() -> [Case; 18] {
    let answer = Banked {
        register: Register::R0,
        file: IntegerFile,
    };
    let context = Banked {
        register: Register::R6,
        file: IntegerFile,
    };
    let offset = Banked {
        register: Register::R9,
        file: IntegerFile,
    };
    [
        Case {
            opcode: OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
                answer,
                context,
                displacement: -1,
            }),
            expected: 0xa6,
        },
        Case {
            opcode: OpCode::PacketDataLoad8Ind(operands::PacketDataLoad8Ind {
                answer,
                context,
                offset,
            }),
            expected: 0xa6,
        },
        Case {
            opcode: OpCode::PacketDataLoad16BeAbs(
                operands::PacketDataLoad16BeAbs {
                    answer,
                    context,
                    displacement: -1,
                },
            ),
            expected: 0xa697,
        },
        Case {
            opcode: OpCode::PacketDataLoad16BeInd(
                operands::PacketDataLoad16BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            expected: 0xa697,
        },
        Case {
            opcode: OpCode::PacketDataLoad32BeAbs(
                operands::PacketDataLoad32BeAbs {
                    answer,
                    context,
                    displacement: -1,
                },
            ),
            expected: 0xa6978879,
        },
        Case {
            opcode: OpCode::PacketDataLoad32BeInd(
                operands::PacketDataLoad32BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            expected: 0xa6978879,
        },
        Case {
            opcode: OpCode::PacketMacLoad8Abs(operands::PacketMacLoad8Abs {
                answer,
                context,
                displacement: -1,
            }),
            expected: 0xe2,
        },
        Case {
            opcode: OpCode::PacketMacLoad8Ind(operands::PacketMacLoad8Ind {
                answer,
                context,
                offset,
            }),
            expected: 0xe2,
        },
        Case {
            opcode: OpCode::PacketMacLoad16BeAbs(
                operands::PacketMacLoad16BeAbs {
                    answer,
                    context,
                    displacement: -1,
                },
            ),
            expected: 0xe2d3,
        },
        Case {
            opcode: OpCode::PacketMacLoad16BeInd(
                operands::PacketMacLoad16BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            expected: 0xe2d3,
        },
        Case {
            opcode: OpCode::PacketMacLoad32BeAbs(
                operands::PacketMacLoad32BeAbs {
                    answer,
                    context,
                    displacement: -1,
                },
            ),
            expected: 0xe2d3c4b5,
        },
        Case {
            opcode: OpCode::PacketMacLoad32BeInd(
                operands::PacketMacLoad32BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            expected: 0xe2d3c4b5,
        },
        Case {
            opcode: OpCode::PacketNetworkLoad8Abs(
                operands::PacketNetworkLoad8Abs {
                    answer,
                    context,
                    displacement: -1,
                },
            ),
            expected: 0x88,
        },
        Case {
            opcode: OpCode::PacketNetworkLoad8Ind(
                operands::PacketNetworkLoad8Ind {
                    answer,
                    context,
                    offset,
                },
            ),
            expected: 0x88,
        },
        Case {
            opcode: OpCode::PacketNetworkLoad16BeAbs(
                operands::PacketNetworkLoad16BeAbs {
                    answer,
                    context,
                    displacement: -1,
                },
            ),
            expected: 0x8879,
        },
        Case {
            opcode: OpCode::PacketNetworkLoad16BeInd(
                operands::PacketNetworkLoad16BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            expected: 0x8879,
        },
        Case {
            opcode: OpCode::PacketNetworkLoad32BeAbs(
                operands::PacketNetworkLoad32BeAbs {
                    answer,
                    context,
                    displacement: -1,
                },
            ),
            expected: 0x88796a5b,
        },
        Case {
            opcode: OpCode::PacketNetworkLoad32BeInd(
                operands::PacketNetworkLoad32BeInd {
                    answer,
                    context,
                    offset,
                },
            ),
            expected: 0x88796a5b,
        },
    ]
}

struct Execution<'a, 'context> {
    bodies: &'a Bodies,
    environment: &'a mut Lent<'context>,
    shape: ShapeOptions,
}

fn execute(request: Execution<'_, '_>) -> Result<Ran> {
    let Execution {
        bodies,
        environment,
        shape,
    } = request;
    InterpretBackend::new(InterpretOptions {
        shape,
        ..Default::default()
    })
    .perform(
        bodies,
        Reach::Entered(bodies.entry().expect("an entry")),
        environment,
    )
}

fn program(opcode: OpCode<'_>) -> Bodies {
    let mut body = Body::new(OPERAND_OFFSET);
    body.emit(&opcode).expect("a typed packet instruction");
    body.emit(&OpCode::Ret(operands::Ret {})).expect("return");
    let mut guest = Guest::default();
    guest.record("packet", body);
    guest.enter(0);
    Bodies::open(&guest.build().expect("a packet guest"))
        .expect("decoded packet instructions")
}

#[test]
fn all_eighteen_loads_use_their_origin_width_endian_and_signed_offset() {
    for case in cases() {
        let bodies = program(case.opcode);
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let mut environment = Lent::default();
            execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape,
            })
            .expect("a packet read");
            assert_eq!(
                environment.registers[usize::from(Register::R0.number())],
                case.expected
            );
            assert_eq!(
                environment.registers[usize::from(Register::R6.number())],
                CONTEXT.value
            );
            assert_eq!(
                environment.registers[usize::from(Register::R7.number())],
                0xaabb_ccdd_eeff_0011
            );
            assert_eq!(
                environment.registers[usize::from(Register::R9.number())],
                u64::MAX
            );
            assert_eq!(environment.linear, [0x55; fixture::LINEAR_BYTES]);
        }
    }
}

#[test]
fn boundaries_keep_high_address_bits_and_exclude_fragments() {
    let mut body = Body::new(OPERAND_OFFSET);
    body.emit(&OpCode::PacketDataStart(operands::PacketDataStart {
        answer: Banked {
            register: Register::R0,
            file: IntegerFile,
        },
        context: Banked {
            register: Register::R6,
            file: IntegerFile,
        },
    }))
    .expect("start boundary");
    body.emit(&OpCode::PacketDataEnd(operands::PacketDataEnd {
        answer: Banked {
            register: Register::R1,
            file: IntegerFile,
        },
        context: Banked {
            register: Register::R6,
            file: IntegerFile,
        },
    }))
    .expect("end boundary");
    body.emit(&OpCode::Ret(operands::Ret {})).expect("return");
    let mut guest = Guest::default();
    guest.record("boundaries", body);
    guest.enter(0);
    let bodies = Bodies::open(&guest.build().expect("a boundary guest"))
        .expect("decoded boundaries");
    let mut environment = Lent::default();
    execute(Execution {
        bodies: &bodies,
        environment: &mut environment,
        shape: ShapeOptions::inert(),
    })
    .expect("packet boundaries");
    assert_eq!(
        environment.registers[usize::from(Register::R0.number())],
        STORAGE.value + 6
    );
    assert_eq!(
        environment.registers[usize::from(Register::R1.number())],
        STORAGE.value + 8
    );
}

fn nested(opcode: OpCode<'_>) -> Bodies {
    let mut guest = Guest::default();
    for record in 0..3 {
        let mut body = Body::new(OPERAND_OFFSET);
        if record < 2 {
            body.emit(&OpCode::Call(operands::Call { record: record + 1 }))
                .expect("nested call");
        } else {
            body.emit(&opcode)
                .expect("packet instruction in deepest callee");
        }
        body.emit(&OpCode::CallIndirectHost(operands::CallIndirectHost {
            syscall: polyasm_format::syscall::Id::PipeClose.to_byte(),
        }))
        .expect("an observable effect after the packet read");
        body.emit(&OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            immediate: 99,
        }))
        .expect("an answer after the packet read");
        body.emit(&OpCode::Ret(operands::Ret {})).expect("return");
        guest.record(&format!("packet-{record}"), body);
    }
    guest.enter(0);
    Bodies::open(&guest.build().expect("a nested packet guest"))
        .expect("decoded nested calls")
}

#[test]
fn every_load_failure_ends_all_open_frames_before_any_further_effect() {
    let empty = Context {
        data_start: StorageOffset { bytes: 0 },
        network_start: StorageOffset { bytes: 0 },
        mac_start: Some(StorageOffset { bytes: 0 }),
        ..PACKET
    };
    for case in cases() {
        let bodies = nested(case.opcode);
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let mut environment = Lent {
                packet: Some(empty),
                ..Default::default()
            };
            environment.registers[usize::from(Register::R0.number())] =
                0xdead_beef;
            let ran = execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape,
            })
            .expect("a range failure is a zero guest result");
            assert_eq!(ran.depth, 2);
            assert_eq!(
                environment.registers[usize::from(Register::R0.number())],
                0
            );
            assert_eq!(environment.host_calls, 0);
            assert_eq!(environment.linear, [0x55; fixture::LINEAR_BYTES]);
        }
    }
}

#[test]
fn missing_mac_header_ends_the_guest_with_zero() {
    let bodies =
        nested(OpCode::PacketMacLoad8Abs(operands::PacketMacLoad8Abs {
            answer: Banked {
                register: Register::R5,
                file: IntegerFile,
            },
            context: Banked {
                register: Register::R6,
                file: IntegerFile,
            },
            displacement: 0,
        }));
    let mut environment = Lent {
        packet: Some(Context {
            mac_start: None,
            ..PACKET
        }),
        ..Default::default()
    };
    environment.registers[usize::from(Register::R5.number())] = 123;
    execute(Execution {
        bodies: &bodies,
        environment: &mut environment,
        shape: ShapeOptions::default(),
    })
    .expect("a missing MAC is a packet read failure");
    assert_eq!(environment.registers[usize::from(Register::R0.number())], 0);
    assert_eq!(
        environment.registers[usize::from(Register::R5.number())],
        123
    );
    assert_eq!(environment.host_calls, 0);
}

#[test]
fn packet_reads_refuse_holes_and_do_not_wrap_signed_indirect_offsets() {
    let bodies = nested(OpCode::PacketNetworkLoad32BeInd(
        operands::PacketNetworkLoad32BeInd {
            answer: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            context: Banked {
                register: Register::R6,
                file: IntegerFile,
            },
            offset: Banked {
                register: Register::R9,
                file: IntegerFile,
            },
        },
    ));
    for offset in [i64::MIN, i64::MAX, 2, 4] {
        let mut environment = Lent::default();
        environment.registers[usize::from(Register::R9.number())] =
            u64::from_le_bytes(offset.to_le_bytes());
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape: ShapeOptions::inert(),
        })
        .expect("an out-of-range packet read exits with zero");
        assert_eq!(
            environment.registers[usize::from(Register::R0.number())],
            0
        );
        assert_eq!(environment.host_calls, 0);
    }
    let fragment_with_gap = [Fragment {
        offset: StorageOffset { bytes: 10 },
        ..FRAGMENTS[1]
    }];
    let mut environment = Lent {
        packet: Some(Context {
            fragments: &fragment_with_gap,
            ..PACKET
        }),
        ..Default::default()
    };
    execute(Execution {
        bodies: &bodies,
        environment: &mut environment,
        shape: ShapeOptions::inert(),
    })
    .expect("a gap cannot be read through");
    assert_eq!(environment.host_calls, 0);
}

#[test]
fn missing_mismatched_and_malformed_contexts_are_environment_errors() {
    let bodies =
        program(OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
            answer: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            context: Banked {
                register: Register::R6,
                file: IntegerFile,
            },
            displacement: 0,
        }));
    let overlapping = [Fragment {
        offset: StorageOffset { bytes: 7 },
        ..FRAGMENTS[0]
    }];
    let fragments_overlap = [
        FRAGMENTS[1],
        Fragment {
            offset: StorageOffset { bytes: 10 },
            ..FRAGMENTS[0]
        },
    ];
    let invalid = [
        None,
        Some(Context {
            address: ContextAddress {
                value: CONTEXT.value + 1,
            },
            ..PACKET
        }),
        Some(Context {
            storage: Storage {
                address: StorageAddress { value: u64::MAX },
                bytes: BYTES,
            },
            ..PACKET
        }),
        Some(Context {
            data_start: StorageOffset { bytes: 9 },
            ..PACKET
        }),
        Some(Context {
            network_start: StorageOffset { bytes: 99 },
            ..PACKET
        }),
        Some(Context {
            mac_start: Some(StorageOffset { bytes: 99 }),
            ..PACKET
        }),
        Some(Context {
            fragments: &overlapping,
            ..PACKET
        }),
        Some(Context {
            fragments: &fragments_overlap,
            ..PACKET
        }),
    ];
    for packet in invalid {
        let mut environment = Lent {
            packet,
            ..Default::default()
        };
        environment.registers[usize::from(Register::R0.number())] = 47;
        let error = execute(Execution { bodies: &bodies, environment: &mut environment, shape: ShapeOptions::inert() }).expect_err("an invalid environment must not look like a valid packet rejection");
        assert_eq!(
            *error.kind(),
            wasm_direct_core::error::ErrorKind::InvalidInput
        );
        assert_eq!(
            environment.registers[usize::from(Register::R0.number())],
            47
        );
    }
}

#[test]
fn a_host_packet_mutation_is_visible_to_the_next_packet_instruction() {
    let mut body = Body::new(OPERAND_OFFSET);
    body.emit(&OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
        answer: Banked {
            register: Register::R7,
            file: IntegerFile,
        },
        context: Banked {
            register: Register::R6,
            file: IntegerFile,
        },
        displacement: 0,
    }))
    .expect("original packet byte");
    body.emit(&OpCode::CallIndirectHost(operands::CallIndirectHost {
        syscall: polyasm_format::syscall::Id::PipeClose.to_byte(),
    }))
    .expect("a host operation that replaces packet storage");
    body.emit(&OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
        answer: Banked {
            register: Register::R0,
            file: IntegerFile,
        },
        context: Banked {
            register: Register::R6,
            file: IntegerFile,
        },
        displacement: 0,
    }))
    .expect("replacement packet byte");
    body.emit(&OpCode::Xadd64(operands::Xadd64 {
        into: Banked {
            register: Register::R0,
            file: IntegerFile,
        },
        lhs: Banked {
            register: Register::R0,
            file: IntegerFile,
        },
        rhs: Banked {
            register: Register::R7,
            file: IntegerFile,
        },
    }))
    .expect("both reads remain observable");
    body.emit(&OpCode::Ret(operands::Ret {})).expect("return");
    let mut guest = Guest::default();
    guest.record("mutation", body);
    guest.enter(0);
    let bodies = Bodies::open(&guest.build().expect("a mutation guest"))
        .expect("decoded mutation guest");
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent {
            packet_after_call: Some(Context {
                storage: Storage {
                    bytes: &[0, 0, 0, 0, 0, 0, 0x11, 0],
                    ..PACKET.storage
                },
                ..PACKET
            }),
            ..Default::default()
        };
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape,
        })
        .expect("reads must obtain the context again after a host mutation");
        assert_eq!(
            environment.registers[usize::from(Register::R0.number())],
            0x97 + 0x11
        );
        assert_eq!(environment.host_calls, 1);
    }
}
