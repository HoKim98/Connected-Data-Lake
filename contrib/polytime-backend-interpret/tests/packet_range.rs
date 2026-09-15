//! Prefix proofs retain their packet identity through ordinary guest dataflow.

mod fixture;

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, InterpretOptions, Reach,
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

const ANSWER: Banked<IntegerFile> = Banked {
    register: Register::R0,
    file: IntegerFile,
};
const START: Banked<IntegerFile> = Banked {
    register: Register::R1,
    file: IntegerFile,
};
const END: Banked<IntegerFile> = Banked {
    register: Register::R2,
    file: IntegerFile,
};
const CONTEXT: Banked<IntegerFile> = Banked {
    register: Register::R6,
    file: IntegerFile,
};
const SPILL: Banked<IntegerFile> = Banked {
    register: Register::R7,
    file: IntegerFile,
};
const MOVED: Banked<IntegerFile> = Banked {
    register: Register::R8,
    file: IntegerFile,
};
const OTHER_CONTEXT: Banked<IntegerFile> = Banked {
    register: Register::R9,
    file: IntegerFile,
};
const CONTEXT_ADDRESS: ContextAddress = ContextAddress {
    value: 0x8123_4567_89ab_cdef,
};
const DATA: &[u8] = &[0xf1, 0xe2, 0xd3, 0xc4, 0xb5, 0xa6, 0x97, 0x88];
const PACKET: Context<'static> = Context {
    identity: Identity { value: 1 },
    address: CONTEXT_ADDRESS,
    storage: Storage {
        address: StorageAddress {
            value: 0xf000_0000_8000_0000,
        },
        bytes: DATA,
    },
    data_start: StorageOffset { bytes: 2 },
    network_start: StorageOffset { bytes: 0 },
    mac_start: None,
    fragments: &[],
};

struct Lent<'a> {
    packet: Option<Context<'a>>,
    other: Option<Context<'a>>,
    registers: [u64; Register::WIDTH],
    linear: [u8; fixture::LINEAR_BYTES],
    calls: usize,
    lookups: usize,
    expire_after: Option<usize>,
}

impl Default for Lent<'_> {
    fn default() -> Self {
        let mut registers = [0; Register::WIDTH];
        registers[usize::from(CONTEXT.register.number())] =
            CONTEXT_ADDRESS.value;
        registers[usize::from(SPILL.register.number())] = 16;
        registers[usize::from(OTHER_CONTEXT.register.number())] =
            CONTEXT_ADDRESS.value + 1;
        Self {
            packet: Some(PACKET),
            other: None,
            registers,
            linear: [0; fixture::LINEAR_BYTES],
            calls: 0,
            lookups: 0,
            expire_after: None,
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
        self.calls += 1;
        Ok(0)
    }

    fn packet(&mut self, lookup: Lookup) -> Option<Context<'_>> {
        self.lookups += 1;
        if self.expire_after.is_some_and(|limit| self.lookups > limit) {
            return None;
        }
        if lookup.address == CONTEXT_ADDRESS {
            self.packet
        } else {
            self.other
                .filter(|context| context.address == lookup.address)
        }
    }
}

fn boundaries() -> Body {
    let mut body = Body::new(OPERAND_OFFSET);
    body.emit(&OpCode::PacketDataStart(operands::PacketDataStart {
        answer: START,
        context: CONTEXT,
    }))
    .unwrap();
    body.emit(&OpCode::PacketDataEnd(operands::PacketDataEnd {
        answer: END,
        context: CONTEXT,
    }))
    .unwrap();
    body
}

fn image(mut body: Body) -> Bodies {
    body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    let mut guest = Guest::default();
    guest.record("range", body);
    guest.enter(0);
    Bodies::open(&guest.build().unwrap()).unwrap()
}

struct Execution<'a, 'packet> {
    bodies: &'a Bodies,
    environment: &'a mut Lent<'packet>,
    shape: ShapeOptions,
}

fn execute(execution: Execution<'_, '_>) -> Result<()> {
    InterpretBackend::new(InterpretOptions {
        shape: execution.shape,
        ..Default::default()
    })
    .perform(
        execution.bodies,
        Reach::Entered(0),
        execution.environment,
    )?;
    Ok(())
}

#[test]
fn unsigned_prefixes_are_canonical_and_read_operands_before_aliasing_answers() {
    for address in [PACKET.storage.address.value, u64::MAX - 8, 0] {
        for data_start in [0, 2, 8] {
            for length in [0, 1, 6, 7, 8, 9, 0x8000_0000, u32::MAX] {
                for answer in [ANSWER, START, END] {
                    let mut body = boundaries();
                    body.emit(&OpCode::PacketDataRange(
                        operands::PacketDataRange {
                            answer,
                            start: START,
                            end: END,
                            length,
                        },
                    ))
                    .unwrap();
                    let bodies = image(body);
                    for shape in
                        [ShapeOptions::inert(), ShapeOptions::default()]
                    {
                        let mut environment = Lent {
                            packet: Some(Context {
                                storage: Storage {
                                    address: StorageAddress { value: address },
                                    bytes: DATA,
                                },
                                data_start: StorageOffset { bytes: data_start },
                                ..PACKET
                            }),
                            ..Default::default()
                        };
                        execute(Execution {
                            bodies: &bodies,
                            environment: &mut environment,
                            shape,
                        })
                        .unwrap();
                        assert_eq!(
                            environment.registers
                                [usize::from(answer.register.number())],
                            u64::from(u64::from(length) <= 8 - data_start),
                            "address {address:x}, origin {data_start}, prefix {length}, answer {answer:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn zero_length_empty_windows_succeed_without_reading_fragment_or_headroom() {
    let fragments = [Fragment {
        offset: StorageOffset { bytes: 8 },
        storage: Storage {
            address: StorageAddress { value: 100 },
            bytes: DATA,
        },
    }];
    for length in [0, 1, 8] {
        let mut body = boundaries();
        body.emit(&OpCode::PacketDataRange(operands::PacketDataRange {
            answer: ANSWER,
            start: START,
            end: END,
            length,
        }))
        .unwrap();
        let bodies = image(body);
        for packet in [
            Context {
                data_start: StorageOffset { bytes: 8 },
                fragments: &fragments,
                ..PACKET
            },
            Context {
                storage: Storage {
                    address: StorageAddress { value: u64::MAX },
                    bytes: &[],
                },
                data_start: StorageOffset { bytes: 0 },
                ..PACKET
            },
        ] {
            let mut environment = Lent {
                packet: Some(packet),
                ..Default::default()
            };
            execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape: ShapeOptions::inert(),
            })
            .unwrap();
            assert_eq!(environment.registers[0], u64::from(length == 0));
        }
    }
}

#[test]
fn reversed_boundaries_fail_without_terminating_the_invocation() {
    let mut body = boundaries();
    body.emit(&OpCode::PacketDataRange(operands::PacketDataRange {
        answer: ANSWER,
        start: END,
        end: START,
        length: 0,
    }))
    .unwrap();
    body.emit(&OpCode::CallIndirectHost(operands::CallIndirectHost {
        syscall: polyasm_format::syscall::Id::PipeClose.to_byte(),
    }))
    .unwrap();
    let bodies = image(body);
    let mut environment = Lent::default();
    execute(Execution {
        bodies: &bodies,
        environment: &mut environment,
        shape: ShapeOptions::inert(),
    })
    .unwrap();
    assert_eq!(environment.registers[0], 0);
    assert_eq!(environment.calls, 1);
}

#[test]
fn false_prefix_returns_the_callers_drop_action_through_nested_calls() {
    let mut guest = Guest::default();
    for record in 0..3 {
        let mut body = if record == 2 {
            boundaries()
        } else {
            Body::new(OPERAND_OFFSET)
        };
        if record == 2 {
            body.emit(&OpCode::PacketDataRange(operands::PacketDataRange {
                answer: ANSWER,
                start: START,
                end: END,
                length: u32::MAX,
            }))
            .unwrap();
        } else {
            body.emit(&OpCode::Call(operands::Call { record: record + 1 }))
                .unwrap();
        }
        body.emit(&OpCode::CallIndirectHost(operands::CallIndirectHost {
            syscall: polyasm_format::syscall::Id::PipeClose.to_byte(),
        }))
        .unwrap();
        body.emit(&OpCode::Xconst64(operands::Xconst64 {
            into: ANSWER,
            immediate: 1,
        }))
        .unwrap();
        body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        guest.record(&format!("range-{record}"), body);
    }
    guest.enter(0);
    let bodies = Bodies::open(&guest.build().unwrap()).unwrap();
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent::default();
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape,
        })
        .unwrap();
        assert_eq!(environment.registers[0], 1);
        assert_eq!(environment.calls, 3);
    }
}

#[test]
fn equal_numeric_boundaries_from_different_contexts_never_grant_a_range() {
    let mut body = boundaries();
    body.emit(&OpCode::PacketDataEnd(operands::PacketDataEnd {
        answer: END,
        context: OTHER_CONTEXT,
    }))
    .unwrap();
    body.emit(&OpCode::PacketDataRange(operands::PacketDataRange {
        answer: ANSWER,
        start: START,
        end: END,
        length: 6,
    }))
    .unwrap();
    let bodies = image(body);
    for identity in [PACKET.identity, Identity { value: 99 }] {
        let mut environment = Lent {
            other: Some(Context {
                address: ContextAddress {
                    value: CONTEXT_ADDRESS.value + 1,
                },
                identity,
                ..PACKET
            }),
            ..Default::default()
        };
        assert!(
            execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape: ShapeOptions::inert()
            })
            .is_err()
        );
    }
}

#[test]
fn scalar_boundaries_cannot_create_the_first_packet_proof() {
    let mut body = Body::new(OPERAND_OFFSET);
    for into in [START, END] {
        body.emit(&OpCode::Xconst64(operands::Xconst64 {
            into,
            immediate: PACKET.storage.address.value as i64,
        }))
        .unwrap();
    }
    body.emit(&OpCode::PacketDataRange(operands::PacketDataRange {
        answer: ANSWER,
        start: START,
        end: END,
        length: 0,
    }))
    .unwrap();
    let bodies = image(body);
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        assert!(
            execute(Execution {
                bodies: &bodies,
                environment: &mut Lent::default(),
                shape,
            })
            .is_err()
        );
    }
}

#[test]
fn unavailable_context_and_scalar_forgery_are_environment_errors() {
    for forge in [false, true] {
        let mut body = boundaries();
        if forge {
            body.emit(&OpCode::Xconst64(operands::Xconst64 {
                into: START,
                immediate: (PACKET.storage.address.value + 2) as i64,
            }))
            .unwrap();
        }
        body.emit(&OpCode::PacketDataRange(operands::PacketDataRange {
            answer: ANSWER,
            start: START,
            end: END,
            length: 6,
        }))
        .unwrap();
        let bodies = image(body);
        let mut environment = Lent {
            expire_after: (!forge).then_some(2),
            ..Default::default()
        };
        assert!(
            execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape: ShapeOptions::inert()
            })
            .is_err()
        );
    }
}

#[test]
fn moves_spills_and_argument_permutations_preserve_original_boundary_identity()
{
    let mut entry = boundaries();
    entry
        .emit(&OpCode::Xmov(operands::Xmov {
            into: MOVED,
            from: START,
        }))
        .unwrap();
    entry
        .emit(&OpCode::XStore64LeO64(operands::XStore64LeO64 {
            value: MOVED,
            base: SPILL,
            displacement: 0,
        }))
        .unwrap();
    entry
        .emit(&OpCode::Xconst64(operands::Xconst64 {
            into: START,
            immediate: 0,
        }))
        .unwrap();
    entry
        .emit(&OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
            value: START,
            base: SPILL,
            displacement: 0,
        }))
        .unwrap();
    entry
        .emit(&OpCode::Call2(operands::Call2 {
            argument0: END,
            argument1: START,
            record: 1,
        }))
        .unwrap();
    entry.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    let mut callee = Body::new(OPERAND_OFFSET);
    callee
        .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
            answer: ANSWER,
            start: START,
            end: ANSWER,
            length: 6,
        }))
        .unwrap();
    callee.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    let mut guest = Guest::default();
    guest.record("entry", entry);
    guest.record("range", callee);
    guest.enter(0);
    let bodies = Bodies::open(&guest.build().unwrap()).unwrap();
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent::default();
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape,
        })
        .unwrap();
        assert_eq!(environment.registers[0], 1);
    }
}

#[test]
fn partial_overwrites_of_equal_pointer_bytes_destroy_spill_provenance() {
    let mut body = boundaries();
    body.emit(&OpCode::XStore64LeO64(operands::XStore64LeO64 {
        value: START,
        base: SPILL,
        displacement: 0,
    }))
    .unwrap();
    body.emit(&OpCode::XStore8O64(operands::XStore8O64 {
        value: START,
        base: SPILL,
        displacement: 0,
    }))
    .unwrap();
    body.emit(&OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
        value: START,
        base: SPILL,
        displacement: 0,
    }))
    .unwrap();
    body.emit(&OpCode::PacketDataRange(operands::PacketDataRange {
        answer: ANSWER,
        start: START,
        end: END,
        length: 1,
    }))
    .unwrap();
    let bodies = image(body);
    let mut environment = Lent::default();
    assert!(
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape: ShapeOptions::inert()
        })
        .is_err()
    );
}

#[test]
fn only_the_checked_original_pointer_reads_the_proven_prefix() {
    for length in [0, 5, 6] {
        for reload in [false, true] {
            let mut body = boundaries();
            body.emit(&OpCode::PacketDataRange(operands::PacketDataRange {
                answer: ANSWER,
                start: START,
                end: END,
                length,
            }))
            .unwrap();
            if reload {
                body.emit(&OpCode::PacketDataStart(
                    operands::PacketDataStart {
                        answer: START,
                        context: CONTEXT,
                    },
                ))
                .unwrap();
            }
            body.emit(&OpCode::Xmov(operands::Xmov {
                into: MOVED,
                from: START,
            }))
            .unwrap();
            body.emit(&OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                value: ANSWER,
                base: MOVED,
                displacement: 5,
            }))
            .unwrap();
            let bodies = image(body);
            let mut environment = Lent::default();
            let result = execute(Execution {
                bodies: &bodies,
                environment: &mut environment,
                shape: ShapeOptions::inert(),
            });
            if length == 6 && !reload {
                result.unwrap();
                assert_eq!(environment.registers[0], u64::from(DATA[7]));
            } else {
                assert!(result.is_err());
            }
        }
    }
}

#[test]
fn rust_array_indexing_keeps_the_proven_packet_addend() {
    for address in [PACKET.storage.address.value, u64::MAX - 8] {
        for destination in [START, MOVED] {
            let mut body = boundaries();
            body.emit(&OpCode::PacketDataRange(operands::PacketDataRange {
                answer: ANSWER,
                start: START,
                end: END,
                length: 6,
            }))
            .unwrap();
            body.emit(&OpCode::Xconst8(operands::Xconst8 {
                into: SPILL,
                immediate: 2,
            }))
            .unwrap();
            body.emit(&OpCode::Xmadd64(operands::Xmadd64 {
                into: destination,
                lhs: SPILL,
                rhs: SPILL,
                addend: START,
            }))
            .unwrap();
            body.emit(&OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                value: ANSWER,
                base: destination,
                displacement: 0,
            }))
            .unwrap();
            let bodies = image(body);
            for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
                let mut environment = Lent {
                    packet: Some(Context {
                        storage: Storage {
                            address: StorageAddress { value: address },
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
                .unwrap();
                assert_eq!(environment.registers[0], u64::from(DATA[6]));
            }
        }
    }
}

#[test]
fn array_address_arithmetic_cannot_manufacture_a_packet_proof() {
    for proof in [false, true] {
        for index in [2, 3, 1_u64 << 63] {
            let mut body = boundaries();
            if proof {
                body.emit(&OpCode::PacketDataRange(
                    operands::PacketDataRange {
                        answer: ANSWER,
                        start: START,
                        end: END,
                        length: 4,
                    },
                ))
                .unwrap();
            }
            body.emit(&OpCode::Xconst64(operands::Xconst64 {
                into: SPILL,
                immediate: index as i64,
            }))
            .unwrap();
            body.emit(&OpCode::Xconst8(operands::Xconst8 {
                into: MOVED,
                immediate: 2,
            }))
            .unwrap();
            body.emit(&OpCode::Xmadd64(operands::Xmadd64 {
                into: START,
                lhs: SPILL,
                rhs: MOVED,
                addend: START,
            }))
            .unwrap();
            body.emit(&OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                value: ANSWER,
                base: START,
                displacement: 0,
            }))
            .unwrap();
            let bodies = image(body);
            let mut environment = Lent::default();
            assert!(
                execute(Execution {
                    bodies: &bodies,
                    environment: &mut environment,
                    shape: ShapeOptions::inert(),
                })
                .is_err()
            );
        }
    }
}

#[test]
fn the_actual_boolean_selects_a_packet_read_or_drop_after_a_spill_and_call() {
    for length in [5, 6] {
        let mut entry = boundaries();
        entry
            .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
                answer: ANSWER,
                start: START,
                end: END,
                length: 6,
            }))
            .unwrap();
        entry
            .emit(&OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: ANSWER,
                base: SPILL,
                displacement: 0,
            }))
            .unwrap();
        entry
            .emit(&OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: MOVED,
                base: SPILL,
                displacement: 0,
            }))
            .unwrap();
        entry
            .emit(&OpCode::Call2(operands::Call2 {
                argument0: MOVED,
                argument1: START,
                record: 1,
            }))
            .unwrap();
        entry.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        let mut callee = Body::new(OPERAND_OFFSET);
        let drop = callee.label();
        callee
            .emit(&OpCode::BrIfXeq64I8(operands::BrIfXeq64I8 {
                lhs: ANSWER,
                rhs: 0,
                target: u32::try_from(drop).unwrap(),
            }))
            .unwrap();
        callee
            .emit(&OpCode::Xadd64U8(operands::Xadd64U8 {
                into: START,
                from: START,
                immediate: 5,
            }))
            .unwrap();
        callee
            .emit(&OpCode::XLoad8U32O64(operands::XLoad8U32O64 {
                value: ANSWER,
                base: START,
                displacement: 0,
            }))
            .unwrap();
        callee.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        callee.bind(drop).unwrap();
        callee
            .emit(&OpCode::Xone(operands::Xone { into: ANSWER }))
            .unwrap();
        callee.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        let mut guest = Guest::default();
        guest.record("entry", entry);
        guest.record("range", callee);
        guest.enter(0);
        let bodies = Bodies::open(&guest.build().unwrap()).unwrap();
        for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
            let mut environment = Lent {
                packet: Some(Context {
                    storage: Storage {
                        bytes: &DATA[..usize::try_from(length + 2).unwrap()],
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
            .unwrap();
            assert_eq!(
                environment.registers[0],
                if length == 6 { u64::from(DATA[7]) } else { 1 }
            );
        }
    }
}

#[test]
fn preserved_frame_slots_keep_both_boundaries_across_callee_clobbers() {
    let saved_start = Banked {
        register: Register::R16,
        file: IntegerFile,
    };
    let saved_end = Banked {
        register: Register::R17,
        file: IntegerFile,
    };
    let preserved = polyasm_format::saved::naming(saved_start.register)
        .unwrap()
        | polyasm_format::saved::naming(saved_end.register).unwrap();
    let mut entry = boundaries();
    entry
        .emit(&OpCode::Xmov(operands::Xmov {
            into: saved_start,
            from: START,
        }))
        .unwrap();
    entry
        .emit(&OpCode::Xmov(operands::Xmov {
            into: saved_end,
            from: END,
        }))
        .unwrap();
    entry
        .emit(&OpCode::Call(operands::Call { record: 1 }))
        .unwrap();
    entry
        .emit(&OpCode::PacketDataRange(operands::PacketDataRange {
            answer: ANSWER,
            start: saved_start,
            end: saved_end,
            length: 6,
        }))
        .unwrap();
    entry.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    let mut callee = Body::new(OPERAND_OFFSET);
    callee
        .emit(&OpCode::PushFrameSave(operands::PushFrameSave {
            extent: core::num::NonZeroU32::new(32),
            preserved,
        }))
        .unwrap();
    callee
        .emit(&OpCode::Xzero(operands::Xzero { into: saved_start }))
        .unwrap();
    callee
        .emit(&OpCode::Xzero(operands::Xzero { into: saved_end }))
        .unwrap();
    callee
        .emit(&OpCode::PopFrameRestore(operands::PopFrameRestore {
            extent: core::num::NonZeroU32::new(32),
            preserved,
        }))
        .unwrap();
    callee.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    let mut guest = Guest::default();
    guest.record("entry", entry);
    guest.record("range", callee);
    guest.enter(0);
    let bodies = Bodies::open(&guest.build().unwrap()).unwrap();
    for shape in [ShapeOptions::inert(), ShapeOptions::default()] {
        let mut environment = Lent::default();
        execute(Execution {
            bodies: &bodies,
            environment: &mut environment,
            shape,
        })
        .unwrap();
        assert_eq!(environment.registers[0], 1);
    }
}
