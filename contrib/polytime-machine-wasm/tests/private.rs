//! Native Wasm locals retain private full-width values for one invocation.

use polyasm_format::{
    bank::IntegerFile,
    operands::{OpCode, carried},
    register::{Banked, Register},
    spill::Slot,
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_wasm::{Selected, WasmMachine, WasmMachineOptions};
use wasmtime::{Engine, Instance, Module, Store};

mod common;

type Fixture = WasmMachine<32, 32768, 8, 128>;
const R0: Banked<IntegerFile> = Banked {
    register: Register::R0,
    file: IntegerFile,
};
const R1: Banked<IntegerFile> = Banked {
    register: Register::R1,
    file: IntegerFile,
};
const R2: Banked<IntegerFile> = Banked {
    register: Register::R2,
    file: IntegerFile,
};
const R3: Banked<IntegerFile> = Banked {
    register: Register::R3,
    file: IntegerFile,
};
const R4: Banked<IntegerFile> = Banked {
    register: Register::R4,
    file: IntegerFile,
};
const LOW: Slot = Slot { index: 0 };
const HIGH: Slot = Slot { index: u16::MAX };
const POISON: i64 = 0xa55a_5aa5_dead_beef_u64.cast_signed();

fn module(machine: &Fixture) -> (Store<()>, Instance) {
    let mut bytes = vec![0; 131072];
    let size = machine.module(&mut bytes).unwrap();
    bytes.truncate(size);
    let engine = Engine::default();
    Module::validate(&engine, &bytes).unwrap();
    let module = Module::new(&engine, &bytes).unwrap();
    let mut store = Store::new(&engine, ());
    let linker = common::runtime_linker(&engine);
    let instance = linker.instantiate(&mut store, &module).unwrap();
    (store, instance)
}

fn close(machine: &mut Fixture) {
    machine.emit(&OpCode::Ret(carried::Ret {})).unwrap();
    machine.close().unwrap();
}

#[test]
fn private_slots_survive_calls_recursion_guest_memory_and_frames() {
    for options in [WasmMachineOptions::wasm32(), WasmMachineOptions::wasm64()]
    {
        let mut machine = Fixture::new(options);
        machine.open(0).unwrap();
        for opcode in [
            OpCode::Xconst64(carried::Xconst64 {
                into: R0,
                immediate: POISON,
            }),
            OpCode::XSpill64(carried::XSpill64 {
                value: R0,
                slot: HIGH,
            }),
            OpCode::Xconst64(carried::Xconst64 {
                into: R0,
                immediate: 0,
            }),
            OpCode::XSpill64(carried::XSpill64 {
                value: R0,
                slot: LOW,
            }),
            OpCode::Xconst64(carried::Xconst64 {
                into: R1,
                immediate: 32,
            }),
            OpCode::Call(carried::Call { record: 1 }),
            OpCode::XRestore64(carried::XRestore64 {
                answer: R2,
                slot: HIGH,
            }),
            OpCode::Xconst64(carried::Xconst64 {
                into: R3,
                immediate: POISON,
            }),
            OpCode::Xeq64(carried::Xeq64 {
                into: R2,
                lhs: R2,
                rhs: R3,
            }),
            OpCode::Xadd64(carried::Xadd64 {
                into: R0,
                lhs: R0,
                rhs: R2,
            }),
            OpCode::XRestore64(carried::XRestore64 {
                answer: R2,
                slot: LOW,
            }),
            OpCode::Xadd64(carried::Xadd64 {
                into: R0,
                lhs: R0,
                rhs: R2,
            }),
        ] {
            machine.emit(&opcode).unwrap();
        }
        close(&mut machine);
        machine.open(1).unwrap();
        for opcode in [
            OpCode::BrIfNot(carried::BrIfNot {
                condition: R1,
                target: 99,
            }),
            OpCode::XSpill64(carried::XSpill64 {
                value: R1,
                slot: HIGH,
            }),
            OpCode::Xconst64(carried::Xconst64 {
                into: R2,
                immediate: POISON,
            }),
            OpCode::XSpill64(carried::XSpill64 {
                value: R2,
                slot: LOW,
            }),
            OpCode::PushFrameSave(carried::PushFrameSave {
                extent: core::num::NonZeroU32::new(16),
                preserved: 0,
            }),
            OpCode::PopFrameRestore(carried::PopFrameRestore {
                extent: core::num::NonZeroU32::new(16),
                preserved: 0,
            }),
            OpCode::Xconst64(carried::Xconst64 {
                into: R2,
                immediate: 0,
            }),
            OpCode::Xconst64(carried::Xconst64 {
                into: R3,
                immediate: 0xa5,
            }),
            OpCode::Xconst64(carried::Xconst64 {
                into: R4,
                immediate: options.linear_bytes.cast_signed(),
            }),
            OpCode::MemorySet(carried::MemorySet {
                destination: R2,
                fill: R3,
                count: R4,
            }),
            OpCode::Xsub64U8(carried::Xsub64U8 {
                into: R1,
                from: R1,
                immediate: 1,
            }),
            OpCode::Call(carried::Call { record: 1 }),
            OpCode::XRestore64(carried::XRestore64 {
                answer: R1,
                slot: HIGH,
            }),
            OpCode::XRestore64(carried::XRestore64 {
                answer: R2,
                slot: LOW,
            }),
            OpCode::Bswap16(carried::Bswap16 { into: R2, from: R2 }),
            OpCode::Xconst64(carried::Xconst64 {
                into: R3,
                immediate: 0xefbe,
            }),
            OpCode::Xeq64(carried::Xeq64 {
                into: R2,
                lhs: R2,
                rhs: R3,
            }),
            OpCode::Xadd64(carried::Xadd64 {
                into: R0,
                lhs: R0,
                rhs: R1,
            }),
            OpCode::Xadd64(carried::Xadd64 {
                into: R0,
                lhs: R0,
                rhs: R2,
            }),
            OpCode::Ret(carried::Ret {}),
        ] {
            machine.emit(&opcode).unwrap();
        }
        machine.emit_label(Labeled { step: 99 }).unwrap();
        close(&mut machine);
        assert_eq!(machine.opened()[0].private_slots, 2);
        assert_eq!(machine.opened()[1].private_slots, 2);
        let (mut store, instance) = module(&machine);
        let entry =
            instance.get_typed_func::<(), ()>(&mut store, "r0").unwrap();
        let answer = instance.get_global(&mut store, "answer").unwrap();
        for _ in 0..16 {
            entry.call(&mut store, ()).unwrap();
            assert_eq!(
                answer.get(&mut store).i64(),
                Some(32 * 33 / 2 + 32 + 1)
            );
            assert!(
                instance
                    .get_memory(&mut store, "memory")
                    .unwrap()
                    .data(&store)
                    .iter()
                    .all(|byte| *byte == 0xa5)
            );
        }
    }
}

#[test]
fn undefined_restore_traps_on_the_executed_path_and_every_new_invocation() {
    for options in [WasmMachineOptions::wasm32(), WasmMachineOptions::wasm64()]
    {
        let mut machine = Fixture::new(options);
        machine.open(0).unwrap();
        for opcode in [
            OpCode::Xconst64(carried::Xconst64 {
                into: R0,
                immediate: 0,
            }),
            OpCode::XLoad64LeO32(carried::XLoad64LeO32 {
                value: R1,
                base: R0,
                displacement: 0,
            }),
            OpCode::BrIfNot(carried::BrIfNot {
                condition: R1,
                target: 7,
            }),
            OpCode::Xconst64(carried::Xconst64 {
                into: R2,
                immediate: POISON,
            }),
            OpCode::XSpill64(carried::XSpill64 {
                value: R2,
                slot: HIGH,
            }),
        ] {
            machine.emit(&opcode).unwrap();
        }
        machine.emit_label(Labeled { step: 7 }).unwrap();
        machine
            .emit(&OpCode::XRestore64(carried::XRestore64 {
                answer: R0,
                slot: HIGH,
            }))
            .unwrap();
        close(&mut machine);
        let (mut store, instance) = module(&machine);
        let entry =
            instance.get_typed_func::<(), ()>(&mut store, "r0").unwrap();
        let memory = instance.get_memory(&mut store, "memory").unwrap();
        for _ in 0..16 {
            memory.write(&mut store, 0, &1_u64.to_le_bytes()).unwrap();
            entry.call(&mut store, ()).unwrap();
            assert_eq!(
                instance
                    .get_global(&mut store, "answer")
                    .unwrap()
                    .get(&mut store)
                    .i64(),
                Some(POISON)
            );
            memory.write(&mut store, 0, &0_u64.to_le_bytes()).unwrap();
            let error = entry.call(&mut store, ()).unwrap_err();
            assert_eq!(
                error.downcast_ref::<wasmtime::Trap>(),
                Some(&wasmtime::Trap::UnreachableCodeReached)
            );
        }
    }
}

#[test]
fn caller_slot_is_not_a_definition_in_direct_or_indirect_callee() {
    for indirect in [false, true] {
        let mut machine = Fixture::new(WasmMachineOptions::wasm32());
        machine.open(0).unwrap();
        machine
            .emit(&OpCode::Xconst64(carried::Xconst64 {
                into: R0,
                immediate: POISON,
            }))
            .unwrap();
        machine
            .emit(&OpCode::XSpill64(carried::XSpill64 {
                value: R0,
                slot: HIGH,
            }))
            .unwrap();
        if indirect {
            machine
                .emit(&OpCode::Xconst64(carried::Xconst64 {
                    into: R1,
                    immediate: 1,
                }))
                .unwrap();
            machine
                .emit(&OpCode::CallIndirect(carried::CallIndirect {
                    target: R1,
                }))
                .unwrap();
        } else {
            machine
                .emit(&OpCode::Call(carried::Call { record: 1 }))
                .unwrap();
        }
        close(&mut machine);
        machine.open(1).unwrap();
        machine
            .emit(&OpCode::XRestore64(carried::XRestore64 {
                answer: R0,
                slot: HIGH,
            }))
            .unwrap();
        close(&mut machine);
        let (mut store, instance) = module(&machine);
        let error = instance
            .get_typed_func::<(), ()>(&mut store, "r0")
            .unwrap()
            .call(&mut store, ())
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<wasmtime::Trap>(),
            Some(&wasmtime::Trap::UnreachableCodeReached)
        );
    }
}

#[test]
fn all_private_identities_use_sparse_locals_and_capacity_is_checked() {
    let mut machine =
        WasmMachine::<32, 256, 1, 1>::new(WasmMachineOptions::wasm32());
    let mut reference = None;
    for index in 0..=u16::MAX {
        machine.forget();
        machine.open(0).unwrap();
        for opcode in [
            OpCode::XSpill64(carried::XSpill64 {
                value: R1,
                slot: Slot { index },
            }),
            OpCode::XRestore64(carried::XRestore64 {
                answer: R0,
                slot: Slot { index },
            }),
            OpCode::Ret(carried::Ret {}),
        ] {
            machine.emit(&opcode).unwrap();
        }
        machine.close().unwrap();
        assert_eq!(machine.opened()[0].private_slots, 1);
        let bytes = machine.record(0).unwrap();
        if let Some(reference) = &reference {
            assert_eq!(bytes, reference);
        } else {
            reference = Some(bytes.to_vec());
        }
    }
    machine.forget();
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::XSpill64(carried::XSpill64 {
            value: R1,
            slot: LOW,
        }))
        .unwrap();
    assert!(
        machine
            .emit(&OpCode::XSpill64(carried::XSpill64 {
                value: R1,
                slot: HIGH
            }))
            .is_err()
    );
    machine
        .emit(&OpCode::XRestore64(carried::XRestore64 {
            answer: R0,
            slot: LOW,
        }))
        .unwrap();
    machine.close().unwrap();
    assert_eq!(machine.opened()[0].private_slots, 1);
}

#[test]
fn all_reserved_private_locals_execute_without_guest_memory_changes() {
    let mut machine = Fixture::new(WasmMachineOptions::wasm32());
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::Xconst64(carried::Xconst64 {
            into: R0,
            immediate: 0,
        }))
        .unwrap();
    for index in 0..128_u16 {
        let value = POISON.wrapping_add(i64::from(index));
        machine
            .emit(&OpCode::Xconst64(carried::Xconst64 {
                into: R1,
                immediate: value,
            }))
            .unwrap();
        machine
            .emit(&OpCode::XSpill64(carried::XSpill64 {
                value: R1,
                slot: Slot {
                    index: u16::MAX - index,
                },
            }))
            .unwrap();
    }
    assert!(
        machine
            .emit(&OpCode::XSpill64(carried::XSpill64 {
                value: R1,
                slot: LOW
            }))
            .is_err()
    );
    for index in (0..128_u16).rev() {
        machine
            .emit(&OpCode::XRestore64(carried::XRestore64 {
                answer: R1,
                slot: Slot {
                    index: u16::MAX - index,
                },
            }))
            .unwrap();
        machine
            .emit(&OpCode::Xconst64(carried::Xconst64 {
                into: R2,
                immediate: POISON.wrapping_add(i64::from(index)),
            }))
            .unwrap();
        machine
            .emit(&OpCode::Xeq64(carried::Xeq64 {
                into: R1,
                lhs: R1,
                rhs: R2,
            }))
            .unwrap();
        machine
            .emit(&OpCode::Xadd64(carried::Xadd64 {
                into: R0,
                lhs: R0,
                rhs: R1,
            }))
            .unwrap();
    }
    close(&mut machine);
    let (mut store, instance) = module(&machine);
    let memory = instance.get_memory(&mut store, "memory").unwrap();
    memory.data_mut(&mut store).fill(0xd3);
    instance
        .get_typed_func::<(), ()>(&mut store, "r0")
        .unwrap()
        .call(&mut store, ())
        .unwrap();
    assert_eq!(
        instance
            .get_global(&mut store, "answer")
            .unwrap()
            .get(&mut store)
            .i64(),
        Some(128)
    );
    assert!(memory.data(&store).iter().all(|byte| *byte == 0xd3));
}

#[test]
fn private_rows_and_bswap16_share_the_default_dispatch_on_both_roads() {
    let opcodes = [
        OpCode::XSpill64(carried::XSpill64 {
            value: R1,
            slot: HIGH,
        }),
        OpCode::Bswap16(carried::Bswap16 { into: R1, from: R1 }),
        OpCode::XRestore64(carried::XRestore64 {
            answer: R0,
            slot: HIGH,
        }),
        OpCode::Ret(carried::Ret {}),
    ];
    let mut machine = Fixture::new(WasmMachineOptions::wasm32());
    machine.open(0).unwrap();
    let mut selected = [Selected::default(); 4];
    for (opcode, into) in opcodes.iter().zip(selected.chunks_mut(1)) {
        machine.emit(opcode).unwrap();
        assert_eq!(machine.select(Selecting { into, opcode }).unwrap(), 1);
    }
    machine.close().unwrap();
    let mut bytes = [0; 32768];
    let size = machine
        .finish(Finishing {
            emits: &selected,
            into: &mut bytes,
        })
        .unwrap();
    assert_eq!(machine.record(0).unwrap(), &bytes[..size]);
}

#[test]
fn every_call_arity_and_indirect_call_retains_the_callers_private_value() {
    for options in [WasmMachineOptions::wasm32(), WasmMachineOptions::wasm64()]
    {
        let mut machine = Fixture::new(options);
        for record in 0..6 {
            machine.open(record).unwrap();
            machine
                .emit(&OpCode::Xconst64(carried::Xconst64 {
                    into: R0,
                    immediate: POISON.wrapping_add(i64::from(record)),
                }))
                .unwrap();
            machine
                .emit(&OpCode::XSpill64(carried::XSpill64 {
                    value: R0,
                    slot: HIGH,
                }))
                .unwrap();
            machine
                .emit(&OpCode::Xconst64(carried::Xconst64 {
                    into: R1,
                    immediate: 7,
                }))
                .unwrap();
            let call = match record {
                0 => OpCode::Call(carried::Call { record: 7 }),
                1 => OpCode::Call1(carried::Call1 {
                    argument0: R0,
                    record: 7,
                }),
                2 => OpCode::Call2(carried::Call2 {
                    argument0: R0,
                    argument1: R1,
                    record: 7,
                }),
                3 => OpCode::Call3(carried::Call3 {
                    argument0: R0,
                    argument1: R1,
                    argument2: R2,
                    record: 7,
                }),
                4 => OpCode::Call4(carried::Call4 {
                    argument0: R0,
                    argument1: R1,
                    argument2: R2,
                    argument3: R3,
                    record: 7,
                }),
                5 => OpCode::CallIndirect(carried::CallIndirect { target: R1 }),
                _ => unreachable!(),
            };
            machine.emit(&call).unwrap();
            machine
                .emit(&OpCode::XRestore64(carried::XRestore64 {
                    answer: R1,
                    slot: HIGH,
                }))
                .unwrap();
            machine
                .emit(&OpCode::Xadd64(carried::Xadd64 {
                    into: R0,
                    lhs: R0,
                    rhs: R1,
                }))
                .unwrap();
            close(&mut machine);
        }
        machine.open(7).unwrap();
        machine
            .emit(&OpCode::Xconst64(carried::Xconst64 {
                into: R0,
                immediate: 42,
            }))
            .unwrap();
        machine
            .emit(&OpCode::XSpill64(carried::XSpill64 {
                value: R0,
                slot: HIGH,
            }))
            .unwrap();
        machine
            .emit(&OpCode::Xconst64(carried::Xconst64 {
                into: R0,
                immediate: POISON,
            }))
            .unwrap();
        machine
            .emit(&OpCode::Bswap16(carried::Bswap16 { into: R0, from: R0 }))
            .unwrap();
        machine
            .emit(&OpCode::XRestore64(carried::XRestore64 {
                answer: R0,
                slot: HIGH,
            }))
            .unwrap();
        close(&mut machine);
        let (mut store, instance) = module(&machine);
        for record in 0..6 {
            let entry = instance
                .get_typed_func::<(), ()>(&mut store, &format!("r{record}"))
                .unwrap();
            for _ in 0..16 {
                entry.call(&mut store, ()).unwrap();
                assert_eq!(
                    instance
                        .get_global(&mut store, "answer")
                        .unwrap()
                        .get(&mut store)
                        .i64(),
                    Some(POISON.wrapping_add(42 + record))
                );
            }
        }
    }
}
