//! Counted copies lower to ordinary BPF words and preserve live registers.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Labeled, Selecting};
use polytime_machine_ebpf::Insn;
use polytime_machine_ubpf::{Environment, Selected, Stack, UbpfMachine};

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[test]
fn forward_copies_preserve_aliasing_inputs_and_current_frame() {
    for registers in [
        [Register::R1, Register::R2, Register::R3],
        [Register::R6, Register::R7, Register::R8],
        [Register::R8, Register::R6, Register::R7],
        [Register::R9, Register::R8, Register::R6],
    ] {
        for count in [0, 1, 7, 8, 9, 65] {
            let mut memory = std::array::from_fn::<_, 256, _>(|index| {
                u8::try_from(index).unwrap()
            });
            let mut expected = memory;
            expected.copy_within(3..3 + count, 128);
            let mut stack = [0xa5; 512];
            let mut machine =
                UbpfMachine::<10, 128, 2>::new(&mut memory, Default::default());
            machine
                .bind_stack(Stack {
                    address: 4096,
                    bytes: &mut stack,
                })
                .unwrap();
            machine.open(0).unwrap();
            let operations = [
                OpCode::StackAlloc32(operands::StackAlloc32 { word: 16 }),
                OpCode::MemoryCopy(operands::MemoryCopy {
                    destination: integer(registers[0]),
                    source: integer(registers[1]),
                    count: integer(registers[2]),
                }),
                OpCode::StackFree32(operands::StackFree32 { word: 16 }),
                OpCode::Ret(operands::Ret {}),
            ];
            for (step, operation) in operations.iter().enumerate() {
                machine
                    .emit_label(Labeled {
                        step: u32::try_from(step).unwrap(),
                    })
                    .unwrap();
                machine.emit(operation).unwrap();
            }
            machine.close().unwrap();
            let mut selected = [Selected::default(); 4];
            for (index, opcode) in operations.iter().enumerate() {
                assert_eq!(
                    machine
                        .select(Selecting {
                            opcode,
                            into: &mut selected[index..]
                        })
                        .unwrap(),
                    1
                );
            }
            let mut bytes = [0; 1024];
            let length = machine
                .finish(Finishing {
                    emits: &selected,
                    into: &mut bytes,
                })
                .unwrap();
            let words: Vec<_> = bytes[..length]
                .chunks_exact(8)
                .map(|word| Insn::from_bytes(word.try_into().unwrap()))
                .collect();
            assert_eq!(machine.instructions(), words);
            let mut initial = std::array::from_fn::<_, 10, _>(|index| {
                0x1234_5678_0000_0000 | u64::try_from(index).unwrap()
            });
            initial[usize::from(registers[0].number())] = 128;
            initial[usize::from(registers[1].number())] = 3;
            initial[usize::from(registers[2].number())] =
                u64::try_from(count).unwrap();
            machine.registers().copy_from_slice(&initial);
            machine.enter(0).unwrap();
            assert_eq!(machine.registers(), initial);
            assert_eq!(machine.linear(), expected);
            drop(machine);
            assert_eq!(&stack[496..], &[0xa5; 16]);
        }
    }
}

#[test]
fn selected_branches_skip_copies_and_temporary_space_is_budgeted() {
    use polytime_machine_ubpf::UbpfMachineOptions;
    let copy = OpCode::MemoryCopy(operands::MemoryCopy {
        destination: integer(Register::R1),
        source: integer(Register::R2),
        count: integer(Register::R3),
    });
    let operations = [
        OpCode::StackAlloc32(operands::StackAlloc32 { word: 16 }),
        OpCode::BrIfNot(operands::BrIfNot {
            condition: integer(Register::R0),
            target: 3,
        }),
        copy,
        OpCode::StackFree32(operands::StackFree32 { word: 16 }),
        OpCode::Ret(operands::Ret {}),
    ];
    for condition in [0, 1] {
        let mut memory = [0xa5; 256];
        memory[0] = 42;
        let mut stack = [0; 512];
        let mut machine =
            UbpfMachine::<10, 128, 2>::new(&mut memory, Default::default());
        machine
            .bind_stack(Stack {
                address: 4096,
                bytes: &mut stack,
            })
            .unwrap();
        let mut selected = [Selected::default(); 5];
        for (index, opcode) in operations.iter().enumerate() {
            machine
                .select(Selecting {
                    opcode,
                    into: &mut selected[index..],
                })
                .unwrap();
        }
        let mut bytes = [0; 1024];
        let length = machine
            .finish(Finishing {
                emits: &selected,
                into: &mut bytes,
            })
            .unwrap();
        let words: Vec<_> = bytes[..length]
            .chunks_exact(8)
            .map(|word| Insn::from_bytes(word.try_into().unwrap()))
            .collect();
        machine.adopt(0, &words).unwrap();
        machine.registers()[0] = condition;
        machine.registers()[1] = 128;
        machine.registers()[2] = 0;
        machine.registers()[3] = 1;
        machine.enter(0).unwrap();
        assert_eq!(
            machine.linear()[128],
            if condition == 0 { 0xa5 } else { 42 }
        );
    }
    let mut memory = [0; 512];
    let mut machine = UbpfMachine::<10, 128, 2>::new(
        &mut memory,
        UbpfMachineOptions {
            frame_bytes: 64,
            ..Default::default()
        },
    );
    let mut selected = [Selected::default(); 2];
    for (index, opcode) in [operations[0], copy].iter().enumerate() {
        machine
            .select(Selecting {
                opcode,
                into: &mut selected[index..],
            })
            .unwrap();
    }
    assert!(
        machine
            .finish(Finishing {
                emits: &selected,
                into: &mut [0; 1024]
            })
            .is_err()
    );
    machine.open(0).unwrap();
    for (step, opcode) in [operations[0], copy].iter().enumerate() {
        machine
            .emit_label(Labeled {
                step: u32::try_from(step).unwrap(),
            })
            .unwrap();
        machine.emit(opcode).unwrap();
    }
    assert!(machine.close().is_err());
}
