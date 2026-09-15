//! Full-width high products preserve every non-result register.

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
fn high_products_match_wide_oracles_with_all_register_aliases() {
    let values = [
        0,
        1,
        u64::MAX,
        1 << 63,
        (1 << 32) - 1,
        1 << 32,
        0x123456789abcdef0,
    ];
    for signed in [false, true] {
        for into in 0..10 {
            for lhs in 0..10 {
                for rhs in 0..10 {
                    let regs = [into, lhs, rhs]
                        .map(|n| Register::named(n as u8).unwrap());
                    let mut memory = [0; 8];
                    let mut stack = [0xa5; 512];
                    let mut machine = UbpfMachine::<10, 128, 2>::new(
                        &mut memory,
                        Default::default(),
                    );
                    machine
                        .bind_stack(Stack {
                            address: 4096,
                            bytes: &mut stack,
                        })
                        .unwrap();
                    let product = if signed {
                        OpCode::XMulHi64S(operands::XMulHi64S {
                            into: integer(regs[0]),
                            lhs: integer(regs[1]),
                            rhs: integer(regs[2]),
                        })
                    } else {
                        OpCode::XMulHi64U(operands::XMulHi64U {
                            into: integer(regs[0]),
                            lhs: integer(regs[1]),
                            rhs: integer(regs[2]),
                        })
                    };
                    let operations = [
                        OpCode::StackAlloc32(operands::StackAlloc32 {
                            word: 16,
                        }),
                        product,
                        OpCode::StackFree32(operands::StackFree32 { word: 16 }),
                        OpCode::Ret(operands::Ret {}),
                    ];
                    machine.open(0).unwrap();
                    let mut selected = [Selected::default(); 4];
                    for (step, opcode) in operations.iter().enumerate() {
                        machine
                            .emit_label(Labeled { step: step as u32 })
                            .unwrap();
                        machine.emit(opcode).unwrap();
                        machine
                            .select(Selecting {
                                opcode,
                                into: &mut selected[step..],
                            })
                            .unwrap();
                    }
                    machine.close().unwrap();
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
                    for left in values {
                        for right in values {
                            let mut initial =
                                std::array::from_fn::<_, 10, _>(|i| {
                                    0xfedcba9876543210 + i as u64
                                });
                            initial[lhs as usize] = left;
                            initial[rhs as usize] = right;
                            let a = initial[lhs as usize];
                            let b = initial[rhs as usize];
                            let answer = if signed {
                                ((a as i64 as i128 * b as i64 as i128) >> 64)
                                    as u64
                            } else {
                                ((u128::from(a) * u128::from(b)) >> 64) as u64
                            };
                            machine.registers().copy_from_slice(&initial);
                            machine.enter(0).unwrap();
                            initial[into as usize] = answer;
                            assert_eq!(
                                machine.registers(),
                                initial,
                                "signed={signed} regs={regs:?} a={a:x} b={b:x}"
                            );
                        }
                    }
                    drop(machine);
                    assert_eq!(&stack[496..], &[0xa5; 16]);
                }
            }
        }
    }
}
