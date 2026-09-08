//! Execute every supported atomic width through the emitted AArch64 image.

use polyasm_format::{
    access::access,
    bank::IntegerFile,
    decode::{Fields, decoded},
    executable::{
        AtomicOperation, ByteOrder, FIRST_ATOMIC_OPCODE, LAST_ATOMIC_OPCODE,
        Opcode, OperandLayout,
    },
    operands::{OpCode, carried},
    register::{Banked, Register},
};
use polytime_core::machine::Emitter;
use polytime_machine_dpu::{DpuMachine, DpuMachineOptions};
use std::{fs, process::Command};

const OLD: u64 = 0x8877_66d5_d4b3_a291;
const OPERAND: u64 = 0x0102_0304_0506_0711;
const POISON: u64 = 0xa5a5_a5a5_a5a5_a5a5;
const RECORDS: usize = 64;
const REGISTERS: usize = 8;

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

struct Case {
    opcode: Opcode,
    comparison: u64,
    operand: u64,
    initial: u64,
    result: u64,
    final_word: u64,
}

fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for tag in FIRST_ATOMIC_OPCODE.tag()..=LAST_ATOMIC_OPCODE.tag() {
        let opcode = Opcode::from_tag(tag).expect("the atomic tags are closed");
        let Some(shape) = access(opcode) else {
            assert_eq!(opcode, Opcode::AtomicFence);
            cases.push(Case {
                opcode,
                comparison: OLD,
                operand: OPERAND,
                initial: POISON,
                result: OLD,
                final_word: POISON,
            });
            continue;
        };
        let operation = shape.atomic.expect("the range contains atomics");
        if shape.order == Some(ByteOrder::Big)
            || operation == AtomicOperation::Nand
        {
            continue;
        }
        let bits = shape.width.bits();
        let mask = u64::MAX >> (u64::BITS - bits);
        let old = OLD & mask;
        let operand = OPERAND & mask;
        let untouched = POISON & !mask;
        let signed_old = (old << (u64::BITS - bits)).cast_signed();
        let signed_operand = (operand << (u64::BITS - bits)).cast_signed();
        let final_value = match operation {
            AtomicOperation::Load => old,
            AtomicOperation::Store
            | AtomicOperation::CompareAndSwap
            | AtomicOperation::Exchange => operand,
            AtomicOperation::Add => old.wrapping_add(operand),
            AtomicOperation::Sub => old.wrapping_sub(operand),
            AtomicOperation::And => old & operand,
            AtomicOperation::Or => old | operand,
            AtomicOperation::Xor => old ^ operand,
            AtomicOperation::SignedMin => {
                if signed_old < signed_operand {
                    old
                } else {
                    operand
                }
            }
            AtomicOperation::SignedMax => {
                if signed_old > signed_operand {
                    old
                } else {
                    operand
                }
            }
            AtomicOperation::UnsignedMin => old.min(operand),
            AtomicOperation::UnsignedMax => old.max(operand),
            AtomicOperation::Nand => {
                unreachable!("the target refuses atomic NAND")
            }
        } & mask;
        cases.push(Case {
            opcode,
            comparison: OLD,
            operand: OPERAND,
            initial: untouched | old,
            result: if operation == AtomicOperation::Store {
                OLD
            } else {
                old
            },
            final_word: untouched | final_value,
        });
        if operation == AtomicOperation::CompareAndSwap {
            cases.push(Case {
                opcode,
                comparison: OLD ^ 1,
                operand: OPERAND,
                initial: untouched | old,
                result: old,
                final_word: untouched | old,
            });
        }
    }
    cases
}

#[test]
fn every_supported_atomic_executes_with_its_declared_width() {
    for tool in [
        "aarch64-linux-gnu-as",
        "aarch64-linux-gnu-ld",
        "qemu-aarch64",
    ] {
        if Command::new(tool).arg("--version").output().is_err() {
            return;
        }
    }
    let cases = cases();
    assert_eq!(
        cases.len(),
        57,
        "52 accesses, four failed comparisons and a fence"
    );
    let mut image = vec![0_u8; 1 << 20];
    let mut machine = DpuMachine::<REGISTERS, RECORDS>::new(
        &mut image,
        DpuMachineOptions {
            frame_bytes: 256,
            module_prefix: "atomic".into(),
            registered_window: true,
            vector_registers: None,
        },
    )
    .expect("the machine takes the image buffer");
    let mut launcher = String::from(".text\n.globl _start\n_start:\n");
    let mut data = String::from(".data\n.balign 8\n");
    for (index, case) in cases.iter().enumerate() {
        let record = u32::try_from(index).expect("the record ordinal fits");
        Emitter::open(&mut machine, record).expect("the atomic record opens");
        for instruction in [
            OpCode::Xconst64(carried::Xconst64 {
                into: integer(Register::R0),
                immediate: case.comparison.cast_signed(),
            }),
            OpCode::Xconst64(carried::Xconst64 {
                into: integer(Register::R1),
                immediate: 64,
            }),
            OpCode::Xconst64(carried::Xconst64 {
                into: integer(Register::R2),
                immediate: case.operand.cast_signed(),
            }),
        ] {
            Emitter::emit(&mut machine, &instruction)
                .expect("the atomic operands emit");
        }
        let registers = match case.opcode.operand_layout() {
            OperandLayout::AtomicLoad => [
                Some(Register::R0),
                Some(Register::R1),
                None,
                None,
                None,
                None,
            ],
            OperandLayout::AtomicStore => [
                None,
                Some(Register::R1),
                Some(Register::R2),
                None,
                None,
                None,
            ],
            OperandLayout::Atomic => [
                Some(Register::R0),
                Some(Register::R1),
                Some(Register::R2),
                None,
                None,
                None,
            ],
            OperandLayout::None => [None; 6],
            layout => panic!("unexpected atomic layout {layout:?}"),
        };
        let instruction = decoded(&Fields {
            opcode: case.opcode,
            registers,
            immediate: 8,
            auxiliary: 0,
            step: 1,
            mask: 0,
            landing: None,
            address: 0,
            target_index: 0,
            target_offset: 0,
            arms: &[],
            site: 0,
        })
        .expect("the atomic operands decode");
        Emitter::emit(&mut machine, &instruction)
            .expect("the supported atomic emits");
        Emitter::emit(&mut machine, &OpCode::Ret(carried::Ret {}))
            .expect("the record returns");
        Emitter::close(&mut machine).expect("the record closes");
        launcher.push_str(&format!(
            "    adrp x19, window_{index}\n    add x19, x19, :lo12:window_{index}\n\
                 bl atomic_r{index}\n    mov x23, #{}\n\
                 ldr x22, result_{index}\n    cmp x0, x22\n    b.ne failed\n\
                 ldr x22, final_{index}\n    ldr x21, [x19, #72]\n    cmp x21, x22\n    b.ne failed\n\
                 ldr x22, guard\n    ldr x21, [x19, #64]\n    cmp x21, x22\n    b.ne failed\n\
                 ldr x21, [x19, #80]\n    cmp x21, x22\n    b.ne failed\n",
            index + 1,
        ));
        data.push_str(&format!(
            "window_{index}:\n    .zero 64\n    .quad {POISON:#x}\n    .quad {:#x}\n    .quad {POISON:#x}\n\
             result_{index}: .quad {:#x}\nfinal_{index}: .quad {:#x}\n",
            case.initial, case.result, case.final_word,
        ));
    }
    launcher.push_str("    mov x0, #0\n    b exit\nfailed:\n    mov x0, x23\nexit:\n    mov x8, #93\n    svc #0\n");
    data.push_str(&format!("guard: .quad {POISON:#x}\n"));
    let mut module = String::from_utf8(machine.emitted().to_vec())
        .expect("AArch64 assembly is UTF-8");
    module.push_str(&launcher);
    module.push_str(&data);
    let directory = std::env::temp_dir();
    let stem = format!("polytime-dpu-atomic-{}", std::process::id());
    let source = directory.join(format!("{stem}.s"));
    let object = directory.join(format!("{stem}.o"));
    let executable = directory.join(stem);
    fs::write(&source, module).expect("the atomic fixture is written");
    let assembled = Command::new("aarch64-linux-gnu-as")
        .arg("-march=armv8.1-a+lse")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .expect("the AArch64 assembler starts");
    assert!(
        assembled.status.success(),
        "atomic assembly failed: {}",
        String::from_utf8_lossy(&assembled.stderr)
    );
    let linked = Command::new("aarch64-linux-gnu-ld")
        .arg("-e")
        .arg("_start")
        .arg(&object)
        .arg("-o")
        .arg(&executable)
        .output()
        .expect("the AArch64 linker starts");
    assert!(
        linked.status.success(),
        "atomic linking failed: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let executed = Command::new("qemu-aarch64")
        .arg(&executable)
        .output()
        .expect("the AArch64 emulator starts");
    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&object);
    let _ = fs::remove_file(&executable);
    let failed = executed
        .status
        .code()
        .and_then(|code| usize::try_from(code).ok())
        .and_then(|code| code.checked_sub(1))
        .and_then(|index| cases.get(index));
    assert_eq!(
        executed.status.code(),
        Some(0),
        "atomic execution failed at {:?}: {}",
        failed.map(|case| case.opcode),
        String::from_utf8_lossy(&executed.stderr)
    );
}
