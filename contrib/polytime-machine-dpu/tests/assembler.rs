//! AArch64 syntax accepted by GNU as when it is installed.

use polyasm_format::{
    bank::IntegerFile,
    executable::Opcode,
    operands::carried,
    register::{Banked, Register},
    saved,
};
use polytime_core::machine::{Emitter, Finishing};
use polytime_machine_dpu::{DpuMachine, DpuMachineOptions, Selected};
use std::{fs, process::Command};

const OBJECT_BYTES: usize = 1 << 16;
const RECORDS: usize = 1;
const REGISTERS: usize = 8;

#[inline]
const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[test]
fn a_complete_image_is_accepted_by_the_aarch64_assembler_when_available() {
    if Command::new("aarch64-linux-gnu-as")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }

    let options = DpuMachineOptions {
        frame_bytes: 256,
        module_prefix: "assembler".into(),
        registered_window: true,
        vector_registers: Some(8),
    };
    let mut image = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut image, options)
            .expect("the machine takes the image buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R0),
            immediate: 42,
        }),
    )
    .expect("the constant is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the record returns");
    Emitter::close(&mut machine).expect("the record closes");
    machine.emit_table().expect("the record table is emitted");

    let directory = ::std::env::temp_dir();
    let stem = format!("polytime-dpu-{}", ::std::process::id());
    let source = directory.join(format!("{stem}.s"));
    let object = directory.join(format!("{stem}.o"));
    fs::write(&source, machine.emitted())
        .expect("the AArch64 fixture is written");
    let assembled = Command::new("aarch64-linux-gnu-as")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .expect("the AArch64 assembler starts");
    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&object);

    assert!(
        assembled.status.success(),
        "the AArch64 assembler refused the complete image: {}",
        String::from_utf8_lossy(&assembled.stderr)
    );
}

#[test]
fn a_complete_image_executes_on_aarch64_when_the_toolchain_is_available() {
    for tool in [
        "aarch64-linux-gnu-as",
        "aarch64-linux-gnu-ld",
        "qemu-aarch64",
    ] {
        if Command::new(tool).arg("--version").output().is_err() {
            return;
        }
    }

    let options = DpuMachineOptions {
        frame_bytes: 256,
        module_prefix: "execute".into(),
        registered_window: true,
        vector_registers: Some(8),
    };
    let mut image = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut image, options)
            .expect("the machine takes the image buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R0),
            immediate: 40,
        }),
    )
    .expect("the first operand is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xadd64U8(carried::Xadd64U8 {
            into: integer(Register::R0),
            from: integer(Register::R0),
            immediate: 2,
        }),
    )
    .expect("the addition is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the record returns");
    Emitter::close(&mut machine).expect("the record closes");

    let mut module = String::from(
        ::std::str::from_utf8(machine.emitted())
            .expect("emitted AArch64 assembly is text"),
    );
    module.push_str(
        ".text\n.globl _start\n.type _start, %function\n_start:\n\
             bl execute_r0\n    mov x8, #93\n    svc #0\n\
         .size _start, . - _start\n",
    );

    let directory = ::std::env::temp_dir();
    let stem = format!("polytime-dpu-execute-{}", ::std::process::id());
    let source = directory.join(format!("{stem}.s"));
    let object = directory.join(format!("{stem}.o"));
    let executable = directory.join(stem);
    fs::write(&source, module)
        .expect("the executable AArch64 fixture is written");
    let assembled = Command::new("aarch64-linux-gnu-as")
        .arg("-march=armv8.1-a+lse")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .expect("the AArch64 assembler starts");
    assert!(
        assembled.status.success(),
        "the AArch64 assembler refused the executable image: {}",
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
        "the AArch64 linker refused the executable image: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let executed = Command::new("qemu-aarch64")
        .arg(&executable)
        .status()
        .expect("the AArch64 emulator starts");
    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&object);
    let _ = fs::remove_file(&executable);

    assert_eq!(
        executed.code(),
        Some(42),
        "the emitted addition is the process result"
    );
}

#[test]
fn indexed_address_wraps_at_32_bits_before_the_window_base() {
    for tool in [
        "aarch64-linux-gnu-as",
        "aarch64-linux-gnu-ld",
        "qemu-aarch64",
    ] {
        if Command::new(tool).arg("--version").output().is_err() {
            return;
        }
    }

    let options = DpuMachineOptions {
        frame_bytes: 256,
        module_prefix: "indexed".into(),
        registered_window: true,
        vector_registers: Some(8),
    };
    let mut image = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut image, options)
            .expect("the machine takes the image buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R1),
            immediate: i64::from(u32::MAX),
        }),
    )
    .expect("the wrapping base is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R2),
            immediate: 1,
        }),
    )
    .expect("the index is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XLoad8U32X32(
            carried::XLoad8U32X32 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                index: integer(Register::R2),
                scale: 0,
                displacement: 2,
            },
        ),
    )
    .expect("the indexed load is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the record returns");
    Emitter::close(&mut machine).expect("the record closes");

    let mut module = String::from(
        ::std::str::from_utf8(machine.emitted())
            .expect("emitted AArch64 assembly is text"),
    );
    module.push_str(
        ".data\n.balign 8\nwindow:\n    .byte 0, 0, 42\n\
         .text\n.globl _start\n.type _start, %function\n_start:\n\
             adrp x19, window\n    add x19, x19, :lo12:window\n\
             bl indexed_r0\n    mov x8, #93\n    svc #0\n\
         .size _start, . - _start\n",
    );

    let directory = ::std::env::temp_dir();
    let stem = format!("polytime-dpu-indexed-{}", ::std::process::id());
    let source = directory.join(format!("{stem}.s"));
    let object = directory.join(format!("{stem}.o"));
    let executable = directory.join(stem);
    fs::write(&source, module).expect("the indexed AArch64 fixture is written");
    let assembled = Command::new("aarch64-linux-gnu-as")
        .arg("-march=armv8.1-a+lse")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .expect("the AArch64 assembler starts");
    assert!(
        assembled.status.success(),
        "the AArch64 assembler refused the indexed image: {}",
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
        "the AArch64 linker refused the indexed image: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let executed = Command::new("qemu-aarch64")
        .arg(&executable)
        .status()
        .expect("the AArch64 emulator starts");
    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&object);
    let _ = fs::remove_file(&executable);

    assert_eq!(
        executed.code(),
        Some(42),
        "the wrapped indexed address reads the expected byte"
    );
}

#[test]
fn a_saved_guest_register_survives_an_aarch64_record_call() {
    for tool in [
        "aarch64-linux-gnu-as",
        "aarch64-linux-gnu-ld",
        "qemu-aarch64",
    ] {
        if Command::new(tool).arg("--version").output().is_err() {
            return;
        }
    }

    let options = DpuMachineOptions {
        frame_bytes: 256,
        module_prefix: "preserve".into(),
        registered_window: true,
        vector_registers: Some(8),
    };
    let mut image = vec![0_u8; OBJECT_BYTES];
    let mut machine = DpuMachine::<19, 2>::new(&mut image, options)
        .expect("the machine takes the image buffer");
    let preserved =
        saved::naming(Register::R16).expect("the saved bank names R16");
    let extent = ::core::num::NonZeroU32::new(16);

    Emitter::open(&mut machine, 0).expect("the caller opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R16),
            immediate: 7,
        }),
    )
    .expect("the caller value is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::PushFrameSave(
            carried::PushFrameSave { extent, preserved },
        ),
    )
    .expect("the saved frame opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Call(carried::Call { record: 1 }),
    )
    .expect("the callee is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::PopFrameRestore(
            carried::PopFrameRestore { extent, preserved },
        ),
    )
    .expect("the saved frame closes");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xmov(carried::Xmov {
            into: integer(Register::R0),
            from: integer(Register::R16),
        }),
    )
    .expect("the preserved value becomes the answer");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the caller returns");
    Emitter::close(&mut machine).expect("the caller closes");

    Emitter::open(&mut machine, 1).expect("the callee opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R16),
            immediate: 99,
        }),
    )
    .expect("the callee overwrites the saved register");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the callee returns");
    Emitter::close(&mut machine).expect("the callee closes");

    let mut module = String::from(
        ::std::str::from_utf8(machine.emitted())
            .expect("emitted AArch64 assembly is text"),
    );
    module.push_str(
        ".text\n.globl _start\n.type _start, %function\n_start:\n\
             bl preserve_r0\n    mov x8, #93\n    svc #0\n\
         .size _start, . - _start\n",
    );

    let directory = ::std::env::temp_dir();
    let stem = format!("polytime-dpu-preserve-{}", ::std::process::id());
    let source = directory.join(format!("{stem}.s"));
    let object = directory.join(format!("{stem}.o"));
    let executable = directory.join(stem);
    fs::write(&source, module)
        .expect("the saved-register AArch64 fixture is written");
    let assembled = Command::new("aarch64-linux-gnu-as")
        .arg("-march=armv8.1-a+lse")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .expect("the AArch64 assembler starts");
    assert!(
        assembled.status.success(),
        "the AArch64 assembler refused the saved-register image: {}",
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
        "the AArch64 linker refused the saved-register image: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let executed = Command::new("qemu-aarch64")
        .arg(&executable)
        .status()
        .expect("the AArch64 emulator starts");
    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&object);
    let _ = fs::remove_file(&executable);

    assert_eq!(
        executed.code(),
        Some(7),
        "the call preserves the promised guest register"
    );
}

#[test]
fn every_selected_instruction_is_accepted_by_the_aarch64_assembler() {
    if Command::new("aarch64-linux-gnu-as")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }

    let options = DpuMachineOptions {
        frame_bytes: 256,
        module_prefix: "selected".into(),
        registered_window: true,
        vector_registers: Some(8),
    };
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options)
        .expect("the machine takes the image buffer");
    let mut selected = Vec::new();

    for tag in 0..=u16::MAX {
        if Opcode::from_tag(tag).is_none() {
            continue;
        }
        let candidate = Selected {
            private_slot: None,
            operation: u32::from(tag),
            registers: [
                ::polyasm_format::register::Register::R0,
                ::polyasm_format::register::Register::R1,
                ::polyasm_format::register::Register::R2,
                ::polyasm_format::register::Register::R3,
                ::polyasm_format::register::Register::R4,
                ::polyasm_format::register::Register::R5,
            ],
            immediate: -0x1234_5678,
            auxiliary: 0xfedc_ba98,
            target: Some(0),
            callee: Some(0),
            pc: 0,
        };
        let mut instruction = [0_u8; 4096];
        if Emitter::finish(
            &machine,
            Finishing {
                emits: &[candidate],
                into: &mut instruction,
            },
        )
        .is_ok()
        {
            selected.push(candidate);
        }
    }
    assert!(
        selected.len() > 100,
        "the selection road lowered too few opcodes"
    );
    for (index, instruction) in selected.iter_mut().enumerate() {
        instruction.target = u32::try_from(index).ok();
        instruction.pc = u32::try_from(index).unwrap_or(u32::MAX);
    }

    let mut body = vec![0_u8; 1 << 20];
    let written = Emitter::finish(
        &machine,
        Finishing {
            emits: &selected,
            into: &mut body,
        },
    )
    .expect("the supported selection is emitted together");
    let mut module = String::from(
        ".arch armv8.1-a\n.text\n.balign 4\n.globl selected_r0\n\
         .type selected_r0, %function\nselected_r0:\n\
             stp x29, x30, [sp, #-16]!\n    mov x29, sp\n",
    );
    module.push_str(
        ::std::str::from_utf8(&body[..written])
            .expect("selected AArch64 assembly is text"),
    );
    module.push_str(
        "    mov sp, x29\n    ldp x29, x30, [sp], #16\n    ret\n\
         .size selected_r0, . - selected_r0\n\
         .section .rodata\n.balign 8\n.globl selected_records\n\
         selected_records:\n    .quad selected_r0\nselected_records_end:\n",
    );

    let directory = ::std::env::temp_dir();
    let stem = format!("polytime-dpu-selected-{}", ::std::process::id());
    let source = directory.join(format!("{stem}.s"));
    let object = directory.join(format!("{stem}.o"));
    fs::write(&source, module)
        .expect("the selected AArch64 fixture is written");
    let assembled = Command::new("aarch64-linux-gnu-as")
        .arg("-march=armv8.1-a+lse")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .expect("the AArch64 assembler starts");
    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&object);

    assert!(
        assembled.status.success(),
        "the AArch64 assembler refused a selected instruction: {}",
        String::from_utf8_lossy(&assembled.stderr)
    );
}
