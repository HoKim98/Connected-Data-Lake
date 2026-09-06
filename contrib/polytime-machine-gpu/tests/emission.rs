//! Typed GPU emission and the host-runtime boundary.

use ::polyasm_format::{
    bank::IntegerFile,
    executable::{Opcode, OperandLayout},
    operands::{OpCode, carried},
    register::{Banked, Register},
};
use ::polytime_core::{
    capability::{Arch, Ground, Instructions, Ordering},
    environment::Environment,
    machine::{Emitter, Labeled, Selecting},
};
use ::polytime_machine_gpu::{GpuMachine, GpuMachineOptions, Selected};
use ::wasm_direct_core::error::ErrorKind;

const REGISTERS: usize = 16;
const RECORDS: usize = 4;
const OBJECT_BYTES: usize = 1 << 20;

type TestMachine<'a> = GpuMachine<'a, REGISTERS, RECORDS>;

#[inline]
const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn options() -> GpuMachineOptions {
    GpuMachineOptions {
        divergent_branches: true,
        frame_bytes: 4096,
        module_prefix: "polytime".into(),
        scope: "gpu".into(),
        target: "sm_70".into(),
        threads: 256,
    }
}

fn machine(object: &mut [u8]) -> TestMachine<'_> {
    GpuMachine::new(object, options()).expect("the machine takes the buffer")
}

fn written(machine: &TestMachine<'_>) -> String {
    String::from_utf8(machine.emitted().to_vec()).expect("GPU output is text")
}

#[inline]
fn runtime_rows() -> [OpCode<'static>; 5] {
    [
        OpCode::EpipeRunHost(carried::EpipeRunHost {
            answer: integer(Register::R0),
            return_slot: integer(Register::R1),
            command_pointer: integer(Register::R2),
            command_length: integer(Register::R3),
        }),
        OpCode::RuntimeWorkRead(carried::RuntimeWorkRead {
            answer: integer(Register::R4),
        }),
        OpCode::RuntimeWorkAbort(carried::RuntimeWorkAbort {
            target: integer(Register::R5),
        }),
        OpCode::RuntimeWorkWake(carried::RuntimeWorkWake {
            target: integer(Register::R6),
        }),
        OpCode::RuntimeWorkWakeCurrent(carried::RuntimeWorkWakeCurrent {}),
    ]
}

#[test]
fn a_record_uses_typed_rows_and_becomes_a_launchable_function() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_Xconst64(
        &mut machine,
        &carried::Xconst64 {
            into: integer(Register::R1),
            immediate: 42,
        },
    )
    .expect("the constant is emitted");
    Emitter::emit_Ret(&mut machine, &carried::Ret {})
        .expect("the return is emitted");
    Emitter::close(&mut machine).expect("the record closes");
    machine.emit_entry().expect("the entry is written");

    let text = written(&machine);
    assert!(text.starts_with(".version 8.0\n.target sm_70\n"));
    assert!(text.contains(".visible .func (.param .b64 answer)"));
    assert!(text.contains(".local .align 8 .b8 frame[4096];"));
    assert!(text.contains("mov.u64 %r1, 42;"));
    assert!(text.contains(".visible .entry polytime_entry ("));
    assert!(text.contains(".maxntid 256, 1, 1"));
    assert!(text.contains("call.uni (%answer), polytime_r0, (%given);"));
    assert_eq!(machine.records().len(), 1);
}

#[test]
fn branches_keep_named_registers_immediates_and_targets() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_label(&mut machine, Labeled { step: 0 })
        .expect("the landing is emitted");
    Emitter::emit_BrIfXult64(
        &mut machine,
        &carried::BrIfXult64 {
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
            target: 0,
        },
    )
    .expect("the register branch is emitted");
    Emitter::emit_BrIfXeq64I32(
        &mut machine,
        &carried::BrIfXeq64I32 {
            lhs: integer(Register::R3),
            rhs: 7,
            target: 0,
        },
    )
    .expect("the immediate branch is emitted");
    Emitter::emit_Jump(&mut machine, &carried::Jump { target: 0 })
        .expect("the jump is emitted");
    Emitter::close(&mut machine).expect("the record closes");

    let text = written(&machine);
    assert!(text.contains("$L0:"));
    assert!(text.contains("setp.lt.u64 %p0, %r1, %r2;"));
    assert!(text.contains("@%p0 bra $L0;"));
    assert!(text.contains("setp.eq.u64 %p0, %r3, 7;"), "{text}");
    assert!(text.contains("bra.uni $L0;"));
}

#[test]
fn accesses_keep_named_values_bases_and_displacements() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_XLoad64LeO32(
        &mut machine,
        &carried::XLoad64LeO32 {
            value: integer(Register::R1),
            base: integer(Register::R2),
            displacement: 8,
        },
    )
    .expect("the load is emitted");
    Emitter::emit_XStore16LeO32(
        &mut machine,
        &carried::XStore16LeO32 {
            value: integer(Register::R1),
            base: integer(Register::R2),
            displacement: -4,
        },
    )
    .expect("the store is emitted");
    Emitter::close(&mut machine).expect("the record closes");

    let text = written(&machine);
    assert!(text.contains("add.s64 %addr, %base, %r2;"));
    assert!(text.contains("add.s64 %addr, %addr, 8;"));
    assert!(text.contains("ld.global.u64 %r1, [%addr];"));
    assert!(text.contains("add.s64 %addr, %addr, -4;"));
    assert!(text.contains("st.global.u16 [%addr], %r1;"));
}

#[test]
fn a_direct_call_can_only_name_a_closed_preceding_record() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the first record opens");
    Emitter::emit_Ret(&mut machine, &carried::Ret {})
        .expect("the return is emitted");
    Emitter::close(&mut machine).expect("the first record closes");

    Emitter::open(&mut machine, 1).expect("the second record opens");
    Emitter::emit_Call(&mut machine, &carried::Call { record: 0 })
        .expect("a closed preceding record is callable");
    let self_call =
        Emitter::emit_Call(&mut machine, &carried::Call { record: 1 })
            .expect_err("a recursive GPU call is refused");
    let forward_call =
        Emitter::emit_Call(&mut machine, &carried::Call { record: 2 })
            .expect_err("a forward GPU call is refused");
    Emitter::close(&mut machine).expect("the second record closes");

    assert!(matches!(self_call.kind(), ErrorKind::Unsupported));
    assert!(matches!(forward_call.kind(), ErrorKind::Unsupported));
    assert!(
        written(&machine)
            .contains("call.uni (%answer), polytime_r0, (%given);")
    );
}

#[test]
fn dedicated_runtime_methods_are_five_independent_static_refusals() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);

    let epipe = Emitter::emit_EpipeRunHost(
        &mut machine,
        &carried::EpipeRunHost {
            answer: integer(Register::R0),
            return_slot: integer(Register::R1),
            command_pointer: integer(Register::R2),
            command_length: integer(Register::R3),
        },
    )
    .expect_err("GPU must refuse host-owned ePipe execution");
    let read = Emitter::emit_RuntimeWorkRead(
        &mut machine,
        &carried::RuntimeWorkRead {
            answer: integer(Register::R4),
        },
    )
    .expect_err("GPU must refuse runtime work reading");
    let abort = Emitter::emit_RuntimeWorkAbort(
        &mut machine,
        &carried::RuntimeWorkAbort {
            target: integer(Register::R5),
        },
    )
    .expect_err("GPU must refuse runtime work abortion");
    let wake = Emitter::emit_RuntimeWorkWake(
        &mut machine,
        &carried::RuntimeWorkWake {
            target: integer(Register::R6),
        },
    )
    .expect_err("GPU must refuse targeted runtime work waking");
    let wake_current = Emitter::emit_RuntimeWorkWakeCurrent(
        &mut machine,
        &carried::RuntimeWorkWakeCurrent {},
    )
    .expect_err("GPU must refuse current runtime work waking");

    let refusals = [epipe, read, abort, wake, wake_current];
    for refusal in &refusals {
        assert!(matches!(refusal.kind(), ErrorKind::Unsupported));
    }
}

#[test]
fn default_dispatch_and_selection_keep_every_runtime_role_apart() {
    for opcode in runtime_rows() {
        let mut object = vec![0_u8; OBJECT_BYTES];
        let mut machine = machine(&mut object);
        let direct = Emitter::emit(&mut machine, &opcode)
            .expect_err("the typed dispatcher must refuse the role");
        assert!(matches!(direct.kind(), ErrorKind::Unsupported));

        let mut selected = [Selected::default(); 1];
        let selection = Emitter::select(
            &machine,
            Selecting {
                into: &mut selected,
                opcode: &opcode,
            },
        )
        .expect_err("selection must refuse the role before PTX emission");
        assert!(matches!(selection.kind(), ErrorKind::Unsupported));
        assert_eq!(selected, [Selected::default(); 1]);
    }
}

#[test]
fn every_runtime_role_has_its_own_operand_layout() {
    assert_eq!(
        Opcode::EpipeRunHost.operand_layout(),
        OperandLayout::EpipeRunHost
    );
    assert_eq!(
        Opcode::RuntimeWorkRead.operand_layout(),
        OperandLayout::RuntimeWorkRead
    );
    assert_eq!(
        Opcode::RuntimeWorkAbort.operand_layout(),
        OperandLayout::RuntimeWorkAbort
    );
    assert_eq!(
        Opcode::RuntimeWorkWake.operand_layout(),
        OperandLayout::RuntimeWorkWake
    );
    assert_eq!(
        Opcode::RuntimeWorkWakeCurrent.operand_layout(),
        OperandLayout::RuntimeWorkWakeCurrent
    );
}

#[test]
fn unrelated_indirect_host_call_remains_a_distinct_static_refusal() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    let refusal = Emitter::emit_CallIndirectHost(
        &mut machine,
        &carried::CallIndirectHost { syscall: 6 },
    )
    .expect_err("GPU has no generic host-call ABI");
    assert!(matches!(refusal.kind(), ErrorKind::Unsupported));
    assert_eq!(
        Opcode::CallIndirectHost.operand_layout(),
        OperandLayout::SyscallId
    );
}

#[test]
fn capabilities_still_describe_the_gpu() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = machine(&mut object);
    let capabilities = machine.capabilities();
    assert_eq!(capabilities.arch, Arch::Nvptx64);
    assert_eq!(capabilities.ground, Ground::Bare);
    assert_eq!(capabilities.ordering, Ordering::Relaxed);
    assert!(capabilities.needs_atomics());
    assert!(
        capabilities
            .instructions
            .contains(Instructions::INTEGER_DIVIDE)
    );
    assert_eq!(
        capabilities.held_registers.map(core::num::NonZeroU32::get),
        Some(REGISTERS as u32)
    );
    assert!(capabilities.checked().is_ok());
}
