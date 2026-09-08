//! The boundary between kernel eBPF helpers and host-owned runtime roles.

use ::polyasm_format::{
    bank::IntegerFile,
    executable::{Opcode, OperandLayout},
    operands::{OpCode, carried},
    register::{Banked, Register},
};
use ::polytime_core::machine::{Emitter, Finishing, Selecting};
use ::wasm_direct_core::error::ErrorKind;

use ::polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, INSTRUCTION_BYTES, Insn,
    consts::{JMP, OP_CALL},
};

type Narrow = BpfMachine<8, 16>;

#[inline]
const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[inline]
fn machine() -> Narrow {
    Narrow::new(BpfMachineOptions::default())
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
fn dedicated_runtime_methods_are_five_independent_static_refusals() {
    let mut machine = machine();
    let epipe = Emitter::emit_EpipeRunHost(
        &mut machine,
        &carried::EpipeRunHost {
            answer: integer(Register::R0),
            return_slot: integer(Register::R1),
            command_pointer: integer(Register::R2),
            command_length: integer(Register::R3),
        },
    )
    .expect_err("kernel eBPF must refuse an ePipe host run");
    let read = Emitter::emit_RuntimeWorkRead(
        &mut machine,
        &carried::RuntimeWorkRead {
            answer: integer(Register::R4),
        },
    )
    .expect_err("kernel eBPF must refuse a runtime work read");
    let abort = Emitter::emit_RuntimeWorkAbort(
        &mut machine,
        &carried::RuntimeWorkAbort {
            target: integer(Register::R5),
        },
    )
    .expect_err("kernel eBPF must refuse a runtime work abort");
    let wake = Emitter::emit_RuntimeWorkWake(
        &mut machine,
        &carried::RuntimeWorkWake {
            target: integer(Register::R6),
        },
    )
    .expect_err("kernel eBPF must refuse a targeted runtime work wake");
    let wake_current = Emitter::emit_RuntimeWorkWakeCurrent(
        &mut machine,
        &carried::RuntimeWorkWakeCurrent {},
    )
    .expect_err("kernel eBPF must refuse a current-work runtime wake");

    for refusal in [epipe, read, abort, wake, wake_current] {
        assert!(matches!(refusal.kind(), ErrorKind::Unsupported));
    }
    assert!(machine.instructions().is_empty());
}

#[test]
fn exhaustive_opcode_dispatch_keeps_the_runtime_roles_apart() {
    for opcode in runtime_rows() {
        let mut machine = machine();
        let refusal = Emitter::emit(&mut machine, &opcode)
            .expect_err("kernel eBPF must refuse every host-owned role");
        assert!(matches!(refusal.kind(), ErrorKind::Unsupported));
        assert!(machine.instructions().is_empty());
    }
}

#[test]
fn selection_refuses_each_host_owned_role_before_byte_emission() {
    for opcode in runtime_rows() {
        let machine = machine();
        let mut selected = [Default::default(); 1];
        let refusal = Emitter::select(
            &machine,
            Selecting {
                into: &mut selected,
                opcode: &opcode,
            },
        )
        .expect_err("kernel eBPF must not select a host-owned role");
        assert!(matches!(refusal.kind(), ErrorKind::Unsupported));
    }
}

#[test]
fn every_host_owned_role_has_its_own_operand_layout() {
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
fn unrelated_indirect_host_call_remains_an_ebpf_helper_call() {
    const HELPER: u8 = 6;

    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opens");
    Emitter::emit_CallIndirectHost(
        &mut machine,
        &carried::CallIndirectHost { syscall: HELPER },
    )
    .expect("an unrelated eBPF helper call is emitted");
    Emitter::close(&mut machine).expect("the record closes");

    assert_eq!(machine.instructions().len(), 2);
    assert_eq!(machine.instructions()[0].opcode, JMP | OP_CALL);
    assert_eq!(machine.instructions()[0].immediate, i32::from(HELPER));

    let opcode =
        OpCode::CallIndirectHost(carried::CallIndirectHost { syscall: HELPER });
    let mut selected = [Default::default(); 1];
    let count = Emitter::select(
        &machine,
        Selecting {
            into: &mut selected,
            opcode: &opcode,
        },
    )
    .expect("the unrelated helper call is selected");
    let mut bytes = [0_u8; 2 * INSTRUCTION_BYTES];
    let written = Emitter::finish(
        &machine,
        Finishing {
            emits: &selected[..count],
            into: &mut bytes,
        },
    )
    .expect("the unrelated helper selection is written");
    assert_eq!(written, 2 * INSTRUCTION_BYTES);
    assert_eq!(
        Insn::from_bytes(bytes[..INSTRUCTION_BYTES].try_into().unwrap())
            .immediate,
        i32::from(HELPER)
    );
}

#[test]
fn retired_runtime_ordinals_are_not_registered_syscalls() {
    for ordinal in [16_u8, 17, 18, 19, 112, 114] {
        assert!(
            ::polyasm_format::syscall::by_id(ordinal).is_none(),
            "retired runtime ordinal {ordinal} is still registered"
        );
    }
    assert!(::polyasm_format::syscall::by_id(113).is_some());
}
