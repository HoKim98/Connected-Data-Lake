//! Typed GPU emission and the host-runtime boundary.

use polyasm_format::{
    bank::IntegerFile,
    executable::{Opcode, OperandLayout},
    operands::{OpCode, carried},
    register::{Banked, Register},
    saved,
};
use polytime_core::{
    capability::{Arch, Ground, Instructions, Ordering},
    environment::Environment,
    machine::{Emitter, Finishing, Labeled, Selecting},
};
use polytime_machine_gpu::{GpuMachine, GpuMachineOptions, Selected};
use wasm_direct_core::error::ErrorKind;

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
    Emitter::emit(
        &mut machine,
        &OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R1),
            immediate: 42,
        }),
    )
    .expect("the constant is emitted");
    Emitter::emit(&mut machine, &OpCode::Ret(carried::Ret {}))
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
    Emitter::emit(
        &mut machine,
        &OpCode::BrIfXult64(carried::BrIfXult64 {
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
            target: 0,
        }),
    )
    .expect("the register branch is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::BrIfXeq64I32(carried::BrIfXeq64I32 {
            lhs: integer(Register::R3),
            rhs: 7,
            target: 0,
        }),
    )
    .expect("the immediate branch is emitted");
    Emitter::emit(&mut machine, &OpCode::Jump(carried::Jump { target: 0 }))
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
    Emitter::emit(
        &mut machine,
        &OpCode::XLoad64LeO32(carried::XLoad64LeO32 {
            value: integer(Register::R1),
            base: integer(Register::R2),
            displacement: 8,
        }),
    )
    .expect("the load is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::XStore16LeO32(carried::XStore16LeO32 {
            value: integer(Register::R1),
            base: integer(Register::R2),
            displacement: -4,
        }),
    )
    .expect("the store is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::XLoad8S32O32(carried::XLoad8S32O32 {
            value: integer(Register::R3),
            base: integer(Register::R4),
            displacement: 0,
        }),
    )
    .expect("the signed load is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::XLoad8U32X32(carried::XLoad8U32X32 {
            value: integer(Register::R5),
            base: integer(Register::R6),
            index: integer(Register::R7),
            scale: 2,
            displacement: 12,
        }),
    )
    .expect("the indexed load is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::XLoad8U32Z(carried::XLoad8U32Z {
            value: integer(Register::R8),
            base: integer(Register::R9),
            displacement: 0,
        }),
    )
    .expect("the null-faulting load is emitted");
    let unsupported = Emitter::emit(
        &mut machine,
        &OpCode::XLoad8U32X32(carried::XLoad8U32X32 {
            value: integer(Register::R5),
            base: integer(Register::R6),
            index: integer(Register::R7),
            scale: 32,
            displacement: 0,
        }),
    )
    .expect_err("a word index cannot be shifted out of its width");
    Emitter::close(&mut machine).expect("the record closes");

    assert!(matches!(unsupported.kind(), ErrorKind::Unsupported));
    let text = written(&machine);
    assert!(text.contains("cvt.u32.u64 %word, %r2;"));
    assert!(text.contains("add.s32 %word, %word, 8;"));
    assert!(text.contains("cvt.u64.u32 %addr, %word;"));
    assert!(text.contains("add.u64 %addr, %base, %addr;"));
    assert!(text.contains("ld.global.u64 %r1, [%addr];"));
    assert!(text.contains("add.s32 %word, %word, -4;"));
    assert!(text.contains("cvt.u32.u64 %bits, %r1;"));
    assert!(text.contains("st.global.u16 [%addr], %bits;"));
    assert!(text.contains("ld.global.s8 %bits, [%addr];"));
    assert!(text.contains("cvt.s64.s32 %r3, %bits;"));
    assert!(text.contains("cvt.u32.u64 %shift, %r7;"));
    assert!(text.contains("shl.b32 %shift, %shift, 2;"));
    assert!(text.contains("add.u32 %word, %word, %shift;"));
    assert!(text.contains("setp.eq.u32 %p0, %word, 0;"));
    assert!(text.contains("@%p0 trap;"));
}

#[test]
fn narrow_integer_rows_cross_a_word_register_and_compare_their_sources() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &OpCode::Xeq32(carried::Xeq32 {
            into: integer(Register::R0),
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
        }),
    )
    .expect("the narrow comparison is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::Xshl32(carried::Xshl32 {
            into: integer(Register::R3),
            lhs: integer(Register::R4),
            rhs: integer(Register::R5),
        }),
    )
    .expect("the narrow shift is emitted");
    Emitter::close(&mut machine).expect("the record closes");

    let text = written(&machine);
    assert!(text.contains("cvt.u32.u64 %word, %r1;"));
    assert!(text.contains("cvt.u32.u64 %shift, %r2;"));
    assert!(text.contains("setp.eq.u32 %p0, %word, %shift;"));
    assert!(!text.contains("setp.eq.u32 %p0, %r0, %r2;"));
    assert!(text.contains("cvt.u32.u64 %word, %r4;"));
    assert!(text.contains("cvt.u32.u64 %shift, %r5;"));
    assert!(text.contains("and.b32 %shift, %shift, 31;"));
    assert!(text.contains("shl.b32 %bits, %word, %shift;"));
    assert!(text.contains("cvt.u64.u32 %r3, %bits;"));
}

#[test]
fn divisions_fault_on_the_zero_operand_their_width_reads() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &OpCode::XDiv32U(carried::XDiv32U {
            into: integer(Register::R0),
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
        }),
    )
    .expect("the narrow division is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::XRem64S(carried::XRem64S {
            into: integer(Register::R3),
            lhs: integer(Register::R4),
            rhs: integer(Register::R5),
        }),
    )
    .expect("the wide remainder is emitted");
    Emitter::close(&mut machine).expect("the record closes");

    let text = written(&machine);
    assert!(text.contains("cvt.u32.u64 %shift, %r2;"));
    assert!(text.contains("setp.eq.u32 %p0, %shift, 0;"));
    assert!(text.contains("setp.eq.u64 %p0, %r5, 0;"));
    assert_eq!(text.matches("@%p0 trap;").count(), 2);
}

#[test]
fn atomics_keep_their_width_scope_and_compare_value_distinct() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &OpCode::AtomicAddI32Little(carried::AtomicAddI32Little {
            into: integer(Register::R0),
            base: integer(Register::R1),
            displacement: 8,
            operand: integer(Register::R2),
        }),
    )
    .expect("the narrow atomic add is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::AtomicCompareAndSwapI64Little(
            carried::AtomicCompareAndSwapI64Little {
                into: integer(Register::R3),
                base: integer(Register::R4),
                displacement: 16,
                operand: integer(Register::R5),
            },
        ),
    )
    .expect("the wide compare and swap is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::AtomicLoadI32Little(carried::AtomicLoadI32Little {
            into: integer(Register::R6),
            base: integer(Register::R7),
            displacement: 4,
        }),
    )
    .expect("the atomic load is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::AtomicStoreI64Little(carried::AtomicStoreI64Little {
            base: integer(Register::R7),
            displacement: 24,
            operand: integer(Register::R6),
        }),
    )
    .expect("the atomic store is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::AtomicSubI32Little(carried::AtomicSubI32Little {
            into: integer(Register::R8),
            base: integer(Register::R9),
            displacement: 0,
            operand: integer(Register::R10),
        }),
    )
    .expect("the narrow atomic subtraction is emitted");
    Emitter::emit(
        &mut machine,
        &OpCode::AtomicSubI64Little(carried::AtomicSubI64Little {
            into: integer(Register::R11),
            base: integer(Register::R12),
            displacement: 0,
            operand: integer(Register::R13),
        }),
    )
    .expect("the wide atomic subtraction is emitted");
    Emitter::emit(&mut machine, &OpCode::AtomicFence(carried::AtomicFence {}))
        .expect("the atomic fence is emitted");
    let narrow = Emitter::emit(
        &mut machine,
        &OpCode::AtomicAddI16Little(carried::AtomicAddI16Little {
            into: integer(Register::R0),
            base: integer(Register::R1),
            displacement: 0,
            operand: integer(Register::R2),
        }),
    )
    .expect_err("sm_70 has no sixteen-bit atomic add");
    let reversed = Emitter::emit(
        &mut machine,
        &OpCode::AtomicAddI32Big(carried::AtomicAddI32Big {
            into: integer(Register::R0),
            base: integer(Register::R1),
            displacement: 0,
            operand: integer(Register::R2),
        }),
    )
    .expect_err("PTX has no big-endian atomic add");
    Emitter::close(&mut machine).expect("the record closes");

    assert!(matches!(narrow.kind(), ErrorKind::Unsupported));
    assert!(matches!(reversed.kind(), ErrorKind::Unsupported));
    let text = written(&machine);
    assert!(text.contains("atom.global.gpu.add.u32 %bits, [%addr], %word;"));
    assert!(text.contains("atom.global.gpu.cas.b64 %r3, [%addr], %r3, %r5;"));
    assert!(text.contains("ld.global.u32 %bits, [%addr];"));
    assert!(text.contains("cvt.u64.u32 %r6, %bits;"));
    assert!(text.contains("st.global.u64 [%addr], %r6;"));
    assert!(text.contains("neg.s32 %word, %word;"));
    assert!(text.contains("atom.global.gpu.add.u32 %bits, [%addr], %word;"));
    assert!(text.contains("neg.s64 %r11, %r13;"));
    assert!(text.contains("atom.global.gpu.add.u64 %r11, [%addr], %r11;"));
    assert!(text.contains("membar.gl;"));
}

#[test]
fn frame_accounting_refuses_overflow_and_underflow() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &OpCode::StackAlloc32(carried::StackAlloc32 { word: 4090 }),
    )
    .expect("the first reservation fits the frame");
    let overflow = Emitter::emit(
        &mut machine,
        &OpCode::StackAlloc32(carried::StackAlloc32 { word: 7 }),
    )
    .expect_err("the cumulative reservation exceeds the frame");
    let underflow = Emitter::emit(
        &mut machine,
        &OpCode::StackFree32(carried::StackFree32 { word: 4091 }),
    )
    .expect_err("the release exceeds the open reservation");
    Emitter::emit(
        &mut machine,
        &OpCode::StackFree32(carried::StackFree32 { word: 4090 }),
    )
    .expect("the exact reservation is released");
    Emitter::close(&mut machine).expect("the record closes");

    assert!(matches!(overflow.kind(), ErrorKind::InvalidInput));
    assert!(matches!(underflow.kind(), ErrorKind::InvalidInput));
}

#[test]
fn selected_frames_keep_extent_and_saved_bank_distinct() {
    let preserved =
        saved::naming(Register::R16).expect("the saved bank names R16");
    let push = OpCode::PushFrameSave(carried::PushFrameSave {
        extent: ::core::num::NonZeroU32::new(64),
        preserved,
    });
    let allocation = OpCode::StackAlloc32(carried::StackAlloc32 { word: 4033 });
    let release = OpCode::PopFrameRestore(carried::PopFrameRestore {
        extent: ::core::num::NonZeroU32::new(64),
        preserved,
    });
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<19, RECORDS>::new(&mut object, options())
        .expect("the wide-register machine takes the buffer");
    let mut selected = [Selected::default(); 2];
    let push_count = Emitter::select(
        &machine,
        Selecting {
            into: &mut selected[..1],
            opcode: &push,
        },
    )
    .expect("the saved frame is selected");
    assert_eq!(push_count, 1);
    assert_eq!(selected[0].immediate, 64);
    assert_eq!(selected[0].auxiliary, preserved);
    Emitter::select(
        &machine,
        Selecting {
            into: &mut selected[1..],
            opcode: &allocation,
        },
    )
    .expect("the nested allocation is selected");

    let mut bytes = [0_u8; 4096];
    let overflow = Emitter::finish(
        &machine,
        Finishing {
            emits: &selected,
            into: &mut bytes,
        },
    )
    .expect_err("the selected cumulative frame exceeds its capacity");
    let mut release_selected = [Selected::default(); 1];
    Emitter::select(
        &machine,
        Selecting {
            into: &mut release_selected,
            opcode: &release,
        },
    )
    .expect("the saved release is selected");
    let underflow = Emitter::finish(
        &machine,
        Finishing {
            emits: &release_selected,
            into: &mut bytes,
        },
    )
    .expect_err("a selected release cannot precede its reservation");

    assert!(matches!(overflow.kind(), ErrorKind::InvalidInput));
    assert!(matches!(underflow.kind(), ErrorKind::InvalidInput));
}

#[test]
fn frame_saves_refuse_banks_outside_the_configured_register_file() {
    let preserved =
        saved::naming(Register::R16).expect("the saved bank names R16");
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    let unavailable = Emitter::emit(
        &mut machine,
        &OpCode::PushFrameSave(carried::PushFrameSave {
            extent: ::core::num::NonZeroU32::new(8),
            preserved,
        }),
    )
    .expect_err("the sixteen-register machine cannot promise R16");
    let malformed = Emitter::emit(
        &mut machine,
        &OpCode::PushFrameSave(carried::PushFrameSave {
            extent: ::core::num::NonZeroU32::new(8),
            preserved: u32::MAX,
        }),
    )
    .expect_err("a malformed saved-register mask is refused");
    Emitter::close(&mut machine).expect("the record closes");

    assert!(matches!(unavailable.kind(), ErrorKind::InvalidInput));
    assert!(matches!(malformed.kind(), ErrorKind::InvalidInput));
}

#[test]
fn a_direct_call_can_name_its_own_invocation_or_a_preceding_record() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the first record opens");
    Emitter::emit(&mut machine, &OpCode::Ret(carried::Ret {}))
        .expect("the return is emitted");
    Emitter::close(&mut machine).expect("the first record closes");

    Emitter::open(&mut machine, 1).expect("the second record opens");
    Emitter::emit(&mut machine, &OpCode::Call(carried::Call { record: 0 }))
        .expect("a closed preceding record is callable");
    Emitter::emit(&mut machine, &OpCode::Call(carried::Call { record: 1 }))
        .expect("native function-local storage supports recursive invocations");
    let forward_call =
        Emitter::emit(&mut machine, &OpCode::Call(carried::Call { record: 2 }))
            .expect_err("a forward GPU call is refused");
    Emitter::close(&mut machine).expect("the second record closes");

    assert!(matches!(forward_call.kind(), ErrorKind::Unsupported));
    assert!(
        written(&machine)
            .contains("call.uni (%answer), polytime_r0, (%given);")
    );
}

#[test]
fn entry_dispatches_ordinals_to_the_records_actually_emitted() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    for record in [7, 42] {
        Emitter::open(&mut machine, record).expect("the named record opens");
        Emitter::emit(&mut machine, &OpCode::Ret(carried::Ret {}))
            .expect("the named record returns");
        Emitter::close(&mut machine).expect("the named record closes");
    }

    let duplicate = Emitter::open(&mut machine, 7)
        .expect_err("a record symbol cannot be emitted twice");
    machine.emit_entry().expect("the entry is emitted once");
    let repeated = machine
        .emit_entry()
        .expect_err("a second entry would duplicate its symbol");
    let after = Emitter::open(&mut machine, 9)
        .expect_err("a record cannot follow the launch entry");

    assert!(matches!(duplicate.kind(), ErrorKind::InvalidInput));
    assert!(matches!(repeated.kind(), ErrorKind::InvalidInput));
    assert!(matches!(after.kind(), ErrorKind::InvalidInput));
    let text = written(&machine);
    assert!(text.contains("setp.ne.u32 %q, %which, 0;"));
    assert!(text.contains("call.uni (%answer), polytime_r7, (%given);"));
    assert!(text.contains("setp.ne.u32 %q, %which, 1;"));
    assert!(text.contains("call.uni (%answer), polytime_r42, (%given);"));
    assert!(!text.contains("call.uni (%answer), polytime_r0, (%given);"));
}

#[test]
fn dedicated_runtime_methods_are_five_independent_static_refusals() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);

    let epipe = Emitter::emit(
        &mut machine,
        &OpCode::EpipeRunHost(carried::EpipeRunHost {
            answer: integer(Register::R0),
            return_slot: integer(Register::R1),
            command_pointer: integer(Register::R2),
            command_length: integer(Register::R3),
        }),
    )
    .expect_err("GPU must refuse host-owned ePipe execution");
    let read = Emitter::emit(
        &mut machine,
        &OpCode::RuntimeWorkRead(carried::RuntimeWorkRead {
            answer: integer(Register::R4),
        }),
    )
    .expect_err("GPU must refuse runtime work reading");
    let abort = Emitter::emit(
        &mut machine,
        &OpCode::RuntimeWorkAbort(carried::RuntimeWorkAbort {
            target: integer(Register::R5),
        }),
    )
    .expect_err("GPU must refuse runtime work abortion");
    let wake = Emitter::emit(
        &mut machine,
        &OpCode::RuntimeWorkWake(carried::RuntimeWorkWake {
            target: integer(Register::R6),
        }),
    )
    .expect_err("GPU must refuse targeted runtime work waking");
    let wake_current = Emitter::emit(
        &mut machine,
        &OpCode::RuntimeWorkWakeCurrent(carried::RuntimeWorkWakeCurrent {}),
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
    let refusal = Emitter::emit(
        &mut machine,
        &OpCode::CallIndirectHost(carried::CallIndirectHost { syscall: 6 }),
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
        u32::try_from(REGISTERS).ok()
    );
    assert!(capabilities.checked().is_ok());
}

#[test]
fn invalid_assembler_policy_is_refused_before_text_is_written() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut invalid = options();
    invalid.scope = "device".into();
    assert!(TestMachine::new(&mut object, invalid).is_err());

    let mut invalid = options();
    invalid.target = "compute_70".into();
    assert!(TestMachine::new(&mut object, invalid).is_err());

    let mut invalid = options();
    invalid.threads = 0;
    assert!(TestMachine::new(&mut object, invalid).is_err());

    let mut invalid = options();
    invalid.module_prefix = "not-a-symbol".into();
    assert!(TestMachine::new(&mut object, invalid).is_err());
}
