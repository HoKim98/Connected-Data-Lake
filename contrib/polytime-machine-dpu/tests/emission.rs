//! Typed DPU emission and the host-runtime boundary.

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
use polytime_machine_dpu::{DpuMachine, DpuMachineOptions, Selected};
use wasm_direct_core::error::ErrorKind;

const REGISTERS: usize = 16;
const RECORDS: usize = 4;
const OBJECT_BYTES: usize = 1 << 20;

type TestMachine<'a> = DpuMachine<'a, REGISTERS, RECORDS>;

#[inline]
const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn options() -> DpuMachineOptions {
    DpuMachineOptions {
        frame_bytes: 4096,
        module_prefix: "polytime".into(),
        registered_window: true,
        vector_registers: None,
    }
}

fn machine(object: &mut [u8]) -> TestMachine<'_> {
    DpuMachine::new(object, options()).expect("the machine takes the buffer")
}

fn written(machine: &TestMachine<'_>) -> String {
    String::from_utf8(machine.emitted().to_vec()).expect("DPU output is text")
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
fn a_record_uses_typed_rows_for_constants_frames_and_return() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xconst64(carried::Xconst64 {
            into: integer(Register::R1),
            immediate: 0x1234_5678_9abc_def0_u64.cast_signed(),
        }),
    )
    .expect("the constant is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackAlloc32(
            carried::StackAlloc32 { word: 64 },
        ),
    )
    .expect("the frame storage opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XmovFp(carried::XmovFp {
            into: integer(Register::R3),
        }),
    )
    .expect("the frame pointer is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackFree32(
            carried::StackFree32 { word: 64 },
        ),
    )
    .expect("the frame storage closes");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the return is emitted");
    Emitter::close(&mut machine).expect("the record closes");
    machine.emit_table().expect("the record table is emitted");

    let text = written(&machine);
    assert!(text.contains("movz x1, #57072"));
    assert!(text.contains("movk x1, #39612, lsl #16"));
    assert!(text.contains("sub sp, sp, #64"));
    assert!(text.contains("mov x3, x29"));
    assert!(text.contains("add sp, sp, #64"));
    assert!(text.contains("ret"));
    assert!(text.contains(".quad polytime_r0"));
}

#[test]
fn branches_and_calls_keep_their_named_operands() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_label(&mut machine, Labeled { step: 0 })
        .expect("the landing is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::BrIfXult64(carried::BrIfXult64 {
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
            target: 0,
        }),
    )
    .expect("the branch is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Call(carried::Call { record: 1 }),
    )
    .expect("the direct call is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::CallIndirect(
            carried::CallIndirect {
                target: integer(Register::R4),
            },
        ),
    )
    .expect("the indirect call is emitted");
    Emitter::close(&mut machine).expect("the record closes");

    let text = written(&machine);
    assert!(text.contains("cmp x1, x2"));
    assert!(text.contains("b.lo .Lpolytime_0"));
    assert!(text.contains("bl polytime_r1"));
    assert!(text.contains("ldr x21, [x20, x4, lsl #3]"));
    assert!(text.contains("blr x21"));
}

#[test]
fn record_table_is_emitted_once_from_unique_record_symbols() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    for record in [7, 42] {
        Emitter::open(&mut machine, record).expect("the named record opens");
        Emitter::emit(
            &mut machine,
            &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
        )
        .expect("the named record returns");
        Emitter::close(&mut machine).expect("the named record closes");
    }

    let duplicate = Emitter::open(&mut machine, 7)
        .expect_err("a record symbol cannot be emitted twice");
    machine.emit_table().expect("the table is emitted once");
    let repeated = machine
        .emit_table()
        .expect_err("a second table would duplicate its symbol");
    let after = Emitter::open(&mut machine, 9)
        .expect_err("a record cannot follow the record table");

    assert!(matches!(duplicate.kind(), ErrorKind::InvalidInput));
    assert!(matches!(repeated.kind(), ErrorKind::InvalidInput));
    assert!(matches!(after.kind(), ErrorKind::InvalidInput));
    let text = written(&machine);
    assert!(text.contains(".quad polytime_r7"));
    assert!(text.contains(".quad polytime_r42"));
}

#[test]
fn large_negative_offsets_are_materialised_before_the_access_or_branch() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_label(&mut machine, Labeled { step: 0 })
        .expect("the landing is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XLoad64LeO32(
            carried::XLoad64LeO32 {
                value: integer(Register::R0),
                base: integer(Register::R1),
                displacement: -0x1234_5678,
            },
        ),
    )
    .expect("the displaced access is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::BrIfXeq64I32(
            carried::BrIfXeq64I32 {
                lhs: integer(Register::R2),
                rhs: 0xedcb_a988,
                target: 0,
            },
        ),
    )
    .expect("the immediate branch is emitted");
    Emitter::close(&mut machine).expect("the record closes");

    let text = written(&machine);
    assert!(text.contains("movz x21, #43400"));
    assert!(text.contains("mov w20, w1"));
    assert!(text.contains("add w20, w20, w21"));
    assert!(text.contains("add x20, x19, x20"));
    assert!(text.contains("ldr x0, [x20]"));
    assert!(text.contains("cmp x2, x21"));
    assert!(!text.contains("cmp x2, \n"));
}

#[test]
fn indexed_and_null_faulting_addresses_keep_every_operand() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XLoad8U32X32(
            carried::XLoad8U32X32 {
                value: integer(Register::R1),
                base: integer(Register::R2),
                index: integer(Register::R3),
                scale: 2,
                displacement: 12,
            },
        ),
    )
    .expect("the indexed access is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XLoad8U32Z(carried::XLoad8U32Z {
            value: integer(Register::R4),
            base: integer(Register::R5),
            displacement: 0,
        }),
    )
    .expect("the null-faulting access is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XLoad32LeS64O32(
            carried::XLoad32LeS64O32 {
                value: integer(Register::R6),
                base: integer(Register::R7),
                displacement: 0,
            },
        ),
    )
    .expect("the signed word load is emitted");
    let unsupported = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XLoad8U32X32(
            carried::XLoad8U32X32 {
                value: integer(Register::R1),
                base: integer(Register::R2),
                index: integer(Register::R3),
                scale: 32,
                displacement: 0,
            },
        ),
    )
    .expect_err("a word index cannot be shifted out of its width");
    Emitter::close(&mut machine).expect("the record closes");

    assert!(matches!(unsupported.kind(), ErrorKind::Unsupported));
    let text = written(&machine);
    assert!(text.contains("mov w20, w2"));
    assert!(text.contains("add w20, w20, w3, lsl #2"));
    assert!(text.contains("add w20, w20, w21"));
    assert!(text.contains("add x20, x19, x20"));
    assert!(text.contains("ldrb w1, [x20]"));
    assert!(text.contains("cbnz w20, 1f"));
    assert!(text.contains("brk #1"));
    assert!(text.contains("ldrsw x6, [x20]"));
}

#[test]
fn direct_and_selected_signed_branches_keep_the_same_immediate() {
    let opcode = OpCode::BrIfXeq64I32(carried::BrIfXeq64I32 {
        lhs: integer(Register::R2),
        rhs: u32::MAX,
        target: 0,
    });
    let mut direct_object = vec![0_u8; OBJECT_BYTES];
    let mut direct = machine(&mut direct_object);
    Emitter::open(&mut direct, 0).expect("the direct record opens");
    Emitter::emit_label(&mut direct, Labeled { step: 0 })
        .expect("the direct landing is emitted");
    Emitter::emit(&mut direct, &opcode).expect("the direct branch is emitted");
    Emitter::close(&mut direct).expect("the direct record closes");

    let mut selected_object = vec![0_u8; OBJECT_BYTES];
    let selected_machine = machine(&mut selected_object);
    let mut selected = [Selected::default(); 1];
    let count = Emitter::select(
        &selected_machine,
        Selecting {
            into: &mut selected,
            opcode: &opcode,
        },
    )
    .expect("the branch is selected");
    let mut bytes = [0_u8; 4096];
    let selected_bytes = Emitter::finish(
        &selected_machine,
        Finishing {
            emits: &selected[..count],
            into: &mut bytes,
        },
    )
    .expect("the selected branch is emitted");
    let selected_text = ::std::str::from_utf8(&bytes[..selected_bytes])
        .expect("the selected branch is text");

    assert!(selected_text.contains("movz x21, #65535"));
    assert!(selected_text.contains("movk x21, #65535, lsl #48"));
    assert!(selected_text.contains("cmp x2, x21"));
    assert!(written(&direct).contains(selected_text));
}

#[test]
fn selected_unsigned_branches_zero_extend_their_immediate() {
    let opcode = OpCode::BrIfXugt64U32(carried::BrIfXugt64U32 {
        lhs: integer(Register::R2),
        rhs: u32::MAX,
        target: 0,
    });
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = machine(&mut object);
    let mut selected = [Selected::default(); 1];
    let count = Emitter::select(
        &machine,
        Selecting {
            into: &mut selected,
            opcode: &opcode,
        },
    )
    .expect("the unsigned branch is selected");
    let mut bytes = [0_u8; 4096];
    let written = Emitter::finish(
        &machine,
        Finishing {
            emits: &selected[..count],
            into: &mut bytes,
        },
    )
    .expect("the selected unsigned branch is emitted");
    let text = ::std::str::from_utf8(&bytes[..written])
        .expect("the selected unsigned branch is text");

    assert!(text.contains("movz x21, #65535"));
    assert!(text.contains("movk x21, #65535, lsl #16"));
    assert!(!text.contains("movk x21, #65535, lsl #32"));
    assert!(text.contains("cmp x2, x21"));
}

#[test]
fn divisions_fault_on_the_zero_operand_their_width_reads() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XDiv32U(carried::XDiv32U {
            into: integer(Register::R0),
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
        }),
    )
    .expect("the narrow division is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XRem64S(carried::XRem64S {
            into: integer(Register::R3),
            lhs: integer(Register::R4),
            rhs: integer(Register::R5),
        }),
    )
    .expect("the wide remainder is emitted");
    Emitter::close(&mut machine).expect("the record closes");

    let text = written(&machine);
    assert!(text.contains("cbnz w2, 1f"));
    assert!(text.contains("cbnz x5, 1f"));
    assert_eq!(text.matches("brk #1").count(), 2);
}

#[test]
fn atomics_preserve_width_endian_and_operation_semantics() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicAddI8(
            carried::AtomicAddI8 {
                into: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 0,
                operand: integer(Register::R2),
            },
        ),
    )
    .expect("the byte atomic add is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicAndI32Little(
            carried::AtomicAndI32Little {
                into: integer(Register::R3),
                base: integer(Register::R4),
                displacement: 0,
                operand: integer(Register::R5),
            },
        ),
    )
    .expect("the word atomic and is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicSubI64Little(
            carried::AtomicSubI64Little {
                into: integer(Register::R6),
                base: integer(Register::R7),
                displacement: 0,
                operand: integer(Register::R8),
            },
        ),
    )
    .expect("the wide atomic subtraction is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicCompareAndSwapI64Little(
            carried::AtomicCompareAndSwapI64Little {
                into: integer(Register::R9),
                base: integer(Register::R10),
                displacement: 0,
                operand: integer(Register::R11),
            },
        ),
    )
    .expect("the wide compare and swap is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicLoadI16Little(
            carried::AtomicLoadI16Little {
                into: integer(Register::R12),
                base: integer(Register::R13),
                displacement: 2,
            },
        ),
    )
    .expect("the atomic load is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicStoreI64Little(
            carried::AtomicStoreI64Little {
                base: integer(Register::R13),
                displacement: 8,
                operand: integer(Register::R12),
            },
        ),
    )
    .expect("the atomic store is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicFence(
            carried::AtomicFence {},
        ),
    )
    .expect("the atomic fence is emitted");
    let reversed = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicAddI32Big(
            carried::AtomicAddI32Big {
                into: integer(Register::R0),
                base: integer(Register::R1),
                displacement: 0,
                operand: integer(Register::R2),
            },
        ),
    )
    .expect_err("the little-endian unit refuses a big-endian atomic");
    Emitter::close(&mut machine).expect("the record closes");

    assert!(matches!(reversed.kind(), ErrorKind::Unsupported));
    let text = written(&machine);
    assert!(text.contains("ldaddalb w2, w0, [x20]"));
    assert!(text.contains("mvn w21, w5"));
    assert!(text.contains("ldclral w21, w3, [x20]"));
    assert!(text.contains("neg x21, x8"));
    assert!(text.contains("ldaddal x21, x6, [x20]"));
    assert!(text.contains("casal x9, x11, [x20]"));
    assert!(text.contains("ldrh w12, [x20]"));
    assert!(text.contains("str x12, [x20]"));
    assert!(text.contains("dmb ish"));
}

#[test]
fn frame_accounting_refuses_overflow_and_underflow() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackAlloc32(
            carried::StackAlloc32 { word: 4090 },
        ),
    )
    .expect("the first reservation fits the frame");
    let overflow = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackAlloc32(
            carried::StackAlloc32 { word: 7 },
        ),
    )
    .expect_err("the cumulative reservation exceeds the frame");
    let underflow = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackFree32(
            carried::StackFree32 { word: 4091 },
        ),
    )
    .expect_err("the release exceeds the open reservation");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackFree32(
            carried::StackFree32 { word: 4090 },
        ),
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
    let machine = DpuMachine::<19, RECORDS>::new(&mut object, options())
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
fn frame_saves_refuse_banks_the_machine_cannot_store() {
    let preserved =
        saved::naming(Register::R16).expect("the saved bank names R16");
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);
    Emitter::open(&mut machine, 0).expect("the record opens");
    let unavailable = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::PushFrameSave(
            carried::PushFrameSave {
                extent: ::core::num::NonZeroU32::new(8),
                preserved,
            },
        ),
    )
    .expect_err("the sixteen-register machine cannot save R16");
    let malformed = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::PushFrameSave(
            carried::PushFrameSave {
                extent: ::core::num::NonZeroU32::new(8),
                preserved: u32::MAX,
            },
        ),
    )
    .expect_err("a malformed saved-register mask is refused");
    Emitter::close(&mut machine).expect("the record closes");

    assert!(matches!(unavailable.kind(), ErrorKind::InvalidInput));
    assert!(matches!(malformed.kind(), ErrorKind::InvalidInput));
}

#[test]
fn dedicated_runtime_methods_are_five_independent_static_refusals() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = machine(&mut object);

    let epipe = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::EpipeRunHost(
            carried::EpipeRunHost {
                answer: integer(Register::R0),
                return_slot: integer(Register::R1),
                command_pointer: integer(Register::R2),
                command_length: integer(Register::R3),
            },
        ),
    )
    .expect_err("DPU must refuse host-owned ePipe execution");
    let read = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::RuntimeWorkRead(
            carried::RuntimeWorkRead {
                answer: integer(Register::R4),
            },
        ),
    )
    .expect_err("DPU must refuse runtime work reading");
    let abort = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::RuntimeWorkAbort(
            carried::RuntimeWorkAbort {
                target: integer(Register::R5),
            },
        ),
    )
    .expect_err("DPU must refuse runtime work abortion");
    let wake = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::RuntimeWorkWake(
            carried::RuntimeWorkWake {
                target: integer(Register::R6),
            },
        ),
    )
    .expect_err("DPU must refuse targeted runtime work waking");
    let wake_current = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::RuntimeWorkWakeCurrent(
            carried::RuntimeWorkWakeCurrent {},
        ),
    )
    .expect_err("DPU must refuse current runtime work waking");

    for refusal in [epipe, read, abort, wake, wake_current] {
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
        .expect_err("selection must refuse the role before byte emission");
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
        &::polyasm_format::operands::OpCode::CallIndirectHost(
            carried::CallIndirectHost { syscall: 6 },
        ),
    )
    .expect_err("DPU has no generic host-call ABI");
    assert!(matches!(refusal.kind(), ErrorKind::Unsupported));
    assert_eq!(
        Opcode::CallIndirectHost.operand_layout(),
        OperandLayout::SyscallId
    );
}

#[test]
fn capabilities_still_describe_the_emitting_unit() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = machine(&mut object);
    let capabilities = machine.capabilities();
    assert_eq!(capabilities.arch, Arch::Aarch64);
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
fn invalid_device_policy_is_refused_before_text_is_written() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut invalid = options();
    invalid.registered_window = false;
    assert!(TestMachine::new(&mut object, invalid).is_err());

    let mut invalid = options();
    invalid.module_prefix = "not-a-symbol".into();
    assert!(TestMachine::new(&mut object, invalid).is_err());

    let mut invalid = options();
    invalid.vector_registers = Some(32);
    assert!(TestMachine::new(&mut object, invalid).is_err());
}
