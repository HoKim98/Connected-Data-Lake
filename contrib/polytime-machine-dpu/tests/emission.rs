//! What the data-path machine writes, and what it refuses.
//!
//! Two kinds of assertion live here. One is that the assembly written is the
//! assembly each directive asks for, read off the text rather than off a
//! length. The other is that every refusal is one this device genuinely owes,
//! named one by one so that a change turning any of them into silence fails
//! here. No assertion reads a clock.

use polyasm_format::executable::Opcode;
use polytime_core::{
    capability::{Arch, Ground, Ordering},
    environment::Environment,
    placement::Placed,
};
use polytime_machine_dpu::{DpuMachine, DpuMachineOptions, Machine};
use wasm_direct_core::primitive::Primitive;

/// How wide a register file the emitted body carries.
const REGISTERS: usize = 16;

/// How many records the table holds.
const RECORDS: usize = 4;

/// How much room the emitted image is given.
const OBJECT_BYTES: usize = 1 << 20;

/// Answers the wire tag one opcode carries.
fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

fn options() -> DpuMachineOptions {
    DpuMachineOptions {
        frame_bytes: 4096,
        module_prefix: "polytime".into(),
        registered_window: true,
    }
}

/// Answers the text one emission wrote.
fn written(machine: &DpuMachine<'_, REGISTERS, RECORDS>) -> String {
    String::from_utf8(machine.emitted().to_vec()).expect("it is text")
}

#[test]
fn a_record_becomes_a_procedure_with_a_frame_and_a_return() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    machine.open(0).expect("the record opens");
    machine.emit_const(1, 42).expect("a narrow constant");
    machine
        .emit_const(2, 0x1234_5678_9abc_def0)
        .expect("a wide constant");
    machine.emit_frame_open(64).expect("a frame opening");
    machine.emit_frame_pointer(3).expect("a frame pointer");
    machine.emit_frame_close(64).expect("a frame closing");
    machine.emit_return().expect("a return");
    machine.close().expect("the record closes");
    machine.emit_table().expect("the table is written");
    let text = written(&machine);
    assert!(text.starts_with(".text\n.balign 4\n"));
    assert!(text.contains(".globl polytime_r0"));
    assert!(text.contains("stp x29, x30, [sp, #-16]!"));
    assert!(text.contains("movz x1, #42"));
    assert!(text.contains("movz x2, #57072"));
    assert!(text.contains("movk x2, #39612, lsl #16"));
    assert!(text.contains("sub sp, sp, #64"));
    assert!(text.contains("mov x3, x29"));
    assert!(text.contains("add sp, sp, #64"));
    assert!(text.contains("ldp x29, x30, [sp], #16"));
    assert!(text.contains("polytime_records:"));
    assert!(text.contains(".quad polytime_r0"));
    assert_eq!(machine.records(), &[0]);
}

#[test]
fn a_branch_is_a_compare_and_a_conditional_transfer() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    machine.open(0).expect("the record opens");
    machine.emit_label(0).expect("a landing");
    machine
        .emit_branch(tag(Opcode::BrIfXult64), 1, 2, 0, 0)
        .expect("a wide unsigned branch");
    machine
        .emit_branch(tag(Opcode::BrIfXslt32), 3, 4, 0, 0)
        .expect("a narrow signed branch");
    machine
        .emit_branch(tag(Opcode::BrIfXeq64I32), 5, 0, 7, 0)
        .expect("a branch against a small constant");
    machine
        .emit_branch(tag(Opcode::BrIfXeq64I32), 5, 0, 1 << 20, 0)
        .expect("a branch against a constant no immediate holds");
    machine.emit_jump(0).expect("a jump");
    machine.close().expect("the record closes");
    let text = written(&machine);
    assert!(text.contains(".Lpolytime_0:"));
    assert!(text.contains("cmp x1, x2"));
    assert!(text.contains("b.lo .Lpolytime_0"));
    assert!(text.contains("cmp w3, w4"));
    assert!(text.contains("b.lt .Lpolytime_0"));
    assert!(text.contains("cmp x5, #7"));
    assert!(
        text.contains("movk x21, #16, lsl #16"),
        "a constant no immediate holds is materialised and compared"
    );
    assert!(text.contains("cmp x5, x21"));
    assert!(text.contains("b .Lpolytime_0"));
    assert!(
        !machine.capabilities().instructions.fused_branch,
        "a compare and a branch are two instructions here"
    );
}

#[test]
fn an_access_adds_the_window_this_unit_was_handed() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    machine.open(0).expect("the record opens");
    machine
        .emit_load(tag(Opcode::XLoad64LeO32), 1, 2, 8)
        .expect("a wide load");
    machine
        .emit_load(tag(Opcode::XLoad8S32O32), 3, 2, 0)
        .expect("a signed byte");
    machine
        .emit_store(tag(Opcode::XStore16LeO32), 1, 2, -4)
        .expect("a halfword store");
    assert!(
        machine
            .emit_load(tag(Opcode::XLoad64LeG32), 1, 2, 0)
            .is_err(),
        "a guarded access carries a bound this convention checks nowhere"
    );
    assert!(
        machine
            .emit_store(tag(Opcode::XLoad64LeO32), 1, 2, 0)
            .is_err(),
        "a load tag is no store"
    );
    machine.close().expect("the record closes");
    let text = written(&machine);
    assert!(text.contains("add x20, x19, x2"));
    assert!(text.contains("ldr x1, [x20, #8]"));
    assert!(text.contains("ldrsb x3, [x20]"));
    assert!(text.contains("strh w1, [x20, #-4]"));
}

#[test]
fn a_remainder_is_a_divide_and_a_multiply_subtract() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    machine.open(0).expect("the record opens");
    machine
        .emit_binary(tag(Opcode::XRem64U), 1, 2, 3)
        .expect("a remainder");
    machine
        .emit_binary(tag(Opcode::XDiv64S), 4, 2, 3)
        .expect("a signed divide");
    machine
        .emit_binary(tag(Opcode::Xult64), 5, 2, 3)
        .expect("a comparison");
    machine
        .emit_binary_constant(tag(Opcode::Xadd64U32), 6, 6, 16)
        .expect("a folded sum");
    machine
        .emit_binary_constant(tag(Opcode::Xband64S32), 7, 7, 255)
        .expect("a folded mask no immediate holds");
    machine.close().expect("the record closes");
    let text = written(&machine);
    assert!(text.contains("udiv x20, x2, x3"));
    assert!(text.contains("msub x1, x20, x3, x2"));
    assert!(text.contains("sdiv x4, x2, x3"));
    assert!(text.contains("cmp x2, x3"));
    assert!(text.contains("cset x5, lo"));
    assert!(text.contains("add x6, x6, #16"));
    assert!(
        text.contains("movz x20, #255") && text.contains("and x7, x7, x20"),
        "an operation with no immediate field folds through the scratch pair"
    );
    assert!(
        machine.capabilities().instructions.fold_immediate,
        "folding costs an instruction here and never a refusal"
    );
}

#[test]
fn an_indirect_call_reads_the_table_this_machine_wrote() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    for record in 0..2 {
        machine.open(record).expect("the record opens");
        machine.emit_return().expect("a return");
        machine.close().expect("the record closes");
    }
    machine.open(2).expect("the caller opens");
    machine.emit_call(1).expect("a direct call");
    machine.emit_call_indirect(4).expect("an indirect call");
    machine.emit_return().expect("a return");
    machine.close().expect("the caller closes");
    machine.emit_table().expect("the table is written");
    let text = written(&machine);
    assert!(text.contains("bl polytime_r1"));
    assert!(text.contains("adrp x20, polytime_records"));
    assert!(text.contains("add x20, x20, :lo12:polytime_records"));
    assert!(text.contains("ldr x21, [x20, x4, lsl #3]"));
    assert!(text.contains("blr x21"));
    assert_eq!(machine.records(), &[0, 1, 2]);
}

#[test]
fn a_record_that_must_reach_the_host_is_a_poll_rather_than_a_call() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    machine.open(0).expect("the record opens");
    assert!(
        machine.emit_host_call(9).is_err(),
        "a doorbell and a completion are not a call, and a record that ends \
         and resumes is already what the work lifecycle's poll is"
    );
    machine
        .emit_store(tag(Opcode::XStore64LeO32), 1, 2, 0)
        .expect("the request is parked with an ordinary store");
    machine.emit_return().expect("and the record returns");
    machine.close().expect("the record closes");
    let text = written(&machine);
    assert!(text.contains("str x1, [x20]"));
    assert!(text.contains("ret"));
    assert!(
        !text.contains("bl polytime_host"),
        "nothing here invents a symbol beside the seam the format fixed"
    );
    assert!(
        machine.call(9, &[], &mut []).is_err(),
        "the reach is the loader's to serve and not this machine's"
    );
}

#[test]
fn the_refusals_this_target_owes_are_each_refused_by_name() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    machine.open(0).expect("the record opens");
    assert!(
        machine.emit_vector(tag(Opcode::Xadd64), 1, 2, 3).is_err(),
        "this machine writes no vector step, and says so"
    );
    assert!(
        machine.emit_memory(0, 1, 2, 8).is_err(),
        "a bulk move is a descriptor rather than an instruction"
    );
    assert!(
        !machine
            .emit_memory_constant(0, 1, 2, 8)
            .expect("it answers"),
        "the constant form is declined rather than refused"
    );
    assert!(
        machine.emit_call_foreign(1, Placed::Machine(0)).is_err(),
        "reaching a record placed elsewhere is the loader's arrangement"
    );
    assert!(
        machine
            .emit_const(u8::try_from_usize(REGISTERS).unwrap(), 1)
            .is_err(),
        "a register past the file is refused"
    );
    assert!(
        machine.emit_const(19, 1).is_err(),
        "a register the convention reserved is refused"
    );
    assert!(
        machine.emit_frame_open(1 << 20).is_err(),
        "a frame larger than a thread's is refused"
    );
    assert!(
        machine.enter(0).is_err(),
        "a body here is triggered rather than entered"
    );
}

#[test]
fn a_file_wider_than_the_convention_is_refused_before_anything_is_written() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    assert!(
        DpuMachine::<24, RECORDS>::new(&mut object, options()).is_err(),
        "the window, the scratch pair and the frame pointer are spoken for"
    );
}

#[test]
fn what_this_machine_offers_is_what_a_placement_reads() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let capabilities = machine.capabilities();
    assert_eq!(capabilities.arch, Arch::Aarch64);
    assert_eq!(capabilities.ground, Ground::Bare);
    assert_eq!(capabilities.ordering, Ordering::Relaxed);
    assert!(capabilities.needs_atomics());
    assert!(capabilities.needs_fences());
    assert!(capabilities.instructions.integer_divide);
    assert!(
        !capabilities.instructions.floating,
        "the part has a float unit and this machine writes none"
    );
    assert!(
        !capabilities.instructions.vector128,
        "the part has a vector unit and this machine writes none"
    );
    assert_eq!(capabilities.vector_bytes(), 0);
    assert!(!capabilities.heap);
    assert_eq!(capabilities.windows.linear_bytes, 0);
    assert_eq!(capabilities.windows.stack_bytes, 4096);
    assert_eq!(
        capabilities.held_registers,
        u32::try_from_usize(REGISTERS).unwrap()
    );
    assert!(capabilities.checked().is_ok());
}

#[test]
fn nothing_capabilities_carries_says_the_window_was_registered() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let registered =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer")
            .capabilities();
    let mut other = vec![0_u8; OBJECT_BYTES];
    let unregistered = DpuMachine::<REGISTERS, RECORDS>::new(
        &mut other,
        DpuMachineOptions {
            registered_window: false,
            ..options()
        },
    )
    .expect("the machine takes the buffer")
    .capabilities();
    assert_eq!(
        registered, unregistered,
        "a window this unit can reach and one it cannot answer the same, \
         which is the field Windows is missing"
    );
}

#[test]
fn the_same_record_is_emitted_the_same_way_twice() {
    let mut first = Vec::new();
    let mut second = Vec::new();
    for kept in [&mut first, &mut second] {
        let mut object = vec![0_u8; OBJECT_BYTES];
        let mut machine =
            DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
                .expect("the machine takes the buffer");
        machine.open(0).expect("the record opens");
        machine
            .emit_unary(tag(Opcode::Sext8), 1, 2)
            .expect("an extension");
        machine
            .emit_unary(tag(Opcode::Zext16), 3, 2)
            .expect("a widening");
        machine
            .emit_atomic(tag(Opcode::AtomicAddI64Little), 4, 1, 2)
            .expect("an atomic");
        machine
            .emit_atomic(tag(Opcode::AtomicFence), 0, 0, 0)
            .expect("a fence");
        machine.emit_trap(3, 7).expect("a guard");
        machine.emit_return().expect("a return");
        machine.close().expect("the record closes");
        machine.emit_table().expect("the table is written");
        kept.extend_from_slice(machine.emitted());
    }
    assert_eq!(first, second);
    let text = String::from_utf8(first).expect("it is text");
    assert!(text.contains("sxtb x1, w2"));
    assert!(text.contains("and x3, x2, #65535"));
    assert!(text.contains("ldaddal x2, x4, [x20]"));
    assert!(text.contains("dmb ish"));
    assert!(text.contains("brk #3"));
}
