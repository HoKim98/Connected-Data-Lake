//! What this machine writes, asserted instruction for instruction.
//!
//! Nothing here reads a clock. A machine that emits eBPF is right or wrong
//! about the words it wrote, and how long it took to be right says nothing
//! about either this machine or the kernel that would run them. Every fixture
//! below is named for the shape it exercises -- a step that writes its own
//! right operand, a transfer over a landing not yet seen, a reservation past
//! the frame -- and nothing here names a harness or a workload.

use ::polyasm_format::executable::Opcode;
use ::polytime_core::{
    capability::{Arch, Ground},
    environment::Environment,
};
use ::polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, Insn, MAX_STACK_BYTES, Machine,
};
use ::wasm_direct_core::primitive::UnsignedPrimitive;

/// A machine whose guest file leaves eBPF a register to stage in.
type Narrow = BpfMachine<8, 256>;

/// A machine whose guest file claims every writable eBPF register.
type Full = BpfMachine<10, 256>;

fn narrow() -> Box<Narrow> {
    Box::new(Narrow::new(BpfMachineOptions::default()))
}

fn full() -> Box<Full> {
    Box::new(Full::new(BpfMachineOptions::default()))
}

/// Answers every opcode byte one machine wrote.
fn opcodes(written: &[Insn]) -> Vec<u8> {
    written.iter().map(|insn| insn.opcode).collect()
}

fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

#[test]
fn writes_a_constant_as_a_move_where_the_immediate_holds_it() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine.emit_const(1, 5).expect("a constant was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].opcode, 0xb7);
    assert_eq!(written[0].destination(), 1);
    assert_eq!(written[0].immediate, 5);
}

#[test]
fn writes_a_wide_constant_as_the_two_slots_the_kernel_reads() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_const(2, 0x0123_4567_89ab_cdef)
        .expect("a constant was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 2);
    assert_eq!(written[0].opcode, 0x18);
    assert_eq!(written[0].immediate, 0x89ab_cdef_u32.to_signed());
    assert_eq!(written[1].opcode, 0);
    assert_eq!(written[1].immediate, 0x0123_4567);
}

#[test]
fn writes_a_step_whose_destination_is_its_left_operand_as_one_instruction() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_binary(tag(Opcode::Xadd64), 1, 1, 2)
        .expect("a step was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].opcode, 0x0f);
    assert_eq!(written[0].destination(), 1);
    assert_eq!(written[0].source(), 2);
}

#[test]
fn stages_a_step_whose_destination_is_neither_operand() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_binary(tag(Opcode::Xsub64), 3, 1, 2)
        .expect("a step was refused");
    machine.close().expect("a record refused to close");

    assert_eq!(opcodes(machine.instructions()), [0xbf, 0x1f]);
}

#[test]
fn reads_a_commuting_step_the_other_way_round_rather_than_staging_it() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_binary(tag(Opcode::Xadd64), 2, 1, 2)
        .expect("a step was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].destination(), 2);
    assert_eq!(written[0].source(), 1);
}

#[test]
fn stages_a_non_commuting_step_that_writes_its_own_right_operand() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_binary(tag(Opcode::Xsub64), 2, 1, 2)
        .expect("a step was refused");
    machine.close().expect("a record refused to close");

    assert_eq!(opcodes(machine.instructions()), [0xbf, 0x1f, 0xbf]);
}

#[test]
fn refuses_a_non_commuting_step_when_the_guest_file_leaves_no_scratch() {
    let mut machine = full();
    machine.open(0).expect("a record refused to open");
    assert!(machine.emit_binary(tag(Opcode::Xsub64), 2, 1, 2).is_err());
}

#[test]
fn writes_a_comparison_as_the_three_step_run_a_branch_only_machine_needs() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_binary(tag(Opcode::Xeq64), 3, 1, 2)
        .expect("a comparison was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(opcodes(written), [0xb7, 0x1d, 0xb7]);
    assert_eq!(written[0].immediate, 1);
    assert_eq!(written[1].offset, 1);
    assert_eq!(written[2].immediate, 0);
}

#[test]
fn refuses_a_comparison_when_it_was_told_not_to_synthesise_one() {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions::literal()));
    machine.open(0).expect("a record refused to open");
    assert!(machine.emit_binary(tag(Opcode::Xeq64), 3, 1, 2).is_err());
}

#[test]
fn folds_an_immediate_into_the_instruction_that_carries_one() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_binary_constant(tag(Opcode::Xadd64U32), 1, 1, 16)
        .expect("a folded step was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].opcode, 0x07);
    assert_eq!(written[0].immediate, 16);
}

#[test]
fn widens_a_signed_narrow_load_with_the_two_shifts_it_costs() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_load(tag(Opcode::XLoad8S32O32), 1, 2, 4)
        .expect("a load was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(opcodes(written), [0x71, 0x67, 0xc7]);
    assert_eq!(written[0].offset, 4);
    assert_eq!(written[1].immediate, 56);
    assert_eq!(written[2].immediate, 56);
}

#[test]
fn writes_an_unsigned_load_as_one_instruction() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_load(tag(Opcode::XLoad64LeO32), 1, 2, -8)
        .expect("a load was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].opcode, 0x79);
    assert_eq!(written[0].offset, -8);
}

#[test]
fn writes_a_store_with_the_base_as_its_destination() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_store(tag(Opcode::XStore32LeO32), 1, 2, 12)
        .expect("a store was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written[0].opcode, 0x63);
    assert_eq!(written[0].destination(), 2);
    assert_eq!(written[0].source(), 1);
    assert_eq!(written[0].offset, 12);
}

#[test]
fn measures_a_transfer_in_slots_from_the_instruction_after_it() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine.emit_label(0).expect("a label was refused");
    machine.emit_const(1, 0).expect("a constant was refused");
    machine.emit_jump(0).expect("a transfer was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written[1].opcode, 0x05);
    assert_eq!(written[1].offset, -2);
}

#[test]
fn writes_a_forward_transfer_once_its_landing_is_known() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_branch(tag(Opcode::BrIfXeq64), 1, 2, 0, 2)
        .expect("a branch was refused");
    machine.emit_const(3, 7).expect("a constant was refused");
    machine.emit_label(2).expect("a label was refused");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written[0].opcode, 0x1d);
    assert_eq!(written[0].offset, 1);
}

#[test]
fn writes_a_folded_branch_against_its_own_immediate() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_branch(tag(Opcode::BrIfXslt64I32), 1, 0, -3, 1)
        .expect("a branch was refused");
    machine.emit_label(1).expect("a label was refused");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written[0].opcode, 0xc5);
    assert_eq!(written[0].immediate, -3);
    assert_eq!(written[0].offset, 0);
}

#[test]
fn refuses_a_transfer_to_a_step_that_was_never_marked() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine.emit_jump(9).expect("a transfer was refused");
    assert!(machine.close().is_err());
}

#[test]
fn reads_the_frame_pointer_out_of_the_register_that_holds_it() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine.emit_frame_pointer(1).expect("a read was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written[0].opcode, 0xbf);
    assert_eq!(written[0].source(), 10);
}

#[test]
fn reserves_a_frame_without_writing_an_instruction() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine.emit_frame_open(64).expect("a frame was refused");
    machine.emit_return().expect("a return was refused");
    machine.emit_frame_close(64).expect("a frame was refused");
    machine.close().expect("a record refused to close");

    assert_eq!(machine.instructions().len(), 1);
    assert_eq!(machine.opened()[0].frame_bytes, 64);
}

#[test]
fn refuses_a_frame_larger_than_the_window_the_verifier_gives() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    assert!(machine.emit_frame_open(MAX_STACK_BYTES + 1).is_err());
}

#[test]
fn writes_a_refusal_as_a_status_and_an_exit() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine.emit_trap(3, 40).expect("a refusal was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(opcodes(written), [0xb7, 0x95]);
    assert_eq!(written[0].destination(), 0);
    assert_eq!(written[0].immediate, 3);
}

#[test]
fn writes_a_host_call_as_a_helper_number_and_a_record_call_as_a_pseudo_call() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    machine.emit_host_call(6).expect("a host call was refused");
    machine.emit_call(2).expect("a call was refused");
    machine.close().expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(opcodes(written), [0x85, 0x85]);
    assert_eq!(written[0].source(), 0);
    assert_eq!(written[0].immediate, 6);
    assert_eq!(written[1].source(), 1);
    assert_eq!(machine.relocations().len(), 1);
    assert_eq!(machine.relocations()[0].record, 2);
}

#[test]
fn refuses_every_step_the_instruction_set_has_not_got() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    assert!(machine.emit_call_indirect(1).is_err());
    assert!(
        machine
            .emit_vector(tag(Opcode::VAddI8x16), 1, 2, 3)
            .is_err()
    );
    assert!(machine.emit_memory(0, 1, 2, 3).is_err());
    assert!(machine.emit_binary(tag(Opcode::XDiv64S), 1, 1, 2).is_err());
    assert!(machine.emit_binary(tag(Opcode::Xrotl64), 1, 1, 2).is_err());
    assert!(
        machine
            .emit_load(tag(Opcode::XLoad64BeO32), 1, 2, 0)
            .is_err()
    );
    assert_eq!(
        machine
            .emit_memory_constant(0, 1, 2, 8)
            .expect("a decision was refused"),
        false
    );
}

#[test]
fn answers_a_signed_divide_only_when_it_was_told_its_kernel_carries_one() {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions {
        signed_division: true,
        ..BpfMachineOptions::literal()
    }));
    machine.open(0).expect("a record refused to open");
    machine
        .emit_binary(tag(Opcode::XDiv64S), 1, 1, 2)
        .expect("a divide was refused");
    machine.close().expect("a record refused to close");

    assert!(machine.capabilities().instructions.integer_divide);
    assert_eq!(machine.instructions()[0].opcode, 0x3f);
}

#[test]
fn states_the_limits_the_target_has_rather_than_the_ones_it_would_like() {
    let machine = narrow();
    let capabilities = machine.capabilities();

    assert_eq!(capabilities.arch, Arch::Bpf);
    assert_eq!(capabilities.ground, Ground::Virtual);
    assert_eq!(capabilities.pointer_width, 32);
    assert_eq!(capabilities.word_bytes, 8);
    assert_eq!(capabilities.page_bytes, None);
    assert!(!capabilities.heap);
    assert!(!capabilities.instructions.floating);
    assert!(!capabilities.instructions.vector128);
    assert!(!capabilities.instructions.bulk_memory);
    assert!(!capabilities.instructions.integer_divide);
    assert!(capabilities.instructions.fused_branch);
    assert!(capabilities.instructions.fold_immediate);
    assert_eq!(capabilities.held_registers, 10);
    assert_eq!(capabilities.windows.linear_bytes, 0);
    assert_eq!(capabilities.windows.stack_bytes, u64::from(MAX_STACK_BYTES));
    assert_eq!(capabilities.windows.call_depth_limit, 8);
    capabilities
        .checked()
        .expect("this machine answered a geometry that cannot hold");
}

#[test]
fn refuses_a_guest_register_the_machine_has_nowhere_to_put() {
    let mut machine = narrow();
    machine.open(0).expect("a record refused to open");
    assert!(machine.emit_const(9, 0).is_err());
}

#[test]
fn answers_each_record_the_slots_it_took() {
    let mut machine = narrow();
    for record in 0..3 {
        machine.open(record).expect("a record refused to open");
        machine.emit_const(1, 1).expect("a constant was refused");
        machine.emit_return().expect("a return was refused");
        let bytes = machine.close().expect("a record refused to close");
        assert_eq!(bytes, 16);
    }
    assert_eq!(machine.opened().len(), 3);
    assert_eq!(machine.record(1).map(<[Insn]>::len), Some(2));
}
