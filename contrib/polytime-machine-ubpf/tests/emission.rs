//! What userspace BPF promises, checked against the kernel machine it shares
//! an instruction set with.
//!
//! Two kinds of assertion live here. One is sameness: for every directive,
//! the words this machine writes must be the words the kernel machine writes
//! when both are given the same emission policy, because the difference
//! between the two machines is not supposed to be in the lowering. The other
//! is difference: what separates them must show up in `Capabilities` and in
//! the policy, and the places it does not are named as tests of their own.
//! No assertion reads a clock.

use polyasm_format::{executable::Opcode, ir::Attributes};
use polytime_core::{
    capability::{Capabilities, Ground},
    placement::{Demands, FirstFit, Placed, Placement},
};
use polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, Insn, MAX_STACK_BYTES,
};
use polytime_machine_ubpf::{
    Machine, UbpfMachine, UbpfMachineOptions, run::Shape,
};

/// How wide a register file the machines under test carry.
const REGISTERS: usize = 8;

/// How many instruction slots each arena holds.
const STEPS: usize = 1 << 10;

/// How deep the userspace return stack is.
const DEPTH: usize = 8;

/// How many bytes of memory a run is lent.
const LINEAR: usize = 1 << 16;

/// Answers the wire tag one opcode carries.
fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

/// Issues one directive of every kind both machines answer for.
fn direct<const WIDE: usize>(machine: &mut impl Machine<WIDE>) {
    machine.open(0).expect("the record opens");
    machine.emit_const(1, 42).expect("a narrow constant");
    machine.emit_const(2, 1 << 40).expect("a wide constant");
    machine.emit_move(3, 1).expect("a move");
    machine
        .emit_binary(tag(Opcode::Xadd64), 4, 1, 3)
        .expect("a sum");
    machine
        .emit_binary_constant(tag(Opcode::Xadd64U32), 4, 4, 16)
        .expect("a folded sum");
    machine
        .emit_unary(tag(Opcode::Zext8), 5, 4)
        .expect("an extension");
    machine.emit_frame_pointer(6).expect("a frame pointer");
    machine
        .emit_load(tag(Opcode::XLoad64LeO32), 7, 6, -8)
        .expect("a load");
    machine
        .emit_store(tag(Opcode::XStore64LeO32), 7, 6, -8)
        .expect("a store");
    machine.emit_label(9).expect("a landing");
    machine
        .emit_branch(tag(Opcode::BrIfXult64), 1, 2, 0, 9)
        .expect("a branch");
    machine.emit_return().expect("a return");
    machine.close().expect("the record closes");
}

#[test]
fn the_same_directives_become_the_same_words_on_both_machines() {
    let mut kernel =
        BpfMachine::<REGISTERS, STEPS>::new(BpfMachineOptions::literal());
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::as_the_kernel_would(),
    );
    direct(&mut kernel);
    direct(&mut user);
    assert_eq!(
        kernel.instructions(),
        user.instructions(),
        "one instruction set means one lowering"
    );
}

#[test]
fn what_separates_the_two_machines_is_what_capabilities_answers() {
    let kernel =
        BpfMachine::<REGISTERS, STEPS>::new(BpfMachineOptions::literal());
    let mut linear = vec![0_u8; LINEAR];
    let user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    let kernel = kernel.capabilities();
    let user = user.capabilities();

    assert_eq!(kernel.arch, user.arch, "one instruction set, one arch");
    assert_eq!(kernel.word_bytes, user.word_bytes);
    assert_eq!(kernel.pointer_width, user.pointer_width);
    assert_eq!(kernel.endian, user.endian);
    assert_eq!(kernel.ordering, user.ordering);
    assert_eq!(kernel.held_registers, user.held_registers);
    assert_eq!(
        kernel.instructions.fused_branch,
        user.instructions.fused_branch
    );
    assert_eq!(
        kernel.instructions.fold_immediate,
        user.instructions.fold_immediate
    );

    assert_eq!(kernel.ground, Ground::Virtual);
    assert_eq!(user.ground, Ground::Hosted);
    assert!(!kernel.heap);
    assert!(user.heap);
    assert_eq!(kernel.windows.linear_bytes, 0);
    assert_eq!(user.windows.linear_bytes, LINEAR as u64);
    assert_eq!(kernel.windows.stack_bytes, u64::from(MAX_STACK_BYTES));
    assert!(user.windows.stack_bytes > kernel.windows.stack_bytes);
    assert!(user.windows.call_depth_limit > kernel.windows.call_depth_limit);
    assert!(!kernel.instructions.integer_divide);
    assert!(user.instructions.integer_divide);
    assert!(kernel.checked().is_ok());
    assert!(user.checked().is_ok());
}

#[test]
fn a_frame_the_kernel_refuses_is_a_frame_userspace_takes() {
    let mut kernel =
        BpfMachine::<REGISTERS, STEPS>::new(BpfMachineOptions::literal());
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    let asked = MAX_STACK_BYTES + 1;
    kernel.open(0).expect("the record opens");
    user.open(0).expect("the record opens");
    assert!(
        kernel.emit_frame_open(asked).is_err(),
        "the verifier fixes the frame at {MAX_STACK_BYTES} bytes"
    );
    assert!(
        user.emit_frame_open(asked).is_ok(),
        "nothing above a userspace run fixes its frame"
    );
}

#[test]
fn a_signed_divide_is_the_unsigned_word_with_its_offset_set() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    user.open(0).expect("the record opens");
    user.emit_binary(tag(Opcode::XDiv64U), 1, 2, 3)
        .expect("an unsigned divide");
    user.emit_binary(tag(Opcode::XDiv64S), 4, 5, 6)
        .expect("a signed divide");
    user.close().expect("the record closes");
    let written: Vec<Insn> = user.instructions().to_vec();
    let divides: Vec<&Insn> = written
        .iter()
        .filter(|insn| insn.opcode & 0xf0 == 0x30)
        .collect();
    assert_eq!(divides.len(), 2);
    assert_eq!(divides[0].offset, 0, "an unsigned divide carries no offset");
    assert_eq!(divides[1].offset, 1, "a signed divide is the one with it");
    assert_eq!(
        divides[0].opcode, divides[1].opcode,
        "one opcode byte spells both"
    );
}

#[test]
fn a_counted_loop_runs_in_this_process_and_answers_what_it_counted() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    user.open(0).expect("the record opens");
    user.emit_const(1, 1000).expect("the bound");
    user.emit_const(0, 0).expect("the counter");
    user.emit_label(2).expect("a landing");
    user.emit_binary_constant(tag(Opcode::Xadd64U32), 0, 0, 1)
        .expect("a step of the counter");
    user.emit_branch(tag(Opcode::BrIfXult64), 0, 1, 0, 2)
        .expect("a branch back");
    user.emit_return().expect("a return");
    user.close().expect("the record closes");
    assert_eq!(user.enter(0).expect("the record runs"), 1000);
    assert_eq!(user.retired(), 2 + 1000 * 2 + 1);
}

#[test]
fn a_run_that_never_answers_is_given_up_on() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions {
            step_limit: 1024,
            ..UbpfMachineOptions::default()
        },
    );
    user.open(0).expect("the record opens");
    user.emit_label(0).expect("a landing");
    user.emit_jump(0).expect("a jump to itself");
    user.emit_return().expect("a return");
    user.close().expect("the record closes");
    assert!(
        user.enter(0).is_err(),
        "an unbounded loop is what a verifier exists to refuse"
    );
    assert_eq!(user.retired(), 1024);
}

#[test]
fn a_load_reads_what_a_store_wrote_through_the_frame_pointer() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    user.open(0).expect("the record opens");
    user.emit_frame_pointer(1).expect("the frame pointer");
    user.emit_const(2, 0x0102_0304_0506_0708)
        .expect("a wide constant");
    user.emit_store(tag(Opcode::XStore64LeO32), 2, 1, -8)
        .expect("a store");
    user.emit_load(tag(Opcode::XLoad64LeO32), 3, 1, -8)
        .expect("a load");
    user.emit_load(tag(Opcode::XLoad8U32O32), 4, 1, -8)
        .expect("a narrow load");
    user.emit_move(0, 4).expect("the answer");
    user.emit_return().expect("a return");
    user.close().expect("the record closes");
    assert_eq!(user.enter(0).expect("the record runs"), 8);
    assert_eq!(user.registers()[3], 0x0102_0304_0506_0708);
}

#[test]
fn a_call_enters_another_record_and_comes_back_through_its_own_frame() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    user.open(1).expect("the callee opens");
    user.emit_const(0, 7).expect("the callee's answer");
    user.emit_return().expect("a return");
    user.close().expect("the callee closes");

    user.open(0).expect("the caller opens");
    user.emit_call(1).expect("a call");
    user.emit_binary_constant(tag(Opcode::Xadd64U32), 0, 0, 1)
        .expect("a step of the answer");
    user.emit_return().expect("a return");
    user.close().expect("the caller closes");

    assert_eq!(user.enter(0).expect("the caller runs"), 8);
    assert_eq!(user.enter(1).expect("the callee runs"), 7);
}

#[test]
fn every_word_the_shared_emitter_writes_is_a_word_this_runtime_reads() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    direct(&mut user);
    let written: Vec<Insn> = user.instructions().to_vec();
    assert!(!written.is_empty());
    let mut slot = 0;
    let mut wides = 0;
    while slot < written.len() {
        let shape = polytime_machine_ubpf::run::shape(written[slot])
            .expect("the runtime reads what the emitter wrote");
        assert_ne!(
            shape,
            Shape::Continuation,
            "a continuation is reached only as a wide constant's second half"
        );
        if shape == Shape::Wide {
            wides += 1;
            slot += 1;
        }
        slot += 1;
    }
    assert_eq!(wides, 1, "one constant here is too wide for an immediate");
}

#[test]
fn an_indirect_call_is_refused_here_for_the_reason_it_is_refused_there() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    user.open(0).expect("the record opens");
    assert!(
        user.emit_call_indirect(1).is_err(),
        "no verifier is why a tail call never returns"
    );
    assert!(user.emit_vector(0, 1, 2, 3).is_err());
    assert!(
        !user.emit_memory_constant(0, 1, 2, 8).expect("it answers"),
        "there is no bulk step to expand, in either process"
    );
}

#[test]
fn the_two_verifier_limits_are_the_last_place_the_pair_differs() {
    let kernel =
        BpfMachine::<REGISTERS, STEPS>::new(BpfMachineOptions::default())
            .capabilities();
    let mut linear = vec![0_u8; LINEAR];
    let user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    )
    .capabilities();

    assert_eq!(
        kernel.instruction_limit,
        Some(::polytime_machine_ebpf::consts::INSTRUCTION_LIMIT),
        "the verifier's complexity budget is what the kernel machine states",
    );
    assert!(
        kernel.bounded_loops,
        "a loop the verifier cannot finish walking is why it refuses a body",
    );
    assert_eq!(
        user.instruction_limit, None,
        "no verifier means no ceiling, which is not the same claim as a \
         ceiling nothing reaches",
    );
    assert!(
        !user.bounded_loops,
        "a userspace run admits an unbounded loop and stops it while it runs",
    );
    assert!(kernel.checked().is_ok());
    assert!(user.checked().is_ok());
}

#[test]
fn holding_a_userspace_run_to_the_kernels_numbers_changes_only_the_numbers() {
    let kernel =
        BpfMachine::<REGISTERS, STEPS>::new(BpfMachineOptions::default())
            .capabilities();
    let mut linear = vec![0_u8; LINEAR];
    let held = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::as_the_kernel_would(),
    )
    .capabilities();

    assert_eq!(held.instruction_limit, kernel.instruction_limit);
    assert_eq!(held.bounded_loops, kernel.bounded_loops);
    assert_eq!(
        held.windows.call_depth_limit,
        kernel.windows.call_depth_limit
    );
    assert_eq!(held.windows.stack_bytes, kernel.windows.stack_bytes);
    assert_eq!(
        held.instructions.integer_divide,
        kernel.instructions.integer_divide,
    );
    assert_eq!(
        Capabilities {
            ground: kernel.ground,
            heap: kernel.heap,
            windows: kernel.windows,
            ..held
        },
        kernel,
        "what is left over is the ground and the window a run is lent, which \
         is where the two machines genuinely are not the same thing",
    );
}

/// The offers a placement weighs when both of these machines are present.
fn offered(linear: &mut [u8]) -> [Capabilities; 2] {
    let kernel =
        BpfMachine::<REGISTERS, STEPS>::new(BpfMachineOptions::default())
            .capabilities();
    let user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        linear,
        UbpfMachineOptions::default(),
    )
    .capabilities();
    [kernel, user]
}

#[test]
fn a_body_nothing_bounded_is_kept_out_of_the_kernel_before_it_is_walked() {
    let mut linear = vec![0_u8; LINEAR];
    let offers = offered(&mut linear);
    let unproved = Demands {
        steps: 16,
        ..Demands::NONE
    };

    assert!(
        !unproved.met_by(&offers[0]),
        "a body whose loops nothing showed end is what a verifier refuses",
    );
    assert!(unproved.met_by(&offers[1]));
    assert_eq!(FirstFit.machine_for(&unproved, &offers), Placed::Machine(1));
}

#[test]
fn a_body_a_walk_bounded_is_admitted_where_the_claim_alone_is_not() {
    let mut linear = vec![0_u8; LINEAR];
    let offers = offered(&mut linear);

    let claimed = Demands {
        steps: 16,
        requested: Attributes::BOUNDED_LOOPS,
        ..Demands::NONE
    };
    assert!(
        !claimed.met_by(&offers[0]),
        "an image saying so is bytes anyone may write, so it moves nothing",
    );
    assert_eq!(FirstFit.machine_for(&claimed, &offers), Placed::Machine(1));

    let proved = Demands {
        steps: 16,
        proven: Attributes::BOUNDED_LOOPS,
        ..Demands::NONE
    };
    assert!(
        proved.met_by(&offers[0]),
        "a walk over the record's own steps is what the kernel is placed on",
    );
    assert_eq!(FirstFit.machine_for(&proved, &offers), Placed::Machine(0));
}

#[test]
fn a_body_past_the_verifiers_budget_is_kept_out_and_taken_here() {
    let mut linear = vec![0_u8; LINEAR];
    let offers = offered(&mut linear);
    let long = Demands {
        steps: ::polytime_machine_ebpf::consts::INSTRUCTION_LIMIT + 1,
        proven: Attributes::BOUNDED_LOOPS,
        ..Demands::NONE
    };

    assert!(
        !long.met_by(&offers[0]),
        "past the budget the loader refuses it, so the placement must too",
    );
    assert!(
        long.met_by(&offers[1]),
        "no verifier here means no ceiling for a body to be past",
    );
    assert_eq!(FirstFit.machine_for(&long, &offers), Placed::Machine(1));
}

#[test]
fn a_body_at_the_budget_exactly_is_still_the_kernels() {
    let mut linear = vec![0_u8; LINEAR];
    let offers = offered(&mut linear);
    let exact = Demands {
        steps: ::polytime_machine_ebpf::consts::INSTRUCTION_LIMIT,
        proven: Attributes::BOUNDED_LOOPS,
        ..Demands::NONE
    };

    assert!(exact.met_by(&offers[0]));
    assert_eq!(FirstFit.machine_for(&exact, &offers), Placed::Machine(0));
}

#[test]
fn a_record_that_reaches_the_host_is_kept_off_bare_ground() {
    let mut linear = vec![0_u8; LINEAR];
    let offers = offered(&mut linear);
    let reaching = Demands {
        host_call: true,
        proven: Attributes::BOUNDED_LOOPS,
        ..Demands::NONE
    };

    assert_eq!(offers[0].ground, Ground::Virtual);
    assert_eq!(offers[1].ground, Ground::Hosted);
    assert!(
        reaching.met_by(&offers[1]),
        "a userspace run stands on something a host call can reach",
    );

    let bare = [Capabilities {
        ground: Ground::Bare,
        ..offers[0]
    }];
    assert!(
        !reaching.met_by(&bare[0]),
        "a body on bare ground has no host to hand the call to",
    );
    assert_eq!(FirstFit.machine_for(&reaching, &bare), Placed::Interpreted);
}
