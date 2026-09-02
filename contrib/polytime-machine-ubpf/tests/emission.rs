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
//!
//! # What an outside tool says about these words, and where that stops
//!
//! Sameness and difference are both readings of this tree by itself, and so
//! is the userspace runtime: `polytime_machine_ubpf::run` decodes the very
//! constants `polytime-machine-ebpf` encodes with, which is what keeps the
//! pair honest with each other and says nothing about eBPF.
//!
//! [`disassembled`] goes outside for that. It hands the emitted words to
//! LLVM's eBPF disassembler and asserts on the instructions it names, which
//! covers the opcode byte, the two register nibbles, the offset and the
//! immediate of every word.
//!
//! The kernel verifier says more, and it is reached, in
//! `polytime-machine-ebpf`, where the words are wrapped in an object and handed
//! to `bpftool prog load` under `sudo -n`. It is not repeated here, and it does
//! not need to be:
//! [`the_same_directives_become_the_same_words_on_both_machines`] asserts that
//! this machine writes the very bytes the kernel machine writes for a frame
//! pointer, a load and a store, which are the shapes the verifier has anything
//! to say about. Same bytes, same answer. What would break that chain is the
//! lowering diverging, and that is the assertion that would fail first.
//!
//! An earlier reading of this stopped at the `EPERM` an unprivileged uid gets
//! and wrote the ceiling down as a privilege that could not be had. It could
//! be had. A userspace run is still what this crate offers in its own right,
//! and that is the point of the crate: the fixtures below that call `enter`
//! run these words in this process, where no verifier is asked.

use polyasm_format::{
    executable::Opcode,
    ir::{Attributes, STEP_REGISTERS, Step},
};
use polytime_core::{
    capability::{Capabilities, Ground, Instructions},
    placement::{Demands, FirstFit, Needs, Placed, Placement},
};
use polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, INSTRUCTION_BYTES, Insn, MAX_STACK_BYTES,
    Selected,
};
use polytime_machine_ubpf::{
    Emitter, Environment, Machine, UbpfMachine, UbpfMachineOptions, run::Shape,
};

/// The callee-saved set a fixture frame preserves.
///
/// Empty: these bodies open a frame for their locals and save no
/// register, which is the plain `PushFrame` PolyASM spells.
const SAVES_NOTHING: u32 = 0;

/// The machine a placement is asked from.
///
/// The default one, because these fixtures weigh one record against a set of
/// offers and hold no caller: a record nothing calls is entered from wherever
/// the host is, which is what the default machine names.
const FROM_HOST: usize = 0;

/// The record these placements are asked about.
///
/// Zero, and it names nothing in particular: these fixtures weigh a
/// set of demands against a set of offers and hold no program for the
/// policy to read, so the ordinal is the first one and never a choice.
const NO_RECORD: u32 = 0;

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
fn direct(machine: &mut impl Machine) {
    Emitter::open(&mut *machine, 0).expect("the record opens");
    Emitter::emit_const(&mut *machine, tag(Opcode::Xconst64), 1, 42)
        .expect("a narrow constant");
    Emitter::emit_const(&mut *machine, tag(Opcode::Xconst64), 2, 1 << 40)
        .expect("a wide constant");
    Emitter::emit_move(&mut *machine, tag(Opcode::Xmov), 3, 1).expect("a move");
    Emitter::emit_binary(&mut *machine, tag(Opcode::Xadd64), 4, 1, 3)
        .expect("a sum");
    Emitter::emit_binary_constant(
        &mut *machine,
        tag(Opcode::Xadd64U32),
        4,
        4,
        16,
    )
    .expect("a folded sum");
    Emitter::emit_unary(&mut *machine, tag(Opcode::Zext8), 5, 4)
        .expect("an extension");
    Emitter::emit_frame_pointer(&mut *machine, 6).expect("a frame pointer");
    Emitter::emit_load(&mut *machine, tag(Opcode::XLoad64LeO64), 7, 6, -8)
        .expect("a load");
    Emitter::emit_store(&mut *machine, tag(Opcode::XStore64LeO64), 7, 6, -8)
        .expect("a store");
    Emitter::emit_label(&mut *machine, 9).expect("a landing");
    Emitter::emit_branch(&mut *machine, tag(Opcode::BrIfXult64), 1, 2, 0, 9)
        .expect("a branch");
    Emitter::emit_return(&mut *machine).expect("a return");
    Emitter::close(&mut *machine).expect("the record closes");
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
        kernel.instructions.contains(Instructions::FUSED_BRANCH),
        user.instructions.contains(Instructions::FUSED_BRANCH)
    );
    assert_eq!(
        kernel.instructions.contains(Instructions::FOLD_IMMEDIATE),
        user.instructions.contains(Instructions::FOLD_IMMEDIATE)
    );

    assert_eq!(kernel.ground, Ground::Virtual);
    assert_eq!(user.ground, Ground::Hosted);
    assert!(!kernel.heap);
    assert!(user.heap);
    assert_eq!(kernel.windows.linear_bytes, 0);
    let lent = u64::try_from(LINEAR).expect("the window is that wide");
    assert_eq!(user.windows.linear_bytes, lent);
    assert_eq!(kernel.windows.stack_bytes, u64::from(MAX_STACK_BYTES));
    assert!(user.windows.stack_bytes > kernel.windows.stack_bytes);
    assert_eq!(
        kernel.windows.call_depth_limit,
        Some(::polytime_machine_ebpf::CALL_DEPTH_LIMIT),
        "the kernel's call depth is the verifier's number and is stated",
    );
    assert_eq!(
        user.windows.call_depth_limit, None,
        "a userspace run has no verifier to fix a depth, so it states no \
         ceiling at all and never a very large one",
    );
    assert!(!kernel.instructions.contains(Instructions::INTEGER_DIVIDE));
    assert!(user.instructions.contains(Instructions::INTEGER_DIVIDE));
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
    Emitter::open(&mut kernel, 0).expect("the record opens");
    Emitter::open(&mut user, 0).expect("the record opens");
    assert!(
        Emitter::emit_frame_open(&mut kernel, asked, SAVES_NOTHING).is_err(),
        "the verifier fixes the frame at {MAX_STACK_BYTES} bytes"
    );
    assert!(
        Emitter::emit_frame_open(&mut user, asked, SAVES_NOTHING).is_ok(),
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
    Emitter::open(&mut user, 0).expect("the record opens");
    Emitter::emit_binary(&mut user, tag(Opcode::XDiv64U), 1, 2, 3)
        .expect("an unsigned divide");
    Emitter::emit_binary(&mut user, tag(Opcode::XDiv64S), 4, 5, 6)
        .expect("a signed divide");
    Emitter::close(&mut user).expect("the record closes");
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
    Emitter::open(&mut user, 0).expect("the record opens");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 1, 1000)
        .expect("the bound");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 0, 0)
        .expect("the counter");
    Emitter::emit_label(&mut user, 2).expect("a landing");
    Emitter::emit_binary_constant(&mut user, tag(Opcode::Xadd64U32), 0, 0, 1)
        .expect("a step of the counter");
    Emitter::emit_branch(&mut user, tag(Opcode::BrIfXult64), 0, 1, 0, 2)
        .expect("a branch back");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the record closes");
    assert_eq!(user.enter(0).expect("the record runs"), 1000);
    assert_eq!(user.retired(), 2 + 1000 * 2 + 1);
}

#[test]
fn a_load_reads_what_a_store_wrote_through_the_frame_pointer() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    Emitter::open(&mut user, 0).expect("the record opens");
    Emitter::emit_frame_pointer(&mut user, 1).expect("the frame pointer");
    Emitter::emit_const(
        &mut user,
        tag(Opcode::Xconst64),
        2,
        0x0102_0304_0506_0708,
    )
    .expect("a wide constant");
    Emitter::emit_store(&mut user, tag(Opcode::XStore64LeO64), 2, 1, -8)
        .expect("a store");
    Emitter::emit_load(&mut user, tag(Opcode::XLoad64LeO64), 3, 1, -8)
        .expect("a load");
    Emitter::emit_load(&mut user, tag(Opcode::XLoad8U32O64), 4, 1, -8)
        .expect("a narrow load");
    Emitter::emit_move(&mut user, tag(Opcode::Xmov), 0, 4).expect("the answer");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the record closes");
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
    Emitter::open(&mut user, 1).expect("the callee opens");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 0, 7)
        .expect("the callee's answer");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the callee closes");

    Emitter::open(&mut user, 0).expect("the caller opens");
    Emitter::emit_call(&mut user, 1).expect("a call");
    Emitter::emit_binary_constant(&mut user, tag(Opcode::Xadd64U32), 0, 0, 1)
        .expect("a step of the answer");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the caller closes");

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
    Emitter::open(&mut user, 0).expect("the record opens");
    assert!(
        Emitter::emit_call_indirect(&mut user, 1).is_err(),
        "no verifier is why a tail call never returns"
    );
    assert!(Emitter::emit_vector(&mut user, 0, 1, 2, 3).is_err());
    assert!(
        !Emitter::emit_memory_constant(&mut user, 0, 1, 2, 8)
            .expect("it answers"),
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
        held.windows.call_depth_limit, None,
        "the call depth is the one kernel number this policy cannot take \
         on: a userspace run states no ceiling, and what refuses a deeper \
         call here is the fixed array the machine holds its frames in, \
         which is a fact about the machine and not a policy a caller sets",
    );
    assert_eq!(held.windows.stack_bytes, kernel.windows.stack_bytes);
    assert_eq!(
        held.instructions.contains(Instructions::INTEGER_DIVIDE),
        kernel.instructions.contains(Instructions::INTEGER_DIVIDE),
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
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &unproved, &offers, FROM_HOST),
        Placed::Machine(1)
    );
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
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &claimed, &offers, FROM_HOST),
        Placed::Machine(1)
    );

    let proved = Demands {
        steps: 16,
        proven: Attributes::BOUNDED_LOOPS,
        ..Demands::NONE
    };
    assert!(
        proved.met_by(&offers[0]),
        "a walk over the record's own steps is what the kernel is placed on",
    );
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &proved, &offers, FROM_HOST),
        Placed::Machine(0)
    );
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
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &long, &offers, FROM_HOST),
        Placed::Machine(1)
    );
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
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &exact, &offers, FROM_HOST),
        Placed::Machine(0)
    );
}

#[test]
fn a_record_that_reaches_the_host_is_kept_off_bare_ground() {
    let mut linear = vec![0_u8; LINEAR];
    let offers = offered(&mut linear);
    let reaching = Demands {
        needs: Needs::HOST_CALL,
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
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &reaching, &bare, FROM_HOST),
        Placed::Interpreted
    );
}

/// A selection becomes the words this machine's own policy asks for.
///
/// The counterpart of the kernel machine's selection test, and it asserts the
/// difference rather than the sameness: a signed divide has no base eBPF
/// instruction, so the kernel machine refuses it and this one writes it,
/// because the newer instruction set spells it as the unsigned opcode with
/// one in its offset field. What comes out is the shared emitter's words,
/// since the lowering belongs to that crate, under this machine's own policy,
/// which is exactly where the two are supposed to differ.
#[test]
fn a_selection_becomes_the_words_this_machine_alone_may_write() {
    let mut linear = vec![0_u8; LINEAR];
    let user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    let mut registers = [0_u8; STEP_REGISTERS];
    registers[0] = 1;
    registers[1] = 2;
    registers[2] = 3;
    let divided = Step {
        opcode: Opcode::XDiv64S,
        registers: ::polyasm_format::register::named(registers),
        immediate: 0,
        auxiliary: 0,
        target: None,
        callee: None,
        pc: 0,
    };

    let mut emits = [Selected::default(); 1];
    let selected = Emitter::select(&user, divided, &mut emits)
        .expect("a signed divide is selected");
    assert_eq!(selected, 1);

    let mut bytes = [0_u8; 32];
    let written = Emitter::finish(&user, &emits[..selected], &mut bytes)
        .expect("a signed divide is written");
    assert_eq!(written, 2 * INSTRUCTION_BYTES);

    let staged = Insn::new(0xbf, 1, 2, 0, 0);
    let signed = Insn::new(0x3f, 1, 3, 1, 0);
    assert_eq!(&bytes[..INSTRUCTION_BYTES], &staged.bytes());
    assert_eq!(
        &bytes[INSTRUCTION_BYTES..written],
        &signed.bytes(),
        "a signed divide is the unsigned opcode with one in its offset"
    );

    let kernel =
        BpfMachine::<REGISTERS, STEPS>::new(BpfMachineOptions::literal());
    let mut refused = [0_u8; 32];
    assert!(
        Emitter::finish(&kernel, &emits[..selected], &mut refused).is_err(),
        "base eBPF has no signed divide, so the kernel machine refuses it"
    );
}

/// The disassembler these words are checked against.
///
/// `llvm-mc` reading the little-endian eBPF triple, because a claim that
/// these words are eBPF is a claim about what an eBPF decoder makes of them
/// and nothing weaker. A missing disassembler fails the assertion rather
/// than skipping it: an unmade check reported as a pass is the exact trap
/// these tests exist to avoid.
const DISASSEMBLER: &str = "llvm-mc";

/// The triple the disassembler is pointed at.
const TRIPLE: &str = "-triple=bpfel";

/// What the disassembler says about a word outside the instruction set.
///
/// It answers a warning and still exits zero, so the exit status alone would
/// call a refused word a pass. The text is what is read instead.
const REFUSED: &str = "invalid instruction encoding";

/// Answers what LLVM's eBPF disassembler read in one machine's words.
fn disassembled(written: &[Insn]) -> String {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let mut hex = String::new();
    for insn in written {
        for byte in insn.bytes() {
            hex.push_str(&format!("0x{byte:02x} "));
        }
    }
    hex.push('\n');

    let mut child = Command::new(DISASSEMBLER)
        .arg(TRIPLE)
        .arg("-disassemble")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {DISASSEMBLER} for {TRIPLE} and it is \
                 not on this machine ({error}); the claim that these words \
                 are eBPF cannot be checked without it"
            )
        });
    child
        .stdin
        .take()
        .expect("the disassembler reads standard input")
        .write_all(hex.as_bytes())
        .expect("the words reach the disassembler");
    let answer = child.wait_with_output().expect("the disassembler answers");
    let said = String::from_utf8_lossy(&answer.stderr).into_owned();
    assert!(
        !said.contains(REFUSED),
        "the eBPF disassembler refused a word this machine wrote:\n{hex}\n\
         {said}"
    );
    String::from_utf8(answer.stdout).expect("the answer is text")
}

/// Every word a userspace run executes is one an eBPF disassembler reads.
///
/// The fixture above this one asserts that this crate's own runtime reads
/// every word, which is two halves of one tree agreeing. This one asks a
/// decoder written against eBPF and nothing else, over the same body, so a
/// nibble in the wrong half of the register byte names a different register
/// here and a word outside the instruction set is a refusal.
#[test]
fn every_word_a_userspace_run_executes_is_one_an_ebpf_disassembler_reads() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    direct(&mut user);

    let read = disassembled(user.instructions());

    assert!(read.contains("r1 = 42"), "{read}");
    assert!(read.contains("r2 = 1099511627776 ll"), "{read}");
    assert!(read.contains("r3 = r1"), "{read}");
    assert!(read.contains("r7 = *(u64 *)(r6 - 8)"), "{read}");
    assert!(read.contains("*(u64 *)(r6 - 8) = r7"), "{read}");
    assert!(read.contains("if r1 < r2 goto"), "{read}");
    assert!(read.contains("exit"), "{read}");
}

/// The two machines hand the same disassembler the same text.
///
/// The sameness fixture above compares the words this tree wrote with the
/// words this tree wrote. This one compares what an outside decoder made of
/// each, so the claim that one instruction set means one lowering is settled
/// by something that reads eBPF and knows nothing of either machine.
#[test]
fn an_outside_decoder_reads_the_same_text_out_of_both_machines() {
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
        disassembled(kernel.instructions()),
        disassembled(user.instructions())
    );
}
