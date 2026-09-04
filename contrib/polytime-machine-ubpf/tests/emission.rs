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

/// Where a narrow load's fixture puts the byte it reads back.
///
/// Below the frame pointer, which is the one address a record can name
/// without being lent one.
const CELL: i64 = -8;

/// The byte a signed narrow load is pointed at.
///
/// Its top bit is set, which is the whole of what makes the two loads
/// different: a plain load answers this and a sign-extending one answers
/// [`WIDENED_BYTE`]. A byte below `0x80` would make both spellings answer
/// alike and the fixture would pass without reading anything.
///
/// Held at the width a directive carries a constant at, which is the widest
/// PolyASM names, so the fixture states the byte once and never converts it.
const PLANTED_BYTE: u128 = 0xff;

/// What a signed load of [`PLANTED_BYTE`] leaves in the whole register.
///
/// Every bit, because the byte's top bit is set and a sign-extending load
/// fills the fifty-six bits above it with that bit.
const WIDENED_BYTE: u64 = u64::MAX;

/// How the disassembler writes the pointer a sign-extending byte load reads.
///
/// LLVM prints an eBPF load as its pointer type and never as a mnemonic, so
/// this is the whole of what `BPF_MEMSX` looks like from outside: one letter
/// against [`UNSIGNED_BYTE`].
const SIGNED_BYTE: &str = "*(s8 *)";

/// How the disassembler writes the pointer a plain byte load reads.
const UNSIGNED_BYTE: &str = "*(u8 *)";

/// A number whose eight bytes are all different.
///
/// What a byte swap has to be asked with. A probe that repeats a byte is
/// answered identically by a word that reverses and by a word that does
/// nothing, which is exactly the failure the byte-order gate exists for, so
/// the probe is the one thing here that cannot be a round number.
const UNEQUAL_BYTES: u128 = 0x0102_0304_0506_0708;

/// How the disassembler writes the word that reverses on every runtime.
///
/// The fourth revision's `bswap`, which names the reversal itself.
const REVERSES_ANYWHERE: &str = "bswap64";

/// How the disassembler writes the conversion that reverses on this target.
///
/// A conversion names the order the bytes are to be **left in**, so which of
/// the two reverses is the target's own question and never a spelling this
/// fixture may choose. It is asked of
/// [`::polytime_machine_ebpf::consts::LITTLE_ENDIAN_TARGET`], which is what
/// the emitter reads too, so a host that read numbers the other way round
/// would expect the other word here rather than failing.
const fn reverses_here() -> &'static str {
    if ::polytime_machine_ebpf::consts::LITTLE_ENDIAN_TARGET {
        return "be64";
    }
    "le64"
}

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

/// A signed narrow load answers the same number at one word and at three.
///
/// The fixture that runs `BPF_MEMSX`. The instruction set holds three of
/// those words and this runtime refused all three until [`Shape::Load`]
/// carried a sign as well as a width, because a width alone cannot tell the
/// mode that widens by zero from the mode that widens by the value's own top
/// bit.
///
/// Decoding one is not the claim. The claim is the number, so this plants a
/// byte whose top bit is set, reads it back under each policy and holds the
/// two answers against each other and against [`WIDENED_BYTE`]. The long
/// spelling is a plain load and a shift pair, the short one is a single word,
/// and this is what says so the moment the two stop meaning the same thing:
/// a machine widening by zero answers [`PLANTED_BYTE`] and a
/// machine widening the wrong number of bits answers neither.
///
/// The word counts are asserted beside the answers because they are the only
/// difference the policy makes. Were the short spelling never written, both
/// runs would be three words and both would still be right, and the fixture
/// would be measuring nothing.
#[test]
fn a_signed_narrow_load_answers_the_same_number_at_one_word_and_at_three() {
    let policies = [
        UbpfMachineOptions::default(),
        UbpfMachineOptions {
            sign_extending_loads: false,
            ..UbpfMachineOptions::default()
        },
    ];
    let mut answered = Vec::new();
    for options in policies {
        let mut linear = vec![0_u8; LINEAR];
        let mut user =
            UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(&mut linear, options);
        Emitter::open(&mut user, 0).expect("the record opens");
        Emitter::emit_frame_pointer(&mut user, 1).expect("the frame pointer");
        Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 2, PLANTED_BYTE)
            .expect("the byte that is read back");
        Emitter::emit_store(&mut user, tag(Opcode::XStore8O64), 2, 1, CELL)
            .expect("the cell is planted");
        let opened = user.instructions().len();
        Emitter::emit_load(&mut user, tag(Opcode::XLoad8S32O64), 3, 1, CELL)
            .expect("a signed narrow load");
        let words = user.instructions().len() - opened;
        Emitter::emit_return(&mut user).expect("a return");
        Emitter::close(&mut user).expect("the record closes");
        user.enter(0).expect("the record runs");
        answered.push((user.registers()[3], words));
    }
    assert_eq!(
        answered,
        [(WIDENED_BYTE, 1), (WIDENED_BYTE, 3)],
        "one word and three words are one answer at two lengths, and a byte \
         whose top bit is set fills the register above it",
    );
}

/// A byte swap reverses the bytes at either spelling, and the run says so.
///
/// The two spellings are not one answer at two lengths, which is what
/// separates this gate from [`UbpfMachineOptions::sign_extending_loads`].
/// `bswap` names the reversal and reverses on every runtime; `be` and `le`
/// name the order the bytes are to be left in, so each is a reversal on a
/// host that reads numbers the other way and the register handed back
/// unchanged on a host that already reads them that way. What the emitter
/// writes under the lowered gate is therefore the conversion the target does
/// *not* read numbers in, and this fixture is what says that choice was made:
/// the number a run leaves behind, at both policies, is the probe reversed.
///
/// The probe is [`UNEQUAL_BYTES`] and not a round number for the same reason.
/// A word that does nothing answers a palindrome correctly.
#[test]
fn a_byte_swap_reverses_the_bytes_at_either_spelling() {
    let policies = [
        UbpfMachineOptions::default(),
        UbpfMachineOptions {
            byte_swap: false,
            ..UbpfMachineOptions::default()
        },
    ];
    let mut answered = Vec::new();
    for options in policies {
        let mut linear = vec![0_u8; LINEAR];
        let mut user =
            UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(&mut linear, options);
        Emitter::open(&mut user, 0).expect("the record opens");
        Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 1, UNEQUAL_BYTES)
            .expect("the probe");
        Emitter::emit_unary(&mut user, tag(Opcode::Bswap64), 3, 1)
            .expect("a byte swap");
        Emitter::emit_return(&mut user).expect("a return");
        Emitter::close(&mut user).expect("the record closes");
        user.enter(0).expect("the record runs");
        answered.push(user.registers()[3]);
    }
    let Ok(probe) = u64::try_from(UNEQUAL_BYTES) else {
        panic!("the probe does not fit the register it is written into")
    };
    assert_eq!(
        answered,
        [probe.swap_bytes(), probe.swap_bytes()],
        "a byte swap answered something other than the probe reversed, so \
         one of the two spellings is not a reversal on this target"
    );
    assert_ne!(
        probe,
        probe.swap_bytes(),
        "the probe reads the same in both orders, so the assertion above is \
         answered by a word that does nothing"
    );
}

/// Which word a byte swap is spelled with, read out of the disassembler.
///
/// The fixture above reads the number a run left, which is the answer. This
/// one reads the word, from a decoder written against eBPF and not against
/// this tree, because the two spellings differ in what they mean and not only
/// in how long they are: the fixture above would pass on this host with the
/// wrong word written, and the day these words are handed to a big-endian
/// kernel it is this assertion that had to have been true.
#[test]
fn a_byte_swap_is_spelled_with_the_word_that_reverses_on_its_target() {
    let mut written = Vec::new();
    for byte_swap in [true, false] {
        let mut linear = vec![0_u8; LINEAR];
        let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
            &mut linear,
            UbpfMachineOptions {
                byte_swap,
                ..UbpfMachineOptions::default()
            },
        );
        Emitter::open(&mut user, 0).expect("the record opens");
        Emitter::emit_unary(&mut user, tag(Opcode::Bswap64), 0, 1)
            .expect("a byte swap");
        Emitter::emit_return(&mut user).expect("a return");
        Emitter::close(&mut user).expect("the record closes");
        written.push(disassembled(user.instructions()));
    }
    let [reversing, converting] = written.as_slice() else {
        panic!("the two policies did not each answer a text")
    };
    assert!(
        reversing.contains(REVERSES_ANYWHERE),
        "the raised gate wrote something other than the word that reverses \
         on every runtime:\n{reversing}"
    );
    assert!(
        converting.contains(self::reverses_here()),
        "the lowered gate wrote something other than the conversion that \
         reverses on this target:\n{converting}"
    );
    assert!(
        !converting.contains(REVERSES_ANYWHERE),
        "the lowered gate wrote the fourth revision's word after all, which \
         is the word it exists to avoid:\n{converting}"
    );
}

/// The one word a userspace policy writes where the kernel's writes three,
/// read back out of the disassembler.
///
/// The fixture above this one reads the number a run left in a register,
/// which is the answer. This one reads the word, from a decoder written
/// against eBPF and not against this tree, so what is asserted is the
/// instruction the outside world names and never the opcode byte this crate
/// happened to compose.
///
/// The two spellings are told apart by the width the decoder prints and not
/// by a mnemonic. LLVM writes a load as its pointer type, so the whole of the
/// difference between the modes is one letter: [`SIGNED_BYTE`] for the mode
/// that widens by the value's own top bit and [`UNSIGNED_BYTE`] for the mode
/// that widens by zero. That is exactly the field [`Shape::Load`] had to
/// start carrying, which is why it is the thing read here.
#[test]
fn the_short_spelling_of_a_signed_narrow_load_reads_a_signed_byte() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    Emitter::open(&mut user, 0).expect("the record opens");
    Emitter::emit_load(&mut user, tag(Opcode::XLoad8S32O64), 3, 1, CELL)
        .expect("a signed narrow load");
    let short = disassembled(user.instructions());
    assert_eq!(
        user.instructions().len(),
        1,
        "one word says the whole of it"
    );
    assert!(
        short.contains(SIGNED_BYTE) && !short.contains(UNSIGNED_BYTE),
        "a userspace policy reads a signed byte in one word and the \
         disassembler reads {short:?}",
    );

    let mut linear = vec![0_u8; LINEAR];
    let mut kernel = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::as_the_kernel_would(),
    );
    Emitter::open(&mut kernel, 0).expect("the record opens");
    Emitter::emit_load(&mut kernel, tag(Opcode::XLoad8S32O64), 3, 1, CELL)
        .expect("a signed narrow load");
    let long = disassembled(kernel.instructions());
    assert_eq!(kernel.instructions().len(), 3, "a load and a shift pair");
    assert!(
        long.contains(UNSIGNED_BYTE) && !long.contains(SIGNED_BYTE),
        "the kernel policy reads an unsigned byte and widens it afterwards, \
         and the disassembler reads {long:?}",
    );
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
    Emitter::emit_call(&mut user, 1, &[]).expect("a call");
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

/// The demand that every loop be shown to end is the last place the pair
/// differs, and it is read as a plugin the machine names.
///
/// A demand and not a ceiling, which is why it survived when the ceilings
/// went. It is stated as `Capabilities::requires`, because a machine that
/// demands a proof and names nobody to make it is a machine nothing can
/// satisfy: the demand is read against a verdict, and with no plugin asked
/// for the chain is assembled without one and every record is declined with
/// nothing said about which proof is missing. So naming `"loops"` *is* the
/// demand, and there is no second field that could disagree with it.
#[test]
fn the_demand_that_loops_be_bounded_is_the_last_place_the_pair_differs() {
    let kernel =
        BpfMachine::<REGISTERS, STEPS>::new(BpfMachineOptions::default())
            .capabilities();
    let mut linear = vec![0_u8; LINEAR];
    let user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    )
    .capabilities();

    assert!(
        !kernel.requires.is_empty(),
        "a loop the verifier cannot finish walking is why it refuses a body, \
         and the kernel machine names nobody to show that one ends",
    );
    assert!(
        user.requires.is_empty(),
        "a userspace run admits an unbounded loop and stops it while it \
         runs, so it demands no proof that one ends",
    );
    assert!(kernel.checked().is_ok());
    assert!(user.checked().is_ok());
}

/// Holding a userspace run to the kernel's numbers changes only the numbers.
///
/// And reaches only numbers, which is the second half of the claim. The
/// plugin chain a machine names is not a number it holds: `requires` says
/// which proof the loader above this machine wants made, a userspace run has
/// no loader, and no policy this crate offers can conjure one. So the two
/// machines are held to the same `Capabilities` in every field but that one,
/// and that one is asserted apart rather than papered over.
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

    assert_eq!(held.windows.stack_bytes, kernel.windows.stack_bytes);
    assert_eq!(
        held.instructions.contains(Instructions::INTEGER_DIVIDE),
        kernel.instructions.contains(Instructions::INTEGER_DIVIDE),
    );
    assert!(
        held.requires.is_empty() && !kernel.requires.is_empty(),
        "the plugin a machine names is the loader's demand and not a number \
         a policy sets, so no userspace policy reaches it",
    );
    assert_eq!(
        Capabilities {
            ground: kernel.ground,
            heap: kernel.heap,
            requires: kernel.requires,
            windows: kernel.windows,
            ..held
        },
        kernel,
        "what is left over is the ground, the window a run is lent and the \
         proof a loader asks for, which is where the two machines genuinely \
         are not the same thing",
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

/// A long body is placed on the kernel machine like any other.
///
/// No count keeps a body out of a machine here. A ceiling on steps is a
/// check, so it is a plugin's, and what this asserts is that the placement
/// reads nothing else: a body of any length whose loops are proved to end
/// meets what the kernel machine demands.
#[test]
fn a_long_body_is_placed_where_a_short_one_is() {
    let mut linear = vec![0_u8; LINEAR];
    let offers = offered(&mut linear);
    let long = Demands {
        steps: 1 << 20,
        proven: Attributes::BOUNDED_LOOPS,
        ..Demands::NONE
    };

    assert!(long.met_by(&offers[0]));
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &long, &offers, FROM_HOST),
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
        mask: 0,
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

/// The instruction set revision the disassembler is told to read.
///
/// The same revision the kernel machine's fixtures name, and for the same
/// reason: a decoder told nothing decodes for the first revision, which
/// refuses a four-byte atomic exchange this runtime executes and reads a
/// four-byte fetching add as the plain step that answers nothing. Both
/// failures are silent, and the second is the worse one, because a machine
/// that dropped the fetch bit would read identically.
///
/// It matters more here than there. This runtime *executes* what it decodes,
/// so a word the decoder cannot name is a word the pair of machines disagree
/// about, and the whole subject of this file is that they do not.
///
/// The fourth rather than the third, because the third is the kernel
/// machine's revision and this is not the kernel machine. Its policy claims
/// the signed divide and the sign-extending load, both of which are the
/// fourth revision's and neither of which a decoder told the third can name,
/// and it is the revision `vocabulary.rs` beside this file sweeps the
/// whole opcode byte at. Reading the two files at one revision is what makes
/// the census there a statement about the words these fixtures write.
///
/// A word of the third revision reads the same at the fourth: the revisions
/// add spellings and redefine none, which is why
/// [`an_outside_decoder_reads_the_same_text_out_of_both_machines`] still holds
/// the kernel machine's words against this one's through the same decoder.
const REVISION: &str = "-mcpu=v4";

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
        .arg(REVISION)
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

/// Neither machine writes a step naming a file the instruction set has not
/// got, and both refuse the same ones.
///
/// This is the sameness assertion at its sharpest, because the two machines
/// are supposed to differ only in what `Capabilities` states and a register
/// file is not one of the fields they differ in. A userspace run has no
/// verifier above it, so a float constant written into an integer register
/// here would not merely emit a wrong word, it would *execute* one: the run
/// would carry the bit pattern of a double through an integer register and
/// answer with it, and no assertion below the answer would see anything
/// wrong.
///
/// So both are asked and both are held to the same refusal. The integer
/// constant beside them is what keeps the claim from being satisfied by a
/// pair of machines that decline everything.
#[test]
fn neither_machine_writes_a_step_naming_a_file_bpf_has_not_got() {
    let mut kernel =
        BpfMachine::<REGISTERS, STEPS>::new(BpfMachineOptions::literal());
    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );

    Emitter::open(&mut kernel, 0).expect("the kernel record opens");
    Emitter::open(&mut user, 0).expect("the userspace record opens");

    let bits = u128::from(3.5_f64.to_bits());
    let kernel_float =
        Emitter::emit_const(&mut kernel, tag(Opcode::FConst64), 1, bits);
    let user_float =
        Emitter::emit_const(&mut user, tag(Opcode::FConst64), 1, bits);
    let kernel_vector =
        Emitter::emit_move(&mut kernel, tag(Opcode::Vmov), 1, 2);
    let user_vector = Emitter::emit_move(&mut user, tag(Opcode::Vmov), 1, 2);
    let kernel_integer =
        Emitter::emit_const(&mut kernel, tag(Opcode::Xconst64), 1, 1);
    let user_integer =
        Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 1, 1);

    assert_eq!(
        kernel_float.is_err(),
        user_float.is_err(),
        "the two machines share an instruction set, so a float constant is \
         refused by both or by neither"
    );
    assert!(
        kernel_float.is_err(),
        "`FConst64` writes the float file, which neither machine has; a \
         userspace run would carry the bits of a double through an integer \
         register and answer with them"
    );
    assert_eq!(
        kernel_vector.is_err(),
        user_vector.is_err(),
        "a vector move is refused by both or by neither"
    );
    assert!(kernel_vector.is_err(), "`Vmov` names the vector file");
    assert!(
        kernel_integer.is_ok() && user_integer.is_ok(),
        "`Xconst64` names the one file both machines hold, so the refusals \
         above are about the file and not about constants"
    );
}

/// How wide a register file leaves eBPF the four registers a widening
/// multiply builds its partial products in.
///
/// Six. A guest register lands on the eBPF register of the same number and
/// the frame pointer is the tenth, so a file of six leaves four unclaimed,
/// which is exactly what the step asks for and one fewer than a file of seven
/// leaves.
const NARROW_REGISTERS: usize = 6;

/// A conditional move runs, and answers the side its condition names even
/// where the answer lands in one of the sides.
///
/// eBPF has no conditional move, so this is a jump over the side that is not
/// taken, and the order the two sides are written in is the whole of the
/// lowering. Writing the taken side first destroys the other side wherever the
/// destination *is* the other side, which is the ordinary shape of a running
/// minimum, so the fixture directs two selects at exactly that shape and reads
/// back what the runtime left.
///
/// The condition is also chosen against a lowering that narrows it: four
/// thousand million and ninety-six is not zero and its low half is, so a
/// thirty-two-bit test reads it as false.
#[test]
fn a_conditional_move_runs_and_answers_the_side_its_whole_condition_names() {
    /// The value answered when the condition holds.
    const TAKEN: u64 = 5;
    /// The value answered when it does not.
    const LEFT_ALONE: u64 = 9;
    /// A condition that is true and whose low thirty-two bits are all zero.
    const HIGH_BIT_ONLY: u64 = 1 << 32;
    /// What the two aliasing selects hold before either runs.
    const HELD: u64 = 7;

    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    Emitter::open(&mut user, 0).expect("the record opens");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 1, u128::from(TAKEN))
        .expect("the taken side");
    Emitter::emit_const(
        &mut user,
        tag(Opcode::Xconst64),
        2,
        u128::from(LEFT_ALONE),
    )
    .expect("the untaken side");
    Emitter::emit_const(
        &mut user,
        tag(Opcode::Xconst64),
        3,
        u128::from(HIGH_BIT_ONLY),
    )
    .expect("a condition that holds");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 4, 0)
        .expect("a condition that does not");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 6, u128::from(HELD))
        .expect("what one aliasing select holds");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 7, u128::from(HELD))
        .expect("what the other holds");
    Emitter::emit_select(&mut user, tag(Opcode::XSelect64), 0, 3, 1, 2)
        .expect("a select whose condition holds");
    Emitter::emit_select(&mut user, tag(Opcode::XSelect64), 5, 4, 1, 2)
        .expect("a select whose condition does not");
    Emitter::emit_select(&mut user, tag(Opcode::XSelect64), 6, 4, 1, 6)
        .expect("a select answering into its own untaken side");
    Emitter::emit_select(&mut user, tag(Opcode::XSelect64), 7, 3, 1, 7)
        .expect("a select answering over its own untaken side");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the record closes");

    user.enter(0).expect("the record runs");
    assert_eq!(
        user.registers()[0],
        TAKEN,
        "a condition of {HIGH_BIT_ONLY} is not zero, so the select answers \
         {TAKEN}; a machine that tested only its low half read it as false"
    );
    let held = user.registers();
    assert_eq!(
        (held[5], held[6], held[7]),
        (LEFT_ALONE, HELD, TAKEN),
        "the two selects that answer into their own untaken side keep it \
         where the condition is zero and replace it where it is not, which a \
         lowering that wrote the taken side first would have destroyed \
         before it could read it"
    );
}

/// A multiply that accumulates into its own answer runs, and so does one that
/// does not.
///
/// The first is why the directive exists: eBPF arithmetic reads and writes one
/// register, so a multiply directive followed by an add directive would land
/// the product on the addend before the add read it. The second takes a
/// different path through the same method, three instructions instead of four,
/// and the fixture runs both so neither path is only compiled.
#[test]
fn a_multiply_that_accumulates_into_its_own_answer_runs_and_so_does_one_that_does_not()
 {
    /// What the accumulator holds before the step.
    const HELD: u64 = 10;
    /// The left factor.
    const LEFT_FACTOR: u64 = 3;
    /// The right factor.
    const RIGHT_FACTOR: u64 = 4;
    /// What the accumulator holds after the step that reads it.
    const ACCUMULATED: u64 = HELD + LEFT_FACTOR * RIGHT_FACTOR;
    /// What the step that accumulates the first answer comes to.
    const AGAIN: u64 = ACCUMULATED + LEFT_FACTOR * RIGHT_FACTOR;

    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    Emitter::open(&mut user, 0).expect("the record opens");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 0, u128::from(HELD))
        .expect("the accumulator");
    Emitter::emit_const(
        &mut user,
        tag(Opcode::Xconst64),
        1,
        u128::from(LEFT_FACTOR),
    )
    .expect("the left factor");
    Emitter::emit_const(
        &mut user,
        tag(Opcode::Xconst64),
        2,
        u128::from(RIGHT_FACTOR),
    )
    .expect("the right factor");
    Emitter::emit_multiply_add(&mut user, tag(Opcode::Xmadd64), 0, 1, 2, 0)
        .expect("a multiply accumulating into its own answer");
    Emitter::emit_multiply_add(&mut user, tag(Opcode::Xmadd64), 3, 1, 2, 0)
        .expect("a multiply accumulating into another register");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the record closes");

    user.enter(0).expect("the record runs");
    assert_eq!(
        user.registers()[0],
        ACCUMULATED,
        "the step multiplied {LEFT_FACTOR} by {RIGHT_FACTOR} into the \
         register holding {HELD}, and a lowering that let the product land \
         on the addend would have answered {} instead",
        LEFT_FACTOR * RIGHT_FACTOR
    );
    assert_eq!(
        user.registers()[3],
        AGAIN,
        "the step whose answer is neither its addend nor its right operand \
         takes the shorter path through the same method and has to come to \
         the same kind of answer"
    );
}

/// A doubled-width sum carries and a doubled-width difference borrows, both
/// while writing the registers they read.
///
/// eBPF has no carry flag, so both are a jump over an adjustment of the high
/// half, and the two differ in when the comparison is made: after the addition
/// and before the subtraction. Each step here is directed at the same pair of
/// registers it reads its left operand out of, which is what a running
/// hundred-and-twenty-eight-bit accumulator is, so a lowering that wrote
/// either half before it had read every operand answers the other half out of
/// a register it overwrote.
#[test]
fn a_doubled_width_sum_carries_and_a_difference_borrows_while_they_accumulate()
{
    /// A low half with every bit set, so adding anything to it carries.
    const FULL: u64 = u64::MAX;
    /// The high half the sum carries into.
    const HIGH: u64 = 1;
    /// What is added to the low half, and taken from the other one.
    const ONE_AND_TWO: u64 = 3;

    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    Emitter::open(&mut user, 0).expect("the record opens");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 1, u128::from(FULL))
        .expect("a full low half");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 2, u128::from(HIGH))
        .expect("a high half");
    Emitter::emit_const(
        &mut user,
        tag(Opcode::Xconst64),
        3,
        u128::from(ONE_AND_TWO),
    )
    .expect("what is added");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 4, 0)
        .expect("a zero high half");
    Emitter::emit_add_wide(&mut user, tag(Opcode::Xadd128), 1, 2, 1, 2, 3, 4)
        .expect("a doubled-width sum");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 5, 0)
        .expect("an empty low half");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 6, u128::from(HIGH))
        .expect("a high half to borrow from");
    Emitter::emit_add_wide(&mut user, tag(Opcode::Xsub128), 5, 6, 5, 6, 3, 4)
        .expect("a doubled-width difference");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the record closes");

    user.enter(0).expect("the record runs");
    let held = user.registers();
    let summed =
        u128::from(FULL) + (u128::from(HIGH) << 64) + u128::from(ONE_AND_TWO);
    let differed =
        (u128::from(HIGH) << 64).wrapping_sub(u128::from(ONE_AND_TWO));

    assert_eq!(
        (held[1], held[2]),
        (
            u64::try_from(summed & u128::from(u64::MAX)).expect("a low half"),
            u64::try_from(summed >> 64).expect("a high half")
        ),
        "the run's answer is checked against the same sum taken a hundred \
         and twenty-eight bits at a time, which is an oracle this machine \
         had no part in"
    );
    assert_eq!(
        (held[5], held[6]),
        (
            u64::try_from(differed & u128::from(u64::MAX)).expect("a low half"),
            u64::try_from(differed >> 64).expect("a high half")
        ),
        "and the difference against the same difference taken whole"
    );
}

/// A widening multiply runs, and the signed and unsigned spellings answer
/// differently about the same bits.
///
/// eBPF multiplies sixty-four bits into sixty-four, so this is four partial
/// products and the carries between them, and the operands are chosen so that
/// every one of those carries happens: two middle products that each carry,
/// and a middle column that carries into the top. What comes back is checked
/// against the same multiplication done a hundred and twenty-eight bits at a
/// time, which is an oracle this lowering had no part in writing.
#[test]
fn a_widening_multiply_runs_and_reads_the_sign_the_opcode_names() {
    /// The left operand, negative when read as signed.
    const LEFT: u64 = 0xDEAD_BEEF_1234_5678;
    /// The right operand, also negative when read as signed.
    const RIGHT: u64 = 0xFEED_FACE_9ABC_DEF0;

    let mut linear = vec![0_u8; LINEAR];
    let mut user = UbpfMachine::<NARROW_REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    );
    Emitter::open(&mut user, 0).expect("the record opens");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 1, u128::from(LEFT))
        .expect("the left operand");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 2, u128::from(RIGHT))
        .expect("the right operand");
    Emitter::emit_multiply_wide(
        &mut user,
        tag(Opcode::Xwidemul64U),
        3,
        4,
        1,
        2,
    )
    .expect("an unsigned widening multiply");
    Emitter::emit_multiply_wide(
        &mut user,
        tag(Opcode::Xwidemul64S),
        5,
        0,
        1,
        2,
    )
    .expect("a signed widening multiply");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the record closes");

    user.enter(0).expect("the record runs");
    let held = user.registers();
    let unsigned = u128::from(LEFT) * u128::from(RIGHT);
    let signed =
        i128::from(LEFT.cast_signed()) * i128::from(RIGHT.cast_signed());
    let signed = signed.cast_unsigned();

    assert_eq!(
        (held[3], held[4]),
        (
            u64::try_from(unsigned & u128::from(u64::MAX)).expect("a low half"),
            u64::try_from(unsigned >> 64).expect("a high half")
        ),
        "the unsigned product is checked against the same multiplication \
         done whole"
    );
    assert_eq!(
        (held[5], held[0]),
        (
            u64::try_from(signed & u128::from(u64::MAX)).expect("a low half"),
            u64::try_from(signed >> 64).expect("a high half")
        ),
        "and the signed one against the same bits multiplied as signed, \
         which differs from the unsigned answer only in the upper half"
    );
}

/// A widening multiply is refused where the guest file leaves too few
/// registers, and the refusal says how many are missing.
///
/// A guest register lands on the eBPF register of the same number, so what is
/// spare is what the file does not claim. Four partial products and the
/// carries between them need four spare registers; a file of eight leaves two.
/// The refusal is the honest answer, and a machine that emitted anyway would
/// have built the product out of registers the guest holds.
#[test]
fn a_widening_multiply_is_refused_where_the_file_leaves_too_few_registers() {
    let mut wide = vec![0_u8; LINEAR];
    let mut eight = UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut wide,
        UbpfMachineOptions::default(),
    );
    Emitter::open(&mut eight, 0).expect("the record opens");
    let refused = Emitter::emit_multiply_wide(
        &mut eight,
        tag(Opcode::Xwidemul64U),
        3,
        4,
        1,
        2,
    );

    let mut narrow = vec![0_u8; LINEAR];
    let mut six = UbpfMachine::<NARROW_REGISTERS, STEPS, DEPTH>::new(
        &mut narrow,
        UbpfMachineOptions::default(),
    );
    Emitter::open(&mut six, 0).expect("the record opens");
    let written = Emitter::emit_multiply_wide(
        &mut six,
        tag(Opcode::Xwidemul64U),
        3,
        4,
        1,
        2,
    );

    assert!(
        refused.is_err(),
        "a file of {REGISTERS} leaves eBPF two spare registers and the step \
         needs four, so it is refused rather than built out of registers the \
         guest holds"
    );
    assert!(
        written.is_ok(),
        "a file of {NARROW_REGISTERS} leaves exactly four, which is what the \
         step asks for, so the refusal above is about the count and not about \
         the step"
    );
}
