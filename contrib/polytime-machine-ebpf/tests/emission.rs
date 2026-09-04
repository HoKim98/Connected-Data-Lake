//! What this machine writes, asserted instruction for instruction.
//!
//! Nothing here reads a clock. A machine that emits eBPF is right or wrong
//! about the words it wrote, and how long it took to be right says nothing
//! about either this machine or the kernel that would run them. Every fixture
//! below is named for the shape it exercises: a step that writes its own
//! right operand, a transfer over a landing not yet seen, a reservation past
//! the frame. Nothing here names a harness or a workload.
//!
//! # What an outside tool says about these words, and where that stops
//!
//! Most fixtures below read the fields this crate filled in, which is a
//! reading of this crate by itself. Two fixtures at the end go outside it.
//!
//! [`disassembled`] hands the emitted words to LLVM's eBPF disassembler and
//! asserts on the instructions it names. That covers the opcode byte, the
//! two register nibbles, the offset and the immediate of every word, because
//! a wrong nibble is a different register in the text and a word outside the
//! instruction set is an invalid encoding the disassembler says so about.
//!
//! The kernel verifier says more, and it is reached. `bpf()` is restricted to a
//! privileged uid on this kernel, and `sudo -n` needs no password here, so the
//! three fixtures at the end wrap what this machine wrote in the smallest
//! object a loader takes and hand it to `bpftool prog load`. What comes back is
//! the verifier's own log. That is a different claim from the disassembler's:
//! `llvm-mc` says the words decode, and the verifier says the program may run.
//! That every access lands in memory the kernel lent, that the answer register
//! is written before it is read, and that every loop ends.
//!
//! An earlier reading of this stopped at the `EPERM` an unprivileged uid gets
//! and wrote the ceiling down as privilege that could not be had. It could be
//! had. The ceiling is neither a missing tool nor a permission this machine
//! withholds; it is a command nobody had run.

use ::polyasm_format::{
    executable::Opcode,
    ir::{STEP_REGISTERS, Step},
    register::Register,
};
use ::polytime_core::{
    capability::{Arch, Ground, Instructions},
    environment::Environment,
};
use ::polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, Emitter, INSTRUCTION_BYTES, Insn,
    MAX_STACK_BYTES, Selected,
    consts::{ALU64, OP_DIV, SIGNED, SOURCE_REGISTER},
};
use ::wasm_direct_core::primitive::UnsignedPrimitive;

/// The callee-saved set a fixture frame preserves.
///
/// Empty: these bodies open a frame for their locals and save no
/// register, which is the plain `PushFrame` PolyASM spells.
/// The symbol binding and type a loader looks for to find a program.
///
/// A global function, which ELF spells as the binding in the upper nibble and
/// the type in the lower one. Named so the byte says what it selects instead
/// of standing in the table as a number.
const SYMBOL_GLOBAL_FUNCTION: u8 = 0x12;

const SAVES_NOTHING: u32 = 0;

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

/// This machine states no ceiling and holds a program to none.
///
/// A ceiling on how many instructions a body holds is a check, so it is a
/// plugin's and never a field of this machine's. What this asserts is that
/// nothing here refuses on a count: eight constants are written and every one
/// of them is taken.
#[test]
fn a_program_is_held_to_no_ceiling_this_machine_states() {
    let mut machine =
        Box::new(BpfMachine::<8, 256>::new(BpfMachineOptions::default()));
    Emitter::open(&mut machine, 0).expect("the record opens");
    (0..8)
        .try_for_each(|register| {
            Emitter::emit_const(
                &mut machine,
                tag(Opcode::Xconst64),
                register,
                1,
            )
        })
        .expect("a run under no ceiling has none to reach");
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
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 5)
        .expect("a constant is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].opcode, 0xb7);
    assert_eq!(written[0].destination(), 1);
    assert_eq!(written[0].immediate, 5);
}

#[test]
fn writes_a_wide_constant_as_the_two_slots_the_kernel_reads() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_const(
        &mut machine,
        tag(Opcode::Xconst64),
        2,
        0x0123_4567_89ab_cdef,
    )
    .expect("a constant is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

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
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_binary(&mut machine, tag(Opcode::Xadd64), 1, 1, 2)
        .expect("a step is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].opcode, 0x0f);
    assert_eq!(written[0].destination(), 1);
    assert_eq!(written[0].source(), 2);
}

#[test]
fn stages_a_step_whose_destination_is_neither_operand() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_binary(&mut machine, tag(Opcode::Xsub64), 3, 1, 2)
        .expect("a step is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    assert_eq!(opcodes(machine.instructions()), [0xbf, 0x1f]);
}

#[test]
fn reads_a_commuting_step_the_other_way_round_rather_than_staging_it() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_binary(&mut machine, tag(Opcode::Xadd64), 2, 1, 2)
        .expect("a step is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].destination(), 2);
    assert_eq!(written[0].source(), 1);
}

#[test]
fn stages_a_non_commuting_step_that_writes_its_own_right_operand() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_binary(&mut machine, tag(Opcode::Xsub64), 2, 1, 2)
        .expect("a step is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    assert_eq!(opcodes(machine.instructions()), [0xbf, 0x1f, 0xbf]);
}

#[test]
fn refuses_a_non_commuting_step_when_the_guest_file_leaves_no_scratch() {
    let mut machine = full();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_binary(&mut machine, tag(Opcode::Xsub64), 2, 1, 2)
            .is_err()
    );
}

#[test]
fn writes_a_comparison_as_the_three_step_run_a_branch_only_machine_needs() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_binary(&mut machine, tag(Opcode::Xeq64), 3, 1, 2)
        .expect("a comparison is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(opcodes(written), [0xb7, 0x1d, 0xb7]);
    assert_eq!(written[0].immediate, 1);
    assert_eq!(written[1].offset, 1);
    assert_eq!(written[2].immediate, 0);
}

#[test]
fn refuses_a_comparison_when_it_was_told_not_to_synthesise_one() {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions::literal()));
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_binary(&mut machine, tag(Opcode::Xeq64), 3, 1, 2)
            .is_err()
    );
}

#[test]
fn folds_an_immediate_into_the_instruction_that_carries_one() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_binary_constant(
        &mut machine,
        tag(Opcode::Xadd64U32),
        1,
        1,
        16,
    )
    .expect("a folded step is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].opcode, 0x07);
    assert_eq!(written[0].immediate, 16);
}

#[test]
fn widens_a_signed_narrow_load_with_the_two_shifts_it_costs() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_load(&mut machine, tag(Opcode::XLoad8S32O64), 1, 2, 4)
        .expect("a load is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(opcodes(written), [0x71, 0x67, 0xc7]);
    assert_eq!(written[0].offset, 4);
    assert_eq!(written[1].immediate, 56);
    assert_eq!(written[2].immediate, 56);
}

#[test]
fn writes_an_unsigned_load_as_one_instruction() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_load(&mut machine, tag(Opcode::XLoad64LeO64), 1, 2, -8)
        .expect("a load is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].opcode, 0x79);
    assert_eq!(written[0].offset, -8);
}

#[test]
fn writes_a_store_with_the_base_as_its_destination() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_store(&mut machine, tag(Opcode::XStore32LeO64), 1, 2, 12)
        .expect("a store is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written[0].opcode, 0x63);
    assert_eq!(written[0].destination(), 2);
    assert_eq!(written[0].source(), 1);
    assert_eq!(written[0].offset, 12);
}

#[test]
fn measures_a_transfer_in_slots_from_the_instruction_after_it() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_label(&mut machine, 0).expect("a label is refused");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 0)
        .expect("a constant is refused");
    Emitter::emit_jump(&mut machine, 0).expect("a transfer is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written[1].opcode, 0x05);
    assert_eq!(written[1].offset, -2);
}

#[test]
fn writes_a_forward_transfer_once_its_landing_is_known() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXeq64), 1, 2, 0, 2)
        .expect("a branch is refused");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 3, 7)
        .expect("a constant is refused");
    Emitter::emit_label(&mut machine, 2).expect("a label is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written[0].opcode, 0x1d);
    assert_eq!(written[0].offset, 1);
}

#[test]
fn writes_a_folded_branch_against_its_own_immediate() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXslt64I32), 1, 0, -3, 1)
        .expect("a branch is refused");
    Emitter::emit_label(&mut machine, 1).expect("a label is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written[0].opcode, 0xc5);
    assert_eq!(written[0].immediate, -3);
    assert_eq!(written[0].offset, 0);
}

#[test]
fn refuses_a_transfer_to_a_step_that_was_never_marked() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_jump(&mut machine, 9).expect("a transfer is refused");
    assert!(Emitter::close(&mut machine).is_err());
}

#[test]
fn reads_the_frame_pointer_out_of_the_register_that_holds_it() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_frame_pointer(&mut machine, 1).expect("a read is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(written[0].opcode, 0xbf);
    assert_eq!(written[0].source(), 10);
}

#[test]
fn reserves_a_frame_without_writing_an_instruction() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_frame_open(&mut machine, 64, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::emit_frame_close(&mut machine, 64, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    assert_eq!(machine.instructions().len(), 1);
    assert_eq!(machine.opened()[0].frame_bytes, 64);
}

#[test]
fn refuses_a_frame_larger_than_the_window_the_verifier_gives() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_frame_open(
            &mut machine,
            MAX_STACK_BYTES + 1,
            SAVES_NOTHING
        )
        .is_err()
    );
}

#[test]
fn writes_a_refusal_as_a_status_and_an_exit() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_trap(&mut machine, 3, 40).expect("a refusal is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let written = machine.instructions();
    assert_eq!(opcodes(written), [0xb7, 0x95]);
    assert_eq!(written[0].destination(), 0);
    assert_eq!(written[0].immediate, 3);
}

#[test]
fn writes_a_host_call_as_a_helper_number_and_a_record_call_as_a_pseudo_call() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_host_call(&mut machine, 6).expect("a host call is refused");
    Emitter::emit_call(&mut machine, 2, &[]).expect("a call is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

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
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(Emitter::emit_call_indirect(&mut machine, 1).is_err());
    assert!(
        Emitter::emit_vector(&mut machine, tag(Opcode::VAddI8x16), 1, 2, 3)
            .is_err()
    );
    assert!(Emitter::emit_memory(&mut machine, 0, 1, 2, 3).is_err());
    assert!(
        Emitter::emit_binary(&mut machine, tag(Opcode::XDiv64S), 1, 1, 2)
            .is_err()
    );
    assert!(
        Emitter::emit_binary(&mut machine, tag(Opcode::Xrotl64), 1, 1, 2)
            .is_err()
    );
    assert!(
        Emitter::emit_load(&mut machine, tag(Opcode::XLoad64BeO32), 1, 2, 0)
            .is_err()
    );
    assert_eq!(
        Emitter::emit_memory_constant(&mut machine, 0, 1, 2, 8)
            .expect("a decision is refused"),
        false
    );
}

#[test]
fn answers_a_signed_divide_only_when_it_was_told_its_kernel_carries_one() {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions {
        signed_division: true,
        ..BpfMachineOptions::literal()
    }));
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_binary(&mut machine, tag(Opcode::XDiv64S), 1, 1, 2)
        .expect("a divide is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    assert!(
        machine
            .capabilities()
            .instructions
            .contains(Instructions::INTEGER_DIVIDE)
    );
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
    assert!(!capabilities.instructions.contains(Instructions::FLOATING));
    assert!(!capabilities.instructions.contains(Instructions::VECTOR128));
    assert!(
        !capabilities
            .instructions
            .contains(Instructions::BULK_MEMORY)
    );
    assert!(
        !capabilities
            .instructions
            .contains(Instructions::INTEGER_DIVIDE)
    );
    assert!(
        capabilities
            .instructions
            .contains(Instructions::FUSED_BRANCH)
    );
    assert!(
        capabilities
            .instructions
            .contains(Instructions::FOLD_IMMEDIATE)
    );
    assert_eq!(capabilities.held_registers, 10);
    assert_eq!(capabilities.windows.linear_bytes, 0);
    assert_eq!(capabilities.windows.stack_bytes, u64::from(MAX_STACK_BYTES));
    capabilities
        .checked()
        .expect("this machine answered a geometry that cannot hold");
}

#[test]
fn refuses_a_guest_register_the_machine_has_nowhere_to_put() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 9, 0).is_err()
    );
}

#[test]
fn answers_each_record_the_slots_it_took() {
    let mut machine = narrow();
    for record in 0..3 {
        Emitter::open(&mut machine, record).expect("a record refused to open");
        Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 1)
            .expect("a constant is refused");
        Emitter::emit_return(&mut machine).expect("a return is refused");
        let bytes =
            Emitter::close(&mut machine).expect("a record refused to close");
        assert_eq!(bytes, 16);
    }
    assert_eq!(machine.opened().len(), 3);
    assert_eq!(machine.record(1).map(<[Insn]>::len), Some(2));
}

/// A selection becomes the words its opcodes name, transfers resolved.
///
/// The one test that goes through the pair the design names, `select` then
/// `finish`, where every other goes through the directives. It pins the two
/// things that make eBPF's road differ from PolyASM's own. An instruction is
/// a fixed
/// sixty-four-bit word, so a transfer's reach counts *slots* and not bytes;
/// and the tail it patches is the instruction's `offset` field and not an
/// immediate. `finish` resolves that reach from the selection alone, with no
/// map handed to it beside the emits.
#[test]
fn a_selection_becomes_words_with_its_transfers_resolved() {
    let machine = Narrow::new(BpfMachineOptions::literal());
    let returned = Step {
        opcode: Opcode::Ret,
        registers: [Register::ZERO; STEP_REGISTERS],
        immediate: 0,
        auxiliary: 0,
        mask: 0,
        target: None,
        callee: None,
        pc: 0,
    };
    let jumped = Step {
        opcode: Opcode::Jump,
        registers: [Register::ZERO; STEP_REGISTERS],
        immediate: 0,
        auxiliary: 0,
        mask: 0,
        target: Some(0),
        callee: None,
        pc: 1,
    };

    let mut emits = [Selected::default(); 2];
    let first = Emitter::select(&machine, returned, &mut emits)
        .expect("a return is selected");
    assert_eq!(first, 1);
    let second = Emitter::select(&machine, jumped, &mut emits[first..])
        .expect("a jump is selected");
    assert_eq!(second, 1);

    let mut bytes = [0_u8; 32];
    let written =
        Emitter::finish(&machine, &emits[..first + second], &mut bytes)
            .expect("a selection is written");
    assert_eq!(written, 2 * INSTRUCTION_BYTES);

    let exit = Insn::new(0x95, 0, 0, 0, 0);
    let back = Insn::new(0x05, 0, 0, -2, 0);
    assert_eq!(&bytes[..INSTRUCTION_BYTES], &exit.bytes());
    assert_eq!(
        &bytes[INSTRUCTION_BYTES..written],
        &back.bytes(),
        "the jump reaches back over the exit, counting slots"
    );
}

/// The disassembler this crate's emitted words are checked against.
///
/// `llvm-mc` reading the little-endian eBPF triple, because a claim that
/// these words are eBPF is a claim about what an eBPF decoder makes of them
/// and nothing weaker. A missing disassembler fails the assertion rather
/// than skipping it: an unmade check reported as a pass is the exact trap
/// these tests exist to avoid.
const DISASSEMBLER: &str = "llvm-mc";

/// The triple the disassembler is pointed at.
///
/// Little-endian, which is the byte order [`Insn::bytes`] writes.
const TRIPLE: &str = "-triple=bpfel";

/// The instruction set revision the disassembler is told to read.
///
/// # A decoder told nothing decodes for the first revision
///
/// This stood without it, and a judge reading an older instruction set than
/// the one under test is a judge that agrees with whatever it cannot see. Two
/// things went wrong at once and both are silent.
///
/// It **refuses words that are correct**. A four-byte atomic exchange and a
/// four-byte compare-and-swap arrived in the third revision, so the first
/// revision's decoder answers `invalid instruction encoding` for two words
/// eBPF has had for years. A fixture reading that would report a fault in
/// this machine that is a fault in how the decoder is called.
///
/// And it **accepts words that are wrong**. A four-byte *fetching* add comes
/// back as the plain `lock ... +=` that answers nothing, because the bit
/// saying the value the cell held is returned is not a bit the first revision
/// knows to look at. Two different words, one text: a machine that dropped the
/// fetch bit entirely would read identically here.
///
/// So the revision is named. It is the one whose instructions this machine
/// writes, and naming it is what makes the disassembler a judge of them
/// rather than of an older set they happen to overlap.
const REVISION: &str = "-mcpu=v3";

/// What the disassembler says about a word outside the instruction set.
///
/// It answers a warning and still exits zero, so the exit status alone would
/// call a refused word a pass. The text is what is read instead.
const REFUSED: &str = "invalid instruction encoding";

/// Answers what LLVM's eBPF disassembler read in one machine's words.
///
/// The words are handed over as hex on standard input and decoded to text,
/// so the assertion is exactly "an eBPF decoder reads these" and never "the
/// kernel would run these", which is a claim this account cannot make.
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

/// Every word this machine writes is one an eBPF disassembler reads back.
///
/// The body carries the shapes whose encoding a decoder can disagree with:
/// a narrow constant and a wide one, a register step and a folded one, an
/// access at either sign of offset, a conditional transfer over a landing
/// and an exit. What is asserted is the text the decoder answered, so a
/// register nibble written into the wrong half names a different register
/// here and a word outside the instruction set is a refusal.
///
/// The four-byte store reads back as `w2` and not `r2`. That is the same
/// register, named at the width the instruction actually moves, and it is a
/// distinction the decoder only draws once it is told which instruction set
/// revision to read. Told nothing it says `r2` for both widths, which is one
/// more thing this fixture could not have seen.
#[test]
fn every_word_this_machine_writes_is_one_an_ebpf_disassembler_reads() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 5)
        .expect("a constant is refused");
    Emitter::emit_const(
        &mut machine,
        tag(Opcode::Xconst64),
        2,
        0x0123_4567_89ab_cdef,
    )
    .expect("a wide constant is refused");
    Emitter::emit_binary(&mut machine, tag(Opcode::Xadd64), 1, 1, 2)
        .expect("a step is refused");
    Emitter::emit_binary_constant(
        &mut machine,
        tag(Opcode::Xadd64U32),
        1,
        1,
        16,
    )
    .expect("a folded step is refused");
    Emitter::emit_load(&mut machine, tag(Opcode::XLoad64LeO64), 3, 2, -8)
        .expect("a load is refused");
    Emitter::emit_store(&mut machine, tag(Opcode::XStore32LeO64), 2, 3, 12)
        .expect("a store is refused");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXeq64), 1, 2, 0, 7)
        .expect("a branch is refused");
    Emitter::emit_label(&mut machine, 7).expect("a landing is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let read = disassembled(machine.instructions());

    assert!(read.contains("r1 = 5"), "{read}");
    assert!(read.contains("r2 = 81985529216486895 ll"), "{read}");
    assert!(read.contains("r1 += r2"), "{read}");
    assert!(read.contains("r3 = *(u64 *)(r2 - 8)"), "{read}");
    assert!(read.contains("*(u32 *)(r3 + 12) = w2"), "{read}");
    assert!(read.contains("if r1 == r2 goto"), "{read}");
    assert!(read.contains("exit"), "{read}");
}

/// The tool the kernel verifier is reached through.
const LOADER: &str = "bpftool";

/// The tool that raises this account to one the `bpf()` syscall answers.
///
/// `bpf()` is restricted to a privileged uid on this kernel, which is a fact
/// about the account and not about the tool: `bpftool` is installed and
/// answers, and `sudo -n` needs no password here. An earlier reading of this
/// stopped at the `EPERM` an unprivileged uid gets and wrote the ceiling down
/// as privilege that could not be had. It could.
const ELEVATOR: &str = "sudo";

/// Where a loaded program is pinned while the verifier's answer is read.
///
/// `bpftool prog load` wants somewhere on `bpffs` to pin what it loaded, and
/// the load is the whole of what is being asked (nothing here runs the
/// program), so the pin is removed again as soon as the answer is in hand.
const PIN_DIRECTORY: &str = "/sys/fs/bpf";

/// The section name that tells the loader which kind of program these words
/// are.
///
/// `socket`, because a socket filter is the least the verifier will grant and
/// so the least that has to be true of a body for its answer to be about the
/// words alone, with no privilege the program type wanted in it.
const PROGRAM_SECTION: &[u8] = b"socket";

/// The name the one global symbol in a wrapped object carries.
const PROGRAM_SYMBOL: &[u8] = b"prog";

/// How many bytes one ELF header and one section header each take.
const HEADER_BYTES: u64 = 64;

/// How many bytes one symbol table entry takes.
const SYMBOL_BYTES: u64 = 24;

/// The machine an eBPF object names.
const MACHINE_BPF: u16 = 247;

/// Wraps emitted words in the smallest relocatable object a loader accepts.
///
/// The loader reads ELF and this machine writes instructions, so something has
/// to stand between them. What is written here is the least that is: a program
/// section holding the words verbatim, a `license` section, and one global
/// function symbol naming the program. Nothing is added to the words
/// themselves, which is the point, the verifier's answer has to be about what
/// this machine wrote and not about a prologue a wrapper supplied.
fn wrapped(written: &[Insn]) -> Vec<u8> {
    let mut words = Vec::new();
    for insn in written {
        words.extend_from_slice(&insn.bytes());
    }
    let license = b"GPL\0";

    let mut names = vec![0_u8];
    let named = |text: &[u8], names: &mut Vec<u8>| -> u32 {
        let at = u32::try_from(names.len()).expect("a short name table");
        names.extend_from_slice(text);
        names.push(0);
        at
    };
    let shstrtab_name = named(b".shstrtab", &mut names);
    let strtab_name = named(b".strtab", &mut names);
    let symtab_name = named(b".symtab", &mut names);
    let program_name = named(PROGRAM_SECTION, &mut names);
    let license_name = named(b"license", &mut names);

    let mut strtab = vec![0_u8];
    let symbol_name = u32::try_from(strtab.len()).expect("a short name table");
    strtab.extend_from_slice(PROGRAM_SYMBOL);
    strtab.push(0);

    let mut symtab = vec![0_u8; usize::try_from(SYMBOL_BYTES).expect("a size")];
    symtab.extend_from_slice(&symbol_name.to_le_bytes());
    symtab.push(SYMBOL_GLOBAL_FUNCTION);
    symtab.push(0);
    symtab.extend_from_slice(&1_u16.to_le_bytes());
    symtab.extend_from_slice(&0_u64.to_le_bytes());
    symtab.extend_from_slice(
        &u64::try_from(words.len())
            .expect("a short program")
            .to_le_bytes(),
    );

    let mut body = Vec::new();
    let place = |bytes: &[u8], align: u64, body: &mut Vec<u8>| -> u64 {
        let mut at =
            HEADER_BYTES + u64::try_from(body.len()).expect("a short object");
        while at % align != 0 {
            body.push(0);
            at += 1;
        }
        body.extend_from_slice(bytes);
        at
    };
    let program_at = place(&words, 8, &mut body);
    let license_at = place(license, 1, &mut body);
    let symtab_at = place(&symtab, 8, &mut body);
    let strtab_at = place(&strtab, 1, &mut body);
    let names_at = place(&names, 1, &mut body);
    let mut sections_at =
        HEADER_BYTES + u64::try_from(body.len()).expect("a short object");
    while sections_at % 8 != 0 {
        body.push(0);
        sections_at += 1;
    }

    let mut object = Vec::new();
    object.extend_from_slice(b"\x7fELF");
    object.extend_from_slice(&[2, 1, 1, 0]);
    object.extend_from_slice(&[0; 8]);
    object.extend_from_slice(&1_u16.to_le_bytes());
    object.extend_from_slice(&MACHINE_BPF.to_le_bytes());
    object.extend_from_slice(&1_u32.to_le_bytes());
    object.extend_from_slice(&0_u64.to_le_bytes());
    object.extend_from_slice(&0_u64.to_le_bytes());
    object.extend_from_slice(&sections_at.to_le_bytes());
    object.extend_from_slice(&0_u32.to_le_bytes());
    object.extend_from_slice(
        &u16::try_from(HEADER_BYTES).expect("a header").to_le_bytes(),
    );
    object.extend_from_slice(&0_u16.to_le_bytes());
    object.extend_from_slice(&0_u16.to_le_bytes());
    object.extend_from_slice(
        &u16::try_from(HEADER_BYTES).expect("a header").to_le_bytes(),
    );
    object.extend_from_slice(&6_u16.to_le_bytes());
    object.extend_from_slice(&5_u16.to_le_bytes());
    object.append(&mut body);

    let section = |name: u32,
                   kind: u32,
                   flags: u64,
                   at: u64,
                   size: u64,
                   link: u32,
                   info: u32,
                   align: u64,
                   entry: u64,
                   object: &mut Vec<u8>| {
        object.extend_from_slice(&name.to_le_bytes());
        object.extend_from_slice(&kind.to_le_bytes());
        object.extend_from_slice(&flags.to_le_bytes());
        object.extend_from_slice(&0_u64.to_le_bytes());
        object.extend_from_slice(&at.to_le_bytes());
        object.extend_from_slice(&size.to_le_bytes());
        object.extend_from_slice(&link.to_le_bytes());
        object.extend_from_slice(&info.to_le_bytes());
        object.extend_from_slice(&align.to_le_bytes());
        object.extend_from_slice(&entry.to_le_bytes());
    };
    let length = |bytes: &[u8]| u64::try_from(bytes.len()).expect("a length");
    section(0, 0, 0, 0, 0, 0, 0, 0, 0, &mut object);
    section(
        program_name,
        1,
        0x6,
        program_at,
        length(&words),
        0,
        0,
        8,
        0,
        &mut object,
    );
    section(
        license_name,
        1,
        0x3,
        license_at,
        length(license),
        0,
        0,
        1,
        0,
        &mut object,
    );
    section(
        symtab_name,
        2,
        0,
        symtab_at,
        length(&symtab),
        4,
        1,
        8,
        SYMBOL_BYTES,
        &mut object,
    );
    section(
        strtab_name,
        3,
        0,
        strtab_at,
        length(&strtab),
        0,
        0,
        1,
        0,
        &mut object,
    );
    section(
        shstrtab_name,
        3,
        0,
        names_at,
        length(&names),
        0,
        0,
        1,
        0,
        &mut object,
    );
    object
}

/// Answers what the kernel verifier said about one machine's words.
///
/// The words are wrapped, written out, and handed to `bpftool prog load`
/// under `sudo -n`. What comes back is the verifier's own log, which names
/// the instruction it stopped at and why, so a refusal is reported in the
/// verifier's words and never paraphrased. A missing tool fails the
/// assertion rather than skipping it.
fn verified(written: &[Insn], named: &str) -> std::process::Output {
    use std::process::Command;

    let path = std::env::temp_dir().join(format!("polytime-{named}.o"));
    std::fs::write(&path, wrapped(written)).expect("the object reaches a file");
    let pin = format!("{PIN_DIRECTORY}/polytime_{named}");
    assert!(
        unpinned(&pin),
        "{pin} stands from an earlier run and this machine cannot clear it, \
         so the load below would fail on the pin and read as the verifier \
         refusing words it never saw",
    );
    let answer = Command::new(ELEVATOR)
        .arg("-n")
        .arg(LOADER)
        .arg("prog")
        .arg("load")
        .arg(&path)
        .arg(&pin)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {ELEVATOR} and {LOADER} and one of them \
                 is not on this machine ({error}); the claim that the kernel \
                 verifier accepts these words cannot be checked without both"
            )
        });
    assert!(
        unpinned(&pin),
        "{pin} stands after this assertion and the next run of it would load \
         onto a pin it did not make",
    );
    answer
}

/// Clears one pin and answers whether it is gone.
///
/// `rm -f` answers success over a pin that stands and over one that stands
/// nowhere, so a true answer settles the question on its own and a second
/// reading of the pin's presence adds nothing. A false answer names an
/// elevator this machine holds none of or a pin it may not remove, and the
/// load beside this then reports the pin under the name of the words.
fn unpinned(pin: &str) -> bool {
    std::process::Command::new(ELEVATOR)
        .args(["-n", "rm", "-f", pin])
        .output()
        .is_ok_and(|answer| answer.status.success())
}

/// Directs a body that cuts a frame, stores into it and reads it back.
///
/// The shape the verifier has the most to say about: a frame pointer taken
/// into a guest register, a store through that register at a negative
/// displacement, and a load back from the same place.
fn frame_body(machine: &mut Narrow) {
    Emitter::open(machine, 0).expect("a record refused to open");
    Emitter::emit_frame_open(machine, 16, SAVES_NOTHING).expect("a frame");
    Emitter::emit_frame_pointer(machine, 1).expect("a frame pointer");
    Emitter::emit_const(machine, tag(Opcode::Xconst64), 2, 7)
        .expect("a constant is refused");
    Emitter::emit_store(machine, tag(Opcode::XStore64LeO64), 2, 1, -8)
        .expect("a store is refused");
    Emitter::emit_load(machine, tag(Opcode::XLoad64LeO64), 3, 1, -8)
        .expect("a load is refused");
    Emitter::emit_frame_close(machine, 16, SAVES_NOTHING).expect("a frame");
    Emitter::emit_const(machine, tag(Opcode::Xconst64), 0, 0)
        .expect("a constant is refused");
    Emitter::emit_return(machine).expect("a return is refused");
    Emitter::close(machine).expect("a record refused to close");
}

/// A frame this machine cut is stack the kernel verifier admits.
///
/// This is the assertion the disassembler cannot make. `llvm-mc` says the
/// words decode; the verifier says the program may run, and for a frame that
/// means the store lands inside the 512 bytes the kernel lends and the load
/// reads a slot something wrote. Both are decided here and nowhere else in
/// this crate.
#[test]
fn a_frame_this_machine_cut_is_stack_the_kernel_verifier_admits() {
    let mut machine = narrow();
    frame_body(&mut machine);

    let answer = verified(machine.instructions(), "frame");
    assert!(
        answer.status.success(),
        "the kernel verifier refused a frame this machine cut:\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// A loop this machine closed is one the kernel verifier proves ends.
///
/// Termination is the verifier's own question and it is asked of a backward
/// branch, so a body that reaches back is what has to be handed over. What
/// passing means here is that the verifier walked every state the loop
/// reaches and ran out of neither states nor patience.
#[test]
fn a_loop_this_machine_closed_is_one_the_kernel_verifier_proves_ends() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 0)
        .expect("a constant is refused");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 2, 10)
        .expect("a constant is refused");
    Emitter::emit_label(&mut machine, 2).expect("a landing is refused");
    Emitter::emit_binary_constant(
        &mut machine,
        tag(Opcode::Xadd64U32),
        1,
        1,
        1,
    )
    .expect("a folded step is refused");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXslt64), 1, 2, 0, 2)
        .expect("a branch is refused");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 0, 0)
        .expect("a constant is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let answer = verified(machine.instructions(), "loop");
    assert!(
        answer.status.success(),
        "the kernel verifier refused a loop this machine closed:\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// The verifier refuses a frame reached past the stack it is lent.
///
/// The counterpart, and what keeps the two tests above from being vacuous. A
/// check that accepts everything says nothing, so one displacement is moved
/// from below the frame to above it (which is the one thing that separates a
/// legal frame from an illegal one), and the verifier has to refuse it. It
/// names the register and the offset when it does, so the refusal is read
/// rather than merely counted.
#[test]
fn the_verifier_refuses_a_frame_reached_past_the_stack_it_was_lent() {
    let mut machine = narrow();
    frame_body(&mut machine);

    let mut written = machine.instructions().to_vec();
    let mut moved = 0;
    for insn in &mut written {
        if insn.offset == -8 {
            insn.offset = 8;
            moved += 1;
        }
    }
    assert_eq!(moved, 2, "the frame body carries one store and one load");

    let answer = verified(&written, "escaped");
    assert!(
        !answer.status.success(),
        "the kernel verifier admitted a store above the frame, so the two \
         assertions above are checking nothing"
    );
    let said = String::from_utf8_lossy(&answer.stderr);
    assert!(
        said.contains("invalid write to stack"),
        "the verifier refused for some reason other than the frame:\n{said}"
    );
}

/// Where every hand-built fixture below puts its cell.
///
/// Eight bytes below the frame pointer, which is inside the five hundred and
/// twelve the kernel lends and is the same slot [`frame_body`] uses, so a
/// refusal from any of them is about the word and never about the address.
const HAND_BUILT_CELL: i16 = -8;

/// The bits a hand-built bit test looks for.
///
/// One bit, and which one does not matter. What matters is that the value it
/// is tested against is one the verifier cannot know, which is why it is read
/// out of the program's own context and not out of the frame: the verifier
/// tracks a constant it watched being stored, and a bit test against a
/// constant is folded away before the program is admitted. A folded word is
/// not a word the verifier read, so the fixture would be admitting nothing.
const TESTED_BITS: i32 = 4;

/// The displacement into a socket filter's context that answers an unknown.
///
/// Zero, which is `__sk_buff::len`. A socket filter is entered with that
/// structure in `r1` and the verifier admits a four-byte read of it while
/// knowing nothing about the number that comes back, which is exactly what a
/// bit test needs to survive as an instruction.
const CONTEXT_LENGTH: i16 = 0;

/// A program that stores a constant into its frame and tests bits of a
/// number the verifier cannot know.
///
/// Built word by word out of [`::polytime_machine_ebpf::consts`] rather than
/// through [`Emitter`], because these are the two words this machine's
/// emitter does not write. PolyASM's stores all name a register, so nothing
/// selects `BPF_ST`; and PolyASM has no branch on a bit mask, so nothing
/// selects `BPF_JSET`. `polytime-machine-ubpf`'s runtime learned to execute
/// both because a program handed to it need not have come from here, and the
/// question this fixture asks is the one that claim rests on: are they words
/// the kernel takes, or words only that runtime believes in?
///
/// So the words are composed from the same constants the emitter composes
/// with, which keeps this from being a second spelling of the instruction
/// set, and the whole thing is handed to the verifier.
fn stores_a_constant_and_tests_its_bits() -> Vec<Insn> {
    use ::polytime_machine_ebpf::consts::{
        ALU64, FRAME_POINTER, JMP, LDX, MODE_MEM, OP_EXIT, OP_JSET, OP_MOV,
        SIZE_W, SOURCE_IMMEDIATE, SOURCE_REGISTER, ST,
    };

    Vec::from([
        Insn::new(LDX | MODE_MEM | SIZE_W, 2, 1, CONTEXT_LENGTH, 0),
        Insn::new(
            ST | MODE_MEM | SIZE_W,
            FRAME_POINTER,
            0,
            HAND_BUILT_CELL,
            TESTED_BITS,
        ),
        Insn::new(
            LDX | MODE_MEM | SIZE_W,
            3,
            FRAME_POINTER,
            HAND_BUILT_CELL,
            0,
        ),
        Insn::new(ALU64 | OP_MOV | SOURCE_IMMEDIATE, 0, 0, 0, 0),
        Insn::new(JMP | OP_JSET | SOURCE_IMMEDIATE, 2, 0, 1, TESTED_BITS),
        Insn::new(ALU64 | OP_MOV | SOURCE_REGISTER, 0, 3, 0, 0),
        Insn::new(JMP | OP_EXIT, 0, 0, 0, 0),
    ])
}

/// The store of a constant and the bit test are words the kernel verifier
/// admits.
///
/// The two the userspace runtime beside this crate opened. It reads them
/// because the instruction set holds them and a program reaching it need not
/// have come from this emitter, and that reasoning is only as good as the
/// claim that the kernel holds them too. This is where that claim is settled,
/// by the kernel and not by a disassembler: `llvm-mc` would name both words
/// whatever the kernel thought of them.
#[test]
fn the_store_of_a_constant_and_the_bit_test_are_words_the_verifier_admits() {
    let written = stores_a_constant_and_tests_its_bits();
    let answer = verified(&written, "hand_built");
    assert!(
        answer.status.success(),
        "the kernel verifier refused a store of a constant or a bit test:\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// The verifier refuses the same program with its cell moved above the frame.
///
/// The control on the fixture above. A verifier that took anything would take
/// that program too, so the one displacement that separates a legal frame
/// from an illegal one is moved, exactly as
/// [`the_verifier_refuses_a_frame_reached_past_the_stack_it_was_lent`] moves
/// it, and the refusal names the store.
#[test]
fn the_verifier_refuses_a_stored_constant_placed_above_the_frame() {
    let mut written = stores_a_constant_and_tests_its_bits();
    let mut moved = 0;
    for insn in &mut written {
        if insn.offset == HAND_BUILT_CELL {
            insn.offset = -HAND_BUILT_CELL;
            moved += 1;
        }
    }
    assert_eq!(moved, 2, "the body carries one store and one load");

    let answer = verified(&written, "hand_built_escaped");
    assert!(
        !answer.status.success(),
        "the kernel verifier admitted a stored constant above the frame, so \
         the fixture above it is checking nothing"
    );
    let said = String::from_utf8_lossy(&answer.stderr);
    assert!(
        said.contains("invalid write to stack"),
        "the verifier refused for some reason other than the frame:\n{said}"
    );
}

/// The one-word spelling of a signed narrow load is one the verifier admits.
///
/// `BPF_MEMSX`, which this machine writes only where
/// [`BpfMachineOptions::sign_extending_loads`] says the kernel underneath
/// reads the fourth instruction set revision. That is a claim about a kernel,
/// so it is put to one: the same body [`frame_body`] hands over, with the
/// load reading a signed byte where that one reads a whole word.
///
/// A kernel older than the fourth revision refuses this and is right to. What
/// the fixture then says is that the option does what it claims and that this
/// kernel carries the word, which is the same reading the `sudo` fixtures
/// above take of their own environment, and is why a refusal here is reported
/// in the verifier's own words.
#[test]
fn the_one_word_signed_narrow_load_is_one_the_kernel_verifier_admits() {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions {
        sign_extending_loads: true,
        ..BpfMachineOptions::default()
    }));
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_frame_open(&mut machine, 16, SAVES_NOTHING).expect("a frame");
    Emitter::emit_frame_pointer(&mut machine, 1).expect("a frame pointer");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 2, 7)
        .expect("a constant is refused");
    Emitter::emit_store(&mut machine, tag(Opcode::XStore64LeO64), 2, 1, -8)
        .expect("a store is refused");
    let opened = machine.instructions().len();
    Emitter::emit_load(&mut machine, tag(Opcode::XLoad8S32O64), 3, 1, -8)
        .expect("a signed narrow load is refused");
    assert_eq!(
        machine.instructions().len() - opened,
        1,
        "this policy spells a signed narrow load in one word",
    );
    Emitter::emit_frame_close(&mut machine, 16, SAVES_NOTHING)
        .expect("a frame");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 0, 0)
        .expect("a constant is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let answer = verified(machine.instructions(), "signed_load");
    assert!(
        answer.status.success(),
        "the kernel verifier refused the one-word spelling of a signed \
         narrow load:\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// Both spellings of a byte swap are words this kernel's verifier admits.
///
/// The gate [`BpfMachineOptions::byte_swap`] opens is a claim about a kernel,
/// so it is put to one, the way the signed narrow load above is. Two bodies
/// and not one, because the two spellings are not one answer at two lengths:
/// `bswap` is the fourth revision's word and reverses on every kernel, and
/// the conversion this machine falls back to is a first-revision word that
/// reverses only on a target that reads numbers the other way round.
///
/// What the verifier settles is that both are words this kernel takes. That
/// the fallback *reverses* is settled where a program runs, in
/// `polytime-machine-ubpf`, and neither claim stands for the other: a word
/// the verifier admits may compute the wrong number, and a number a userspace
/// runtime answers says nothing about what the kernel loads.
#[test]
fn both_spellings_of_a_byte_swap_are_words_the_kernel_verifier_admits() {
    for (byte_swap, named) in [(true, "bswap"), (false, "byte_order")] {
        let mut machine = Box::new(Narrow::new(BpfMachineOptions {
            byte_swap,
            ..BpfMachineOptions::default()
        }));
        Emitter::open(&mut machine, 0).expect("a record refused to open");
        Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 1 << 40)
            .expect("a constant is refused");
        Emitter::emit_unary(&mut machine, tag(Opcode::Bswap64), 2, 1)
            .expect("a byte swap is refused");
        Emitter::emit_unary(&mut machine, tag(Opcode::Bswap32), 3, 2)
            .expect("a narrow byte swap is refused");
        Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 0, 0)
            .expect("a constant is refused");
        Emitter::emit_return(&mut machine).expect("a return is refused");
        Emitter::close(&mut machine).expect("a record refused to close");

        let answer = verified(machine.instructions(), named);
        assert!(
            answer.status.success(),
            "the kernel verifier refused a byte swap this machine wrote with \
             its gate {byte_swap}:\n{}",
            String::from_utf8_lossy(&answer.stderr)
        );
    }
}

/// A step naming a file this instruction set has not got is refused, not
/// written as an integer one.
///
/// The refusal is the assertion. A walk classifies `FConst64` and `Xconst64`
/// as the same kind of directive and hands both to `emit_const`, and an
/// `emit_const` reading only the register number puts the bits of a double
/// into an integer register: the word carrying them is a well-formed `mov`,
/// an eBPF disassembler reads it back, and the kernel verifier takes the
/// program. Nothing downstream of the emission catches that, which is why the
/// check stands at the emission and reads
/// [`polyasm_format::bank::banks`] rather than the opcode's name.
///
/// Four opcodes are asked for, and they are not four spellings of one case.
/// `FConst64` names the float file in the slot it writes; `Vmov` names the
/// vector file in both of its slots; `X64FromF64SSat` names the *integer*
/// file in the slot it writes and the float file in the slot it reads, so a
/// check that looked only at a step's destination would have admitted it; and
/// `Xconst64` beside them is what keeps the refusal from being a machine that
/// declines every constant.
#[test]
fn a_step_naming_a_file_ebpf_has_not_got_is_refused_before_a_word_is_written() {
    let mut machine = narrow();
    Emitter::open(&mut machine, 0).expect("a record refused to open");

    let float = Emitter::emit_const(
        &mut machine,
        tag(Opcode::FConst64),
        1,
        u128::from(3.5_f64.to_bits()),
    );
    let vector = Emitter::emit_move(&mut machine, tag(Opcode::Vmov), 1, 2);
    let reads_float =
        Emitter::emit_unary(&mut machine, tag(Opcode::X64FromF64SSat), 1, 2);
    let integer =
        Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 1);

    assert!(
        float.is_err(),
        "`FConst64` writes the float file, which eBPF has not got; writing \
         its bits into integer register one is a wrong answer nothing \
         downstream reports"
    );
    assert!(
        vector.is_err(),
        "`Vmov` names the vector file in both slots, and moving integer \
         register two into integer register one is not what it asked for"
    );
    assert!(
        reads_float.is_err(),
        "`X64FromF64SSat` writes the integer file and reads the float one, \
         so a machine that asked only what a step writes would have taken it"
    );
    assert!(
        integer.is_ok(),
        "`Xconst64` names the integer file in the slot it writes, which is \
         the file this machine has"
    );

    assert_eq!(
        machine.instructions().len(),
        1,
        "exactly the one integer constant reaches the arena, so nothing is \
         written for the three refusals"
    );
}

/// The words a conditional move, a fused multiply-add, a doubled-width sum
/// and a widening multiply become are words the kernel verifier admits.
///
/// Four directives the verifier is asked about nowhere else, and each asks it
/// something the others do not. The conditional move is a jump of one, which
/// the verifier has to walk both arms of. The doubled-width sum is a jump over
/// an increment, so the register the high half lands in holds a different
/// value on each arm and the verifier has to join them. The widening multiply
/// is forty-odd instructions of shifts and multiplies with no branch at all,
/// which is where a program runs into the verifier's complexity budget rather
/// than its reasoning.
///
/// All four write registers between the guest file and the frame pointer,
/// which is the part a disassembler would report as well-formed either way: an
/// eBPF program may not read a register nothing has written, and the verifier
/// is the only thing in this tree that says so.
#[test]
fn the_words_a_wide_step_becomes_are_words_the_kernel_verifier_admits() {
    let mut machine =
        Box::new(BpfMachine::<6, 256>::new(BpfMachineOptions::default()));
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    for register in 1..5 {
        Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), register, 7)
            .expect("a constant is refused");
    }
    Emitter::emit_select(&mut machine, tag(Opcode::XSelect64), 1, 2, 3, 4)
        .expect("a conditional move is refused");
    Emitter::emit_multiply_add(&mut machine, tag(Opcode::Xmadd64), 1, 2, 3, 1)
        .expect("an accumulating multiply is refused");
    Emitter::emit_add_wide(
        &mut machine,
        tag(Opcode::Xadd128),
        1,
        2,
        1,
        2,
        3,
        4,
    )
    .expect("a doubled-width sum is refused");
    Emitter::emit_multiply_wide(
        &mut machine,
        tag(Opcode::Xwidemul64S),
        3,
        4,
        1,
        2,
    )
    .expect("a widening multiply is refused");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 0, 0)
        .expect("a constant is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let answer = verified(machine.instructions(), "wide");
    assert!(
        answer.status.success(),
        "the kernel verifier refused the words four wide steps spell:\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// The signed divide this machine claims its kernel carries is one the
/// running kernel takes.
///
/// [`BpfMachineOptions::signed_division`] is not a spelling and not a
/// preference. It is a claim about which revision of the instruction set the
/// kernel underneath is built from: the signed divide arrived in the fourth,
/// spelled as the unsigned opcode with [`SIGNED`] in the offset field, and a
/// kernel from an earlier revision reads that word as a divide carrying a
/// field it does not know and refuses it.
///
/// Nothing in this tree could tell. The fixture beside this one asserts the
/// byte and the capability flag, which is this crate reading back what this
/// crate wrote; the disassembler is told `-mcpu=v4` and so answers for the
/// revision it was told about rather than for the kernel that is running.
/// The verifier is the only judge here that is neither: it is the kernel
/// this machine's option is a claim about, and it either takes the word or
/// says which revision it is from.
///
/// So the two halves are made separately. The word is held to the opcode the
/// constants spell — the unsigned divide, its source bit set, the offset
/// field carrying the sign — which stops a machine that quietly emitted the
/// unsigned divide from passing on the verifier's goodwill toward a word it
/// has always had. Then the kernel is asked. The divide writes the answer
/// register itself, so a verifier that did not understand the word could not
/// admit the program: it would have an `exit` reading a register nothing
/// defined.
#[test]
fn the_signed_divide_this_machine_claims_is_one_the_running_kernel_takes() {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions {
        signed_division: true,
        ..BpfMachineOptions::default()
    }));
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 7)
        .expect("a constant is refused");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 2, 2)
        .expect("a constant is refused");
    Emitter::emit_binary(&mut machine, tag(Opcode::XDiv64S), 0, 1, 2)
        .expect("a divide is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let divide = machine
        .instructions()
        .iter()
        .find(|insn| insn.opcode == OP_DIV | SOURCE_REGISTER | ALU64)
        .copied()
        .expect(
            "the machine wrote no whole-word divide of one register by \
             another, so what reaches the verifier below is not the word \
             this fixture is about",
        );
    assert_eq!(
        divide.offset, SIGNED,
        "the machine wrote the unsigned divide, which every revision of the \
         instruction set carries, so the verifier admitting it would say \
         nothing about the one this machine claims"
    );

    let answer = verified(machine.instructions(), "signed_divide");
    assert!(
        answer.status.success(),
        "this machine was told its kernel carries the signed divide and the \
         kernel it is running on refused the word:\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// Every directive the trait leaves to a default is answered here in this
/// target's own words.
///
/// Two are refusals and neither is the trait's generic one. A shuffle permutes
/// sixteen byte lanes and eBPF has no vector unit, so there is nothing to
/// permute; a foreign call would have to be a helper meaning "enter a record
/// on another machine", and the helper table is the running kernel's, so no
/// such number exists to write. The other four are written, and the fixture
/// asks for all six together because the claim is about the *set*: a machine
/// answering four of them and leaving two at a default looks, from the
/// signature, exactly like a machine that answers all six.
#[test]
fn every_directive_the_trait_defaults_is_answered_in_this_targets_own_words() {
    let mut machine =
        Box::new(BpfMachine::<6, 256>::new(BpfMachineOptions::default()));
    Emitter::open(&mut machine, 0).expect("a record refused to open");

    let shuffle = Emitter::emit_shuffle(
        &mut machine,
        tag(Opcode::VectorShuffle8X128),
        1,
        2,
        3,
        0,
    );
    let foreign = Emitter::emit_call_foreign(
        &mut machine,
        1,
        ::polytime_core::placement::Placed::Interpreted,
    );
    let select =
        Emitter::emit_select(&mut machine, tag(Opcode::XSelect64), 1, 2, 3, 4);
    let accumulate = Emitter::emit_multiply_add(
        &mut machine,
        tag(Opcode::Xmadd64),
        1,
        2,
        3,
        1,
    );
    let sum = Emitter::emit_add_wide(
        &mut machine,
        tag(Opcode::Xadd128),
        1,
        2,
        1,
        2,
        3,
        4,
    );
    let product = Emitter::emit_multiply_wide(
        &mut machine,
        tag(Opcode::Xwidemul64U),
        3,
        4,
        1,
        2,
    );

    assert!(
        shuffle.is_err(),
        "eBPF holds one file of sixty-four-bit integers and no vector unit, \
         so there are no byte lanes to permute"
    );
    assert!(
        foreign.is_err(),
        "an eBPF `call` is a displacement inside one program, and the helper \
         table it reaches out through belongs to the running kernel"
    );
    assert!(
        select.is_ok(),
        "a conditional move is a jump over one answer"
    );
    assert!(accumulate.is_ok(), "an accumulating multiply is written");
    assert!(sum.is_ok(), "a doubled-width sum is a jump over its carry");
    assert!(
        product.is_ok(),
        "a widening multiply is four partial products and the carries \
         between them"
    );
}
