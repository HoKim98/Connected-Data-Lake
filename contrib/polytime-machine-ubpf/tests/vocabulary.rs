//! The instruction set this runtime reads, held against the one it claims.
//!
//! # A shared encoder says nothing about a decoder
//!
//! The census beside this file makes three claims and all three are about the
//! vocabulary: that the two machines answer every opcode alike, that a policy
//! is the only thing between them, and that every word the shared encoder
//! writes is a word `run::shape` reads. Each of the three is bounded by what
//! the encoder writes.
//!
//! The decoder is not. `run` is this crate's alone: no other machine in this
//! tree reads an eBPF word, and nothing above holds it to the instruction set.
//! A program does not have to come from the encoder beside it to be handed
//! here, and the two ways that goes wrong are opposite and both silent.
//!
//! A word this runtime runs and eBPF has not got is the worse of the two. It
//! makes a program that runs here and is refused by every other eBPF there
//! is, so the answer this machine gives is an answer nothing else agrees with.
//!
//! A word eBPF holds and this runtime refuses is a program the instruction set
//! allows and this machine stops on. Every other eBPF runs it.
//!
//! # So the whole opcode byte is swept and LLVM is asked
//!
//! Every value the opcode byte can take is built into a word and put to two
//! judges: LLVM's decoder, which says whether the instruction set holds it,
//! and this crate's own `run`, which says whether it would be executed. The
//! two answers are read against each other and the difference is written down
//! whole.

use ::polytime_machine_ebpf::{
    INSTRUCTION_BYTES, Insn,
    consts::{
        ALU32, ALU64, JMP, JMP32, LD, LDX, MODE_ATOMIC, MODE_IMM, NIBBLE,
        OP_CALL, OP_EXIT, OP_JA, OP_NEG, SIZE_W, SOURCE_REGISTER, ST, STX,
    },
};
use ::polytime_machine_ubpf::{
    consts::{CLASS, MODE, OPERATION},
    run::{Shape, atomic, extended, operate, shape, swapped, taken, widened},
};

/// The disassembler the instruction set is read out of.
const DISASSEMBLER: &str = "llvm-mc";

/// The triple the disassembler is pointed at.
const TRIPLE: &str = "-triple=bpfel";

/// The instruction set revision both judges are read at.
///
/// The fourth, which is the revision this machine's own policy names by
/// claiming the signed divide: that pair is spelled as the unsigned opcode
/// with its offset field set, and it arrived there. A judge told an earlier
/// revision would call this runtime's own division a word the set has not
/// got.
const REVISION: &str = "-mcpu=v4";

/// What the disassembler says about a word outside the instruction set.
const REFUSED: &str = "invalid instruction encoding";

/// The operation nibble a byte-order conversion carries.
const OP_END: u8 = 0xd0;

/// How many bits the swept byte-order conversion converts.
///
/// A conversion reads its width out of the immediate rather than out of the
/// opcode, so a swept word carrying zero there is refused for the immediate
/// and never for the opcode. Thirty-two is one of the three widths eBPF
/// converts, so what the sweep then reads is the opcode byte alone.
const CONVERTED_BITS: i32 = 32;

/// Answers one eBPF word out of its fields.
fn word(opcode: u8, immediate: i32) -> Insn {
    let class = opcode & CLASS;
    let operation = opcode & OPERATION;
    let register =
        opcode & ::polytime_machine_ubpf::consts::SOURCE == SOURCE_REGISTER;
    let size = opcode & ::polytime_machine_ubpf::consts::SIZE;
    let (destination, source) = match class {
        LD if opcode & MODE == MODE_IMM && size == SIZE_W => (0, 0),
        LD => (1, 0),
        LDX => (1, 2),
        ST => (1, 0),
        STX => (1, 2),
        ALU32 | ALU64 if operation == OP_END || operation == OP_NEG => (1, 0),
        ALU32 | ALU64 if register => (1, 2),
        ALU32 | ALU64 => (1, 0),
        JMP | JMP32 if matches!(operation, OP_JA | OP_EXIT) => (0, 0),
        JMP | JMP32 if operation == OP_CALL && register => (1, 0),
        JMP | JMP32 if operation == OP_CALL => (0, 0),
        JMP | JMP32 if register => (1, 2),
        _ => (1, 0),
    };
    Insn {
        opcode,
        registers: destination | (source << NIBBLE),
        offset: 0,
        immediate,
    }
}

/// Answers the immediate a swept word of one opcode carries.
///
/// Zero for every word but the byte-order conversion, whose width lives
/// there, and the atomic, whose operation does. Both are read by the runtime
/// and by the decoder alike, so a sweep that left them zero would be asking
/// about a word neither judge calls an instruction and learning nothing about
/// the opcode byte.
fn immediate_of(opcode: u8) -> i32 {
    let class = opcode & CLASS;
    if (class == ALU32 || class == ALU64) && opcode & OPERATION == OP_END {
        return CONVERTED_BITS;
    }
    0
}

/// The word every swept word is followed by.
///
/// `exit`, and never a run of zeroes. The decoder reads a stream, so whatever
/// follows a word is decoded too, and eight zero bytes are not an instruction:
/// a judge reading the warning would call every word in the sweep refused,
/// which is a judge that answers the same thing however the sweep is built.
/// This word is an instruction on its own and is the continuation a wide
/// constant swallows, so it is silent in both readings.
const PADDING: [u8; INSTRUCTION_BYTES] =
    [0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Answers whether LLVM's decoder reads each swept word as an instruction.
///
/// One call per word, because a wide constant consumes the eight bytes after
/// it and a sweep handed to the decoder whole would have every word after one
/// read as its continuation. Each word is followed by [`PADDING`] for that
/// reason.
fn an_instruction(words: &[Insn]) -> Vec<bool> {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let mut answers = Vec::new();
    for insn in words {
        let mut hex = String::new();
        for byte in insn.bytes() {
            hex.push_str(&format!("0x{byte:02x} "));
        }
        for byte in PADDING {
            hex.push_str(&format!("0x{byte:02x} "));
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
                    "this assertion needs {DISASSEMBLER} for {TRIPLE} and it \
                     is not on this machine ({error}); what the instruction \
                     set holds cannot be read without it"
                )
            });
        child
            .stdin
            .take()
            .expect("the disassembler reads standard input")
            .write_all(hex.as_bytes())
            .expect("the word reaches the disassembler");
        let answer =
            child.wait_with_output().expect("the disassembler answers");
        let said = String::from_utf8_lossy(&answer.stderr).into_owned();
        answers.push(!said.contains(REFUSED));
    }
    answers
}

/// Answers whether this runtime would execute one word.
///
/// The whole of the runtime's decoding, and not `shape` alone. `shape`
/// classifies and the functions beside it do the step, and three of the
/// classifications carry a field the step refuses: an arithmetic nibble
/// `operate` has no case for, a comparison `taken` has no case for and an
/// atomic modifier `atomic` has no case for are all words `shape` answers
/// `Ok` about and the runtime then stops on.
///
/// A sign-extending load is the fourth: `shape` classifies it and `widened`
/// is what fills the register above the bytes it read, so a width that
/// function has no case for is a word that classifies and then stops.
///
/// The continuation is the fifth. `shape` names it so a reader stepping
/// through a program can say what the word is, and the fetch loop refuses to
/// execute one: the upper half of a wide constant is read by the word below
/// it and is never reached on its own. It is the one classification that is
/// not an instruction and is not meant to be.
fn runs(insn: Insn) -> bool {
    let Ok(named) = shape(insn) else {
        return false;
    };
    match named {
        Shape::Load {
            signed: true,
            width,
        } => widened(0, width).is_ok(),
        Shape::Operate {
            operation,
            signed,
            wide,
            ..
        } => operate(operation, wide, signed, 0, 1).is_ok(),
        Shape::Transfer {
            operation, wide, ..
        } => taken(operation, wide, 0, 0).is_ok(),
        Shape::Swap { bits, order } => swapped(0, bits, order).is_ok(),
        Shape::Extend { bits, wide } => extended(0, bits, wide).is_ok(),
        Shape::Atomic { .. } => atomic(insn.immediate).is_ok(),
        Shape::Continuation => false,
        Shape::Call
        | Shape::HostCall { .. }
        | Shape::Leave
        | Shape::Load { .. }
        | Shape::Store { .. }
        | Shape::StoreImmediate { .. }
        | Shape::Wide => true,
    }
}

/// Answers every opcode byte, paired with the word the sweep builds for it.
fn swept() -> Vec<(u8, Insn)> {
    (u8::MIN..=u8::MAX)
        .map(|opcode| (opcode, word(opcode, immediate_of(opcode))))
        .collect()
}

/// The opcode bytes eBPF holds and this runtime refuses, and the reason for
/// each.
///
/// Six, one family, and not a step PolyASM's registry names, so the
/// encoder beside this runtime writes none of them and only a program from
/// somewhere else carries one.
///
/// All six are the packet accesses, `BPF_ABS` and `BPF_IND` at four, two and
/// one bytes: `0x20`, `0x28`, `0x30`, `0x40`, `0x48` and `0x50`. Every one of
/// them reads a socket buffer, which is a memory the kernel puts under a
/// filter program and nothing puts under this one.
///
/// # The seventh left, and it was never a word this runtime lacked
///
/// `0x8d` stood here as "the call through a register", and that sentence was
/// wrong about the instruction set rather than about this runtime. Upstream
/// spells the word `call %r2` and spells `0x85` `call 5`, and its two
/// fixtures are the same program: `callx.data` and `call_unwind_fail.data`
/// both set `r1` to minus one, call helper five, write two into `r0` and
/// exit, and both expect two. One carries the helper number in the
/// immediate and the other in a register, and nothing else separates them.
/// So the source bit of a call selects where the number is read from. The
/// userspace `callx` extension writes its operand register into the low,
/// destination nibble, and the word is a host call this runtime performs.
///
/// It reached this list by a true reading and a false conclusion. The
/// decoder read a call's source-register bit nowhere at all, so `callx`
/// classified as a call of the host by the *immediate*, which is zero in
/// that word; a run of it then stopped because helper zero is not served
/// here, and the stop was written down as a word the set holds and this
/// runtime has not got. The register is now read, and what stops
/// `callx.data` is the helper number it names and not the word carrying it.
///
/// # Why the family that stays is refused and is not a gap
///
/// Teaching the runtime a word closes the other kind of entry, and it closed
/// the five this list once carried and the sixth just named. These six stay,
/// because there is no word
/// to teach: the
/// operand a packet access names is not an address at all. `BPF_ABS` reads
/// byte `imm` of the socket buffer and `BPF_IND` reads byte `src + imm` of
/// it, and both find that buffer through a pointer the kernel holds in `r6`
/// by convention, never through an operand the instruction carries. There is
/// no second register and no offset field in either word, so the whole of
/// what the instruction says is a displacement into a region.
///
/// The region is the thing this machine has not got. A userspace run is lent
/// exactly one linear window, which is the guest's own memory, named by
/// [`::polytime_machine_ubpf::UbpfMachine`]'s caller, and PolyASM's registry
/// has no opcode that names a packet, a socket buffer or any second region
/// beside that window: the guest of this tree has never named one, so no
/// record placed here can be asking for one.
///
/// That leaves two answers and one of them is wrong. Reading the linear
/// window at that displacement would answer the guest bytes that happen to
/// sit there, which is a number the program never asked for, delivered
/// silently, in a machine whose whole claim is that it and the kernel machine
/// answer alike, where the kernel answers packet bytes. Refusing is the
/// other answer, and it is the true one: a program holding a packet access is
/// a filter program, it belongs on the kernel machine where the buffer
/// exists, and a placement reads that from this machine stopping rather than
/// from it answering.
///
/// So this is a refusal about the target, in the same sense as the wasm
/// machine's `addresses_what_this_module_cannot`, and not a gap. It closes
/// when a guest of this tree names a second region and the registry declares
/// it, and not before.
///
/// The list is the claim. An instruction this runtime stops running joins it
/// and turns this file red; one it learns to run leaves it and turns this file
/// red the other way.
fn held_by_the_set_and_spelled_by_neither() -> Vec<u8> {
    Vec::from([0x20, 0x28, 0x30, 0x40, 0x48, 0x50])
}

/// Every word this runtime executes is an instruction the set holds.
///
/// The direction that makes a program run here and nowhere else. A word this
/// runtime steps through and LLVM refuses is a word no other eBPF carries, so
/// the answer this machine gives for a program holding one is an answer
/// nothing agrees with.
#[test]
fn every_word_this_runtime_executes_is_an_instruction_the_set_holds() {
    let words = swept();
    let held = an_instruction(
        &words.iter().map(|(_, insn)| *insn).collect::<Vec<Insn>>(),
    );
    let invented: Vec<u8> = words
        .iter()
        .zip(held.iter())
        .filter(|((_, insn), set)| runs(*insn) && !**set)
        .map(|((opcode, _), _)| *opcode)
        .collect();
    assert!(
        invented.is_empty(),
        "{} opcode bytes are words this runtime executes and eBPF has not \
         got, so a program holding one runs here and is refused everywhere \
         else: {:02x?}",
        invented.len(),
        invented,
    );
}

/// Every instruction the set holds and this runtime refuses is one written
/// down above.
///
/// The other direction, which stops a program the instruction set allows.
/// Nothing here is closed by naming it; what naming it does is make the list
/// the claim, so an instruction this runtime stops running joins it and turns
/// this file red.
#[test]
fn every_instruction_the_set_holds_and_this_runtime_refuses_is_named_here() {
    let words = swept();
    let held = an_instruction(
        &words.iter().map(|(_, insn)| *insn).collect::<Vec<Insn>>(),
    );
    let observed: Vec<u8> = words
        .iter()
        .zip(held.iter())
        .filter(|((_, insn), set)| **set && !runs(*insn))
        .map(|((opcode, _), _)| *opcode)
        .collect();
    assert_eq!(
        observed,
        held_by_the_set_and_spelled_by_neither(),
        "the instructions this runtime refuses are not the ones written down \
         beside this walk",
    );
}

/// The sweep reaches an instruction set and not an empty answer.
///
/// The check on the judge. A decoder that refused every word, or a runtime
/// that ran every word, would make both censuses above pass by saying
/// nothing.
#[test]
fn the_sweep_reads_an_instruction_set_from_both_judges() {
    let words = swept();
    let held = an_instruction(
        &words.iter().map(|(_, insn)| *insn).collect::<Vec<Insn>>(),
    );
    let instructions = held.iter().filter(|set| **set).count();
    let executed = words.iter().filter(|(_, insn)| runs(*insn)).count();
    assert!(
        instructions > 60,
        "LLVM named {instructions} of two hundred and fifty-six opcode bytes \
         an instruction, and the set holds more",
    );
    assert!(
        executed > 60,
        "this runtime executes {executed} of two hundred and fifty-six \
         opcode bytes, and it spells more",
    );
    let atomics = (u8::MIN..=u8::MAX)
        .filter(|opcode| opcode & CLASS == STX && opcode & MODE == MODE_ATOMIC)
        .count();
    assert_eq!(
        atomics, 4,
        "the sweep reaches {atomics} atomic opcode bytes and the size field \
         names four",
    );
}
