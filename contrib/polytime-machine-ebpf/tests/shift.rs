//! Where a packed shift keeps its amount, and what happens to a machine that
//! looks for it in the wrong place.
//!
//! # The slot that is not a register
//!
//! Six opcodes in the registry carry their shift amount in the step's third
//! register slot: `Xshl32U6` and its five kin, whose schema
//! [`::polyasm_format::bank::Banks`] declares as naming *two* registers. The
//! third slot holds a six-bit number and no register at all, which is exactly
//! the trap the slot is shaped like. Reading it as a register makes a shift by
//! three read whatever register three happens to hold, and nothing about the
//! resulting word is invalid: it is a perfectly good variable shift by a
//! register the guest never named.
//!
//! `polytime-backend-interpret` records having fallen into it and climbed out.
//! This machine did not fall into it; it did something quieter. The selection
//! road's dispatch listed the schemas it folds an immediate out of and left
//! this one off the list, so the whole family fell through to a refusal
//! reading "carries a `PackedU6` operand, which this machine does not spell
//! yet". eBPF has all six instructions. `BPF_LSH | BPF_K` is one word, and the
//! table that maps opcodes to eBPF operations names all six beside their
//! register-operand twins; only the dispatch that reaches that table leaves
//! them out.
//!
//! So the refusal said the target lacked something the target has, and the
//! six spellings the LLVM frontend emits for every constant shift could not
//! be lowered at all. That is what these fixtures are about, and why each one
//! asserts on the *amount* and not merely on the instruction: a dispatch that
//! reached the table while reading slot two as a register would spell a word
//! for all six and get every amount wrong.

use ::polyasm_format::{executable::Opcode, ir::Step, register::named};
use ::polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, Emitter, INSTRUCTION_BYTES, Insn, Selected,
};

/// A machine whose guest file leaves eBPF a register to stage in.
type Narrow = BpfMachine<8, 256>;

/// The disassembler these words are read back by.
const DISASSEMBLER: &str = "llvm-mc";

/// The triple the disassembler is pointed at.
const TRIPLE: &str = "-triple=bpfel";

/// The instruction set revision the disassembler is told to read.
const REVISION: &str = "-mcpu=v3";

/// What the disassembler says about a word outside the instruction set.
const REFUSED: &str = "invalid instruction encoding";

/// The register a fixture's shift writes.
const INTO: u8 = 1;

/// The register a fixture's shift reads.
///
/// The same as [`INTO`], so the one word eBPF has is the whole lowering and a
/// staging move is not part of what these fixtures measure.
const FROM: u8 = 1;

/// The amount every fixture shifts by.
///
/// Seven, and it matters that it is neither [`INTO`] nor [`FROM`] nor the
/// slot's own index: a machine reading the slot as a register would shift by
/// whatever register seven holds, which at run time is zero and at encode
/// time is a different word, and both are visible here.
const AMOUNT: u8 = 7;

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
                 shift by the amount the slot held cannot be checked without \
                 it"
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

/// Answers one step naming a packed shift, its amount in the third slot.
fn packed(opcode: Opcode, amount: u8) -> Step {
    Step {
        opcode,
        registers: named([INTO, FROM, amount, 0, 0, 0]),
        immediate: 0,
        auxiliary: 0,
        mask: 0,
        target: None,
        callee: None,
        pc: 0,
    }
}

/// Answers the words the selection road writes for one packed shift.
fn selected(opcode: Opcode, amount: u8) -> Vec<Insn> {
    let machine = Narrow::new(BpfMachineOptions::default());
    let mut emits = [Selected::default(); 1];
    let count = Emitter::select(&machine, packed(opcode, amount), &mut emits)
        .unwrap_or_else(|error| panic!("{opcode:?} is not selected: {error}"));
    let mut bytes = [0_u8; 8 * INSTRUCTION_BYTES];
    let written = Emitter::finish(&machine, &emits[..count], &mut bytes)
        .unwrap_or_else(|error| panic!("{opcode:?} is not written: {error}"));
    bytes[..written]
        .chunks_exact(INSTRUCTION_BYTES)
        .map(|word| {
            let [opcode, registers, low, high, first, second, third, fourth] =
                <[u8; INSTRUCTION_BYTES]>::try_from(word)
                    .expect("a word is eight bytes");
            Insn {
                opcode,
                registers,
                offset: i16::from_le_bytes([low, high]),
                immediate: i32::from_le_bytes([first, second, third, fourth]),
            }
        })
        .collect()
}

/// The six packed shifts every fixture below walks.
///
/// All six, because the mapping from opcode to eBPF operation is a table and
/// a table gets one row wrong: an arithmetic right shift written as a logical
/// one is the same instruction class, the same width and a different answer
/// for every negative value.
const PACKED: [(Opcode, &str); 6] = [
    (Opcode::Xshl32U6, "<<="),
    (Opcode::Xshl64U6, "<<="),
    (Opcode::Xshr32SU6, "s>>="),
    (Opcode::Xshr64SU6, "s>>="),
    (Opcode::Xshr32UU6, ">>="),
    (Opcode::Xshr64UU6, ">>="),
];

/// A packed shift is one word, and its immediate is the amount the third slot
/// held.
///
/// The narrowest claim and the one the refusal denied outright: eBPF has this
/// instruction. One word, its right operand an immediate and never a
/// register, and that immediate the number the slot carried.
#[test]
fn a_packed_shift_is_the_one_word_ebpf_has_and_carries_the_slots_amount() {
    for (opcode, _) in PACKED {
        let written = selected(opcode, AMOUNT);
        assert_eq!(
            written.len(),
            1,
            "{opcode:?} is {} words and eBPF spells it in one",
            written.len(),
        );
        let word = written.first().expect("one word");
        assert_eq!(
            word.immediate,
            i32::from(AMOUNT),
            "{opcode:?} shifted by {} where the third slot held {AMOUNT}",
            word.immediate,
        );
        assert_eq!(
            word.destination(),
            INTO,
            "{opcode:?} wrote a register the step did not name",
        );
    }
}

/// The amount follows the slot, so the slot is what is being read.
///
/// A machine that ignored the slot and folded some other field would pass the
/// fixture above for one amount and fail here, because nothing else about
/// these two steps differs.
#[test]
fn changing_only_the_third_slot_changes_only_the_amount() {
    for (opcode, _) in PACKED {
        let mut seen = Vec::new();
        for amount in [1_u8, 2, 5, AMOUNT, 31, 63] {
            let written = selected(opcode, amount);
            let word = written.first().expect("one word").to_owned();
            assert_eq!(
                word.immediate,
                i32::from(amount),
                "{opcode:?} shifted by {} where the third slot held {amount}",
                word.immediate,
            );
            assert!(
                !seen.contains(&word.immediate),
                "{opcode:?} answered the same amount for two different slots",
            );
            seen.push(word.immediate);
        }
    }
}

/// An outside decoder reads the shift, the direction and the amount.
///
/// `llvm-mc` prints the operator and the number, so what is asserted is a
/// claim nothing in this crate had a hand in: that these words say
/// `r1 <<= 7`, and that a logical right shift and an arithmetic one come back
/// as different text.
#[test]
fn an_outside_decoder_reads_the_direction_and_the_amount_the_slot_named() {
    for (opcode, spelled) in PACKED {
        let read = disassembled(&selected(opcode, AMOUNT));
        assert!(
            read.contains(spelled),
            "the decoder read {opcode:?} as {read:?}, which does not name \
             {spelled}",
        );
        assert!(
            read.contains(&format!("{AMOUNT}")),
            "the decoder read {opcode:?} as {read:?}, which does not name \
             the amount {AMOUNT} the third slot held",
        );
    }
    let signed = disassembled(&selected(Opcode::Xshr64SU6, AMOUNT));
    let unsigned = disassembled(&selected(Opcode::Xshr64UU6, AMOUNT));
    assert_ne!(
        signed.trim(),
        unsigned.trim(),
        "the decoder read the signed and the unsigned right shift as the \
         same text, so the sign is not reaching the word",
    );
}

/// A packed shift is not a variable shift, and the two are different words.
///
/// The fault a machine reading the slot as a register would produce: the same
/// operation and width, an operand that is a register and never a number,
/// and an amount taken from whatever that register holds. Both words decode
/// and both run; only one of them is the step.
#[test]
fn a_packed_shift_is_a_different_word_from_the_variable_shift_beside_it() {
    let packed_word = selected(Opcode::Xshl64U6, AMOUNT)
        .first()
        .copied()
        .expect("a word");
    let variable = {
        let machine = Narrow::new(BpfMachineOptions::default());
        let mut emits = [Selected::default(); 1];
        let step = Step {
            opcode: Opcode::Xshl64,
            registers: named([INTO, FROM, AMOUNT, 0, 0, 0]),
            immediate: 0,
            auxiliary: 0,
            mask: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        let count = Emitter::select(&machine, step, &mut emits)
            .expect("a variable shift is selected");
        let mut bytes = [0_u8; 8 * INSTRUCTION_BYTES];
        let written = Emitter::finish(&machine, &emits[..count], &mut bytes)
            .expect("a variable shift is written");
        bytes[..written].to_vec()
    };
    assert_ne!(
        packed_word.bytes().to_vec(),
        variable,
        "a shift by the constant seven and a shift by whatever register \
         seven holds are the same word",
    );
    assert_eq!(
        packed_word.source(),
        0,
        "a packed shift named a source register, which makes its amount \
         whatever that register holds at run time",
    );
}
