//! The width an atomic word carries, read back by an outside decoder.
//!
//! # The one thing the fixtures beside this file could not see
//!
//! `emission.rs` hands what this machine writes to LLVM's eBPF disassembler
//! and to the kernel verifier, and neither is asked about an atomic. That is
//! not an oversight about coverage; it is the exact shape of a hole. This
//! machine wrote `BPF_DW` into the size field of every atomic it emitted,
//! whatever width the opcode named, and both tools accept the result: the
//! word decodes, and a sixty-four-bit atomic against a frame slot is a
//! program the verifier is happy to admit. It is simply not the program the
//! guest asked for.
//!
//! The decoder can tell, and this is the file that asks it to. `llvm-mc`
//! prints the pointer type it read out of the size field, so a four-byte
//! atomic that went out as an eight-byte one comes back saying `u64` where
//! the opcode said four. That is an outside tool disagreeing with this crate,
//! which is the only kind of disagreement worth writing a fixture around.
//!
//! # The decoder has to be pointed at the right instruction set
//!
//! `llvm-mc` decodes for whichever revision it is told, and told nothing it
//! decodes for the first. That revision has no four-byte atomic exchange and
//! no four-byte compare-and-swap, so it refuses both outright; worse, it
//! reads a four-byte *fetching* add as the plain `lock ... +=` that answers
//! nothing, because the bit saying the value the cell held is returned is not a
//! bit it knows to look at. Two different words come back as one text.
//!
//! So a fixture that asked the default decoder about these would be reading a
//! decoder that cannot tell them apart, which is a judge that agrees with
//! whatever it is shown. Every call below names the revision that carries
//! them, and the fixtures assert on text that revision spells differently for
//! every spelling this machine writes.
//!
//! # What this file cannot say
//!
//! That the kernel would run these. The verifier admits both widths, so
//! asking it here would answer yes to the fault as readily as to the fix.
//! What the cell holds afterwards is the claim that separates them, and it is
//! made where a machine actually executes one, in `polytime-machine-ubpf`.

use ::polyasm_format::executable::Opcode;
use ::polytime_machine_ebpf::{BpfMachine, BpfMachineOptions, Emitter, Insn};

/// A machine whose guest file leaves eBPF a register to stage in.
type Narrow = BpfMachine<8, 256>;

/// Where every fixture's cell sits, below the frame pointer.
const CELL: i64 = -8;

/// The disassembler these words are read back by.
///
/// `llvm-mc`, and it is not this tree: what it says about a word is a claim
/// nothing in this crate had a hand in. A missing tool fails the assertion
/// rather than skipping it, because an unmade check and a passing one look
/// identical in a report and the first is what this file exists to avoid.
const DISASSEMBLER: &str = "llvm-mc";

/// The triple the disassembler is pointed at.
const TRIPLE: &str = "-triple=bpfel";

/// The instruction set revision the disassembler is told to read.
///
/// The atomics this machine writes at four bytes arrived in the third
/// revision, and a decoder told nothing decodes for the first: it refuses a
/// four-byte exchange and a four-byte compare-and-swap outright, and reads a
/// four-byte fetching add as the plain `lock` step that answers nothing. A
/// fixture asking that decoder would be asking one that cannot tell the
/// spellings apart.
const REVISION: &str = "-mcpu=v3";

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
                 name the width their opcode named cannot be checked without \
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

/// Answers the words one atomic directive becomes.
fn atomic_words(opcode: Opcode) -> Vec<Insn> {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions::default()));
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_atomic(&mut machine, u32::from(opcode.tag()), 2, 1, CELL, 2)
        .unwrap_or_else(|error| panic!("{opcode:?} is refused: {error}"));
    Emitter::close(&mut machine).expect("the record closes");
    machine.instructions().to_vec()
}

/// An outside decoder names the pointer width the opcode named.
///
/// The two spellings are the same operation over the same registers at the
/// same displacement, and the only field that differs is the size. So the
/// text the decoder answers is a reading of that field alone: a four-byte
/// atomic emitted as an eight-byte one comes back saying `u64` here, which is
/// the fault this fixture is written around and the one nothing else in this
/// tree could see.
#[test]
fn an_outside_decoder_reads_the_width_the_opcode_named_and_not_a_default() {
    let narrow = disassembled(&atomic_words(Opcode::AtomicAddI32Little));
    let wide = disassembled(&atomic_words(Opcode::AtomicAddI64Little));

    assert!(
        narrow.contains("u32"),
        "the decoder read a four-byte atomic add as {narrow:?}, which does \
         not name the four bytes its opcode named",
    );
    assert!(
        !narrow.contains("u64"),
        "the decoder read a four-byte atomic add as {narrow:?}, which names \
         eight bytes; that is the double-word size field written into a word \
         the guest asked four of",
    );
    assert!(
        wide.contains("u64"),
        "the decoder read an eight-byte atomic add as {wide:?}, which does \
         not name the eight bytes its opcode named",
    );
    assert_ne!(
        narrow.trim(),
        wide.trim(),
        "the decoder read the two widths as the same text, so this fixture \
         is measuring nothing",
    );
}

/// The exchange and the compare-and-swap carry the width too.
///
/// Both spell their fetch bit inside their own immediate rather than beside
/// an operation, so both reach the size field by a different arm than a
/// fetching add does, and a fix applied to one arm and not the others would
/// pass the fixture above.
#[test]
fn every_atomic_spelling_carries_the_width_and_not_only_the_fetching_add() {
    for (narrow, wide, named) in [
        (
            Opcode::AtomicExchangeI32Little,
            Opcode::AtomicExchangeI64Little,
            "xchg",
        ),
        (
            Opcode::AtomicCompareAndSwapI32Little,
            Opcode::AtomicCompareAndSwapI64Little,
            "cmpxchg",
        ),
        (
            Opcode::AtomicAndI32Little,
            Opcode::AtomicAndI64Little,
            "and",
        ),
        (Opcode::AtomicOrI32Little, Opcode::AtomicOrI64Little, "or"),
        (
            Opcode::AtomicXorI32Little,
            Opcode::AtomicXorI64Little,
            "xor",
        ),
    ] {
        let read = disassembled(&atomic_words(narrow));
        assert!(
            read.contains(named),
            "the decoder read {narrow:?} as {read:?}, which does not name \
             the operation the opcode named",
        );
        assert!(
            read.contains("32"),
            "the decoder read {narrow:?} as {read:?}, which does not name \
             four bytes",
        );
        assert!(
            !read.contains("u64") && !read.contains("_64"),
            "the decoder read {narrow:?} as {read:?}, which names eight \
             bytes; that is the double-word size field written into a word \
             the guest asked four of",
        );
        let read = disassembled(&atomic_words(wide));
        assert!(
            read.contains(named),
            "the decoder read {wide:?} as {read:?}, which does not name the \
             operation the opcode named",
        );
        assert!(
            read.contains("u64") || read.contains("_64"),
            "the decoder read {wide:?} as {read:?}, which does not name \
             eight bytes",
        );
    }
}

/// The fetch bit reaches the decoder, and a fetching atomic is not read as
/// the plain one beside it.
///
/// Two words that differ in one bit of the immediate, and the revision this
/// file names spells them differently: one answers the value the cell held into
/// a register and one answers nothing. A decoder told nothing about the
/// revision reads both as the second, which is why this fixture would pass
/// against a machine that dropped the bit entirely where the decoder is not
/// pointed where it is.
#[test]
fn a_fetching_atomic_is_read_as_one_that_answers_and_not_as_the_plain_step() {
    let read = disassembled(&atomic_words(Opcode::AtomicAddI32Little));
    assert!(
        read.contains("atomic_fetch_add"),
        "the decoder read a fetching four-byte add as {read:?}, which is the \
         step that answers nothing; the bit saying the value the cell held comes back \
         did not reach it",
    );
    let read = disassembled(&atomic_words(Opcode::AtomicAddI64Little));
    assert!(
        read.contains("atomic_fetch_add"),
        "the decoder read a fetching eight-byte add as {read:?}, which is \
         the step that answers nothing",
    );
}

/// eBPF fills two of the four sizes in `BPF_ATOMIC`, and the other two are
/// refused where they are asked for.
///
/// The one-byte and two-byte atomics have no instruction here at all. Writing
/// the double-word word for them is the same fault the fixtures above
/// measure, two sizes further from what the guest asked: an atomic increment
/// of one byte becomes an atomic increment of eight.
#[test]
fn an_atomic_of_a_width_ebpf_has_not_got_is_refused_and_never_widened() {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions::default()));
    Emitter::open(&mut machine, 0).expect("the record opens");
    for opcode in [
        Opcode::AtomicAddI8,
        Opcode::AtomicAddI16Little,
        Opcode::AtomicExchangeI8,
        Opcode::AtomicAndI16Little,
    ] {
        let refusal = Emitter::emit_atomic(
            &mut machine,
            u32::from(opcode.tag()),
            2,
            1,
            CELL,
            2,
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} is written as some word eBPF has, and every word it \
             has touches more bytes than this opcode names",
        );
    }
    assert!(
        machine.instructions().is_empty(),
        "a refused atomic left words behind",
    );
}

/// A big-endian atomic is refused rather than spelled as its little-endian
/// twin.
///
/// The two carry the same width, the same family and the same direction, and
/// nothing outside the registry's own byte-order declaration tells them
/// apart: the emitted word would be identical, and the decoder would read it
/// as the little-endian one because that is what it is.
#[test]
fn a_big_endian_atomic_is_refused_because_the_word_would_read_as_the_other() {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions::default()));
    Emitter::open(&mut machine, 0).expect("the record opens");
    for opcode in [
        Opcode::AtomicAddI32Big,
        Opcode::AtomicAddI64Big,
        Opcode::AtomicExchangeI64Big,
    ] {
        let refusal = Emitter::emit_atomic(
            &mut machine,
            u32::from(opcode.tag()),
            2,
            1,
            CELL,
            2,
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} is spelled, and the only word this machine can \
             have spelled it as reads back as the little-endian opcode",
        );
    }
}
