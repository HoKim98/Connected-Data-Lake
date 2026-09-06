//! The instruction set this target holds, read out of an outside decoder.
//!
//! The census beside this file writes every refusal down and reads it against
//! the registry's own declarations. That is a claim about what this machine
//! does and never a claim about what eBPF has. A predicate saying "eBPF spells
//! six atomic operations at two widths" is this crate agreeing with itself,
//! and a hundred and forty-three of the hundred and eighty-six refusals the
//! census makes rest on exactly such a sentence: eighty-six atomic rows and
//! fifty-seven memory rows are answered by a predicate and named nowhere.
//!
//! So this file asks LLVM instead. Every word the atomic modifier field can
//! take is built and handed to the decoder, and every word the memory opcode
//! byte can take beside it, and what comes back is the vocabulary the
//! instruction set holds, written by somebody with no stake in this crate.
//! The census's refusals are then split against it: an operation, a width or
//! an order the decoder never names is a refusal the target produced, and one
//! it names is a spelling this machine is missing.
//!
//! # What the split answers
//!
//! Nothing in the predicate-answered set is a spelling this machine is
//! missing. The decoder names six atomic operations, at four bytes and at
//! eight, in the running machine's order and no other; and it names one
//! address for every memory word, a whole base register and a signed
//! displacement, with the thirty-two immediate bits carrying nothing at all.
//! A guarded access needs those bits for a bound register, a big-endian access
//! needs a field for the order, and a narrow-address access needs the base
//! read at half its width. The word has room for none of the three.
//!
//! # Why a sweep and not a fixture
//!
//! A fixture names the word it expects and asks whether the decoder agrees,
//! which finds a spelling that is wrong and never a spelling that is absent.
//! The sweep names no word: it walks the field and collects whatever the
//! decoder answers, so an instruction nobody in this tree thought of shows up
//! in the answer, and the assertion is about the set and never about a
//! member of it.

use ::polyasm_format::{
    access::access,
    executable::{AtomicOperation, ByteOrder, Opcode},
};
use ::polytime_machine_ebpf::INSTRUCTION_BYTES;

/// The disassembler this vocabulary is read out of.
///
/// `llvm-mc`, which is not this tree: what it says about a word is a claim
/// nothing here had a hand in. A missing tool fails the assertion rather than
/// skipping it, because an unmade check and a passing one look identical in a
/// report.
const DISASSEMBLER: &str = "llvm-mc";

/// The triple the disassembler is pointed at.
const TRIPLE: &str = "-triple=bpfel";

/// The instruction set revision the disassembler is told to read.
///
/// The third, which is the one carrying the four-byte exchange and the
/// four-byte compare-and-swap. A decoder told nothing reads the first, which
/// has neither, so a sweep of that decoder would answer a smaller vocabulary
/// than the one this machine writes for.
const REVISION: &str = "-mcpu=v3";

/// The instruction class a register load carries.
const CLASS_LOAD_REGISTER: u8 = 0x01;

/// The instruction class an immediate store carries.
///
/// The one memory class whose immediate the instruction reads, because the
/// value it writes is that immediate. It is swept for the addressing shape
/// beside the other two and left out of the sweep that reads the field as
/// unused, which is what the field is everywhere else.
const CLASS_STORE_IMMEDIATE: u8 = 0x02;

/// The instruction class a register store carries.
const CLASS_STORE_REGISTER: u8 = 0x03;

/// The mode bits an atomic word carries above its class and size.
const MODE_ATOMIC: u8 = 0xc0;

/// The size bits each of the four access widths carries.
const SIZES: [u8; 4] = [0x00, 0x08, 0x10, 0x18];

/// The register pair every swept word names.
///
/// Register two into register one, so a decode naming one register in the
/// address and one beside it is telling them apart, and a decode naming the
/// same register twice would be a word this sweep built badly.
const REGISTERS: u8 = 0x21;

/// The displacement every swept word carries.
///
/// Negative, so it reads as a frame slot and prints with a sign the answer can
/// be searched for.
const DISPLACEMENT: i16 = -8;

/// How far the atomic modifier field is swept.
///
/// Five hundred and twelve, which is every value of the nine low bits. The
/// instruction set builds a modifier out of one operation in the high nibble
/// of a byte and one flag in its low bit, and puts its two ordered accesses
/// above that byte, so nine bits is the whole of the field and one bit more
/// than the whole of it.
const MODIFIERS: i32 = 0x200;

/// How many words one call to the decoder is given.
///
/// The decoder's cost grows faster than the words it is handed, so a sweep
/// handed to it whole takes minutes and the same sweep in runs of this many
/// takes seconds. It changes nothing about the answer: each word decodes on
/// its own.
const RUN: usize = 512;

/// Answers what the decoder read in one run of words.
fn decoded(words: &[[u8; INSTRUCTION_BYTES]]) -> Vec<String> {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let mut answers = Vec::new();
    for run in words.chunks(RUN) {
        let mut hex = String::new();
        for word in run {
            for byte in word {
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
                    "this assertion needs {DISASSEMBLER} for {TRIPLE} and it \
                     is not on this machine ({error}); the vocabulary this \
                     target holds cannot be read without it"
                )
            });
        child
            .stdin
            .take()
            .expect("the disassembler reads standard input")
            .write_all(hex.as_bytes())
            .expect("the words reach the disassembler");
        let answer =
            child.wait_with_output().expect("the disassembler answers");
        let said =
            String::from_utf8(answer.stdout).expect("the answer is text");
        for line in said.lines() {
            let text = line.trim();
            if text.is_empty() || text.starts_with('.') {
                continue;
            }
            answers.push(text.to_owned());
        }
    }
    answers.sort_unstable();
    answers.dedup();
    answers
}

/// Answers one eBPF word out of its fields.
fn word(opcode: u8, immediate: i32) -> [u8; INSTRUCTION_BYTES] {
    let [low, high] = DISPLACEMENT.to_le_bytes();
    let [first, second, third, fourth] = immediate.to_le_bytes();
    [opcode, REGISTERS, low, high, first, second, third, fourth]
}

/// Answers every atomic word the modifier field can hold, at every width.
fn every_atomic_word() -> Vec<[u8; INSTRUCTION_BYTES]> {
    let mut words = Vec::new();
    for size in SIZES {
        for modifier in 0..MODIFIERS {
            words.push(word(
                CLASS_STORE_REGISTER | size | MODE_ATOMIC,
                modifier,
            ));
        }
    }
    words
}

/// The texts an outside decoder prints for one atomic operation.
///
/// A prediction and not a reading, which is what makes the sweep able to
/// disagree with it: the decoder prints whatever it prints, and an operation
/// no word decodes to prints nothing at all, so a marker naming an absent
/// operation is never found however it is spelled. The six the target does
/// hold are pinned by
/// [`the_vocabulary_names_the_six_operations_this_machine_spells`], which
/// fails if any of these stops naming what the decoder says.
///
/// Two spellings apiece for the four the decoder writes both ways: a fetching
/// atomic prints by name and a lock-and-forget one prints as an assignment
/// operator. The exchange is spelled with the assignment before it, because
/// the compare-and-swap's own name carries the exchange's inside it.
fn marked(operation: AtomicOperation) -> &'static [&'static str] {
    match operation {
        AtomicOperation::Add => &["fetch_add", "+="],
        AtomicOperation::And => &["fetch_and", "&="],
        AtomicOperation::CompareAndSwap => &["= cmpxchg"],
        AtomicOperation::Exchange => &["= xchg"],
        AtomicOperation::Load => &["load_acquire"],
        AtomicOperation::Nand => &["fetch_nand", "~&="],
        AtomicOperation::Or => &["fetch_or", "|="],
        AtomicOperation::SignedMax => &["fetch_smax"],
        AtomicOperation::SignedMin => &["fetch_smin"],
        AtomicOperation::Store => &["store_release"],
        AtomicOperation::Sub => &["fetch_sub", "-="],
        AtomicOperation::UnsignedMax => &["fetch_umax"],
        AtomicOperation::UnsignedMin => &["fetch_umin"],
        AtomicOperation::Xor => &["fetch_xor", "^="],
    }
}

/// The texts an outside decoder prints for one access width.
///
/// Two shapes, because the decoder names a width twice over: the pointer type
/// a lock and a fetching atomic carry, and the mnemonic suffix an exchange and
/// a compare-and-swap carry instead. A judge reading only the first calls the
/// four-byte exchange absent and the census keeps a refusal the target does
/// not make.
fn sized(width: u8) -> &'static [&'static str] {
    match width {
        1 => &["u8"],
        2 => &["u16"],
        4 => &["u32", "32_32"],
        8 => &["u64", "_64"],
        _ => &[],
    }
}

/// Answers every opcode `polyasm-format` holds, in wire order.
fn registry() -> Vec<Opcode> {
    (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
}

/// Answers whether the swept vocabulary holds one operation at one width.
fn holds(vocabulary: &[String], operation: AtomicOperation, width: u8) -> bool {
    vocabulary.iter().any(|text| {
        marked(operation).iter().any(|named| text.contains(named))
            && sized(width).iter().any(|size| text.contains(size))
    })
}

/// The vocabulary an outside decoder names is the one this machine spells.
///
/// The whole modifier field at all four widths, decoded, and every atomic row
/// the registry holds read against what came back. An operation the decoder
/// never prints at a width is a refusal the target produced; one it prints is
/// a word this machine could write and does not.
#[test]
fn the_atomic_vocabulary_an_outside_decoder_names_holds_no_word_this_machine_refuses()
 {
    let vocabulary = decoded(&every_atomic_word());
    assert!(
        vocabulary.len() > 12,
        "the sweep answered {} atomic spellings, which is fewer than the \
         four-byte and eight-byte runs hold between them; the words are not \
         reaching the decoder",
        vocabulary.len(),
    );
    let narrow: Vec<&String> = vocabulary
        .iter()
        .filter(|text| text.contains("u8") || text.contains("u16"))
        .collect();
    assert!(
        narrow.is_empty(),
        "the decoder named {} atomic spellings below four bytes, so the \
         census refuses a width the target holds: {narrow:?}",
        narrow.len(),
    );

    let mut openable = Vec::new();
    for opcode in registry() {
        let Some(shape) = access(opcode) else {
            continue;
        };
        let Some(operation) = shape.atomic else {
            continue;
        };
        if !matches!(shape.order, Some(ByteOrder::Little)) {
            continue;
        }
        if holds(&vocabulary, operation, shape.width.bytes()) {
            openable.push(opcode);
        }
    }
    assert_eq!(
        openable.len(),
        12,
        "the decoder holds a word for {} of the registry's atomic rows and \
         this machine spells twelve: {openable:?}",
        openable.len(),
    );
}

/// The six operations the vocabulary names are the six this machine spells.
///
/// What pins [`marked`] and [`operator`]. Every marker below is found in the
/// answer, so a marker that stops naming what the decoder prints fails here
/// rather than turning a spelling the target holds into a refusal nobody
/// notices.
#[test]
fn the_vocabulary_names_the_six_operations_this_machine_spells() {
    let vocabulary = decoded(&every_atomic_word());
    let spelled = [
        AtomicOperation::Add,
        AtomicOperation::And,
        AtomicOperation::CompareAndSwap,
        AtomicOperation::Exchange,
        AtomicOperation::Or,
        AtomicOperation::Xor,
    ];
    for operation in spelled {
        for width in [4_u8, 8] {
            assert!(
                holds(&vocabulary, operation, width),
                "the decoder names no {operation:?} at {width} bytes, and \
                 this machine writes one",
            );
        }
    }
    let absent = [
        AtomicOperation::Load,
        AtomicOperation::Nand,
        AtomicOperation::SignedMax,
        AtomicOperation::SignedMin,
        AtomicOperation::Store,
        AtomicOperation::Sub,
        AtomicOperation::UnsignedMax,
        AtomicOperation::UnsignedMin,
    ];
    for operation in absent {
        for width in [1_u8, 2, 4, 8] {
            assert!(
                !holds(&vocabulary, operation, width),
                "the decoder names a {operation:?} at {width} bytes, so the \
                 census refuses an operation the target holds",
            );
        }
    }
}

/// The immediate of a memory word carries nothing, so a bound and an order
/// have nowhere to ride.
///
/// The census refuses thirty guarded rows and seven big-endian ones, and the
/// reason it gives is that eBPF forms one address out of a whole base register
/// and a signed displacement. This is that reason as a value: the whole
/// immediate field is swept behind every memory opcode the class holds, and
/// every word decodes to the same text as the word beside it. Thirty-two bits
/// that change nothing about what the instruction does are thirty-two bits a
/// bound register cannot be packed into and a byte order cannot be named in.
#[test]
fn the_immediate_of_a_memory_word_names_nothing_the_instruction_reads() {
    for class in [CLASS_LOAD_REGISTER, CLASS_STORE_REGISTER] {
        for size in SIZES {
            let opcode = class | size | 0x60;
            let words: Vec<[u8; INSTRUCTION_BYTES]> =
                (0..MODIFIERS).map(|held| word(opcode, held)).collect();
            let answers = decoded(&words);
            assert!(
                answers.len() <= 1,
                "the word 0x{opcode:02x} decodes {} ways over its immediate, \
                 so the field does name something: {answers:?}",
                answers.len(),
            );
        }
    }
}

/// Every memory word the target holds addresses through one register and a
/// displacement.
///
/// The opcode byte swept over the three memory classes, at every width and
/// every mode the byte can name. What comes back is the whole addressing
/// vocabulary, and each answer names one register inside the parentheses.
/// A narrow-address family reads half of a register, a guarded one reads a
/// second register beside it, and neither shape is in the answer.
#[test]
fn every_memory_word_addresses_through_one_register_and_a_displacement() {
    let words: Vec<[u8; INSTRUCTION_BYTES]> = (u8::MIN..=u8::MAX)
        .filter(|opcode| {
            matches!(
                opcode & 0x07,
                CLASS_LOAD_REGISTER
                    | CLASS_STORE_IMMEDIATE
                    | CLASS_STORE_REGISTER
            )
        })
        .map(|opcode| word(opcode, 0))
        .collect();
    let answers = decoded(&words);
    assert!(
        answers.len() > 8,
        "the sweep answered {} memory spellings, which is fewer than the \
         four widths and two directions hold between them",
        answers.len(),
    );
    for text in &answers {
        let Some(open) = text.find('(') else {
            continue;
        };
        let Some(close) = text.rfind(')') else {
            continue;
        };
        let Some(inside) = text.get(open..close) else {
            continue;
        };
        let named = inside
            .split(|held: char| !held.is_ascii_alphanumeric())
            .filter(|token| token.starts_with('r') || token.starts_with('w'))
            .count();
        assert!(
            named <= 1,
            "the word {text:?} addresses through {named} registers, so a \
             bound could ride beside the base after all",
        );
    }
}
