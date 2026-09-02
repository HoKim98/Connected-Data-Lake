//! What an x86 decoder reads in the bytes this machine wrote.
//!
//! Every other assertion in this crate reads a structure this crate also
//! filled in. [`::polytime_machine_host::encode::Entry`] carries a `names`
//! and a `kind`, and both are arguments a caller hands to `close` rather than
//! anything parsed back out of an instruction, so an assertion on them
//! compares a constant in a test against a constant in the emitter. An
//! emitter that wrote the wrong register and reported the right one would
//! pass every one of them.
//!
//! This file is the outside opinion. The bytes go to LLVM's x86 disassembler
//! and what is asserted is the text it answered, so a register written into
//! the wrong field is a different register here, a displacement computed
//! wrongly is a different number, and a store emitted where a load belonged
//! reads the other way round.
//!
//! # The exit status of this tool says nothing
//!
//! `llvm-mc -disassemble` answers zero whether or not it could read what it
//! is given: a word outside the instruction set is reported as a *warning*
//! on standard error and the run still succeeds. Four `0xff` bytes exit zero
//! with two of them; the bytes below exit zero with none. So the judgment
//! here is the number of refusals and never the status, and
//! [`the_decoder_this_crate_is_anchored_to_refuses_what_it_cannot_read`] is
//! where that number is shown to move.

use ::polyasm_format::executable::Opcode;
use ::polytime_core::{capability::Capabilities, machine::Emitter};
use ::polytime_machine_host::{
    NativeMachine,
    encode::{Entry, FILE, HOST_CALL_ORDINAL, SCRATCH, WORD_BYTES},
    native::{Pending, Placed, SAVES_NOTHING},
    options::NativeMachineOptions,
};

/// How wide a register file the machine under test carries.
const REGISTERS: usize = 32;

/// The disassembler this crate's emitted bytes are checked against.
///
/// A claim that these bytes are x86-64 is a claim about what an x86 decoder
/// makes of them and nothing weaker. A missing disassembler fails the
/// assertion rather than skipping it.
const DISASSEMBLER: &str = "llvm-mc";

/// The triple the disassembler is pointed at.
const TRIPLE: &str = "-triple=x86_64";

/// What the disassembler says about a word outside the instruction set.
///
/// It is written as a warning and the run still exits zero, so this text is
/// what gets counted. The exit status would call a refused word a pass.
const REFUSED: &str = "invalid instruction encoding";

/// The slot the host dispatch pointer is fetched from.
const DISPATCH_SLOT: u32 = 32;

/// The ordinal the fixture below asks the host for.
const ORDINAL: u32 = 3;

/// How many bytes of frame the fixture below cuts.
const FRAME_BYTES: u32 = 16;

/// The guest register the fixture reads its frame pointer into.
const FRAME_INTO: u8 = 9;

/// The names an x86 decoder writes the first eight registers under.
///
/// Indexed by the number the encoding gives them, which is the order the
/// instruction set numbers them in and not alphabetical. It stands here so a
/// register this crate names by constant can be turned into the text the
/// decoder answers, rather than the test spelling the text directly and
/// drifting from the constant.
const REGISTER_NAMES: [&str; 8] = [
    "%rax", "%rcx", "%rdx", "%rbx", "%rsp", "%rbp", "%rsi", "%rdi",
];

/// Answers the text a decoder writes one host register under.
fn named(host: u8) -> &'static str {
    let at = usize::from(host);
    REGISTER_NAMES
        .get(at)
        .copied()
        .unwrap_or_else(|| panic!("no register is encoded {host}"))
}

/// Answers the displacement one slot of the register file sits at.
///
/// Derived rather than restated: the emitter computes it the same way, from
/// the same constant, so a change to the file's stride moves both together.
fn slot_of(slot: u32) -> i64 {
    i64::from(slot) * i64::from(WORD_BYTES)
}

/// Answers how many words a disassembler refused.
fn refusals(said: &str) -> usize {
    said.matches(REFUSED).count()
}

/// Answers what LLVM's x86 disassembler read, and how much it refused.
///
/// The bytes are handed over as hex on standard input. Both halves of the
/// answer are returned because the text alone cannot say whether the decoder
/// gave up partway: a refused word simply does not appear in it.
fn disassembled(bytes: &[u8]) -> (String, usize) {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let mut hex = String::new();
    for byte in bytes {
        hex.push_str(&format!("0x{byte:02x} "));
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
                 not on this machine ({error}); the claim that these bytes \
                 are x86-64 cannot be checked without it"
            )
        });
    child
        .stdin
        .take()
        .expect("the disassembler reads standard input")
        .write_all(hex.as_bytes())
        .expect("the bytes reach the disassembler");
    let answer = child.wait_with_output().expect("the disassembler answers");
    let said = String::from_utf8_lossy(&answer.stderr).into_owned();
    let read = String::from_utf8(answer.stdout).expect("the answer is text");
    (read, refusals(&said))
}

/// Answers the bytes one record of every directive this crate lowers.
///
/// One frame opened and closed, a constant, a load, a move, a store, and a
/// host call, because those are the shapes whose encoding a decoder can
/// disagree with: a displacement, a base-plus-index address, a spill, and a
/// call through a slot.
fn body() -> Vec<u8> {
    let mut code = vec![0_u8; 1 << 16];
    let mut map = vec![Entry::EMPTY; 1 << 12];
    let mut placed = vec![Placed::EMPTY; 64];
    let mut pending = vec![Pending::EMPTY; 64];
    let mut linear = Vec::new();
    let mut machine = NativeMachine::<REGISTERS>::new(
        NativeMachineOptions {
            host_dispatch_slot: DISPATCH_SLOT,
            indirect_dispatch_slot: DISPATCH_SLOT + 1,
            status_returned: 0,
            status_trapped: 1,
        },
        Capabilities::NATIVE,
        &mut code,
        &mut map,
        &mut placed,
        &mut pending,
        &mut linear,
    );
    machine.open(0).expect("a record that will not open");
    machine
        .emit_frame_open(FRAME_BYTES, SAVES_NOTHING)
        .expect("a frame");
    machine
        .emit_frame_pointer(FRAME_INTO)
        .expect("a frame pointer");
    machine
        .emit_const(u32::from(Opcode::Xconst64.tag()), 1, 4096)
        .expect("a constant");
    machine
        .emit_const(u32::from(Opcode::Xconst64.tag()), 2, 65536)
        .expect("a constant");
    machine
        .emit_load(u32::from(Opcode::XLoad64LeO32.tag()), 3, 1, 0)
        .expect("a load");
    machine
        .emit_move(u32::from(Opcode::Xmov.tag()), 4, 3)
        .expect("a move");
    machine
        .emit_store(u32::from(Opcode::XStore64LeO32.tag()), 4, 2, 0)
        .expect("a store");
    machine.emit_host_call(ORDINAL).expect("a host call");
    machine
        .emit_frame_close(FRAME_BYTES, SAVES_NOTHING)
        .expect("a frame");
    machine.emit_return().expect("a return");
    machine.close().expect("a record that will not close");
    machine.body(0).expect("no such record").to_vec()
}

/// Every byte this machine writes is one an x86 decoder reads.
///
/// The first thing an outside opinion can settle, and the thing this crate
/// had no way to ask before: that the bytes are instructions at all. A
/// register written into the wrong field of a ModRM byte, a REX prefix left
/// off a wide operand, or a displacement written at the wrong width all show
/// up here, and none of them show up in a map the emitter filled in itself.
#[test]
fn every_byte_this_machine_writes_is_one_an_x86_decoder_reads() {
    let bytes = body();
    let (read, refused) = disassembled(&bytes);
    assert_eq!(
        refused, 0,
        "an x86 decoder refused {refused} of the words this machine wrote:\n\
         {read}"
    );
    assert!(
        read.contains("retq"),
        "the decoder read no return, so it did not reach the end of the \
         body:\n{read}"
    );
}

/// The decoder this crate is anchored to refuses what it cannot read.
///
/// The counterpart, and it is what keeps every assertion in this file from
/// being vacuous. It also fixes the shape of the judgment: the status is
/// zero for both the readable bytes and the unreadable ones, so a test
/// written against the status would pass on four bytes of `0xff`. The count
/// of refusals is what moves.
#[test]
fn the_decoder_this_crate_is_anchored_to_refuses_what_it_cannot_read() {
    let (_, refused) = disassembled(&[0xff, 0xff, 0xff, 0xff]);
    assert!(
        refused > 0,
        "the decoder read four bytes of 0xff as instructions, so it is not \
         deciding anything about the bytes it is given"
    );
    let (_, none) = disassembled(&body());
    assert_eq!(
        none, 0,
        "the same decoder refuses what this machine wrote, so the count \
         above is not telling the two apart"
    );
}

/// A host call puts its ordinal in the register the convention names.
///
/// The ordinal is the one thing about a host call that a caller cannot read
/// back out of this crate: `Entry::names` carries it for an `IndirectCall`, but
/// that field is the argument `close` is handed and the ordinal is not in the
/// call instruction at all. It is in a constant placed into
/// [`HOST_CALL_ORDINAL`] some instructions earlier, and nothing asserted that
/// constant's destination. A guest asking for one host operation and a
/// dispatcher entering another is what that leaves open, and it is decided here
/// instead: the number and the register are both read out of the text.
#[test]
fn a_host_call_puts_its_ordinal_in_the_register_the_convention_names() {
    let (read, refused) = disassembled(&body());
    assert_eq!(refused, 0, "the decoder refused a word:\n{read}");

    let file = named(FILE);
    let placed = format!("${ORDINAL}, {}", named(HOST_CALL_ORDINAL));
    assert!(
        read.contains(&placed),
        "the ordinal this body asks for is not placed in the register the \
         convention passes it in, so the host is entered for some other \
         operation than the one the guest named: looked for `{placed}` \
         in:\n{read}"
    );

    let fetched =
        format!("{}({}), {}", slot_of(DISPATCH_SLOT), file, named(SCRATCH));
    assert!(
        read.contains(&fetched),
        "the dispatch pointer is not fetched from the slot this machine is \
         given: looked for `{fetched}` in:\n{read}"
    );
    assert!(
        read.contains(&format!("callq\t*{}", named(SCRATCH))),
        "the host is not entered through the pointer that is fetched:\n\
         {read}"
    );
}

/// A write-back stores into the slot the guest register numbers.
///
/// Three facts the emitter's own map cannot answer. The first is direction: a
/// spill and a reload differ by one bit of the opcode, and `Entry::kind`
/// calls both of them a transfer, so a landing that reloaded where it should
/// have written back would read the same in the map and the opposite here.
/// The second is the slot: the map records which guest register an
/// instruction is *about*, and the displacement that decides which slot it
/// actually reaches is never compared against it.
///
/// The third is width, and it is the one a decoder written in this tree
/// would be least likely to catch. A missing `REX.W` turns a sixty-four-bit
/// spill into a thirty-two-bit one: the opcode byte, the ModRM byte and the
/// displacement are all unchanged, so a decoder that reads those three and
/// stops agrees with the emitter completely. What changes is the mnemonic
/// LLVM prints, `movl` where `movq` belonged, and half the register is
/// silently left behind.
#[test]
fn a_write_back_stores_into_the_slot_the_guest_register_numbers() {
    let (read, refused) = disassembled(&body());
    assert_eq!(refused, 0, "the decoder refused a word:\n{read}");

    let file = named(FILE);
    let spills: Vec<&str> = read
        .lines()
        .map(str::trim)
        .filter(|line| line.contains(&format!("({file})")))
        .collect();
    assert!(
        spills.len() >= 2,
        "this body spills nothing, so there is no write-back to read:\n{read}"
    );

    let written = spills
        .iter()
        .filter(|line| {
            line.split_once(", ")
                .is_some_and(|(_, into)| into.contains(&format!("({file})")))
        })
        .count();
    assert!(
        written > 0,
        "every access to the register file reads it and none writes it \
         back, so a body that held a register in a host one would lose \
         it:\n{read}"
    );

    for line in &spills {
        // The mnemonic's width suffix and not its whole spelling: the file
        // carries slots that are not guest registers (the depth a guest
        // spends is one), and an instruction other than a move reaches
        // those. What must hold of every one of them is the width, which is
        // what a `movl` where a `movq` belonged would break.
        let mnemonic = line.split_whitespace().next().unwrap_or_default();
        assert!(
            mnemonic.ends_with('q'),
            "a register file access is not a full-width one, so a body \
             holding a sixty-four-bit guest register writes back only half \
             of it and the other half is whatever the slot held: `{line}` \
             in:\n{read}"
        );
    }

    let frame_slot = format!("{}({file})", slot_of(u32::from(FRAME_INTO)));
    assert!(
        read.contains(&frame_slot),
        "the frame pointer this body read into guest register {FRAME_INTO} \
         is not written back to that register's own slot: looked for \
         `{frame_slot}` in:\n{read}"
    );
}
