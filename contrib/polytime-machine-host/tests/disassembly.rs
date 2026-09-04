//! What an x86 decoder reads in the bytes this machine wrote.
//!
//! Every other assertion in this crate reads a structure this crate also
//! filled in. [`::polytime_machine_host::arch::x86_64::Entry`] carries a
//! `names`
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

#![feature(macro_metavar_expr_concat)]

mod row;

use ::polyasm_format::{
    executable::{Opcode, OperandLayout},
    width::{Width, condition, operand_precision, precision},
};
use ::polytime_core::{Result, capability::Capabilities, machine::Emitter};
use ::polytime_machine_host::{
    NativeMachine,
    consts::UNSEATED_WINDOW,
    arch::x86_64::{
        Entry, FILE, FLOATING_BANK_OFFSET, HOST_CALL_ORDINAL, SCRATCH,
        WORD_BYTES,
    },
    native::{Pending, Placed, SAVES_NOTHING},
    options::NativeMachineOptions,
};

use self::row::{REGISTERS, Stand, attempted};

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
const ORDINAL: u8 = 3;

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
            hold_across_branch: true,
            hold_across_landing: false,
            landing_window: UNSEATED_WINDOW,
            counted_extension: false,
            indexed_add: false,
            live_write_back: true,
            preserved_bank: false,
            resident_bank: false,
            promote_frame_cell: false,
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
        .emit_PushFrameSave(FRAME_BYTES, SAVES_NOTHING)
        .expect("a frame");
    machine.emit_XmovFp(FRAME_INTO).expect("a frame pointer");
    machine.emit_Xconst64(1, 4096).expect("a constant");
    machine.emit_Xconst64(2, 65536).expect("a constant");
    machine.emit_XLoad64LeO32(3, 1, 0).expect("a load");
    machine.emit_Xmov(4, 3).expect("a move");
    machine.emit_XStore64LeO32(4, 2, 0).expect("a store");
    machine
        .emit_Xadd128(5, 6, 1, 2, 3, 4)
        .expect("a doubled-width sum");
    machine
        .emit_CallIndirectHost(ORDINAL)
        .expect("a host call");
    machine
        .emit_PopFrameRestore(FRAME_BYTES, SAVES_NOTHING)
        .expect("a frame");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
    machine.body(0).expect("no such record").to_vec()
}

/// The guest register an atomic in the fixture below forms its address from.
const ATOMIC_BASE: u8 = 1;

/// The guest register an atomic in the fixture below answers into.
const ATOMIC_INTO: u8 = 3;

/// The guest register an atomic in the fixture below reads its operand from.
const ATOMIC_OPERAND: u8 = 2;

/// What an x86 decoder writes each of the fixture's indivisible instructions
/// under.
///
/// Every one carries its width suffix, and that is what the list is for. A
/// mnemonic alone is satisfied by the wrong width: a `lock` prefix written
/// after the REX byte instead of before it leaves the REX no longer adjacent
/// to the opcode and therefore ignored, so a sixty-four-bit compare-and-swap
/// decodes as a thirty-two-bit one, reads as an ordinary instruction and
/// exchanges half of what the guest named.
const SPELLINGS: [&str; 9] = [
    "xchgb", "xchgw", "xaddl", "xaddq", "cmpxchgb", "cmpxchgl", "cmpxchgq",
    "lock", "mfence",
];

/// The displacement the fixture below adds to every atomic's base.
///
/// Not zero, and that is the whole point of it: a displacement of zero reads
/// the same in the text whether the emitter carried it or dropped it, so the
/// number that proves an atomic reached the address the guest named has to be
/// one no default would produce.
const ATOMIC_OFFSET: i32 = 0x40;

/// Answers the bytes of one record of every atomic shape this machine writes.
///
/// Four shapes and not one, because they are four different encodings: the
/// exchanging add and the compare-and-exchange are two opcode bytes under a
/// `lock` prefix, the exchange is one opcode byte under no prefix at all, and
/// the fold is a compare-and-exchange with a branch reaching back over it. A
/// decoder is the only reader that can say the prefix landed ahead of the REX
/// byte rather than after it, and that the displacement is in the instruction
/// rather than lost.
fn atomics() -> Vec<u8> {
    let mut code = vec![0_u8; 1 << 16];
    let mut map = vec![Entry::EMPTY; 1 << 12];
    let mut placed = vec![Placed::EMPTY; 64];
    let mut pending = vec![Pending::EMPTY; 64];
    let mut linear = Vec::new();
    let mut machine = NativeMachine::<REGISTERS>::new(
        NativeMachineOptions {
            hold_across_branch: true,
            hold_across_landing: false,
            landing_window: UNSEATED_WINDOW,
            counted_extension: false,
            indexed_add: false,
            live_write_back: true,
            preserved_bank: false,
            resident_bank: false,
            promote_frame_cell: false,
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
        .emit_AtomicLoadI32Little(ATOMIC_INTO, ATOMIC_BASE, ATOMIC_OFFSET)
        .expect("an indivisible load");
    machine
        .emit_AtomicStoreI8(ATOMIC_BASE, ATOMIC_OFFSET, ATOMIC_OPERAND)
        .expect("an indivisible store");
    machine
        .emit_AtomicAddI32Little(
            ATOMIC_INTO,
            ATOMIC_BASE,
            ATOMIC_OFFSET,
            ATOMIC_OPERAND,
        )
        .expect("an exchanging add");
    machine
        .emit_AtomicSubI64Little(
            ATOMIC_INTO,
            ATOMIC_BASE,
            ATOMIC_OFFSET,
            ATOMIC_OPERAND,
        )
        .expect("an exchanging subtraction");
    machine
        .emit_AtomicExchangeI16Little(
            ATOMIC_INTO,
            ATOMIC_BASE,
            ATOMIC_OFFSET,
            ATOMIC_OPERAND,
        )
        .expect("an exchange");
    machine
        .emit_AtomicCompareAndSwapI64Little(
            ATOMIC_INTO,
            ATOMIC_BASE,
            ATOMIC_OFFSET,
            ATOMIC_OPERAND,
        )
        .expect("a compare and exchange");
    machine
        .emit_AtomicOrI32Little(
            ATOMIC_INTO,
            ATOMIC_BASE,
            ATOMIC_OFFSET,
            ATOMIC_OPERAND,
        )
        .expect("a folded or");
    machine
        .emit_AtomicSignedMinI8(
            ATOMIC_INTO,
            ATOMIC_BASE,
            ATOMIC_OFFSET,
            ATOMIC_OPERAND,
        )
        .expect("a folded minimum");
    machine.emit_AtomicFence().expect("a fence");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
    machine.body(0).expect("no such record").to_vec()
}

/// Every atomic this machine writes is one an x86 decoder reads, and it
/// reaches the address the guest named.
///
/// The map cannot answer either half. `Entry::kind` says an instruction is an
/// indivisible access because that is the word the emitter passed to `close`,
/// and the displacement it carries is never compared against the offset the
/// directive was given. A `lock` prefix written after the REX byte instead of
/// before it decodes as a different instruction entirely, and a displacement
/// dropped decodes as an address the guest never named, which is exactly the
/// wrong answer that kept every one of these refused.
#[test]
fn every_atomic_this_machine_writes_reaches_the_address_the_guest_named() {
    let (read, refused) = disassembled(&atomics());
    assert_eq!(
        refused, 0,
        "an x86 decoder refused {refused} of the words this machine wrote \
         for an atomic:\n{read}"
    );
    for spelling in SPELLINGS {
        assert!(
            read.contains(spelling),
            "the decoder read no `{spelling}`, so one of the atomic shapes \
             this machine claims to write is spelled as something else. A \
             width suffix that differs is the one to look at: a `lock` \
             prefix written after the REX byte rather than before it leaves \
             the REX ignored, which narrows a sixty-four-bit atomic to \
             thirty-two and reads as a plausible instruction:\n{read}"
        );
    }
    let reached = read
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.contains("xadd")
                || line.contains("cmpxchg")
                || line.contains("xchg")
        })
        .count();
    assert!(
        reached > 0,
        "this fixture wrote no indivisible instruction at all:\n{read}"
    );
    let displaced = read
        .lines()
        .map(str::trim)
        .filter(|line| {
            (line.contains("xadd")
                || line.contains("cmpxchg")
                || line.contains("xchg"))
                && line.contains(&format!("{ATOMIC_OFFSET}("))
        })
        .count();
    assert_eq!(
        displaced, reached,
        "an indivisible instruction reached its base register rather than \
         the address the guest named; every one of them was handed \
         {ATOMIC_OFFSET}:\n{read}"
    );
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

/// The mask the fixture's byte shuffle is given.
///
/// Every even lane reads the second source and every odd lane the first, so
/// neither of the two masks it is spelled with is the other and neither is
/// all zeroes. A shuffle written with one mask twice, or with a mask left in
/// the register from the step before, answers a vector this cannot be.
const SHUFFLE_MASK: u128 = 0x0f_1e_0d_1c_0b_1a_09_18_07_16_05_14_03_12_01_10;

/// Answers the bytes of one record whose only step is a byte shuffle.
///
/// Apart from [`body`] because a vector access to the register file is not a
/// whole-word move, and
/// [`a_write_back_stores_into_the_slot_the_guest_register_numbers`] reads every
/// access to that file and asserts it is one. Both claims are true of their own
/// fixture and neither is true of the other's.
fn shuffled() -> Vec<u8> {
    let mut code = vec![0_u8; 1 << 16];
    let mut map = vec![Entry::EMPTY; 1 << 12];
    let mut placed = vec![Placed::EMPTY; 64];
    let mut pending = vec![Pending::EMPTY; 64];
    let mut linear = Vec::new();
    let mut machine = NativeMachine::<REGISTERS>::new(
        NativeMachineOptions {
            hold_across_branch: true,
            hold_across_landing: false,
            landing_window: UNSEATED_WINDOW,
            counted_extension: false,
            indexed_add: false,
            live_write_back: true,
            preserved_bank: false,
            resident_bank: false,
            promote_frame_cell: false,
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
        .emit_VectorShuffle8X128(7, 5, 6, SHUFFLE_MASK)
        .expect("a byte shuffle");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
    machine.body(0).expect("no such record").to_vec()
}

/// A byte shuffle reads both of its sources and neither of them twice.
///
/// The map cannot answer this. `Entry::kind` calls all three of the packed
/// instructions arithmetic, and the two masks are constants placed through a
/// register the map names nothing for, so the only reader that can say the
/// two shuffles took different masks and that the union is an or rather than
/// a second shuffle is a decoder.
#[test]
fn a_byte_shuffle_reads_both_of_its_sources_through_a_mask_each() {
    let (read, refused) = disassembled(&shuffled());
    assert_eq!(refused, 0, "the decoder refused a word:\n{read}");

    let shuffles = read.matches("pshufb").count();
    assert_eq!(
        shuffles, 2,
        "a byte shuffle over two sources is not two shuffles, so one source \
         reaches the answer unshuffled or not at all:\n{read}"
    );
    assert!(
        read.contains("por"),
        "the two shuffled halves are not combined, so the lanes one of them \
         supplied are lost:\n{read}"
    );
    let inserted = read.matches("pinsrq").count();
    assert_eq!(
        inserted, 2,
        "a whole-vector mask is not built from both of its halves, so the \
         eight lanes above the first are shuffled by whatever the register \
         held:\n{read}"
    );
}

/// A doubled-width sum carries its carry from one half straight to the other.
///
/// The map cannot answer this. `Entry::kind` calls both halves arithmetic and
/// says nothing about which instruction each one is, and the thing that makes
/// the pair a doubled-width sum rather than two unrelated ones is that the
/// carry flag survives between them. Anything that writes a flag standing in
/// the middle, a fetch that was hoisted, a spill the cache decided on, breaks
/// it silently: both instructions still decode, both still add, and the high
/// half is short by one wherever the low half overflowed.
#[test]
fn a_doubled_width_sum_lets_nothing_stand_between_its_two_halves() {
    let (read, refused) = disassembled(&body());
    assert_eq!(refused, 0, "the decoder refused a word:\n{read}");

    let lines: Vec<&str> = read.lines().map(str::trim).collect();
    let carried = lines
        .iter()
        .position(|line| line.starts_with("adcq"))
        .expect(
            "the decoder read no add-with-carry, so the high half of a \
             doubled-width sum is spelled as an ordinary add and every \
             overflow out of the low half is lost",
        );
    let summed = carried.checked_sub(1).and_then(|at| lines.get(at));
    assert!(
        summed.is_some_and(|line| line.starts_with("addq")),
        "something other than the low sum stands immediately above the \
         add-with-carry, so the carry it reads is whatever that instruction \
         left:\n{read}"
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

/// A host call is a direct call and leaves nothing else behind.
///
/// Three instructions stood here once: the ordinal placed in a register, the
/// dispatcher fetched out of the file, and an entry through it. All three are
/// gone, and the outside opinion is what says so: the ordinal, the fetch and
/// the indirect entry are each looked for by the text a decoder writes them
/// under, and each has to be absent. An emitter that kept one of them and
/// stopped reading it would leave the byte in every host call a guest makes
/// and nothing inside this crate would notice.
///
/// The call itself is counted rather than matched, because its distance is
/// left for a linker and the text a decoder writes for an unwritten distance
/// says nothing about what is entered.
#[test]
fn a_host_call_is_a_direct_call_and_carries_no_ordinal() {
    let (read, refused) = disassembled(&body());
    assert_eq!(refused, 0, "the decoder refused a word:\n{read}");

    let file = named(FILE);
    let placed = format!("${ORDINAL}, {}", named(HOST_CALL_ORDINAL));
    assert!(
        !read.contains(&placed),
        "the ordinal is still placed in a register nothing reads it out of: \
         found `{placed}` in:\n{read}"
    );

    let fetched =
        format!("{}({}), {}", slot_of(DISPATCH_SLOT), file, named(SCRATCH));
    assert!(
        !read.contains(&fetched),
        "a dispatch pointer is still fetched from the file for a host call: \
         found `{fetched}` in:\n{read}"
    );
    assert!(
        !read.contains(&format!("callq\t*{}", named(SCRATCH))),
        "the host is still entered through a register:\n{read}"
    );
    assert_eq!(
        read.matches("callq").count(),
        1,
        "the body makes one call and it is the host operation it named:\n\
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

/// The floating guest register the move below reads.
const FLOAT_FROM: u8 = 5;

/// The floating guest register the move below writes.
///
/// A different number from [`FLOAT_FROM`], because a move between one slot
/// and itself would read the same displacement twice and could not tell a
/// move that reached the destination from one that did not.
const FLOAT_INTO: u8 = 9;

/// Answers the displacement one slot of the floating bank sits at.
///
/// Derived from the same two constants the emitter forms the address out of,
/// so a bank that moves or a stride that changes moves this with it.
fn floating_slot_of(slot: u8) -> i64 {
    i64::from(FLOATING_BANK_OFFSET) + i64::from(slot) * i64::from(WORD_BYTES)
}

/// Answers the bytes of one record holding a single floating move.
fn floating_move() -> Vec<u8> {
    let mut code = vec![0_u8; 1 << 16];
    let mut map = vec![Entry::EMPTY; 1 << 12];
    let mut placed = vec![Placed::EMPTY; 64];
    let mut pending = vec![Pending::EMPTY; 64];
    let mut linear = Vec::new();
    let mut machine = NativeMachine::<REGISTERS>::new(
        NativeMachineOptions {
            hold_across_branch: true,
            hold_across_landing: false,
            landing_window: UNSEATED_WINDOW,
            counted_extension: false,
            indexed_add: false,
            live_write_back: true,
            preserved_bank: false,
            resident_bank: false,
            promote_frame_cell: false,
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
        .emit_Fmov(FLOAT_INTO, FLOAT_FROM)
        .expect("a floating move this machine writes");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
    machine.body(0).expect("no such record").to_vec()
}

/// A floating move carries the whole slot from the source's place in the
/// floating bank to the destination's.
///
/// `Fmov` is one spelling for both precisions and carries neither, so what
/// this machine writes for it has to be right at both. The slot is one word
/// wide whichever precision was written into it, and a move that carried only
/// the low half would leave the half above the destination's value holding
/// whatever that slot held before, which is not what the source held.
///
/// The width is read off the mnemonic and not off the opcode bytes, because
/// those are the same three for both widths: what separates a whole-slot move
/// from a four-byte one here is the prefix, and the decoder is the reader that
/// says which of the two it read.
///
/// Two displacements and not one, because a move that read the right slot and
/// wrote the wrong one decodes as a perfectly good instruction.
#[test]
fn a_floating_move_carries_the_whole_slot_between_the_two_it_names() {
    let (read, refused) = disassembled(&floating_move());
    assert_eq!(refused, 0, "the decoder refused a word:\n{read}");

    let moves: Vec<&str> = read
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("movsd"))
        .collect();
    assert_eq!(
        moves.len(),
        2,
        "a floating move is a whole-slot read and a whole-slot write, and \
         the decoder read {} of them, so either a precision narrower than \
         the slot was written or the value never reached the bank:\n{read}",
        moves.len(),
    );

    let source = format!("{}({})", floating_slot_of(FLOAT_FROM), named(FILE));
    let destination =
        format!("{}({})", floating_slot_of(FLOAT_INTO), named(FILE));
    assert!(
        moves.first().is_some_and(|line| line.contains(&source)),
        "the move does not read floating guest register {FLOAT_FROM} out of \
         its own slot: looked for `{source}` in:\n{read}"
    );
    assert!(
        moves.get(1).is_some_and(|line| line.contains(&destination)),
        "the move does not write floating guest register {FLOAT_INTO} into \
         its own slot: looked for `{destination}` in:\n{read}"
    );
}

/// The floating guest register the select below answers into.
const FLOAT_CHOSEN: u8 = 11;

/// The floating guest register the select below takes when its condition
/// holds.
const FLOAT_TAKEN: u8 = 12;

/// The floating guest register the select below takes when it does not.
///
/// Three different numbers, for the reason [`FLOAT_INTO`] is a different
/// number from [`FLOAT_FROM`]: a select that read one slot where it meant the
/// other decodes as a perfectly good instruction.
const FLOAT_FALLEN: u8 = 13;

/// The integer guest register the select below reads its condition out of.
const SELECT_CONDITION: u8 = 4;

/// One four-register row's own method, named by a fixture that drives two of
/// them.
///
/// A method and never a tag, because the trait carries no method that takes
/// one: the two selects are two rows, and a fixture that means both names
/// both.
type Chosen =
    fn(&mut NativeMachine<'_, REGISTERS>, u8, u8, u8, u8) -> Result<()>;

/// The narrow floating choice, written through the row's own method.
///
/// A named function and not the method itself, because a method reached
/// through a type names one machine's lifetime and a fixture builds a fresh
/// machine for every row it drives. Written this way the name stands for the
/// row at whatever lifetime the caller has.
fn float_select_32(
    machine: &mut NativeMachine<'_, REGISTERS>,
    chosen: u8,
    condition: u8,
    taken: u8,
    fallen: u8,
) -> Result<()> {
    machine.emit_FSelect32(chosen, condition, taken, fallen)
}

/// The whole-width floating choice, written through the row's own method.
fn float_select_64(
    machine: &mut NativeMachine<'_, REGISTERS>,
    chosen: u8,
    condition: u8,
    taken: u8,
    fallen: u8,
) -> Result<()> {
    machine.emit_FSelect64(chosen, condition, taken, fallen)
}

/// Answers the bytes of one record holding a single floating select.
fn floating_select(row: Chosen) -> Vec<u8> {
    let mut code = vec![0_u8; 1 << 16];
    let mut map = vec![Entry::EMPTY; 1 << 12];
    let mut placed = vec![Placed::EMPTY; 64];
    let mut pending = vec![Pending::EMPTY; 64];
    let mut linear = Vec::new();
    let mut machine = NativeMachine::<REGISTERS>::new(
        NativeMachineOptions {
            hold_across_branch: true,
            hold_across_landing: false,
            landing_window: UNSEATED_WINDOW,
            counted_extension: false,
            indexed_add: false,
            live_write_back: true,
            preserved_bank: false,
            resident_bank: false,
            promote_frame_cell: false,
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
    row(
        &mut machine,
        FLOAT_CHOSEN,
        SELECT_CONDITION,
        FLOAT_TAKEN,
        FLOAT_FALLEN,
    )
    .expect("a floating select this machine writes");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
    machine.body(0).expect("no such record").to_vec()
}

/// A floating select reads at its own precision and writes the whole slot.
///
/// This machine has no conditional move over the floating bank, and the
/// refusal that used to stand here said so. A select computes nothing that is
/// not one of the two values it was handed, so the precision cannot change
/// *which* of them travels — and it decides the rest of the answer.
/// [`::polyasm_format::width::Width::answered`] states that a row defines
/// every bit of the register it writes and fills the half above a narrow
/// answer with zeroes, so a `FSelect32` answers a single-precision value with
/// nothing above it.
///
/// This test asserted the opposite, and it is where the fault lived: it held
/// the two spellings to emitting *equal bytes*, on the ground that a select
/// answers one of two values it was handed and the precision therefore
/// decides nothing. It went green while this machine blended whole slots for
/// `FSelect32` and carried `0xaaaa_bbbb` above the answer, which the judge in
/// `polytime-backend-interpret` reads back at five probes and the other four
/// machines of this tree contradict.
///
/// Three slot moves either way, and which instruction each is is the claim.
/// The two reads are at the row's precision, so a narrow one leaves the half
/// above each operand empty and no blend can carry anything into it; the
/// write is [`WORD_BYTES`] whichever width asked, because a narrow store
/// reaches the low half alone and leaves the half above it as it finds it,
/// which is the one place those zeroes could be lost again.
///
/// The precision each spelling is expected at is **written out here** and read
/// from [`::polyasm_format::width::precision`] separately, and the two are
/// asserted against each other, for the reason the condition test below gives:
/// an expectation taken from the rule under test agrees with that rule however
/// the rule moves.
#[test]
fn a_floating_select_reads_at_its_precision_and_writes_the_whole_slot() {
    let taken = format!("{}({})", floating_slot_of(FLOAT_TAKEN), named(FILE));
    let fallen =
        format!("{}({})", floating_slot_of(FLOAT_FALLEN), named(FILE));
    let chosen =
        format!("{}({})", floating_slot_of(FLOAT_CHOSEN), named(FILE));
    let rows: [(Opcode, Width, Chosen); 2] = [
        (
            Opcode::FSelect32,
            Width::Low,
            self::float_select_32,
        ),
        (
            Opcode::FSelect64,
            Width::Whole,
            self::float_select_64,
        ),
    ];
    for (opcode, answered, row) in rows {
        assert_eq!(
            precision(opcode),
            Some(answered),
            "the format and this fixture state different precisions for \
             {opcode:?}, and one of the two has moved"
        );
        let (read, refused) = disassembled(&floating_select(row));
        assert_eq!(refused, 0, "the decoder refused a word:\n{read}");

        let (load, blend) = match answered {
            Width::Low => ("movss", ["andps", "andnps", "orps"]),
            Width::Whole => ("movsd", ["andpd", "andnpd", "orpd"]),
        };
        let moves: Vec<&str> = read
            .lines()
            .map(str::trim)
            .filter(|line| {
                line.contains(&taken)
                    || line.contains(&fallen)
                    || line.contains(&chosen)
            })
            .collect();
        assert_eq!(
            moves.len(),
            3,
            "a floating select reads two slots and writes one, and the \
             decoder read {} instructions reaching the floating bank:\n{read}",
            moves.len(),
        );
        for (at, (slot, mnemonic)) in
            [(&taken, load), (&fallen, load), (&chosen, "movsd")]
                .into_iter()
                .enumerate()
        {
            let Some(line) = moves.get(at) else {
                panic!("a slot move that was counted and then not read:\n{read}")
            };
            assert!(
                line.contains(slot),
                "the floating bank instruction at place {at} does not name \
                 `{slot}`: read `{line}` in:\n{read}"
            );
            assert!(
                line.starts_with(mnemonic),
                "{opcode:?} answers at {answered:?}, so the instruction at \
                 place {at} is `{mnemonic}`, and the decoder read \
                 `{line}`:\n{read}"
            );
        }

        let blended: Vec<&str> = read
            .lines()
            .map(str::trim)
            .filter(|line| {
                blend.iter().any(|spelling| line.starts_with(spelling))
            })
            .collect();
        assert_eq!(
            blended.len(),
            3,
            "a blend is the taken value against the mask, the other against \
             its complement, and the two ored, and the decoder read {} of \
             those three at {answered:?}:\n{read}",
            blended.len(),
        );
    }

    assert_ne!(
        floating_select(self::float_select_32),
        floating_select(self::float_select_64),
        "the two spellings of a floating select emit the same bytes, so one \
         of them is answering at a precision that is not its own and is \
         leaving the half above a narrow answer holding what the slot it \
         came out of held"
    );
}

/// A floating select compares its condition at the width the format states.
///
/// The test above reads every `movsd` and every blend and says nothing about
/// the compare, which is how this machine narrowed a condition the format
/// reads whole while that test stayed green: the two spellings emitted equal
/// bytes and every whole-slot move was in place, and the one instruction that
/// decided which of the two values travelled was never looked at.
///
/// What separates the two readings is one byte, the `REX.W` the encoder
/// writes for a sixty-four-bit compare and omits for a thirty-two-bit one, so
/// the disassembler names `%rax` where the register file's base lands in one
/// case and `%eax` in the other. Reading the operand's spelling is reading
/// that byte through a decoder that has no share in the emitter.
///
/// The expected width is **written out here** and read from
/// [`::polyasm_format::width::condition`] separately, and the two are
/// asserted against each other. A first draft took it from the format alone
/// and stayed green through a mutation that narrowed the format and this
/// machine at once: a judge whose expectation is the rule under test cannot
/// see that rule move. Written out, the number is a statement of its own and
/// parts from whichever side changes.
#[test]
fn a_floating_select_compares_its_condition_at_the_format_s_width() {
    let rows: [(Opcode, Width, Chosen); 2] = [
        (
            Opcode::FSelect32,
            Width::Whole,
            self::float_select_32,
        ),
        (
            Opcode::FSelect64,
            Width::Whole,
            self::float_select_64,
        ),
    ];
    for (opcode, at, row) in rows {
        assert_eq!(
            condition(opcode),
            Some(at),
            "the format and this fixture state different condition widths \
             for {opcode:?}, and one of the two has moved"
        );
        let (read, refused) = disassembled(&floating_select(row));
        assert_eq!(refused, 0, "the decoder refused a word:\n{read}");
        let compares: Vec<&str> = read
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("cmp"))
            .collect();
        assert_eq!(
            compares.len(),
            1,
            "a floating select tests its condition once and the decoder read \
             {} compares:\n{read}",
            compares.len(),
        );
        let Some(line) = compares.first() else {
            panic!("a compare that was counted and then not read:\n{read}")
        };
        let whole = line.contains('%') && !line.contains("%e");
        assert_eq!(
            whole,
            !at.is_narrowed(),
            "{opcode:?} reads its condition at {at:?} and this machine \
             compared `{line}`:\n{read}"
        );
    }
}

/// The letters x86 names a float instruction's precision in.
///
/// A scalar or packed float mnemonic carries its precision in two letters:
/// `ss` and `ps` are single, `sd` and `pd` are double. That is the target's
/// own spelling convention, written here once, and it is what lets the
/// crossing below read a precision out of the decoder's text without a table
/// of expected mnemonics row by row — a table that would be a second
/// statement of this machine's own and could be written wrong beside it.
const MARKERS: [(&str, Width); 4] = [
    ("ss", Width::Low),
    ("ps", Width::Low),
    ("sd", Width::Whole),
    ("pd", Width::Whole),
];

/// Answers the bytes of one record holding a single row, or nothing where
/// this machine writes no such row.
///
/// The three register-only schemas and no other, because what stands below
/// reads a *mnemonic* out of the decoder's text: a row that names an address
/// writes a load and a store whose precision letters are the file's and not
/// the row's, and a row that carries a constant writes it through the integer
/// file. Those are rows this fixture cannot judge and never rows this machine
/// declines, so they are set aside here and counted as unwritten.
fn one_row(opcode: Opcode) -> Option<Vec<u8>> {
    if !matches!(
        opcode.operand_layout(),
        OperandLayout::TwoRegisters
            | OperandLayout::ThreeRegisters
            | OperandLayout::AccumulateRegisters
            | OperandLayout::SelectRegisters
            | OperandLayout::WideMultiply
    ) {
        return None;
    }
    let mut code = vec![0_u8; 1 << 16];
    let mut map = vec![Entry::EMPTY; 1 << 12];
    let mut placed = vec![Placed::EMPTY; 64];
    let mut pending = vec![Pending::EMPTY; 64];
    let mut linear = Vec::new();
    let mut machine = NativeMachine::<REGISTERS>::new(
        NativeMachineOptions {
            hold_across_branch: true,
            hold_across_landing: false,
            landing_window: UNSEATED_WINDOW,
            counted_extension: false,
            indexed_add: false,
            live_write_back: true,
            preserved_bank: false,
            resident_bank: false,
            promote_frame_cell: false,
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
    machine.open(0).ok()?;
    attempted(&mut machine, Stand { lane: 0 }, opcode).ok()?;
    machine.emit_Ret().ok()?;
    machine.close().ok()?;
    Some(machine.body(0)?.to_vec())
}

/// Answers the precisions one decoded instruction's mnemonic names.
///
/// Only the mnemonic is read, which is the first word of the line, so a
/// register or a displacement that happens to spell two of these letters
/// says nothing. A mnemonic naming two of them names two, in the order it
/// spells them, which is what a conversion between the two precisions is.
fn markers_of(line: &str) -> Vec<Width> {
    let Some(mnemonic) = line.split_whitespace().next() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for at in 0..mnemonic.len() {
        let Some(rest) = mnemonic.get(at..) else {
            continue;
        };
        for (marker, width) in MARKERS {
            if rest.starts_with(marker) {
                found.push(width);
            }
        }
    }
    found
}

/// Answers the precisions the operations of one decoded body name.
///
/// The float bank lives in the register file in memory, so every row begins
/// by loading its operands out of it and ends by storing its answer back, and
/// **those moves are not the row**: the store is a whole slot whatever the
/// row's precision, which the select fixture above states and asserts, so a
/// narrow row's text names the wide marker in a line that says nothing about
/// what the row means. The lines read here are the ones with no memory
/// operand, which is every line that is the arithmetic itself.
fn operation_markers(read: &str) -> Vec<Width> {
    let mut found = Vec::new();
    for line in read.lines().map(str::trim) {
        if !line.contains("%xmm") || line.contains('(') {
            continue;
        }
        found.extend(markers_of(line));
    }
    found.sort_by_key(|width| width.bits());
    found.dedup();
    found
}

/// Every float row this machine writes names, in the decoder's text, the
/// precisions the registry states for it.
///
/// The crossing `polytime-machine-dpu` and `polytime-machine-gpu` carry, at
/// the one machine that is the measurement path — and stronger than either,
/// because those two hold a table beside the emitter against the registry and
/// this holds the *emitted bytes* against it, through a decoder that has no
/// share in the emitter.
///
/// # What it catches that nothing else does
///
/// The precision of every float row this machine writes lives in a `bool`
/// beside each opcode name in three private tables in `native.rs`:
/// `floating_arithmetic`, `floating_comparison` and `floating_single`. Two
/// rows of one family written at each other's flag — `Feq32` emitting
/// `ucomisd` and `Feq64` emitting `ucomiss` — leaves every other assertion in
/// this crate green. Both spellings assemble, both decode, both name the same
/// registers, the byte counts are equal, and no fixture drives the pair at
/// operands that separate single from double. The registry states which is
/// which in [`::polyasm_format::width::precision`] and
/// [`::polyasm_format::width::operand_precision`], and until this crossing
/// nothing in this crate read either for these rows.
///
/// # What is stated here and what is read
///
/// [`MARKERS`] is the only thing written down: x86's own convention that a
/// float mnemonic carries its precision in two letters. Everything else is
/// asked. Which rows are float rows is the registry's, through the two calls
/// above; which of them this machine writes is the machine's, through whether
/// it emits at all; what each emitted row is, is the decoder's.
///
/// The claim is set equality. A row that reads and answers one precision
/// names one marker; a row that changes precision names both, and
/// `F32FromF64` is exactly that row; a comparison and a conversion out of the
/// file answer an integer and name only the precision they read.
///
/// # The rows that name no marker
///
/// Five, and each for its own reason.
///
/// A bitcast is `movd` or `movq`: x86 spells its width in a letter and not in
/// one of the four markers, so the text names no precision at all. They are
/// listed rather than left uncounted, and the pairs are held apart by their
/// bytes instead — a bitcast at one width that emitted the other width's
/// instruction would emit the other width's bytes.
///
/// `Fmov` is the fifth and it names no arithmetic at all: the registry calls
/// it whole on both sides because it carries a slot's bits and computes
/// nothing, and this machine spells it as a slot read and a slot write, both
/// of which are memory lines and neither of which is read here. A row whose
/// whole emission is the two moves every other row brackets its arithmetic
/// with has no arithmetic line to name a precision in.
#[test]
fn every_float_row_this_machine_writes_names_its_precision_to_the_decoder() {
    let mut crossed = 0_usize;
    let mut unwritten = 0_usize;
    let mut markerless: Vec<String> = Vec::new();
    for opcode in (0..=u16::MAX).filter_map(Opcode::from_tag) {
        let mut stated: Vec<Width> =
            [precision(opcode), operand_precision(opcode)]
                .into_iter()
                .flatten()
                .collect();
        if stated.is_empty() {
            continue;
        }
        stated.sort_by_key(|width| width.bits());
        stated.dedup();
        let Some(bytes) = one_row(opcode) else {
            unwritten += 1;
            continue;
        };
        let (read, refused) = disassembled(&bytes);
        assert_eq!(
            refused, 0,
            "the decoder refused a word of {opcode:?}:\n{read}"
        );
        let named = operation_markers(&read);
        if named.is_empty() {
            markerless.push(format!("{opcode:?}"));
            continue;
        }
        crossed += 1;
        assert_eq!(
            named, stated,
            "{opcode:?} is stated at {stated:?} by the registry and this \
             machine emitted instructions the decoder reads at {named:?}:\n\
             {read}"
        );
    }
    let census = format!(
        "float_precision\tcrossed={crossed}\tmarkerless={}\t\
         unwritten={unwritten}",
        markerless.len()
    );
    assert_eq!(
        markerless,
        [
            "Fmov",
            "BitcastIntFromFloat32",
            "BitcastIntFromFloat64",
            "BitcastFloatFromInt32",
            "BitcastFloatFromInt64",
        ],
        "the rows this machine writes without naming a precision in the \
         mnemonic are not the move and the four bitcasts\n{census}"
    );
    for (narrow, wide) in [
        (Opcode::BitcastFloatFromInt32, Opcode::BitcastFloatFromInt64),
        (Opcode::BitcastIntFromFloat32, Opcode::BitcastIntFromFloat64),
    ] {
        assert_ne!(
            one_row(narrow),
            one_row(wide),
            "{narrow:?} and {wide:?} emit the same bytes, so one of them \
             moves the other's width"
        );
    }
    assert!(
        crossed > 0,
        "no float row reached the decoder, so this crossing proves nothing"
    );
}
