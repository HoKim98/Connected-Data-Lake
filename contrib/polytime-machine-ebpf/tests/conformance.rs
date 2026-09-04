//! What upstream says one eBPF instruction is, held against what this
//! machine wrote.
//!
//! # Why a corpus from outside this tree
//!
//! Every other fixture in this crate is this tree judging itself: a machine
//! emits, and a test written beside it asserts the fields that machine filled
//! in. That catches a machine that contradicts its own author and nothing
//! else. A silently wrong opcode byte, a nibble in the wrong half, an offset
//! measured from the wrong instruction, all of them survive a self-census
//! because the census reads the same intent the emitter did.
//!
//! uBPF ships an assembler and, beside each of its assembly fixtures, the
//! exact instruction words that assembly is. That `-- raw` section is an
//! answer no part of this tree wrote. Holding this machine's bytes against it
//! is the same claim the LLVM lane makes against `lli`: an outside tool that
//! independently knows what the answer is.
//!
//! The corpus is vendored under `3rd/contrib/ubpf`, verbatim, with its
//! licence. Nothing here reaches out of the tree at test time.
//!
//! # The four answers a row can get
//!
//! A row **agrees** when this machine, directed with the PolyASM step that
//! means what the upstream assembly means, writes upstream's eight bytes.
//!
//! A row is **refused** when the nearest PolyASM step means something eBPF
//! cannot spell in one instruction, and this machine says so. The step is
//! driven anyway, because a refusal nobody asked for is not a refusal, and
//! accepting is the failure. One row is here, and it is a width: a
//! sixty-four-bit eBPF step sign-extends its immediate word, so PolyASM's
//! unsigned four thousand million is a number no such instruction carries.
//!
//! A row **differs** when it writes eight other bytes. That is the finding
//! this file exists for, and every one of them is named below rather than
//! folded into a count.
//!
//! A row is **absent** when no PolyASM directive means what the upstream line
//! means. eBPF spells things PolyASM does not name (a store of an immediate,
//! a branch on a bit test, an endianness conversion narrower than a word) and
//! a judge that quietly skipped them would report a smaller denominator than
//! it earned. An absent row carries the sentence saying what is missing, so
//! the gap is a name and never a silence.
//!
//! # What this does not judge
//!
//! Upstream's `-- result` sections say what a program computes, and nothing
//! here runs anything. This judges the encoder and stops there.

use ::std::{fs, string::String, vec::Vec};

use ::polyasm_format::executable::Opcode;
use ::polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, Emitter, INSTRUCTION_BYTES, Insn,
};

/// A machine whose guest file leaves eBPF a register to stage in.
type Narrow = BpfMachine<10, 64>;

/// The six upstream fixtures that carry an authoritative encoding.
///
/// Upstream ships more `.data` files than these, and all but these state
/// only what a program computes. A seventh carries sixty-five thousand
/// identical words to reach an instruction ceiling and says nothing about any
/// encoding, so it is not a fixture about instructions at all.
const FIXTURES: [&str; 6] =
    ["alu.data", "alu64.data", "jmp.data", "ldx.data", "stx.data", "st.data"];

/// One upstream line and the instruction word upstream says it is.
struct Row {
    fixture: &'static str,
    line: usize,
    asm: String,
    raw: u64,
}

/// How this judge asks the machine for the instruction one upstream line is.
enum Drive {
    /// A two-register arithmetic step.
    Binary(Opcode, u8, u8, u8),
    /// An arithmetic step whose right operand is folded.
    Folded(Opcode, u8, u8, i64),
    /// A one-register step.
    Unary(Opcode, u8, u8),
    /// A move between two integer registers.
    Move(Opcode, u8, u8),
    /// A load of `into` from `base` displaced by `offset`.
    Load(Opcode, u8, u8, i64),
    /// A store of `from` through `base` displaced by `offset`.
    Store(Opcode, u8, u8, i64),
    /// A branch on two registers, landing one instruction ahead.
    BranchRegisters(Opcode, u8, u8),
    /// A branch on two registers whose comparison PolyASM names only in the
    /// other direction, landing one instruction ahead.
    ///
    /// eBPF spells `a > b` and PolyASM names no such branch on two
    /// registers: the registry carries `BrIfXult64` and `BrIfXulteq64` and
    /// their signed twins, and nothing above them. So the step that means
    /// what upstream's line means is the exchange, and the instruction this
    /// machine writes is eBPF's own mirror of upstream's, which is a
    /// different word for the same branch and not a disagreement. The
    /// mirroring is asserted rather than excused: see [`mirror`].
    Mirrored(Opcode, u8, u8),
    /// A branch on a register and an immediate, landing one instruction
    /// ahead.
    BranchFolded(Opcode, u8, i64),
    /// An unconditional transfer landing one instruction ahead.
    JumpForward,
    /// An unconditional transfer landing on itself.
    JumpBack,
    /// A call into the host by ordinal.
    HostCall(u32),
    /// A return.
    Return,
    /// A step this machine must refuse, and the sentence says why a refusal
    /// is the right answer.
    ///
    /// The nearest PolyASM step is driven anyway, because a refusal that is
    /// never asked for is not a refusal. Accepting is the failure here.
    Refuses(Opcode, u8, u8, i64, &'static str),
    /// No PolyASM directive means this upstream line, and the sentence says
    /// what is missing.
    Absent(&'static str),
}

/// Reads one vendored fixture into its assembly and its instruction words.
///
/// The two sections are parallel in every fixture read here: upstream's own
/// assembler writes one word per assembly line, so line `n` of `-- asm` is
/// word `n` of `-- raw`. A fixture that breaks the pairing carries a wide
/// constant, which takes two slots for one line, and none of these do.
/// [`the_corpus_pairs_one_word_to_one_line`] asserts the pairing.
fn rows(fixture: &'static str) -> Vec<Row> {
    let path = format!(
        "{}/../../3rd/contrib/ubpf/tests/{fixture}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{path} is unreadable: {error}"));

    let mut asm = Vec::new();
    let mut raw = Vec::new();
    let mut section = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(name) = trimmed.strip_prefix("-- ") {
            section = Some(String::from(name));
            continue;
        }
        match section.as_deref() {
            Some("asm") => asm.push(String::from(trimmed)),
            Some("raw") => {
                let digits = trimmed
                    .strip_prefix("0x")
                    .unwrap_or_else(|| panic!("{trimmed} is not a raw word"));
                raw.push(u64::from_str_radix(digits, 16).unwrap_or_else(
                    |error| panic!("{trimmed} is unreadable: {error}"),
                ));
            }
            _ => continue,
        }
    }

    assert_eq!(
        asm.len(),
        raw.len(),
        "{fixture} pairs {} lines against {} words",
        asm.len(),
        raw.len()
    );
    asm.into_iter()
        .zip(raw)
        .enumerate()
        .map(|(line, (asm, raw))| Row { fixture, line, asm, raw })
        .collect()
}

/// Answers every row of every vendored fixture, in the order upstream wrote
/// them.
fn corpus() -> Vec<Row> {
    FIXTURES.into_iter().flat_map(rows).collect()
}

fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

/// Answers upstream's word as the eight bytes the kernel reads.
///
/// Upstream writes the word as one sixty-four-bit hexadecimal number, which
/// is the little-endian reading of those bytes: the low byte is the opcode.
fn upstream_bytes(raw: u64) -> [u8; INSTRUCTION_BYTES] {
    raw.to_le_bytes()
}

/// Names the PolyASM step that means what one upstream assembly line means.
///
/// The pairing is by meaning and not by spelling, which is the whole of what
/// this judge asserts. `add32 %r1, 0x2` and `Xadd32U32` into register one
/// from register one and two are the same step said twice, and if the bytes
/// disagree one of the two sayings is wrong.
///
/// Four of eBPF's comparisons are mirrors of PolyASM's. eBPF branches on
/// `a > b` and PolyASM names only `b < a`, so those rows are driven with the
/// operands exchanged and the *meaning* still matches. Whether this machine
/// then spells the mirror as upstream does is exactly what the comparison
/// answers, so nothing is conceded here.
fn drive(asm: &str) -> Drive {
    match asm {
        "add32 %r1, 0x2" => Drive::Folded(Opcode::Xadd32U32, 1, 1, 2),
        "add32 %r9, 0xffffffff" => {
            Drive::Folded(Opcode::Xadd32U32, 9, 9, 0xffff_ffff)
        }
        "add32 %r1, %r2" => Drive::Binary(Opcode::Xadd32, 1, 1, 2),
        "sub32 %r1, %r2" => Drive::Binary(Opcode::Xsub32, 1, 1, 2),
        "mul32 %r1, %r2" => Drive::Binary(Opcode::XMul32, 1, 1, 2),
        "div32 %r1, %r2" => Drive::Binary(Opcode::XDiv32U, 1, 1, 2),
        "or32 %r1, %r2" => Drive::Binary(Opcode::XBor32, 1, 1, 2),
        "and32 %r1, %r2" => Drive::Binary(Opcode::XBand32, 1, 1, 2),
        "lsh32 %r1, %r2" => Drive::Binary(Opcode::Xshl32, 1, 1, 2),
        "rsh32 %r1, %r2" => Drive::Binary(Opcode::Xshr32U, 1, 1, 2),
        "neg32 %r1" => Drive::Unary(Opcode::Xneg32, 1, 1),
        "mod32 %r1, %r2" => Drive::Binary(Opcode::XRem32U, 1, 1, 2),
        "xor32 %r1, %r2" => Drive::Binary(Opcode::XBxor32, 1, 1, 2),
        "mov32 %r1, %r2" => Drive::Unary(Opcode::Zext32, 1, 2),
        "arsh32 %r1, %r2" => Drive::Binary(Opcode::Xshr32S, 1, 1, 2),

        "add %r1, 0x2" => Drive::Folded(Opcode::Xadd64U32, 1, 1, 2),
        "add %r9, 0xffffffff" => Drive::Refuses(
            Opcode::Xadd64U32,
            9,
            9,
            0xffff_ffff,
            "a sixty-four-bit eBPF step sign-extends its word before it adds \
             it, so upstream's instruction adds minus one where PolyASM's \
             unsigned immediate says four thousand million. They are two \
             numbers, not two spellings, and no one eBPF instruction carries \
             the second. PolyASM reaches upstream's meaning by another name, \
             `Xsub64U32` of one, which is a different word and belongs to a \
             different row",
        ),
        "add %r1, %r2" => Drive::Binary(Opcode::Xadd64, 1, 1, 2),
        "sub %r1, %r2" => Drive::Binary(Opcode::Xsub64, 1, 1, 2),
        "mul %r1, %r2" => Drive::Binary(Opcode::XMul64, 1, 1, 2),
        "div %r1, %r2" => Drive::Binary(Opcode::XDiv64U, 1, 1, 2),
        "or %r1, %r2" => Drive::Binary(Opcode::XBor64, 1, 1, 2),
        "and %r1, %r2" => Drive::Binary(Opcode::XBand64, 1, 1, 2),
        "lsh %r1, %r2" => Drive::Binary(Opcode::Xshl64, 1, 1, 2),
        "rsh %r1, %r2" => Drive::Binary(Opcode::Xshr64U, 1, 1, 2),
        "neg %r1" => Drive::Unary(Opcode::Xneg64, 1, 1),
        "mod %r1, %r2" => Drive::Binary(Opcode::XRem64U, 1, 1, 2),
        "xor %r1, %r2" => Drive::Binary(Opcode::XBxor64, 1, 1, 2),
        "mov %r1, %r2" => Drive::Move(Opcode::Xmov, 1, 2),
        "arsh %r1, %r2" => Drive::Binary(Opcode::Xshr64S, 1, 1, 2),

        "be32 %r1" => Drive::Unary(Opcode::Bswap32, 1, 1),
        "be64 %r1" => Drive::Unary(Opcode::Bswap64, 1, 1),
        "be16 %r1" => Drive::Absent(
            "PolyASM names no sixteen-bit byte reversal, so nothing here \
             means a halfword sent big-endian",
        ),
        "le16 %r1" | "le32 %r1" | "le64 %r1" => Drive::Absent(
            "a conversion to little-endian is the identity on every host \
             this tree builds for, so PolyASM names no step for it and a \
             walk emits nothing where eBPF's assembler still writes a word",
        ),

        "ldxw %r1, [%r2]" => Drive::Load(Opcode::XLoad32LeO64, 1, 2, 0),
        "ldxh %r1, [%r2]" => Drive::Load(Opcode::XLoad16LeU32O64, 1, 2, 0),
        "ldxb %r1, [%r2]" => Drive::Load(Opcode::XLoad8U32O64, 1, 2, 0),
        "ldxdw %r1, [%r2]" => Drive::Load(Opcode::XLoad64LeO64, 1, 2, 0),
        "ldxw %r1, [%r2+1]" => Drive::Load(Opcode::XLoad32LeO64, 1, 2, 1),
        "ldxw %r1, [%r2+32767]" => {
            Drive::Load(Opcode::XLoad32LeO64, 1, 2, 32767)
        }
        "ldxw %r1, [%r2-1]" => Drive::Load(Opcode::XLoad32LeO64, 1, 2, -1),
        "ldxw %r1, [%r2-32768]" => {
            Drive::Load(Opcode::XLoad32LeO64, 1, 2, -32768)
        }

        "stxw [%r1], %r2" => Drive::Store(Opcode::XStore32LeO64, 2, 1, 0),
        "stxw [%r1+1], %r2" => Drive::Store(Opcode::XStore32LeO64, 2, 1, 1),
        "stxw [%r1+32767], %r2" => {
            Drive::Store(Opcode::XStore32LeO64, 2, 1, 32767)
        }
        "stxw [%r1-1], %r2" => Drive::Store(Opcode::XStore32LeO64, 2, 1, -1),
        "stxw [%r1-32768], %r2" => {
            Drive::Store(Opcode::XStore32LeO64, 2, 1, -32768)
        }

        "stw [%r1], 0x33"
        | "stw [%r1+1], 0x33"
        | "stw [%r1+32767], 0x33"
        | "stw [%r1-1], 0x33"
        | "stw [%r1-32768], 0x33" => Drive::Absent(
            "a PolyASM store carries the value in a register and never an \
             immediate, so no directive reaches eBPF's ST class",
        ),

        "ja +1" => Drive::JumpForward,
        "ja -1" => Drive::JumpBack,
        "ja +32767" | "ja -32768" => Drive::Absent(
            "a landing this far away needs thirty-two thousand steps \
             between the transfer and its label, and this judge writes one",
        ),
        "jeq %r1, 0x33, +1" => {
            Drive::BranchFolded(Opcode::BrIfXeq64I32, 1, 0x33)
        }
        "jeq %r1, %r2, +1" => {
            Drive::BranchRegisters(Opcode::BrIfXeq64, 1, 2)
        }
        "jne %r1, %r2, +1" => {
            Drive::BranchRegisters(Opcode::BrIfXneq64, 1, 2)
        }
        "jgt %r1, %r2, +1" => Drive::Mirrored(Opcode::BrIfXult64, 2, 1),
        "jge %r1, %r2, +1" => Drive::Mirrored(Opcode::BrIfXulteq64, 2, 1),
        "jsgt %r1, %r2, +1" => Drive::Mirrored(Opcode::BrIfXslt64, 2, 1),
        "jsge %r1, %r2, +1" => Drive::Mirrored(Opcode::BrIfXslteq64, 2, 1),
        "jset %r1, %r2, +1" => Drive::Absent(
            "PolyASM names no branch on a bit test, so nothing here means \
             eBPF's JSET",
        ),
        "call 0x1" => Drive::HostCall(1),
        "exit" => Drive::Return,

        _ => Drive::Absent("this judge names no PolyASM step for this line"),
    }
}

/// What this machine answered for one upstream row.
enum Answer {
    /// The eight bytes this machine wrote for the step.
    Wrote([u8; INSTRUCTION_BYTES]),
    /// The machine refused the step, and this is what it said.
    Refused(String),
    /// The machine wrote a run of instructions rather than the one upstream
    /// spells, and this is how many.
    Expanded(usize),
    /// The machine refuses a step it owes a refusal.
    RefusedRightly,
    /// The machine accepts a step it owes a refusal.
    AcceptedWrongly(&'static str),
    /// No PolyASM step means this line.
    Absent(&'static str),
}

/// Directs one row through a machine of its own and reads back what it wrote.
///
/// A fresh machine per row, because a machine holds an arena and a row that
/// left instructions behind would move the next row's answer.
fn answer(asm: &str) -> Answer {
    let mut machine = Box::new(Narrow::new(BpfMachineOptions::default()));
    if let Err(error) = Emitter::open(&mut machine, 0) {
        return Answer::Refused(format!("{error}"));
    }
    let judged = 0;
    let directed = match drive(asm) {
        Drive::Absent(missing) => return Answer::Absent(missing),
        Drive::Refuses(opcode, into, left, immediate, why) => {
            return match Emitter::emit_binary_constant(
                &mut machine,
                tag(opcode),
                into,
                left,
                immediate,
            ) {
                Err(_) => Answer::RefusedRightly,
                Ok(()) => Answer::AcceptedWrongly(why),
            };
        }
        Drive::Binary(opcode, into, left, right) => {
            Emitter::emit_binary(&mut machine, tag(opcode), into, left, right)
        }
        Drive::Folded(opcode, into, left, immediate) => {
            Emitter::emit_binary_constant(
                &mut machine,
                tag(opcode),
                into,
                left,
                immediate,
            )
        }
        Drive::Unary(opcode, into, from) => {
            Emitter::emit_unary(&mut machine, tag(opcode), into, from)
        }
        Drive::Move(opcode, into, from) => {
            Emitter::emit_move(&mut machine, tag(opcode), into, from)
        }
        Drive::Load(opcode, into, base, offset) => {
            Emitter::emit_load(&mut machine, tag(opcode), into, base, offset)
        }
        Drive::Store(opcode, from, base, offset) => {
            Emitter::emit_store(&mut machine, tag(opcode), from, base, offset)
        }
        Drive::BranchRegisters(opcode, left, right)
        | Drive::Mirrored(opcode, left, right) => {
            landing(&mut machine, |machine| {
                Emitter::emit_branch(
                    machine,
                    tag(opcode),
                    left,
                    right,
                    0,
                    LANDING,
                )
            })
        }
        Drive::BranchFolded(opcode, left, immediate) => {
            landing(&mut machine, |machine| {
                Emitter::emit_branch(
                    machine,
                    tag(opcode),
                    left,
                    0,
                    immediate,
                    LANDING,
                )
            })
        }
        Drive::JumpForward => landing(&mut machine, |machine| {
            Emitter::emit_jump(machine, LANDING)
        }),
        Drive::JumpBack => {
            Emitter::emit_label(&mut machine, 0).and_then(|()| {
                Emitter::emit_jump(&mut machine, 0)
            })
        }
        Drive::HostCall(ordinal) => {
            Emitter::emit_host_call(&mut machine, ordinal)
        }
        Drive::Return => Emitter::emit_return(&mut machine),
    };
    if let Err(error) = directed {
        return Answer::Refused(format!("{error}"));
    }
    if let Err(error) = Emitter::close(&mut machine) {
        return Answer::Refused(format!("{error}"));
    }

    let written = machine.instructions();
    match written.get(judged) {
        None => Answer::Expanded(0),
        Some(insn) => {
            if written.len() > expected_run(asm) {
                Answer::Expanded(written.len())
            } else {
                Answer::Wrote(Insn::bytes(insn))
            }
        }
    }
}

/// The directed step a forward transfer lands on.
///
/// Two rather than one, so exactly one instruction sits between the transfer
/// and its landing and the displacement upstream spells is `+1`.
const LANDING: u32 = 2;

/// How many instructions a row's directive is allowed to become.
///
/// One for every row except the two that need a landing written after them:
/// a forward transfer is followed by the filler that makes its displacement
/// one and by the return the landing is marked on, so three instructions
/// stand where upstream spells one, and only the first of them is upstream's.
fn expected_run(asm: &str) -> usize {
    match drive(asm) {
        Drive::BranchRegisters(..)
        | Drive::Mirrored(..)
        | Drive::BranchFolded(..)
        | Drive::JumpForward => 3,
        Drive::JumpBack => 1,
        _ => 1,
    }
}

/// Writes a landing one instruction past the transfer `direct` writes.
fn landing<F>(
    machine: &mut Narrow,
    direct: F,
) -> ::polytime_machine_ebpf::Result<()>
where
    F: FnOnce(&mut Narrow) -> ::polytime_machine_ebpf::Result<()>,
{
    direct(machine)?;
    Emitter::emit_const(machine, tag(Opcode::Xconst64), 3, 7)?;
    Emitter::emit_label(machine, LANDING)?;
    Emitter::emit_return(machine)
}

/// Answers the word eBPF spells the same branch with its operands exchanged.
///
/// This is a statement about eBPF and not about this machine. Four of its
/// comparisons come in pairs that differ only in which operand is named
/// first: `jgt a, b` and `jlt b, a` test the same thing, and the instruction
/// set carries both so a compiler need never move an operand. Exchanging the
/// two register nibbles and taking the paired operation turns either word of
/// a pair into the other.
///
/// Nothing is conceded by comparing through this. A wrong nibble is still a
/// wrong register after the exchange, a wrong displacement is untouched by
/// it, and an operation outside the four pairs has no mirror and fails here.
fn mirror(bytes: [u8; INSTRUCTION_BYTES]) -> [u8; INSTRUCTION_BYTES] {
    /// The class and the source selector, which an exchange leaves alone.
    const KEPT: u8 = 0x0f;
    /// The operation, which an exchange takes the pair of.
    const OPERATION: u8 = 0xf0;
    /// The low nibble, which names the first operand.
    const FIRST: u8 = 0x0f;
    /// How far the second operand sits above the first.
    const SECOND: u32 = 4;

    let paired = match bytes[0] & OPERATION {
        0x20 => 0xa0,
        0xa0 => 0x20,
        0x30 => 0xb0,
        0xb0 => 0x30,
        0x60 => 0xc0,
        0xc0 => 0x60,
        0x70 => 0xd0,
        0xd0 => 0x70,
        other => panic!(
            "eBPF pairs no comparison with {other:#04x}, so this row has no \
             mirror and naming one would be inventing an instruction"
        ),
    };
    let mut mirrored = bytes;
    mirrored[0] = (bytes[0] & KEPT) | paired;
    mirrored[1] = ((bytes[1] & FIRST) << SECOND) | (bytes[1] >> SECOND);
    mirrored
}

fn spell(bytes: [u8; INSTRUCTION_BYTES]) -> String {
    let mut text = String::from("0x");
    for byte in bytes.iter().rev() {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// The corpus is a corpus and not an empty stream.
///
/// A judge that read nothing would answer "no row differs" and be believed.
/// This states the size the six fixtures have, so a vendoring that lost a
/// file or a parser that dropped a section is a failure here and never a
/// quiet zero over there.
#[test]
fn the_corpus_pairs_one_word_to_one_line() {
    let rows = corpus();
    assert_eq!(rows.len(), 68, "the six vendored fixtures hold sixty-eight rows");
    assert!(
        rows.iter().all(|row| !row.asm.is_empty()),
        "every row carries an assembly line"
    );
}

/// Every upstream row this machine can spell, spelled upstream's way.
///
/// The list in the failure is the finding, not the count: a row that differs
/// names the bytes upstream wrote and the bytes this machine wrote, so the
/// disagreement is readable without running anything again.
#[test]
fn what_this_machine_writes_is_what_upstream_says_the_instruction_is() {
    let mut agreed = 0_usize;
    let mut refused = 0_usize;
    let mut absent = Vec::new();
    let mut differed = Vec::new();

    for row in corpus() {
        let expected = match drive(&row.asm) {
            Drive::Mirrored(..) => mirror(upstream_bytes(row.raw)),
            _ => upstream_bytes(row.raw),
        };
        match answer(&row.asm) {
            Answer::RefusedRightly => refused += 1,
            Answer::AcceptedWrongly(why) => differed.push(format!(
                "{}:{} {}: this machine accepted a step it owes a refusal: \
                 {why}",
                row.fixture, row.line, row.asm
            )),
            Answer::Absent(missing) => {
                absent.push(format!("{}:{} {}: {missing}", row.fixture, row.line, row.asm))
            }
            Answer::Refused(said) => differed.push(format!(
                "{}:{} {}: upstream {} and this machine refused: {said}",
                row.fixture,
                row.line,
                row.asm,
                spell(expected)
            )),
            Answer::Expanded(count) => differed.push(format!(
                "{}:{} {}: upstream {} and this machine wrote {count} \
                 instructions",
                row.fixture,
                row.line,
                row.asm,
                spell(expected)
            )),
            Answer::Wrote(written) => {
                if written == expected {
                    agreed += 1;
                } else {
                    differed.push(format!(
                        "{}:{} {}: upstream {} and this machine {}",
                        row.fixture,
                        row.line,
                        row.asm,
                        spell(expected),
                        spell(written)
                    ));
                }
            }
        }
    }

    assert!(
        differed.is_empty(),
        "{} of {} rows agree with upstream, {} are refused as they should \
         be, {} carry no PolyASM step, and {} differ:\n{}",
        agreed,
        agreed + refused + absent.len() + differed.len(),
        refused,
        absent.len(),
        differed.len(),
        differed.join("\n")
    );
    assert!(
        agreed > 0,
        "no row reached a comparison at all, which is an empty stream and \
         not an agreement"
    );
    assert_eq!(
        (agreed, refused, absent.len()),
        (55, 1, 12),
        "the partition is stated so a later change that quietly moves a row \
         out of the compared set is a failure here. The twelve are named \
         gaps:\n{}",
        absent.join("\n")
    );
}
