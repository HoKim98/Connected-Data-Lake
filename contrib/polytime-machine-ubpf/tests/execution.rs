//! What upstream says a program answers, held against what this runtime
//! answers when it runs the words this tree wrote for that program.
//!
//! # Why this is a different question from the encoder's
//!
//! `polytime-machine-ebpf`'s conformance fixture holds the bytes this tree
//! writes against the bytes upstream's assembler writes. That judges a
//! spelling. It cannot judge an answer: two encoders can agree on every byte
//! of a program neither of them can run, and a runtime that decodes those
//! bytes back into the wrong arithmetic is invisible to it.
//!
//! Upstream ships that too. Beside most of its assembly fixtures is a
//! `-- result` section carrying the number the program leaves in `r0`, and
//! that number is an answer nothing in this tree wrote. Running the words
//! this tree emitted and holding `r0` against it closes the loop the encoder
//! judge leaves open: PolyASM step, to eBPF word, to a number, against a
//! number upstream computed with its own virtual machine.
//!
//! # There is no second runtime here, and why that is still outside
//!
//! Upstream's own `vm` binary is not built in this environment and its
//! conformance submodule is empty, so the third value a comparison would
//! want is not available. What stands in its place is that upstream's
//! `-- result` was produced by upstream's runtime when the fixture was
//! written. It is the same evidence, read from a file rather than from a
//! process, and it is evidence about the *answer* and not about the bytes.
//!
//! # The five answers a fixture can get
//!
//! A fixture **agrees** when every one of its assembly lines has a PolyASM
//! step meaning what that line means, the run completes, and `r0` holds the
//! number upstream wrote.
//!
//! A fixture **differs** when the run completes and `r0` holds another
//! number. That is the finding this file exists for.
//!
//! A fixture is **absent** when some assembly line has no PolyASM step
//! meaning it. eBPF spells things PolyASM does not name, and every one of
//! them carries the sentence saying what is missing rather than being
//! silently dropped: a judge that skipped them would report a smaller
//! denominator than it earned.
//!
//! A fixture is **refused** when every line maps but this machine declines to
//! write one of them. A refusal is an answer and is counted as one.
//!
//! A fixture **fails** when the run itself stops, which is the runtime saying
//! it met a word it does not execute.
//!
//! The five are disjoint and [`the_five_answers_account_for_every_fixture`]
//! asserts they sum to the corpus, so no fixture can vanish between them.
//!
//! # Mapping is by meaning, never by spelling
//!
//! The same rule the encoder judge states. `sdiv32 %r0, 4` and `XDiv32S`
//! into register zero from register zero folding four are one step said
//! twice. Where eBPF's meaning needs a differently named PolyASM row the
//! other name is used and the reason is written down: a sixty-four-bit eBPF
//! add sign-extends its word, so `add %r1, 0xffffffff` adds minus one, and
//! the PolyASM step that means minus one added is `Xsub64U32` of one.
//! Bending the *number* to make a row fit would be the one thing that makes
//! this judge worthless, and [`folded_meaning`] is where that decision is
//! made in one place so it can be read.

use ::std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

use ::polyasm_format::executable::Opcode;
use ::polytime_machine_ubpf::{
    Emitter, Environment, UbpfMachine, UbpfMachineOptions,
};

/// How wide a guest register file the machine under test carries.
///
/// Ten, which is `r0` through `r9`. eBPF's tenth register is the frame
/// pointer and is not a register a directive may name, so a file of ten is
/// the whole of what upstream assembly can write to.
const REGISTERS: usize = 10;

/// How many instruction slots the arena holds.
const STEPS: usize = 1 << 10;

/// How deep the return stack is.
const DEPTH: usize = 8;

/// How many bytes of memory a run is lent.
const LINEAR: usize = 1 << 16;

/// Which register upstream's runtime hands the program its memory in.
///
/// The first argument register. Upstream's `-- mem` section is the block that
/// register points at, and it is laid at the bottom of the window so that the
/// frame, which grows down from the top, cannot reach it.
const CONTEXT: usize = 1;

/// Which register upstream reads a program's answer out of.
const ANSWER: usize = 0;

/// One upstream fixture: the program, the memory it is given and the number
/// upstream says it leaves behind.
struct Fixture {
    name: String,
    lines: Vec<String>,
    memory: Vec<u8>,
    expected: u64,
}

/// What this runtime answered for one upstream fixture.
enum Answer {
    /// The run completed and this is what `r0` held.
    Ran(u64),
    /// This machine declined to write one of the steps, and this is what it
    /// said.
    Refused(String),
    /// No PolyASM step means one of the upstream lines, and this says which
    /// line and what is missing.
    Absent(String),
    /// The run itself stopped, and this is what the runtime said.
    Failed(String),
}

/// Answers the numeric tag one registry row carries.
fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

/// Reads one number the way upstream writes numbers.
///
/// Decimal, hexadecimal behind `0x`, either preceded by a sign. A branch
/// displacement is written `+4`, so the leading plus is a spelling and not a
/// failure.
fn integer(text: &str) -> Option<i128> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let magnitude = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hexadecimal) => i128::from_str_radix(hexadecimal, 16).ok()?,
        None => digits.parse::<i128>().ok()?,
    };
    if negative {
        magnitude.checked_neg()
    } else {
        Some(magnitude)
    }
}

/// Answers the register one operand names, or nothing where it names no
/// register.
fn register(text: &str) -> Option<u8> {
    text.strip_prefix("%r")
        .and_then(|digits| digits.parse::<u8>().ok())
}

/// Answers the base register and displacement one bracketed operand names.
fn address(text: &str) -> Option<(u8, i64)> {
    let inner = text.strip_prefix('[')?.strip_suffix(']')?;
    let split = inner
        .char_indices()
        .skip(1)
        .find(|(_, letter)| *letter == '+' || *letter == '-')
        .map(|(at, _)| at);
    match split {
        None => Some((register(inner.trim())?, 0)),
        Some(at) => {
            let base = register(inner.get(..at)?.trim())?;
            let displacement = integer(inner.get(at..)?.trim())?;
            Some((base, i64::try_from(displacement).ok()?))
        }
    }
}

/// One upstream assembly line, split into what it does and what it does it
/// to.
struct Line {
    mnemonic: String,
    operands: Vec<String>,
}

/// Splits one upstream assembly line, dropping any trailing remark.
fn split(text: &str) -> Line {
    let body = text.split('#').next().unwrap_or(text).trim();
    let mut words = body.splitn(2, char::is_whitespace);
    let mnemonic = String::from(words.next().unwrap_or_default());
    let rest = words.next().unwrap_or_default().trim();
    let operands = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split(',')
            .map(|one| String::from(one.trim()))
            .collect()
    };
    Line { mnemonic, operands }
}

/// Reads every fixture upstream ships that says what a program answers.
///
/// The directory is read rather than listed, so a fixture that arrives or
/// leaves changes the denominator instead of being quietly outside it.
/// [`the_corpus_is_the_size_upstream_ships`] holds the count.
fn corpus() -> Vec<Fixture> {
    let root = format!(
        "{}/../../3rd/contrib/ubpf/tests",
        env!("CARGO_MANIFEST_DIR")
    );
    let listing = fs::read_dir(&root)
        .unwrap_or_else(|error| panic!("{root} is unreadable: {error}"));
    let mut names: Vec<String> = listing
        .map(|entry| {
            let entry = entry.unwrap_or_else(|error| {
                panic!("{root} holds an unreadable entry: {error}")
            });
            entry.file_name().to_string_lossy().into_owned()
        })
        .filter(|name| name.ends_with(".data"))
        .collect();
    names.sort();
    names.iter().filter_map(|name| read(&root, name)).collect()
}

/// Reads one fixture, answering nothing where it says no result.
fn read(root: &str, name: &str) -> Option<Fixture> {
    let path = format!("{root}/{name}");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{path} is unreadable: {error}"));

    let mut lines = Vec::new();
    let mut memory = Vec::new();
    let mut expected = None;
    let mut section = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(named) = trimmed.strip_prefix("-- ") {
            section = Some(String::from(named));
            continue;
        }
        match section.as_deref() {
            Some("asm") => lines.push(String::from(trimmed)),
            Some("mem") => {
                for byte in trimmed.split_whitespace() {
                    memory.push(u8::from_str_radix(byte, 16).unwrap_or_else(
                        |error| {
                            panic!("{path} writes {byte} as memory: {error}")
                        },
                    ));
                }
            }
            Some("result") => {
                let number = integer(trimmed).unwrap_or_else(|| {
                    panic!("{path} answers {trimmed}, which is no number")
                });
                expected =
                    Some(u64::try_from(number).unwrap_or_else(|error| {
                        panic!("{path} answers {number}: {error}")
                    }));
            }
            _ => continue,
        }
    }
    expected.map(|expected| Fixture {
        name: String::from(name),
        lines,
        memory,
        expected,
    })
}

/// Answers the two PolyASM rows one upstream arithmetic mnemonic means: the
/// one taking its right operand from a register, and the one folding it.
///
/// A row that carries no folded twin answers itself twice, because a folded
/// operand is a directive's choice and not a different operation: the
/// selector reads the same class and operation out of either.
fn arithmetic(mnemonic: &str) -> Option<(Opcode, Opcode)> {
    let pair = match mnemonic {
        "add32" => (Opcode::Xadd32, Opcode::Xadd32U32),
        "add" => (Opcode::Xadd64, Opcode::Xadd64U32),
        "sub32" => (Opcode::Xsub32, Opcode::Xsub32U32),
        "sub" => (Opcode::Xsub64, Opcode::Xsub64U32),
        "mul32" => (Opcode::XMul32, Opcode::XMul32),
        "mul" => (Opcode::XMul64, Opcode::XMul64),
        "div32" => (Opcode::XDiv32U, Opcode::XDiv32U),
        "div" => (Opcode::XDiv64U, Opcode::XDiv64U),
        "mod32" => (Opcode::XRem32U, Opcode::XRem32U),
        "mod" => (Opcode::XRem64U, Opcode::XRem64U),
        "sdiv32" => (Opcode::XDiv32S, Opcode::XDiv32S),
        "sdiv" => (Opcode::XDiv64S, Opcode::XDiv64S),
        "smod32" => (Opcode::XRem32S, Opcode::XRem32S),
        "smod" => (Opcode::XRem64S, Opcode::XRem64S),
        "or32" => (Opcode::XBor32, Opcode::XBor32),
        "or" => (Opcode::XBor64, Opcode::XBor64),
        "and32" => (Opcode::XBand32, Opcode::XBand32),
        "and" => (Opcode::XBand64, Opcode::XBand64),
        "xor32" => (Opcode::XBxor32, Opcode::XBxor32),
        "xor" => (Opcode::XBxor64, Opcode::XBxor64),
        "lsh32" => (Opcode::Xshl32, Opcode::Xshl32U6),
        "lsh" => (Opcode::Xshl64, Opcode::Xshl64U6),
        "rsh32" => (Opcode::Xshr32U, Opcode::Xshr32UU6),
        "rsh" => (Opcode::Xshr64U, Opcode::Xshr64UU6),
        "arsh32" => (Opcode::Xshr32S, Opcode::Xshr32SU6),
        "arsh" => (Opcode::Xshr64S, Opcode::Xshr64SU6),
        _ => return None,
    };
    Some(pair)
}

/// Answers the row and the number that mean what one folded eBPF operand
/// means.
///
/// This is the one place a number is allowed to change, and it changes
/// because eBPF's number is not the one written. A sixty-four-bit eBPF step
/// sign-extends its thirty-two-bit immediate field before it uses it, so
/// `add %r1, 0xffffffff` adds minus one and not four thousand million.
/// PolyASM's folded add carries an unsigned word and cannot mean minus one,
/// and the row that does is the subtract of one. Turning the pair around here
/// keeps the *meaning* identical, which is the whole claim this judge makes;
/// leaving the number as written would have the judge assert that upstream
/// computes something upstream does not compute.
///
/// A thirty-two-bit step needs none of this. Its result is taken modulo two
/// to the thirty-two, where minus one and four thousand two hundred and
/// ninety-four million are the same number, so the written word is already
/// the meaning.
fn folded_meaning(mnemonic: &str, immediate: i128) -> Option<(Opcode, i64)> {
    let (_, folded) = arithmetic(mnemonic)?;
    let wide = matches!(mnemonic, "add" | "sub");
    let word = u32::try_from(immediate).ok();
    let complement = match (wide, word) {
        (true, Some(word)) if word > i32::MAX.cast_unsigned() => {
            Some(i64::from(word.cast_signed()))
        }
        _ => None,
    };
    match (complement, mnemonic) {
        (Some(negative), "add") => {
            Some((Opcode::Xsub64U32, negative.checked_neg()?))
        }
        (Some(negative), "sub") => {
            Some((Opcode::Xadd64U32, negative.checked_neg()?))
        }
        _ => Some((folded, i64::try_from(immediate).ok()?)),
    }
}

/// Answers the two PolyASM rows one upstream branch mnemonic means.
fn comparison(mnemonic: &str) -> Option<(Opcode, Opcode)> {
    let pair = match mnemonic {
        "jeq" => (Opcode::BrIfXeq64, Opcode::BrIfXeq64I32),
        "jne" => (Opcode::BrIfXneq64, Opcode::BrIfXneq64I32),
        _ => return None,
    };
    Some(pair)
}

/// Answers the PolyASM row one upstream load mnemonic means.
fn loaded(mnemonic: &str) -> Option<Opcode> {
    let opcode = match mnemonic {
        "ldxb" => Opcode::XLoad8U32O64,
        "ldxh" => Opcode::XLoad16LeU32O64,
        "ldxw" => Opcode::XLoad32LeO64,
        "ldxdw" => Opcode::XLoad64LeO64,
        "ldxsb" => Opcode::XLoad8S32O64,
        "ldxsh" => Opcode::XLoad16LeS32O64,
        "ldxsw" => Opcode::XLoad32LeS64O64,
        _ => return None,
    };
    Some(opcode)
}

/// Answers the PolyASM row one upstream register store mnemonic means.
fn stored(mnemonic: &str) -> Option<Opcode> {
    let opcode = match mnemonic {
        "stxb" => Opcode::XStore8O64,
        "stxh" => Opcode::XStore16LeO64,
        "stxw" => Opcode::XStore32LeO64,
        "stxdw" => Opcode::XStore64LeO64,
        _ => return None,
    };
    Some(opcode)
}

/// The whole of one fixture's program, with its landings resolved.
struct Program {
    instructions: Vec<Line>,
    landings: BTreeMap<usize, u32>,
}

/// Reads one fixture's assembly into instructions and the slots branches land
/// on.
///
/// Two passes, because a forward branch names a slot the walk has not reached.
/// The first counts instructions and records where a name is defined; the
/// second reads every branch's third operand against that.
fn program(fixture: &Fixture) -> Result<Program, String> {
    let mut instructions = Vec::new();
    let mut named = BTreeMap::new();
    for text in &fixture.lines {
        let line = split(text);
        if line.operands.is_empty() {
            if let Some(name) = line.mnemonic.strip_suffix(':') {
                named.insert(
                    String::from(name),
                    u32::try_from(instructions.len())
                        .map_err(|error| format!("{error}"))?,
                );
                continue;
            }
        }
        instructions.push(line);
    }

    let mut landings = BTreeMap::new();
    for (at, line) in instructions.iter().enumerate() {
        if comparison(&line.mnemonic).is_none() && line.mnemonic != "ja" {
            continue;
        }
        let Some(target) = line.operands.last() else {
            return Err(format!("{} names no landing", line.mnemonic));
        };
        let slot = match named.get(target.as_str()) {
            Some(slot) => *slot,
            None => {
                let displacement = integer(target).ok_or_else(|| {
                    format!("{target} is neither a name nor a displacement")
                })?;
                let ahead = i128::try_from(at)
                    .map_err(|error| format!("{error}"))?
                    .checked_add(1)
                    .and_then(|next| next.checked_add(displacement))
                    .ok_or_else(|| {
                        String::from("a landing left the program")
                    })?;
                u32::try_from(ahead).map_err(|error| format!("{error}"))?
            }
        };
        landings.insert(at, slot);
    }
    Ok(Program {
        instructions,
        landings,
    })
}

/// Answers the sixty-four bits one written constant is.
///
/// eBPF carries a constant as a bit pattern, and upstream's assembler accepts
/// either spelling of it: `mov %r1, -1` and a constant of
/// `0xffffffffffffffff` are the same word, because a sixty-four-bit carry
/// sign-extends its immediate field. A judge that read only the unsigned
/// spelling would call the signed one absent, which would be a gap in the
/// judge reported as a gap in PolyASM. That is the failure this exists to
/// avoid, and it is one this judge made before it was written.
fn carried(value: i128) -> Option<u128> {
    if let Ok(signed) = i64::try_from(value) {
        return Some(u128::from(signed.cast_unsigned()));
    }
    u64::try_from(value).ok().map(u128::from)
}

/// Answers what one raised error said, as the sentence a refusal carries.
fn failed<E: ::std::fmt::Display>(raised: E) -> String {
    format!("{raised}")
}

/// Writes one upstream instruction into a machine as the PolyASM step that
/// means it.
///
/// The error is the sentence naming what PolyASM does not spell, and it is
/// what an absent fixture reports.
fn direct(
    machine: &mut UbpfMachine<'_, REGISTERS, STEPS, DEPTH>,
    line: &Line,
    landing: Option<u32>,
) -> Result<Result<(), String>, String> {
    let mnemonic = line.mnemonic.as_str();
    let operands: Vec<&str> =
        line.operands.iter().map(String::as_str).collect();

    if mnemonic == "exit" {
        return Ok(Emitter::emit_return(machine).map_err(failed));
    }
    if mnemonic == "call" {
        return Err(String::from(
            "an upstream call reaches either a helper this judge registers \
             none of or a body inside the same program, and neither is a \
             PolyASM step this fixture can drive without inventing the \
             helper upstream means",
        ));
    }
    if mnemonic == "ja" {
        let Some(slot) = landing else {
            return Err(String::from("a transfer with no landing"));
        };
        return Ok(Emitter::emit_jump(machine, slot).map_err(failed));
    }

    let first = operands.first().copied().unwrap_or_default();
    let second = operands.get(1).copied().unwrap_or_default();

    if let Some((registers, folded)) = comparison(mnemonic) {
        let Some(slot) = landing else {
            return Err(String::from("a branch with no landing"));
        };
        let Some(left) = register(first) else {
            return Err(format!("{first} is no register a branch reads"));
        };
        if let Some(right) = register(second) {
            return Ok(Emitter::emit_branch(
                machine,
                tag(registers),
                left,
                right,
                0,
                slot,
            )
            .map_err(failed));
        }
        let Some(immediate) =
            integer(second).and_then(|wide| i64::try_from(wide).ok())
        else {
            return Err(format!("{second} is no number a branch folds"));
        };
        return Ok(Emitter::emit_branch(
            machine,
            tag(folded),
            left,
            0,
            immediate,
            slot,
        )
        .map_err(failed));
    }

    if mnemonic == "mov" || mnemonic == "mov32" {
        let Some(into) = register(first) else {
            return Err(format!("{first} is no register a carry writes"));
        };
        if let Some(from) = register(second) {
            if usize::from(from) >= REGISTERS {
                if mnemonic == "mov32" {
                    return Err(String::from(
                        "eBPF's frame pointer is sixty-four bits and a \
                         narrow carry of it is not a step PolyASM names",
                    ));
                }
                return Ok(
                    Emitter::emit_frame_pointer(machine, into).map_err(failed)
                );
            }
            let operation = if mnemonic == "mov32" {
                Opcode::Zext32
            } else {
                Opcode::Xmov
            };
            let directed = if mnemonic == "mov32" {
                Emitter::emit_unary(machine, tag(operation), into, from)
            } else {
                Emitter::emit_move(machine, tag(operation), into, from)
            };
            return Ok(directed.map_err(failed));
        }
        let Some(value) = integer(second) else {
            return Err(format!("{second} is no number a carry writes"));
        };
        let operation = if mnemonic == "mov32" {
            Opcode::Xconst32
        } else {
            Opcode::Xconst64
        };
        let Some(value) = carried(value) else {
            return Err(format!("{value} is no constant eBPF carries"));
        };
        return Ok(Emitter::emit_const(machine, tag(operation), into, value)
            .map_err(failed));
    }

    if mnemonic == "lddw" {
        let Some(into) = register(first) else {
            return Err(format!("{first} is no register a constant writes"));
        };
        let Some(value) = integer(second).and_then(carried) else {
            return Err(format!("{second} is no wide constant"));
        };
        return Ok(Emitter::emit_const(
            machine,
            tag(Opcode::Xconst64),
            into,
            value,
        )
        .map_err(failed));
    }

    if let Some(operation) = loaded(mnemonic) {
        let Some(into) = register(first) else {
            return Err(format!("{first} is no register a load writes"));
        };
        let Some((base, offset)) = address(second) else {
            return Err(format!("{second} is no address a load reads"));
        };
        if usize::from(base) >= REGISTERS {
            return Err(String::from(
                "a load through eBPF's frame pointer names a register no \
                 PolyASM directive may hold, so the step that means it is a \
                 carry of the pointer and a load, which is two steps and not \
                 the one upstream writes",
            ));
        }
        return Ok(Emitter::emit_load(
            machine,
            tag(operation),
            into,
            base,
            offset,
        )
        .map_err(failed));
    }
    if let Some(operation) = stored(mnemonic) {
        let Some((base, offset)) = address(first) else {
            return Err(format!("{first} is no address a store writes"));
        };
        let Some(from) = register(second) else {
            return Err(format!("{second} is no register a store reads"));
        };
        if usize::from(base) >= REGISTERS {
            return Err(String::from(
                "a store through eBPF's frame pointer names a register no \
                 PolyASM directive may hold, so the step that means it is a \
                 carry of the pointer and a store, which is two steps and \
                 not the one upstream writes",
            ));
        }
        return Ok(Emitter::emit_store(
            machine,
            tag(operation),
            from,
            base,
            offset,
        )
        .map_err(failed));
    }
    if matches!(mnemonic, "stb" | "sth" | "stw" | "stdw") {
        return Err(String::from(
            "a PolyASM store carries the value in a register and never an \
             immediate, so no directive reaches eBPF's ST class",
        ));
    }

    let Some((registers, _)) = arithmetic(mnemonic) else {
        return Err(format!("this judge names no PolyASM step for {mnemonic}"));
    };
    let Some(into) = register(first) else {
        return Err(format!("{first} is no register arithmetic writes"));
    };
    if let Some(right) = register(second) {
        return Ok(Emitter::emit_binary(
            machine,
            tag(registers),
            into,
            into,
            right,
        )
        .map_err(failed));
    }
    let Some(immediate) = integer(second) else {
        return Err(format!("{second} is no number arithmetic folds"));
    };
    let Some((operation, meaning)) = folded_meaning(mnemonic, immediate) else {
        return Err(format!("{immediate} is no word eBPF folds"));
    };
    Ok(Emitter::emit_binary_constant(
        machine,
        tag(operation),
        into,
        into,
        meaning,
    )
    .map_err(failed))
}

/// Runs one upstream fixture through this machine and answers what it left.
fn answer(fixture: &Fixture) -> Answer {
    let program = match program(fixture) {
        Ok(program) => program,
        Err(missing) => return Answer::Absent(missing),
    };

    let mut linear = vec![0_u8; LINEAR];
    if fixture.memory.len() > linear.len() {
        return Answer::Failed(String::from(
            "the fixture is given more memory than the window holds",
        ));
    }
    if let Some(window) = linear.get_mut(..fixture.memory.len()) {
        window.copy_from_slice(&fixture.memory);
    }

    let mut machine = Box::new(UbpfMachine::<REGISTERS, STEPS, DEPTH>::new(
        &mut linear,
        UbpfMachineOptions::default(),
    ));
    if let Err(error) = Emitter::open(&mut *machine, 0) {
        return Answer::Refused(format!("{error}"));
    }
    for (at, line) in program.instructions.iter().enumerate() {
        if program
            .landings
            .values()
            .any(|slot| usize::try_from(*slot) == Ok(at))
        {
            let Ok(here) = u32::try_from(at) else {
                return Answer::Failed(String::from("a slot past a word"));
            };
            if let Err(error) = Emitter::emit_label(&mut *machine, here) {
                return Answer::Refused(format!("{error}"));
            }
        }
        match direct(&mut machine, line, program.landings.get(&at).copied()) {
            Err(missing) => {
                return Answer::Absent(format!("{}: {missing}", line.mnemonic));
            }
            Ok(Err(refused)) => {
                return Answer::Refused(format!(
                    "{}: {refused}",
                    line.mnemonic
                ));
            }
            Ok(Ok(())) => continue,
        }
    }
    if let Err(error) = Emitter::close(&mut *machine) {
        return Answer::Refused(format!("{error}"));
    }

    if let Some(slot) = machine.registers().get_mut(CONTEXT) {
        *slot = 0;
    }
    if let Err(error) = machine.enter(0) {
        return Answer::Failed(format!("{error}"));
    }
    match machine.registers().get(ANSWER) {
        Some(held) => Answer::Ran(*held),
        None => Answer::Failed(String::from("this file holds no answer")),
    }
}

/// How many fixtures upstream ships that say what a program answers.
///
/// Vendored verbatim under `3rd/contrib/ubpf`. The number is written here so
/// that a corpus which silently emptied answers zero differences for the
/// wrong reason: every count below is held against this one.
const FIXTURES: usize = 40;

#[test]
fn the_corpus_is_the_size_upstream_ships() {
    let corpus = corpus();
    assert_eq!(
        corpus.len(),
        FIXTURES,
        "the vendored corpus holds {} fixtures carrying a result",
        corpus.len()
    );
    for fixture in &corpus {
        assert!(
            !fixture.lines.is_empty(),
            "{} carries a result and no program",
            fixture.name
        );
    }
}

#[test]
fn the_five_answers_account_for_every_fixture() {
    let corpus = corpus();
    let mut ran = 0_usize;
    let mut agreed = 0_usize;
    let mut absent = 0_usize;
    let mut refused = 0_usize;
    let mut failed = 0_usize;
    let mut unagreed: Vec<String> = Vec::new();
    for fixture in &corpus {
        match answer(fixture) {
            Answer::Ran(held) => {
                ran += 1;
                if held == fixture.expected {
                    agreed += 1;
                } else {
                    unagreed.push(format!(
                        "differed\t{}\t{held:#x}\t{:#x}",
                        fixture.name, fixture.expected
                    ));
                }
            }
            Answer::Absent(missing) => {
                absent += 1;
                unagreed.push(format!("absent\t{}\t{missing}", fixture.name));
            }
            Answer::Refused(sentence) => {
                refused += 1;
                unagreed.push(format!("refused\t{}\t{sentence}", fixture.name));
            }
            Answer::Failed(sentence) => {
                failed += 1;
                unagreed.push(format!("failed\t{}\t{sentence}", fixture.name));
            }
        }
    }
    assert_eq!(
        ran + absent + refused + failed,
        FIXTURES,
        "ran {ran}, agreed {agreed}, absent {absent}, refused {refused}, \
         failed {failed}, and the ones that did not agree are {unagreed:#?}"
    );
    assert!(
        ran > 0,
        "nothing ran, so every comparison below is vacuously true"
    );
}

#[test]
fn every_fixture_that_runs_answers_what_upstream_says() {
    let corpus = corpus();
    let mut agreed = Vec::new();
    let mut differed = Vec::new();
    let mut elsewhere = Vec::new();
    for fixture in &corpus {
        match answer(fixture) {
            Answer::Ran(held) if held == fixture.expected => {
                agreed.push(fixture.name.clone());
            }
            Answer::Ran(held) => differed.push(format!(
                "{} answers {held:#x} where upstream says {:#x}",
                fixture.name, fixture.expected
            )),
            Answer::Absent(missing) => {
                elsewhere.push(format!("{} absent: {missing}", fixture.name));
            }
            Answer::Refused(refused) => {
                elsewhere.push(format!("{} refused: {refused}", fixture.name));
            }
            Answer::Failed(stopped) => {
                elsewhere.push(format!("{} failed: {stopped}", fixture.name));
            }
        }
    }
    assert!(
        !agreed.is_empty(),
        "no fixture agreed, so this judge compared nothing: {elsewhere:#?}"
    );
    assert!(
        differed.is_empty(),
        "{} of {} fixtures answer something else: {differed:#?}",
        differed.len(),
        agreed.len() + differed.len()
    );
}

#[test]
fn every_fixture_this_judge_cannot_run_says_why() {
    let corpus = corpus();
    let mut named = BTreeSet::new();
    for fixture in &corpus {
        let sentence = match answer(fixture) {
            Answer::Ran(_) => continue,
            Answer::Absent(missing) => missing,
            Answer::Refused(refused) => refused,
            Answer::Failed(stopped) => stopped,
        };
        assert!(
            !sentence.trim().is_empty(),
            "{} is not run and says nothing about why",
            fixture.name
        );
        named.insert(format!("{}: {sentence}", fixture.name));
    }
    assert_eq!(
        named.len(),
        corpus
            .iter()
            .filter(|fixture| !matches!(answer(fixture), Answer::Ran(_)))
            .count(),
        "two fixtures were folded into one sentence"
    );
}
