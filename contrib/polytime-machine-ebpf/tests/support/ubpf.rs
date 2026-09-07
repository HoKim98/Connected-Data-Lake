//! The assembler and reader for the uBPF project's vendored `.data` suite.
//!
//! The files are the authority here. Six carry both assembly and raw words;
//! those six keep this deliberately small assembler honest, and the remaining
//! executable cases can then reach the userspace runtime through exactly the
//! same reader. Keeping it under `tests` leaves the production instruction
//! vocabulary singular: this is a fixture reader, not another emitter.

use ::std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    string::{String, ToString},
    vec::Vec,
};

use ::polytime_machine_ebpf::{
    Insn,
    consts::{
        ALU32, ALU64, CALL_PSEUDO, JMP, LD, LDX, MODE_IMM, MODE_MEM,
        MODE_MEMSX, NIBBLE, OP_ADD, OP_AND, OP_ARSH, OP_CALL, OP_DIV, OP_END,
        OP_EXIT, OP_JA, OP_JEQ, OP_JGE, OP_JGT, OP_JNE, OP_JSET, OP_JSGE,
        OP_JSGT, OP_LSH, OP_MOD, OP_MOV, OP_MUL, OP_NEG, OP_OR, OP_RSH, OP_SUB,
        OP_XOR, SIGNED, SIZE_B, SIZE_DW, SIZE_H, SIZE_W, SOURCE_IMMEDIATE,
        SOURCE_REGISTER, ST, STX,
    },
};

/// One fixture word before its two register fields are packed together.
struct Encoding {
    opcode: u8,
    destination: u8,
    source: u8,
    offset: i16,
    immediate: i32,
}

impl Encoding {
    fn instruction(self) -> Insn {
        Insn {
            opcode: self.opcode,
            registers: self.destination | (self.source << NIBBLE),
            offset: self.offset,
            immediate: self.immediate,
        }
    }
}

/// One complete official uBPF fixture.
pub struct Case {
    /// The fixture's stable filename without its extension.
    pub id: String,

    /// The words independently assembled from its `asm` section.
    pub words: Vec<Insn>,

    /// The authority's raw words, when the fixture carries them.
    pub raw: Option<Vec<Insn>>,

    /// The initial bytes lent to the program.
    pub memory: Vec<u8>,

    /// The answer the fixture requires, absent for encoding-only cases.
    pub expected: Option<u64>,

    /// Whether the upstream harness asks for an unload and reload first.
    pub unload: bool,
}

/// One raw program the authoritative negative corpus requires eBPF to refuse.
pub struct NegativeCase {
    /// The fixture's stable upstream identity.
    pub id: String,

    /// Its raw instruction words.
    pub words: Vec<Insn>,
}

/// What boundary one source-only negative fixture requires.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SourceOutcome {
    /// The assembler or data-file reader refuses the source.
    Reject,

    /// The source is valid but contains no instruction.
    Empty,

    /// The source becomes words which the Linux verifier refuses.
    VerifierReject,

    /// The source is valid and intentionally states a different answer.
    ResultMismatch(u64),
}

/// One authoritative negative case which carries source rather than raw words.
pub struct SourceCase {
    /// The fixture's stable upstream identity.
    pub id: String,

    /// The assembly text carried in the normalized row.
    pub assembly: String,

    /// Initial memory named by the fixture.
    pub memory: Vec<u8>,

    /// The boundary at which upstream requires it to stop or disagree.
    pub outcome: SourceOutcome,
}

#[derive(Copy, Clone)]
enum Section {
    Assembly,
    Memory,
    Other,
    Raw,
    Result,
}

/// Reads every vendored uBPF fixture in filename order.
pub fn cases() -> Vec<Case> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../3rd/contrib/ubpf/tests");
    let mut paths: Vec<PathBuf> = fs::read_dir(&root)
        .unwrap_or_else(|error| {
            panic!("{} is unreadable: {error}", root.display())
        })
        .map(|entry| {
            entry
                .unwrap_or_else(|error| {
                    panic!(
                        "{} holds an unreadable entry: {error}",
                        root.display()
                    )
                })
                .path()
        })
        .filter(|path| path.extension() == Some(OsStr::new("data")))
        .collect();
    paths.sort();
    paths.iter().map(|path| read(path)).collect()
}

/// Reads the complete raw negative corpus vendored by the former runtime.
///
/// The file remains the single copy carrying upstream's commit and licence;
/// this reader turns its two pipe-separated columns into the same [`Insn`]
/// values used for the positive suite without copying one fixture row.
pub fn negative_cases() -> Vec<NegativeCase> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../legacy/polytime-runtime-old/src/ebpf/conformance/negative_corpus.rs",
    );
    let text = fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!("{} is unreadable: {error}", path.display())
    });
    let mut cases = Vec::new();
    for source in text.lines() {
        let line = source.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let columns: Vec<&str> = line.split('|').collect();
        let [id, code] = columns.as_slice() else {
            continue;
        };
        let bytes = hexadecimal(code).unwrap_or_else(|said| {
            panic!("{} holds {id}, which {said}", path.display())
        });
        assert!(
            bytes
                .len()
                .is_multiple_of(::polytime_machine_ebpf::INSTRUCTION_BYTES),
            "{} holds {id}, whose program ends inside one instruction",
            path.display(),
        );
        let words = bytes
            .as_chunks::<{ ::polytime_machine_ebpf::INSTRUCTION_BYTES }>()
            .0
            .iter()
            .map(|word| Insn::from_bytes(*word))
            .collect();
        cases.push(NegativeCase {
            id: (*id).to_string(),
            words,
        });
    }
    cases
}

/// Reads every authoritative source-only negative case.
pub fn negative_source_cases() -> Vec<SourceCase> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../legacy/polytime-runtime-old/src/ebpf/conformance/negative_source.rs",
    );
    let text = fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!("{} is unreadable: {error}", path.display())
    });
    let mut cases = Vec::new();
    for source in text.lines() {
        let line = source.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let columns: Vec<&str> = line.split('|').collect();
        let [id, outcome, detail, memory, assembly] = columns.as_slice() else {
            continue;
        };
        let outcome = match *outcome {
            "assembler-reject" | "data-reject" => SourceOutcome::Reject,
            "empty-program" => SourceOutcome::Empty,
            "verifier-reject" => SourceOutcome::VerifierReject,
            "result-mismatch" => SourceOutcome::ResultMismatch(
                unsigned(detail).unwrap_or_else(|said| {
                    panic!("{} holds {id}, whose result {said}", path.display())
                }),
            ),
            held => panic!(
                "{} holds {id} with unknown outcome {held}",
                path.display()
            ),
        };
        let memory = hexadecimal(memory).unwrap_or_else(|said| {
            panic!("{} holds {id}, whose memory {said}", path.display())
        });
        cases.push(SourceCase {
            id: (*id).to_string(),
            assembly: (*assembly).to_string(),
            memory,
            outcome,
        });
    }
    cases
}

/// Assembles one semicolon-separated source fixture.
pub fn assemble_text(source: &str) -> Result<Vec<Insn>, String> {
    let lines: Vec<String> = source
        .split(';')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToString::to_string)
        .collect();
    assemble_lines(&lines)
}

fn read(path: &Path) -> Case {
    let text = fs::read_to_string(path).unwrap_or_else(|error| {
        panic!("{} is unreadable: {error}", path.display())
    });
    let id = path
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or_else(|| {
            panic!("{} has no UTF-8 fixture name", path.display())
        })
        .to_string();
    let mut section = Section::Other;
    let mut assembly = Vec::new();
    let mut memory = Vec::new();
    let mut raw = Vec::new();
    let mut expected = None;
    let mut unload = false;

    for (index, source) in text.lines().enumerate() {
        let line = source.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix("-- ") {
            section = match header {
                "asm" => Section::Assembly,
                "mem" => Section::Memory,
                "raw" => Section::Raw,
                "result" => Section::Result,
                "unload" => {
                    unload = true;
                    Section::Other
                }
                _ => Section::Other,
            };
            continue;
        }
        let line_number = index + 1;
        match section {
            Section::Assembly => assembly.push(line.to_string()),
            Section::Memory => {
                for byte in line.split_whitespace() {
                    memory.push(u8::from_str_radix(byte, 16).unwrap_or_else(|error| {
                        panic!(
                            "{}:{line_number} has a non-byte memory cell {byte}: {error}",
                            path.display()
                        )
                    }));
                }
            }
            Section::Raw => {
                let value = unsigned(line).unwrap_or_else(|said| {
                    panic!("{}:{line_number} {said}", path.display())
                });
                raw.push(Insn::from_bytes(value.to_le_bytes()));
            }
            Section::Result => {
                assert!(
                    expected.is_none(),
                    "{}:{line_number} carries a second result",
                    path.display()
                );
                expected = Some(unsigned(line).unwrap_or_else(|said| {
                    panic!("{}:{line_number} {said}", path.display())
                }));
            }
            Section::Other => {}
        }
    }

    assert!(
        !assembly.is_empty(),
        "{} carries no assembly section",
        path.display()
    );
    Case {
        id,
        words: assemble(path, &assembly),
        raw: (!raw.is_empty()).then_some(raw),
        memory,
        expected,
        unload,
    }
}

fn unsigned(text: &str) -> Result<u64, String> {
    let trimmed = text.trim();
    let answer = match trimmed.strip_prefix("0x") {
        Some(digits) => u64::from_str_radix(digits, 16),
        None => trimmed.parse::<u64>(),
    };
    answer
        .map_err(|error| format!("{trimmed} is not an unsigned word: {error}"))
}

fn hexadecimal(text: &str) -> Result<Vec<u8>, String> {
    let digits = text.trim().as_bytes();
    if !digits.len().is_multiple_of(2) {
        return Err(format!("has an odd number of hexadecimal digits: {text}"));
    }
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = str::from_utf8(pair).map_err(|error| {
                format!("has non-UTF-8 hexadecimal digits: {error}")
            })?;
            u8::from_str_radix(pair, 16).map_err(|error| {
                format!("has a non-byte hexadecimal pair {pair}: {error}")
            })
        })
        .collect()
}

fn integer(text: &str) -> Result<i128, String> {
    let trimmed = text.trim();
    let (negative, magnitude) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let held = match magnitude.strip_prefix("0x") {
        Some(digits) => u64::from_str_radix(digits, 16),
        None => magnitude.parse::<u64>(),
    }
    .map_err(|error| format!("{trimmed} is not an integer: {error}"))?;
    let held = i128::from(held);
    Ok(if negative { -held } else { held })
}

fn immediate(text: &str) -> Result<i32, String> {
    let trimmed = text.trim();
    if trimmed.starts_with('-') {
        return i32::try_from(integer(trimmed)?)
            .map_err(|_| format!("{text} does not fit a signed immediate"));
    }
    if let Some(digits) = trimmed.strip_prefix("0x") {
        let held = u32::from_str_radix(digits, 16)
            .map_err(|_| format!("{text} does not fit an immediate word"))?;
        return Ok(i32::from_ne_bytes(held.to_ne_bytes()));
    }
    i32::try_from(integer(trimmed)?)
        .map_err(|_| format!("{text} does not fit a signed immediate"))
}

fn displacement(text: &str) -> Result<i16, String> {
    i16::try_from(integer(text)?)
        .map_err(|_| format!("{text} does not fit an instruction displacement"))
}

fn register(text: &str) -> Result<u8, String> {
    let number = text
        .trim()
        .strip_prefix("%r")
        .ok_or_else(|| format!("{text} is not an eBPF register"))?
        .parse::<u8>()
        .map_err(|error| format!("{text} is not an eBPF register: {error}"))?;
    if number > 10 {
        return Err(format!("{text} is outside the eBPF register file"));
    }
    Ok(number)
}

fn address(text: &str) -> Result<(u8, i16), String> {
    let inside = text
        .trim()
        .strip_prefix('[')
        .and_then(|held| held.strip_suffix(']'))
        .ok_or_else(|| format!("{text} is not a bracketed eBPF address"))?
        .trim();
    let digits = inside
        .strip_prefix("%r")
        .ok_or_else(|| format!("{text} has no eBPF base register"))?;
    let boundary = digits
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(digits.len());
    let (number, offset) = digits.split_at(boundary);
    let base = register(&format!("%r{number}"))?;
    let offset = if offset.is_empty() {
        0
    } else {
        displacement(offset)?
    };
    Ok((base, offset))
}

fn operands<const COUNT: usize>(text: &str) -> Result<[&str; COUNT], String> {
    let held: Vec<&str> = text.split(',').map(str::trim).collect();
    held.try_into().map_err(|held: Vec<&str>| {
        format!("expected {COUNT} operands, found {}", held.len())
    })
}

fn slots(line: &str) -> usize {
    if line.split_whitespace().next() == Some("lddw") {
        2
    } else {
        1
    }
}

fn assemble(path: &Path, lines: &[String]) -> Vec<Insn> {
    assemble_lines(lines).unwrap_or_else(|said| {
        panic!("{} cannot be assembled: {said}", path.display())
    })
}

fn assemble_lines(lines: &[String]) -> Result<Vec<Insn>, String> {
    let mut labels = BTreeMap::new();
    let mut slot = 0_usize;
    for line in lines {
        if let Some(label) = line.strip_suffix(':') {
            let previous = labels.insert(label.to_string(), slot);
            if previous.is_some() {
                return Err(format!("label {label} is named twice"));
            }
        } else {
            slot = slot.saturating_add(slots(line));
        }
    }

    let mut words = Vec::with_capacity(slot);
    for (index, line) in lines.iter().enumerate() {
        if line.ends_with(':') {
            continue;
        }
        let here = words.len();
        let (mnemonic, arguments) = line
            .split_once(char::is_whitespace)
            .map_or((line.as_str(), ""), |(mnemonic, arguments)| {
                (mnemonic, arguments.trim())
            });
        let produced = instruction(mnemonic, arguments, here, &labels)
            .map_err(|said| format!("line {} `{line}`: {said}", index + 1))?;
        words.extend(produced);
    }
    Ok(words)
}

fn branch(
    text: &str,
    here: usize,
    labels: &BTreeMap<String, usize>,
) -> Result<i16, String> {
    if text.starts_with('+') || text.starts_with('-') || text.starts_with("0x")
    {
        return displacement(text);
    }
    let target = *labels
        .get(text)
        .ok_or_else(|| format!("{text} names no label"))?;
    let here =
        i128::try_from(here).map_err(|_| "the program has too many slots")?;
    let target =
        i128::try_from(target).map_err(|_| "the program has too many slots")?;
    i16::try_from(target - here - 1)
        .map_err(|_| format!("{text} is beyond an eBPF branch displacement"))
}

fn arithmetic(
    class: u8,
    operation: u8,
    arguments: &str,
    signed: bool,
) -> Result<Vec<Insn>, String> {
    let [left, right] = operands::<2>(arguments)?;
    let destination = register(left)?;
    let offset = if signed { SIGNED } else { 0 };
    let word = if right.starts_with("%r") {
        Encoding {
            opcode: class | operation | SOURCE_REGISTER,
            destination,
            source: register(right)?,
            offset,
            immediate: 0,
        }
        .instruction()
    } else {
        Encoding {
            opcode: class | operation | SOURCE_IMMEDIATE,
            destination,
            source: 0,
            offset,
            immediate: immediate(right)?,
        }
        .instruction()
    };
    Ok(vec![word])
}

fn transfer(
    operation: u8,
    arguments: &str,
    here: usize,
    labels: &BTreeMap<String, usize>,
) -> Result<Vec<Insn>, String> {
    let [left, right, target] = operands::<3>(arguments)?;
    let destination = register(left)?;
    let offset = branch(target, here, labels)?;
    let word = if right.starts_with("%r") {
        Encoding {
            opcode: JMP | operation | SOURCE_REGISTER,
            destination,
            source: register(right)?,
            offset,
            immediate: 0,
        }
        .instruction()
    } else {
        Encoding {
            opcode: JMP | operation | SOURCE_IMMEDIATE,
            destination,
            source: 0,
            offset,
            immediate: immediate(right)?,
        }
        .instruction()
    };
    Ok(vec![word])
}

fn load(mode: u8, size: u8, arguments: &str) -> Result<Vec<Insn>, String> {
    let [into, from] = operands::<2>(arguments)?;
    let (base, offset) = address(from)?;
    Ok(vec![
        Encoding {
            opcode: LDX | mode | size,
            destination: register(into)?,
            source: base,
            offset,
            immediate: 0,
        }
        .instruction(),
    ])
}

fn store(class: u8, size: u8, arguments: &str) -> Result<Vec<Insn>, String> {
    let [into, from] = operands::<2>(arguments)?;
    let (base, offset) = address(into)?;
    let word = if class == STX {
        Encoding {
            opcode: class | MODE_MEM | size,
            destination: base,
            source: register(from)?,
            offset,
            immediate: 0,
        }
        .instruction()
    } else {
        Encoding {
            opcode: class | MODE_MEM | size,
            destination: base,
            source: 0,
            offset,
            immediate: immediate(from)?,
        }
        .instruction()
    };
    Ok(vec![word])
}

fn instruction(
    mnemonic: &str,
    arguments: &str,
    here: usize,
    labels: &BTreeMap<String, usize>,
) -> Result<Vec<Insn>, String> {
    let arithmetic = match mnemonic {
        "add" => Some((ALU64, OP_ADD, false)),
        "add32" => Some((ALU32, OP_ADD, false)),
        "and" => Some((ALU64, OP_AND, false)),
        "and32" => Some((ALU32, OP_AND, false)),
        "arsh" => Some((ALU64, OP_ARSH, false)),
        "arsh32" => Some((ALU32, OP_ARSH, false)),
        "div" => Some((ALU64, OP_DIV, false)),
        "div32" => Some((ALU32, OP_DIV, false)),
        "lsh" => Some((ALU64, OP_LSH, false)),
        "lsh32" => Some((ALU32, OP_LSH, false)),
        "mod" => Some((ALU64, OP_MOD, false)),
        "mod32" => Some((ALU32, OP_MOD, false)),
        "mov" => Some((ALU64, OP_MOV, false)),
        "mov32" => Some((ALU32, OP_MOV, false)),
        "mul" => Some((ALU64, OP_MUL, false)),
        "mul32" => Some((ALU32, OP_MUL, false)),
        "or" => Some((ALU64, OP_OR, false)),
        "or32" => Some((ALU32, OP_OR, false)),
        "rsh" => Some((ALU64, OP_RSH, false)),
        "rsh32" => Some((ALU32, OP_RSH, false)),
        "sdiv" => Some((ALU64, OP_DIV, true)),
        "sdiv32" => Some((ALU32, OP_DIV, true)),
        "smod" => Some((ALU64, OP_MOD, true)),
        "smod32" => Some((ALU32, OP_MOD, true)),
        "sub" => Some((ALU64, OP_SUB, false)),
        "sub32" => Some((ALU32, OP_SUB, false)),
        "xor" => Some((ALU64, OP_XOR, false)),
        "xor32" => Some((ALU32, OP_XOR, false)),
        _ => None,
    };
    if let Some((class, operation, signed)) = arithmetic {
        return self::arithmetic(class, operation, arguments, signed);
    }

    let transfer_operation = match mnemonic {
        "jeq" => Some(OP_JEQ),
        "jge" => Some(OP_JGE),
        "jgt" => Some(OP_JGT),
        "jne" => Some(OP_JNE),
        "jset" => Some(OP_JSET),
        "jsge" => Some(OP_JSGE),
        "jsgt" => Some(OP_JSGT),
        _ => None,
    };
    if let Some(operation) = transfer_operation {
        return transfer(operation, arguments, here, labels);
    }

    match mnemonic {
        "be16" | "be32" | "be64" | "le16" | "le32" | "le64" => {
            let destination = register(arguments)?;
            let bits = mnemonic
                .get(2..)
                .ok_or_else(|| format!("{mnemonic} carries no width"))?;
            let opcode = ALU32
                | OP_END
                | if mnemonic.starts_with("be") {
                    SOURCE_REGISTER
                } else {
                    SOURCE_IMMEDIATE
                };
            Ok(vec![
                Encoding {
                    opcode,
                    destination,
                    source: 0,
                    offset: 0,
                    immediate: immediate(bits)?,
                }
                .instruction(),
            ])
        }
        "call" => {
            if let Some(target) = arguments.strip_prefix("local ") {
                return Ok(vec![
                    Encoding {
                        opcode: JMP | OP_CALL,
                        destination: 0,
                        source: CALL_PSEUDO,
                        offset: 0,
                        immediate: i32::from(branch(
                            target.trim(),
                            here,
                            labels,
                        )?),
                    }
                    .instruction(),
                ]);
            }
            if arguments.starts_with("%r") {
                return Ok(vec![
                    Encoding {
                        opcode: JMP | OP_CALL | SOURCE_REGISTER,
                        destination: register(arguments)?,
                        source: 0,
                        offset: 0,
                        immediate: 0,
                    }
                    .instruction(),
                ]);
            }
            Ok(vec![
                Encoding {
                    opcode: JMP | OP_CALL,
                    destination: 0,
                    source: 0,
                    offset: 0,
                    immediate: immediate(arguments)?,
                }
                .instruction(),
            ])
        }
        "exit" if arguments.is_empty() => Ok(vec![
            Encoding {
                opcode: JMP | OP_EXIT,
                destination: 0,
                source: 0,
                offset: 0,
                immediate: 0,
            }
            .instruction(),
        ]),
        "exit" => Err(String::from("exit takes no operand")),
        "ja" => Ok(vec![
            Encoding {
                opcode: JMP | OP_JA,
                destination: 0,
                source: 0,
                offset: branch(arguments, here, labels)?,
                immediate: 0,
            }
            .instruction(),
        ]),
        "lddw" => {
            let [into, held] = operands::<2>(arguments)?;
            let destination = register(into)?;
            let held = unsigned(held)?;
            let low = u32::try_from(held & u64::from(u32::MAX))
                .expect("a masked low half always fits");
            let high = u32::try_from(held >> u32::BITS)
                .expect("a shifted high half always fits");
            Ok(vec![
                Encoding {
                    opcode: LD | MODE_IMM | SIZE_DW,
                    destination,
                    source: 0,
                    offset: 0,
                    immediate: i32::from_ne_bytes(low.to_ne_bytes()),
                }
                .instruction(),
                Encoding {
                    opcode: 0,
                    destination: 0,
                    source: 0,
                    offset: 0,
                    immediate: i32::from_ne_bytes(high.to_ne_bytes()),
                }
                .instruction(),
            ])
        }
        "ldxb" => load(MODE_MEM, SIZE_B, arguments),
        "ldxdw" => load(MODE_MEM, SIZE_DW, arguments),
        "ldxh" => load(MODE_MEM, SIZE_H, arguments),
        "ldxsb" => load(MODE_MEMSX, SIZE_B, arguments),
        "ldxsh" => load(MODE_MEMSX, SIZE_H, arguments),
        "ldxsw" => load(MODE_MEMSX, SIZE_W, arguments),
        "ldxw" => load(MODE_MEM, SIZE_W, arguments),
        "neg" | "neg32" => Ok(vec![
            Encoding {
                opcode: (if mnemonic == "neg" { ALU64 } else { ALU32 })
                    | OP_NEG,
                destination: register(arguments)?,
                source: 0,
                offset: 0,
                immediate: 0,
            }
            .instruction(),
        ]),
        "stb" => store(ST, SIZE_B, arguments),
        "stdw" => store(ST, SIZE_DW, arguments),
        "stw" => store(ST, SIZE_W, arguments),
        "stxb" => store(STX, SIZE_B, arguments),
        "stxdw" => store(STX, SIZE_DW, arguments),
        "stxh" => store(STX, SIZE_H, arguments),
        "stxw" => store(STX, SIZE_W, arguments),
        _ => Err(format!("{mnemonic} is outside the fixture vocabulary")),
    }
}
