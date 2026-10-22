//! Canonical BPF assembly with labels resolved in instruction slots.

use polytime_machine_ebpf::Insn;
use std::{collections::BTreeMap, format, string::String, vec::Vec};

/// A source location and the operand that prevented encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssemblyError {
    pub line: usize,
    pub message: String,
}

impl core::fmt::Display for AssemblyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "assembly line {}: {}", self.line, self.message)
    }
}
impl core::error::Error for AssemblyError {}

type Result<T> = core::result::Result<T, String>;

fn identifier(value: &str) -> bool {
    let mut chars = value.bytes();
    chars
        .next()
        .is_some_and(|b| b == b'_' || b.is_ascii_alphabetic())
        && chars.all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

fn number(value: &str) -> Result<i128> {
    let value = value.trim();
    let (sign, digits) = if let Some(tail) = value.strip_prefix('-') {
        (-1, tail)
    } else {
        (1, value.strip_prefix('+').unwrap_or(value))
    };
    let parsed = if let Some(hex) = digits.strip_prefix("0x") {
        i128::from_str_radix(hex, 16)
    } else {
        digits.parse::<i128>()
    };
    parsed
        .map(|n| sign * n)
        .map_err(|_| format!("invalid integer {value}"))
}

fn register(value: &str) -> Result<u8> {
    let number = value
        .strip_prefix("%r")
        .ok_or_else(|| format!("expected register, got {value}"))?;
    let number = number
        .parse::<u8>()
        .map_err(|_| format!("invalid register {value}"))?;
    if number > 15 {
        return Err(format!("register exceeds its four-bit field: {value}"));
    }
    Ok(number)
}

fn memory(value: &str) -> Result<(u8, i16)> {
    let value = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .ok_or_else(|| format!("expected memory operand, got {value}"))?;
    let compact: String =
        value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let split = compact.find(['+', '-']).unwrap_or(compact.len());
    let reg = register(&compact[..split])?;
    let offset = if split == compact.len() {
        0
    } else {
        number(&compact[split..])?
    };
    let offset = i16::try_from(offset).map_err(|_| {
        format!("memory offset exceeds its signed field: {offset}")
    })?;
    Ok((reg, offset))
}

fn word(op: u8, dst: u8, src: u8, offset: i16, imm: i32) -> Insn {
    let mut bytes = [0u8; 8];
    bytes[0] = op;
    bytes[1] = dst | (src << 4);
    bytes[2..4].copy_from_slice(&offset.to_le_bytes());
    bytes[4..8].copy_from_slice(&imm.to_le_bytes());
    Insn::from_bytes(bytes)
}

fn binary(op: u8, dst: &str, src: &str, offset: i16) -> Result<Insn> {
    let dst = register(dst)?;
    if src.starts_with('%') {
        Ok(word(op | 8, dst, register(src)?, offset, 0))
    } else {
        Ok(word(op, dst, 0, offset, number(src)? as i32))
    }
}

fn distance(
    value: &str,
    at: usize,
    labels: &BTreeMap<&str, usize>,
) -> Result<i128> {
    if identifier(value) {
        let target = labels
            .get(value)
            .ok_or_else(|| format!("undefined label {value}"))?;
        Ok(*target as i128 - at as i128 - 1)
    } else {
        number(value)
    }
}

fn encode(
    source: &str,
    at: usize,
    labels: &BTreeMap<&str, usize>,
    output: &mut Vec<Insn>,
) -> Result<()> {
    let boundary = source.find(char::is_whitespace).unwrap_or(source.len());
    let op = &source[..boundary];
    let tail = source[boundary..].trim();
    let args: Vec<&str> = if tail.is_empty() {
        Vec::new()
    } else {
        tail.split(',').map(str::trim).collect()
    };
    let count = |n| {
        if args.len() == n {
            Ok(())
        } else {
            Err(format!("{op} requires {n} operands"))
        }
    };
    if op == "exit" {
        count(0)?;
        output.push(word(0x95, 0, 0, 0, 0));
        return Ok(());
    }
    if op == "call" {
        count(1)?;
        let (src, value) = if let Some(local) = tail.strip_prefix("local ") {
            (1, distance(local.trim(), at, labels)?)
        } else {
            (0, number(tail)?)
        };
        output.push(word(0x85, 0, src, 0, value as i32));
        return Ok(());
    }
    if op == "lddw" {
        count(2)?;
        let value = number(args[1])? as u64;
        output.push(word(0x18, register(args[0])?, 0, 0, value as i32));
        output.push(word(0, 0, 0, 0, (value >> 32) as i32));
        return Ok(());
    }
    let (base, class) = op.strip_suffix("32").map_or((op, 7), |base| (base, 4));
    let arithmetic = match base {
        "add" => Some(0),
        "sub" => Some(1),
        "mul" => Some(2),
        "div" | "sdiv" => Some(3),
        "or" => Some(4),
        "and" => Some(5),
        "lsh" => Some(6),
        "rsh" => Some(7),
        "mod" | "smod" => Some(9),
        "xor" => Some(10),
        "mov" => Some(11),
        "arsh" => Some(12),
        _ => None,
    };
    if let Some(code) = arithmetic {
        count(2)?;
        output.push(binary(
            class | (code << 4),
            args[0],
            args[1],
            i16::from(base.starts_with('s') && base != "sub"),
        )?);
        return Ok(());
    }
    if base == "neg" {
        count(1)?;
        output.push(word(class | 0x80, register(args[0])?, 0, 0, 0));
        return Ok(());
    }
    for (prefix, code) in [("le", 0xd4), ("be", 0xdc), ("bswap", 0xd7)] {
        if let Some(width) = op.strip_prefix(prefix) {
            count(1)?;
            let width = number(width)?;
            if !matches!(width, 16 | 32 | 64) {
                return Err(format!("unsupported byte-order width {width}"));
            }
            output.push(word(code, register(args[0])?, 0, 0, width as i32));
            return Ok(());
        }
    }
    for (prefix, code, load, source_reg) in [
        ("ldxs", 0x81, true, true),
        ("ldx", 0x61, true, true),
        ("stx", 0x63, false, true),
        ("st", 0x62, false, false),
    ] {
        if let Some(suffix) = op.strip_prefix(prefix) {
            let width = match suffix {
                "w" => 0,
                "h" => 8,
                "b" => 16,
                "dw" => 24,
                _ => continue,
            };
            if prefix == "ldxs" && suffix == "dw" {
                return Err("signed doubleword load uses ldxdw".into());
            }
            count(2)?;
            let (reg, offset) = memory(args[usize::from(load)])?;
            let item = if load {
                word(code | width, register(args[0])?, reg, offset, 0)
            } else if source_reg {
                word(code | width, reg, register(args[1])?, offset, 0)
            } else {
                word(code | width, reg, 0, offset, number(args[1])? as i32)
            };
            output.push(item);
            return Ok(());
        }
    }
    let (base, class) = op.strip_suffix("32").map_or((op, 5), |base| (base, 6));
    if base == "ja" {
        count(1)?;
        let offset = distance(args[0], at, labels)?;
        let item = if class == 6 {
            word(
                class,
                0,
                0,
                0,
                i32::try_from(offset)
                    .map_err(|_| "jump offset exceeds its signed field")?,
            )
        } else {
            word(
                class,
                0,
                0,
                i16::try_from(offset)
                    .map_err(|_| "jump offset exceeds its signed field")?,
                0,
            )
        };
        output.push(item);
        return Ok(());
    }
    let comparison = match base {
        "jeq" => Some(1),
        "jgt" => Some(2),
        "jge" => Some(3),
        "jset" => Some(4),
        "jne" => Some(5),
        "jsgt" => Some(6),
        "jsge" => Some(7),
        "jlt" => Some(10),
        "jle" => Some(11),
        "jslt" => Some(12),
        "jsle" => Some(13),
        _ => None,
    };
    if let Some(code) = comparison {
        count(3)?;
        let offset = i16::try_from(distance(args[2], at, labels)?)
            .map_err(|_| "jump offset exceeds its signed field")?;
        output.push(binary(class | (code << 4), args[0], args[1], offset)?);
        return Ok(());
    }
    Err(format!("unknown instruction {op}"))
}

/// Encodes assembly while retaining separate slots for both LDDW words.
/// Numeric immediates keep their instruction-field bit representation;
/// labels and signed branch offsets retain their destination bounds.
pub fn assemble(
    source: &str,
) -> core::result::Result<Vec<Insn>, AssemblyError> {
    let mut labels = BTreeMap::new();
    let mut lines = Vec::new();
    let mut slots = 0usize;
    for (index, line) in source.lines().enumerate() {
        for part in line.split('#').next().unwrap_or("").split(';') {
            let mut body = part.trim();
            if body.is_empty() {
                continue;
            }
            if let Some((label, rest)) = body.split_once(':') {
                let label = label.trim();
                if !identifier(label) {
                    return Err(AssemblyError {
                        line: index + 1,
                        message: format!("invalid label {label}"),
                    });
                }
                if labels.insert(label, slots).is_some() {
                    return Err(AssemblyError {
                        line: index + 1,
                        message: format!("duplicate label {label}"),
                    });
                }
                body = rest.trim();
            }
            if !body.is_empty() {
                lines.push((index + 1, slots, body));
                slots += if body.split_whitespace().next() == Some("lddw") {
                    2
                } else {
                    1
                };
            }
        }
    }
    let mut output = Vec::with_capacity(slots);
    for (line, at, body) in lines {
        encode(body, at, &labels, &mut output)
            .map_err(|message| AssemblyError { line, message })?;
    }
    Ok(output)
}
