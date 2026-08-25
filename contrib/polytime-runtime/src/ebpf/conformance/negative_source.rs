//! Source, assembler, verifier, and result rejection cases.

// Copyright (c) the bpf_conformance contributors.
// SPDX-License-Identifier: MIT

use alloc::{string::String, vec::Vec};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum AssemblyError {
    ImmediateOutOfRange,
    InvalidLabel,
    InvalidMnemonic,
    InvalidOffset,
    InvalidOperandCount,
    InvalidRegister,
    OffsetOutOfRange,
    UnknownDirective,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ExpectedOutcome {
    AssemblerReject(AssemblyError),
    DataReject(AssemblyError),
    EmptyProgram,
    ResultMismatch(u64),
    VerifierReject(String),
}

pub(super) struct SourceCase {
    pub assembly: String,
    pub expected: ExpectedOutcome,
    pub id: String,
    pub memory: Vec<u8>,
}

pub(super) const CORPUS: &str = r#"
# Normalized from Alan-Jowett/bpf_conformance negative/*.data that do not
# contain a -- raw section at commit
# 5ec6ba9e02fcecb568e617855578710d1fedad87 (2026-08-10).
# Upstream negative tree: d5b39122fe03e3d43326dc071e8e14b29d2507fc.
# The parent harness verifies the complete embedded source and raw inventories.
# Columns: upstream test ID | outcome | expected detail | memory | assembly
empty.data|empty-program|||
empty_instructions.data|empty-program|||
error.data|verifier-reject|Invalid||or %r0, %r10;exit
incorrect_return_value_high_bits.data|result-mismatch|0x8977665544332211|aabb1122334455667788ccdd|ldxdw %r0, [%r1+2];exit
invalid_imm32_dec_range.data|assembler-reject|immediate-out-of-range||mov32 %r0, 2147483648;exit
invalid_imm32_hex_range.data|assembler-reject|immediate-out-of-range||mov32 %r0, 0x100000000;exit
invalid_label.data|assembler-reject|invalid-label||ja NOT_A_LABEL;exit
invalid_lock.data|assembler-reject|invalid-operand-count||lock or [%r10-8];exit
invalid_lock2.data|assembler-reject|invalid-operand-count||lock;exit
invalid_mnemonic.data|assembler-reject|invalid-mnemonic||ldxq %r0, %r1;exit
invalid_offset.data|assembler-reject|invalid-offset||ldxb %r0, %r1;exit
invalid_offset_range.data|assembler-reject|offset-out-of-range||ldxb %r0, [%r1+0x10000];exit
invalid_operand_count.data|assembler-reject|invalid-operand-count||lddw %r0;exit
invalid_register.data|assembler-reject|invalid-register||or %r0, %r50;exit
invalid_unknown_directive.data|data-reject|unknown-directive||-- Unknown directive
"#;

pub(super) fn assemble(source: &str) -> Result<Vec<u8>, AssemblyError> {
    if source.trim_start().starts_with("--") {
        return Err(AssemblyError::UnknownDirective);
    }
    let lines = source
        .split(';')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    let mut output = Vec::new();
    for line in &lines {
        if line.ends_with(':') {
            continue;
        }
        let (mnemonic, operands) =
            line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let operands = operands
            .split(',')
            .map(str::trim)
            .filter(|operand| !operand.is_empty())
            .collect::<Vec<_>>();
        match mnemonic {
            "exit" => {
                require_operands(&operands, 0)?;
                encode(0x95, 0, 0, 0, 0, &mut output);
            }
            "ja" => {
                require_operands(&operands, 1)?;
                let target = operands[0];
                if !lines.iter().any(|line| {
                    line.strip_suffix(':').is_some_and(|label| label == target)
                }) {
                    return Err(AssemblyError::InvalidLabel);
                }
                encode(0x05, 0, 0, 0, 0, &mut output);
            }
            "lddw" => {
                require_operands(&operands, 2)?;
                let dst = register(operands[0])?;
                let immediate = immediate(operands[1])?;
                encode(0x18, dst, 0, 0, immediate, &mut output);
                encode(0, 0, 0, 0, 0, &mut output);
            }
            "ldxb" | "ldxdw" => {
                require_operands(&operands, 2)?;
                let dst = register(operands[0])?;
                let (src, offset) = memory(operands[1])?;
                encode(
                    if mnemonic == "ldxb" { 0x71 } else { 0x79 },
                    dst,
                    src,
                    offset,
                    0,
                    &mut output,
                );
            }
            "lock" => {
                require_operands(&operands, 2)?;
                return Err(AssemblyError::InvalidMnemonic);
            }
            "mov32" => {
                require_operands(&operands, 2)?;
                let dst = register(operands[0])?;
                let immediate = immediate(operands[1])?;
                encode(0xb4, dst, 0, 0, immediate, &mut output);
            }
            "or" => {
                require_operands(&operands, 2)?;
                let dst = register(operands[0])?;
                let src = register(operands[1])?;
                encode(0x4f, dst, src, 0, 0, &mut output);
            }
            _ => return Err(AssemblyError::InvalidMnemonic),
        }
    }
    Ok(output)
}

pub(super) fn cases() -> Vec<SourceCase> {
    CORPUS
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split('|');
            let id = String::from(fields.next().unwrap());
            let outcome = fields.next().unwrap();
            let detail = fields.next().unwrap();
            let memory = bytes(fields.next().unwrap());
            let assembly = String::from(fields.next().unwrap());
            assert!(fields.next().is_none(), "invalid source row: {id}");
            let expected = match outcome {
                "assembler-reject" => {
                    ExpectedOutcome::AssemblerReject(error(detail))
                }
                "data-reject" => ExpectedOutcome::DataReject(error(detail)),
                "empty-program" => ExpectedOutcome::EmptyProgram,
                "result-mismatch" => {
                    ExpectedOutcome::ResultMismatch(integer(detail))
                }
                "verifier-reject" => {
                    ExpectedOutcome::VerifierReject(String::from(detail))
                }
                _ => panic!("invalid source outcome for {id}: {outcome}"),
            };
            SourceCase {
                assembly,
                expected,
                id,
                memory,
            }
        })
        .collect()
}

fn bytes(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            u8::from_str_radix(::core::str::from_utf8(pair).unwrap(), 16)
                .unwrap()
        })
        .collect()
}

fn encode(
    code: u8,
    dst: u8,
    src: u8,
    offset: i16,
    immediate: i32,
    output: &mut Vec<u8>,
) {
    output.push(code);
    output.push((src << 4) | dst);
    output.extend_from_slice(&offset.to_le_bytes());
    output.extend_from_slice(&immediate.to_le_bytes());
}

fn error(value: &str) -> AssemblyError {
    match value {
        "immediate-out-of-range" => AssemblyError::ImmediateOutOfRange,
        "invalid-label" => AssemblyError::InvalidLabel,
        "invalid-mnemonic" => AssemblyError::InvalidMnemonic,
        "invalid-offset" => AssemblyError::InvalidOffset,
        "invalid-operand-count" => AssemblyError::InvalidOperandCount,
        "invalid-register" => AssemblyError::InvalidRegister,
        "offset-out-of-range" => AssemblyError::OffsetOutOfRange,
        "unknown-directive" => AssemblyError::UnknownDirective,
        _ => panic!("invalid source error: {value}"),
    }
}

fn immediate(value: &str) -> Result<i32, AssemblyError> {
    let parsed = value
        .strip_prefix("0x")
        .map(|value| i64::from_str_radix(value, 16))
        .unwrap_or_else(|| value.parse())
        .map_err(|_| AssemblyError::ImmediateOutOfRange)?;
    i32::try_from(parsed).map_err(|_| AssemblyError::ImmediateOutOfRange)
}

fn integer(value: &str) -> u64 {
    value
        .strip_prefix("0x")
        .map(|value| u64::from_str_radix(value, 16).unwrap())
        .unwrap_or_else(|| value.parse().unwrap())
}

fn memory(value: &str) -> Result<(u8, i16), AssemblyError> {
    let inner = value
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .ok_or(AssemblyError::InvalidOffset)?;
    let sign = inner
        .char_indices()
        .skip(1)
        .find(|(_, value)| matches!(value, '+' | '-'));
    let (base, offset) = if let Some((index, sign)) = sign {
        let (base, value) = inner.split_at(index);
        let value = &value[1..];
        let magnitude = value
            .strip_prefix("0x")
            .map(|value| i64::from_str_radix(value, 16))
            .unwrap_or_else(|| value.parse())
            .map_err(|_| AssemblyError::InvalidOffset)?;
        (base, if sign == '-' { -magnitude } else { magnitude })
    } else {
        (inner, 0_i64)
    };
    let base = register(base)?;
    let offset =
        i16::try_from(offset).map_err(|_| AssemblyError::OffsetOutOfRange)?;
    Ok((base, offset))
}

fn register(value: &str) -> Result<u8, AssemblyError> {
    value
        .strip_prefix("%r")
        .and_then(|value| value.parse::<u8>().ok())
        .filter(|value| *value <= 10)
        .ok_or(AssemblyError::InvalidRegister)
}

fn require_operands(
    operands: &[&str],
    expected: usize,
) -> Result<(), AssemblyError> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(AssemblyError::InvalidOperandCount)
    }
}
