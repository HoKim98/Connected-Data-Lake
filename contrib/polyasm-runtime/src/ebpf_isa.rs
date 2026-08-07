// Copyright 2026 PolyASM contributors.
// SPDX-License-Identifier: Apache-2.0

//! Pure eBPF instruction semantics shared by the production executor.

use core::mem;

pub(super) const BPF_ADD: u8 = 0x00;
pub(super) const BPF_ALU: u8 = 0x04;
pub(super) const BPF_ALU64: u8 = 0x07;
pub(super) const BPF_AND: u8 = 0x50;
pub(super) const BPF_ATOMIC: u8 = 0xc0;
pub(super) const BPF_CALL: u8 = 0x80;
pub(super) const BPF_CLASS: u8 = 0x07;
pub(super) const BPF_CMPXCHG: i32 = 0xf1;
pub(super) const BPF_DIV: u8 = 0x30;
pub(super) const BPF_DW: u8 = 0x18;
pub(super) const BPF_EXIT: u8 = 0x90;
pub(super) const BPF_FETCH: i32 = 0x01;
pub(super) const BPF_IMM: u8 = 0x00;
pub(super) const BPF_JA: u8 = 0x00;
pub(super) const BPF_JEQ: u8 = 0x10;
pub(super) const BPF_JGE: u8 = 0x30;
pub(super) const BPF_JGT: u8 = 0x20;
pub(super) const BPF_JLE: u8 = 0xb0;
pub(super) const BPF_JLT: u8 = 0xa0;
pub(super) const BPF_JMP: u8 = 0x05;
pub(super) const BPF_JMP32: u8 = 0x06;
pub(super) const BPF_JNE: u8 = 0x50;
pub(super) const BPF_JSET: u8 = 0x40;
pub(super) const BPF_JSGE: u8 = 0x70;
pub(super) const BPF_JSGT: u8 = 0x60;
pub(super) const BPF_JSLE: u8 = 0xd0;
pub(super) const BPF_JSLT: u8 = 0xc0;
pub(super) const BPF_LD: u8 = 0x00;
pub(super) const BPF_LDX: u8 = 0x01;
pub(super) const BPF_MEM: u8 = 0x60;
pub(super) const BPF_MEMSX: u8 = 0x80;
pub(super) const BPF_MOD: u8 = 0x90;
pub(super) const BPF_MOV: u8 = 0xb0;
pub(super) const BPF_NEG: u8 = 0x80;
pub(super) const BPF_OR: u8 = 0x40;
pub(super) const BPF_ST: u8 = 0x02;
pub(super) const BPF_STX: u8 = 0x03;
pub(super) const BPF_X: u8 = 0x08;
pub(super) const BPF_XCHG: i32 = 0xe1;
pub(super) const BPF_XOR: u8 = 0xa0;
pub(super) const INSTRUCTION_BYTES: usize = 8;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) struct Instruction {
    pub(super) code: u8,
    pub(super) dst: u8,
    pub(super) immediate: i32,
    pub(super) offset: i16,
    pub(super) src: u8,
}

pub(super) fn alu(instruction: Instruction, lhs: u64, rhs: u64) -> Option<u64> {
    let bits = match instruction.code & BPF_CLASS {
        BPF_ALU => 32,
        BPF_ALU64 => 64,
        _ => return None,
    };
    let operation = instruction.code & 0xf0;
    if operation == 0xd0 {
        return endian(instruction.code, instruction.immediate, rhs);
    }
    if operation == BPF_MOV {
        return mov(bits, instruction.offset, rhs);
    }
    if operation == BPF_NEG {
        return Some(normalize(0_u64.wrapping_sub(lhs), bits));
    }
    let signed =
        instruction.offset == 1 && matches!(operation, BPF_DIV | BPF_MOD);
    if instruction.offset != 0 && !signed {
        return None;
    }
    let value = match operation {
        BPF_ADD => lhs.wrapping_add(rhs),
        0x10 => lhs.wrapping_sub(rhs),
        0x20 => lhs.wrapping_mul(rhs),
        BPF_DIV if signed => signed_div(lhs, rhs, bits),
        BPF_DIV if normalize(rhs, bits) == 0 => 0,
        BPF_DIV => normalize(lhs, bits) / normalize(rhs, bits),
        BPF_OR => lhs | rhs,
        BPF_AND => lhs & rhs,
        0x60 => shift(lhs, rhs, bits, true, false),
        0x70 => shift(lhs, rhs, bits, false, false),
        BPF_MOD if signed => signed_mod(lhs, rhs, bits),
        BPF_MOD if normalize(rhs, bits) == 0 => lhs,
        BPF_MOD => normalize(lhs, bits) % normalize(rhs, bits),
        BPF_XOR => lhs ^ rhs,
        0xc0 => shift(lhs, rhs, bits, false, true),
        _ => return None,
    };
    Some(normalize(value, bits))
}

pub(super) fn jump(
    operation: u8,
    lhs: u64,
    rhs: u64,
    bits: u8,
) -> Option<bool> {
    let lhs = normalize(lhs, bits);
    let rhs = normalize(rhs, bits);
    let signed_lhs = signed(lhs, bits);
    let signed_rhs = signed(rhs, bits);
    match operation {
        BPF_JEQ => Some(lhs == rhs),
        BPF_JGT => Some(lhs > rhs),
        BPF_JGE => Some(lhs >= rhs),
        BPF_JSET => Some(lhs & rhs != 0),
        BPF_JNE => Some(lhs != rhs),
        BPF_JSGT => Some(signed_lhs > signed_rhs),
        BPF_JSGE => Some(signed_lhs >= signed_rhs),
        BPF_JLT => Some(lhs < rhs),
        BPF_JLE => Some(lhs <= rhs),
        BPF_JSLT => Some(signed_lhs < signed_rhs),
        BPF_JSLE => Some(signed_lhs <= signed_rhs),
        _ => None,
    }
}

pub(super) fn memory_width(code: u8, prefix: u8) -> Option<usize> {
    match code ^ prefix {
        0x10 => Some(1),
        0x08 => Some(2),
        0x00 => Some(4),
        0x18 => Some(8),
        _ => None,
    }
}

pub(super) fn read_bytes(bytes: &[u8]) -> u64 {
    let mut value = [0; mem::size_of::<u64>()];
    value[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(value)
}

pub(super) fn sign_extend(value: u64, bits: u8) -> Option<u64> {
    match bits {
        8 => Some((value as u8 as i8 as i64) as u64),
        16 => Some((value as u16 as i16 as i64) as u64),
        32 => Some((value as u32 as i32 as i64) as u64),
        64 => Some(value),
        _ => None,
    }
}

fn endian(code: u8, width: i32, value: u64) -> Option<u64> {
    let value = match width {
        16 => u64::from(value as u16),
        32 => u64::from(value as u32),
        64 => value,
        _ => return None,
    };
    match code {
        0xd4 => Some(value),
        0xd7 | 0xdc => Some(match width {
            16 => u64::from((value as u16).swap_bytes()),
            32 => u64::from((value as u32).swap_bytes()),
            64 => value.swap_bytes(),
            _ => unreachable!(),
        }),
        _ => None,
    }
}

fn mov(bits: u8, width: i16, rhs: u64) -> Option<u64> {
    let value = match width {
        0 => rhs,
        8 | 16 | 32 => sign_extend(rhs, width as u8)?,
        _ => return None,
    };
    Some(normalize(value, bits))
}

fn normalize(value: u64, bits: u8) -> u64 {
    if bits == 32 {
        u64::from(value as u32)
    } else {
        value
    }
}

fn shift(
    value: u64,
    amount: u64,
    bits: u8,
    left: bool,
    arithmetic: bool,
) -> u64 {
    let amount = (amount & u64::from(bits - 1)) as u32;
    match (bits, left, arithmetic) {
        (32, true, _) => u64::from((value as u32).wrapping_shl(amount)),
        (32, false, true) => {
            u64::from(((value as u32 as i32) >> amount) as u32)
        }
        (32, false, false) => u64::from((value as u32) >> amount),
        (64, true, _) => value.wrapping_shl(amount),
        (64, false, true) => ((value as i64) >> amount) as u64,
        (64, false, false) => value >> amount,
        _ => unreachable!(),
    }
}

fn signed(value: u64, bits: u8) -> i64 {
    if bits == 32 {
        i64::from(value as u32 as i32)
    } else {
        value as i64
    }
}

fn signed_div(lhs: u64, rhs: u64, bits: u8) -> u64 {
    match bits {
        32 => {
            let (lhs, rhs) = (lhs as u32 as i32, rhs as u32 as i32);
            if rhs == 0 {
                0
            } else {
                u64::from(lhs.wrapping_div(rhs) as u32)
            }
        }
        64 => {
            let (lhs, rhs) = (lhs as i64, rhs as i64);
            if rhs == 0 {
                0
            } else {
                lhs.wrapping_div(rhs) as u64
            }
        }
        _ => unreachable!(),
    }
}

fn signed_mod(lhs: u64, rhs: u64, bits: u8) -> u64 {
    match bits {
        32 => {
            let (lhs, rhs) = (lhs as u32 as i32, rhs as u32 as i32);
            if rhs == 0 {
                u64::from(lhs as u32)
            } else {
                u64::from(lhs.wrapping_rem(rhs) as u32)
            }
        }
        64 => {
            let (lhs, rhs) = (lhs as i64, rhs as i64);
            if rhs == 0 {
                lhs as u64
            } else {
                lhs.wrapping_rem(rhs) as u64
            }
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BPF_ALU, BPF_ALU64, BPF_DIV, BPF_MOD, BPF_MOV, Instruction, alu, jump,
    };

    fn instruction(code: u8, offset: i16) -> Instruction {
        Instruction {
            code,
            dst: 0,
            immediate: 0,
            offset,
            src: 0,
        }
    }

    #[test]
    fn masks_shifts_and_defines_zero_divisors() {
        assert_eq!(alu(instruction(BPF_ALU | 0x60, 0), 1, 40), Some(256));
        assert_eq!(alu(instruction(BPF_ALU64 | BPF_DIV, 0), 9, 0), Some(0));
        assert_eq!(alu(instruction(BPF_ALU64 | BPF_MOD, 0), 9, 0), Some(9));
    }

    #[test]
    fn sign_extends_moves_and_evaluates_jset() {
        assert_eq!(
            alu(instruction(BPF_ALU64 | BPF_MOV | 0x08, 8), 0, 0x80),
            Some(0xffff_ffff_ffff_ff80)
        );
        assert_eq!(jump(0x40, 0x10, 0x18, 64), Some(true));
    }
}
