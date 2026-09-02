//! Pure eBPF instruction semantics shared by the production executor.

use core::mem;

pub(super) use crate::consts::{
    BPF_ADD, BPF_ALU, BPF_ALU64, BPF_AND, BPF_ATOMIC, BPF_CALL, BPF_CLASS,
    BPF_CMPXCHG, BPF_DIV, BPF_DW, BPF_EXIT, BPF_FETCH, BPF_IMM, BPF_JA,
    BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JLE, BPF_JLT, BPF_JMP, BPF_JMP32, BPF_JNE,
    BPF_JSET, BPF_JSGE, BPF_JSGT, BPF_JSLE, BPF_JSLT, BPF_LD, BPF_LDX, BPF_MEM,
    BPF_MEMSX, BPF_MOD, BPF_MOV, BPF_NEG, BPF_OR, BPF_ST, BPF_STX, BPF_X,
    BPF_XCHG, BPF_XOR, INSTRUCTION_BYTES,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Instruction {
    pub(crate) code: u8,
    pub(crate) dst: u8,
    pub(crate) immediate: i32,
    pub(crate) offset: i16,
    pub(crate) src: u8,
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
        BPF_DIV if signed => signed_div(lhs, rhs, bits)?,
        BPF_DIV if normalize(rhs, bits) == 0 => 0,
        BPF_DIV => normalize(lhs, bits).checked_div(normalize(rhs, bits))?,
        BPF_OR => lhs | rhs,
        BPF_AND => lhs & rhs,
        0x60 => shift(lhs, rhs, bits, true, false)?,
        0x70 => shift(lhs, rhs, bits, false, false)?,
        BPF_MOD if signed => signed_mod(lhs, rhs, bits)?,
        BPF_MOD if normalize(rhs, bits) == 0 => lhs,
        BPF_MOD => normalize(lhs, bits).checked_rem(normalize(rhs, bits))?,
        BPF_XOR => lhs ^ rhs,
        0xc0 => shift(lhs, rhs, bits, false, true)?,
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

/// Reads up to eight little-endian bytes as one 64-bit value.
///
/// A slice wider than a `u64` has no such value, so the width is answered
/// rather than truncated: a caller that computed the width wrongly is told
/// so instead of being handed the low eight bytes of what it asked for.
pub(super) fn read_bytes(bytes: &[u8]) -> Option<u64> {
    let mut value = [0; mem::size_of::<u64>()];
    value.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(u64::from_le_bytes(value))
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

/// Applies one eBPF byte-order operation at the width its immediate names.
///
/// Both the operation code and the width come from the encoded instruction,
/// so a width no byte-order operation is defined at is answered rather than
/// swapped at some other width.
fn endian(code: u8, width: i32, value: u64) -> Option<u64> {
    let value = match width {
        16 => u64::from(value as u16),
        32 => u64::from(value as u32),
        64 => value,
        _ => return None,
    };
    match code {
        0xd4 => Some(value),
        0xd7 | 0xdc => match width {
            16 => Some(u64::from((value as u16).swap_bytes())),
            32 => Some(u64::from((value as u32).swap_bytes())),
            64 => Some(value.swap_bytes()),
            _ => None,
        },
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

/// Shifts a value at one operand width, masking the amount as eBPF does.
///
/// The width decides both the mask and the register semantics, and a width
/// this instruction set has no shift for is answered rather than shifted at
/// whichever width happens to fall through.
fn shift(
    value: u64,
    amount: u64,
    bits: u8,
    left: bool,
    arithmetic: bool,
) -> Option<u64> {
    let amount = (amount & u64::from(bits.checked_sub(1)?)) as u32;
    match (bits, left, arithmetic) {
        (32, true, _) => Some(u64::from((value as u32).wrapping_shl(amount))),
        (32, false, true) => {
            Some(u64::from(((value as u32 as i32) >> amount) as u32))
        }
        (32, false, false) => Some(u64::from((value as u32) >> amount)),
        (64, true, _) => Some(value.wrapping_shl(amount)),
        (64, false, true) => Some(((value as i64) >> amount) as u64),
        (64, false, false) => Some(value >> amount),
        _ => None,
    }
}

fn signed(value: u64, bits: u8) -> i64 {
    if bits == 32 {
        i64::from(value as u32 as i32)
    } else {
        value as i64
    }
}

/// Divides two values as signed integers at one operand width.
///
/// A zero divisor answers zero, which is what eBPF defines rather than a
/// fault; a width with no signed division answers `None`.
fn signed_div(lhs: u64, rhs: u64, bits: u8) -> Option<u64> {
    match bits {
        32 => {
            let (lhs, rhs) = (lhs as u32 as i32, rhs as u32 as i32);
            if rhs == 0 {
                Some(0)
            } else {
                Some(u64::from(lhs.wrapping_div(rhs) as u32))
            }
        }
        64 => {
            let (lhs, rhs) = (lhs as i64, rhs as i64);
            if rhs == 0 {
                Some(0)
            } else {
                Some(lhs.wrapping_div(rhs) as u64)
            }
        }
        _ => None,
    }
}

/// Takes the signed remainder of two values at one operand width.
///
/// A zero divisor answers the dividend, which is what eBPF defines rather
/// than a fault; a width with no signed remainder answers `None`.
fn signed_mod(lhs: u64, rhs: u64, bits: u8) -> Option<u64> {
    match bits {
        32 => {
            let (lhs, rhs) = (lhs as u32 as i32, rhs as u32 as i32);
            if rhs == 0 {
                Some(u64::from(lhs as u32))
            } else {
                Some(u64::from(lhs.wrapping_rem(rhs) as u32))
            }
        }
        64 => {
            let (lhs, rhs) = (lhs as i64, rhs as i64);
            if rhs == 0 {
                Some(lhs as u64)
            } else {
                Some(lhs.wrapping_rem(rhs) as u64)
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::ebpf::isa::{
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
