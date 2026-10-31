//! The limits and the edges of the Polytime Verilog machine
//! (`contrib/polytime-machine-verilog`), each carried by bodies one step
//! apart, so the check answers at the limit itself.
//!
//! The limits stand as the machine states them: a return stack of 64 records
//! (`CALL_DEPTH`), registers of 64 bits (`REGISTER_BITS`), a `pc` and a memory
//! port of 32 bits (`ADDRESS_BITS`) driven through a base register and a
//! four-byte displacement (`DRIVEN_ADDRESS_BYTES`), and one arithmetic row
//! per directive the spelling table of `emit.rs` names: the infix rows at 32
//! and 64 bits (`Xadd`, `Xsub`, `XMul`, `XBand`, `XBor`, `XBxor`, `XDiv`,
//! `XRem`), the shifts whose count PolyASM reads modulo the width, the
//! rotations, the signed and unsigned relations, the minimum and maximum
//! choices, negation, the complement, the absolute value, the leading and
//! trailing zero scans, the population count, the byte swaps, the select and
//! the multiply-accumulate.
//!
//! The machine gathers, below `contrib/polytime-machine-verilog/src`:
//!
//! - `consts.rs`: `CALL_DEPTH` (64), `REGISTER_BITS` (64), `ADDRESS_BITS` (32),
//!   `DRIVEN_ADDRESS_BYTES` (4).
//! - `emit.rs`: the spellings of `spelling` and the overflow rows of
//!   `performed`.
//! - `decode.rs`: the accesses of `access` and the comparisons of `comparison`.
//! - `machine.rs`: the return stack (`a call reached deeper than 64 records`),
//!   the host calls (`no host call`) and the arithmetic widths (`no 16-bit
//!   overflowing add is registered`).

use super::*;

/// The return stack, `CALL_DEPTH` of `consts.rs`: the design holds 64
/// return records for one call chain (`reg [ALEN-1:0] return_record
/// [0:CALL_DEPTH-1]`) and the machine ends the call that reaches past them
/// (`a call reached deeper than 64 records`). A recursion whose depth every
/// caller fixes stands at the depth the caller gives it: `descend(63)` runs
/// 64 frames and `descend(64)` 65. The deepest of two branches sets the depth
/// of a chain.
const _: () = {
    #[inline(never)]
    fn descend(depth: u32) -> u32 {
        if depth == 0 {
            0
        } else {
            descend(depth.wrapping_sub(1)).wrapping_add(1)
        }
    }

    #[inline(never)]
    fn sixty_four_frames() -> u32 {
        descend(63)
    }

    #[inline(never)]
    fn sixty_five_frames() -> u32 {
        descend(64)
    }

    #[inline(never)]
    fn shallow_branch(choice: bool) -> u32 {
        if choice { descend(1) } else { descend(62) }
    }

    #[inline(never)]
    fn deep_branch(choice: bool) -> u32 {
        if choice { descend(1) } else { descend(63) }
    }

    // `shallow_branch` runs 64 frames on its deeper path and `deep_branch`
    // 65.
    pending!(sixty_four_frames, shallow_branch => [Verilog]);
    breaks!(sixty_five_frames, deep_branch => [Verilog]);
};

/// The register width, `REGISTER_BITS` of `consts.rs`: one register holds 64
/// bits, so every scalar of 8, 16, 32 and 64 bits takes one register, and
/// the machine reads the 32-bit rows through the low half (`Xadd32`,
/// `Xsub32`, `XMul32`). A value of 128 bits takes two registers: the
/// addition carries through an unsigned comparison of the low words
/// (`Xult64`), and a shift by a constant moves bits between the two words.
const _: () = {
    #[inline(never)]
    fn byte(lhs: u8, rhs: u8) -> u8 {
        lhs.wrapping_add(rhs).wrapping_mul(3) ^ lhs.wrapping_sub(rhs)
    }

    #[inline(never)]
    fn half(lhs: u16, rhs: u16) -> u16 {
        lhs.wrapping_add(rhs).wrapping_mul(3) ^ lhs.wrapping_sub(rhs)
    }

    #[inline(never)]
    fn word(lhs: u32, rhs: u32) -> u32 {
        lhs.wrapping_add(rhs).wrapping_mul(3) ^ lhs.wrapping_sub(rhs)
    }

    #[inline(never)]
    fn double(lhs: u64, rhs: u64) -> u64 {
        lhs.wrapping_add(rhs).wrapping_mul(3) ^ lhs.wrapping_sub(rhs)
    }

    #[inline(never)]
    fn quad_add(lhs: u128, rhs: u128) -> u128 {
        lhs.wrapping_add(rhs)
    }

    #[inline(never)]
    fn quad_sub(lhs: u128, rhs: u128) -> u128 {
        lhs.wrapping_sub(rhs)
    }

    #[inline(never)]
    fn quad_bits(lhs: u128, rhs: u128) -> u128 {
        (lhs ^ rhs) | (lhs & 0xFFFF_0000_FFFF_0000_FFFF_0000_FFFF_0000)
    }

    #[inline(never)]
    fn quad_shift(value: u128) -> u128 {
        (value << 1) ^ (value >> 63) ^ (value << 64) ^ (value >> 127)
    }

    holds!(
        byte, half, word, double, quad_add, quad_sub, quad_bits, quad_shift
        => [Verilog]
    );
};

/// The products, `VERILOG_PRODUCT_BITS` of the analysis and the `XMul32` and
/// `XMul64` rows of `emit.rs`: the machine multiplies within one 64-bit word.
/// A product of two 32-bit values widens into that word, so its overflow
/// check reads the high half of one product; a 64-bit product checked for
/// overflow asks for the high half of a 128-bit product, a unit outside the
/// design (`this Verilog design has no XMulHi64U unit`).
const _: () = {
    #[inline(never)]
    fn widened(lhs: u32, rhs: u32) -> u64 {
        u64::from(lhs).wrapping_mul(u64::from(rhs))
    }

    #[inline(never)]
    fn overflowing_word(lhs: u32, rhs: u32) -> u32 {
        let (product, overflowed) = lhs.overflowing_mul(rhs);
        if overflowed { 0 } else { product }
    }

    #[inline(never)]
    fn checked_signed_word(lhs: i32, rhs: i32) -> i32 {
        lhs.checked_mul(rhs).unwrap_or(i32::MIN)
    }

    #[inline(never)]
    fn accumulate(lhs: u64, rhs: u64, addend: u64) -> u64 {
        lhs.wrapping_mul(rhs).wrapping_add(addend)
    }

    #[inline(never)]
    fn overflowing_double(lhs: u64, rhs: u64) -> u64 {
        let (product, overflowed) = lhs.overflowing_mul(rhs);
        if overflowed { 0 } else { product }
    }

    #[inline(never)]
    fn checked_signed_double(lhs: i64, rhs: i64) -> i64 {
        lhs.checked_mul(rhs).unwrap_or(i64::MIN)
    }

    holds!(
        widened, overflowing_word, checked_signed_word, accumulate
        => [Verilog]
    );
    breaks!(overflowing_double, checked_signed_double => [Verilog]);
};

/// The shifts, the `Shift`, `SignedShift` and `Rotate` spellings of
/// `emit.rs`: the design cuts the count to the bits the width admits (`left
/// op count`), so a shift by the width or beyond spells a comparison of the
/// count and a select of zero or of the sign fill, and a rotation by the
/// width answers the operand. Every count from 0 to past the width stays one
/// directive and a select.
const _: () = {
    #[inline(never)]
    fn left_by_width(value: u32) -> u32 {
        value.checked_shl(32).unwrap_or(0)
    }

    #[inline(never)]
    fn left_below_width(value: u32) -> u32 {
        value.checked_shl(31).unwrap_or(0)
    }

    #[inline(never)]
    fn left_by_count(value: u64, count: u32) -> u64 {
        value.checked_shl(count).unwrap_or(0)
    }

    #[inline(never)]
    fn right_by_count(value: u64, count: u32) -> u64 {
        value.checked_shr(count).unwrap_or(0)
    }

    #[inline(never)]
    fn arithmetic_by_count(value: i64, count: u32) -> i64 {
        value
            .checked_shr(count)
            .unwrap_or(if value < 0 { -1 } else { 0 })
    }

    #[inline(never)]
    fn wrapped_count(value: u32, count: u32) -> u32 {
        value.wrapping_shl(count) ^ value.wrapping_shr(count.wrapping_add(32))
    }

    #[inline(never)]
    fn rotate_by_width(value: u64) -> u64 {
        value.rotate_left(64) ^ value.rotate_right(65)
    }

    #[inline(never)]
    fn rotate_by_count(value: u32, count: u32) -> u32 {
        value.rotate_left(count) ^ value.rotate_right(count)
    }

    holds!(
        left_by_width,
        left_below_width,
        left_by_count,
        right_by_count,
        arithmetic_by_count,
        wrapped_count,
        rotate_by_width,
        rotate_by_count
        => [Verilog]
    );
};

/// The division, the `Divide`, `Remainder`, `Quotient` and `Residue`
/// spellings of `emit.rs`: the design writes `left / right` and `$signed(left)
/// / $signed(right)`, and the body answers the divisor zero and the signed
/// quotient of `MIN` by `-1`, whose value leaves the width, before the
/// division.
const _: () = {
    #[inline(never)]
    fn unsigned_word(lhs: u32, rhs: u32) -> u32 {
        lhs.checked_div(rhs).unwrap_or(u32::MAX)
            ^ lhs.checked_rem(rhs).unwrap_or(lhs)
    }

    #[inline(never)]
    fn unsigned_double(lhs: u64, rhs: u64) -> u64 {
        lhs.checked_div(rhs).unwrap_or(u64::MAX)
            ^ lhs.checked_rem(rhs).unwrap_or(lhs)
    }

    #[inline(never)]
    fn signed_word(lhs: i32, rhs: i32) -> i32 {
        lhs.checked_div(rhs).unwrap_or(0) ^ lhs.checked_rem(rhs).unwrap_or(0)
    }

    #[inline(never)]
    fn signed_double(lhs: i64, rhs: i64) -> i64 {
        lhs.checked_div(rhs).unwrap_or(0) ^ lhs.checked_rem(rhs).unwrap_or(0)
    }

    #[inline(never)]
    fn minimum_by_minus_one() -> i32 {
        i32::MIN.wrapping_div(-1) ^ i32::MIN.wrapping_rem(-1)
    }

    #[inline(never)]
    fn euclid(lhs: i64, rhs: i64) -> i64 {
        lhs.checked_rem_euclid(rhs).unwrap_or(0)
    }

    holds!(
        unsigned_word,
        unsigned_double,
        signed_word,
        signed_double,
        minimum_by_minus_one,
        => [Verilog]
    );
    pending!(euclid => [Verilog]);
};

/// The signed edges, the `SignedRelation`, `SignedChoice`, `Negate` and
/// `Absolute` spellings of `emit.rs`: `-MIN` and `abs(MIN)` answer `MIN`
/// within the width, the signed and unsigned relations part at the sign bit,
/// and an arithmetic shift of `MIN` by the width less one answers `-1`.
const _: () = {
    #[inline(never)]
    fn negate_minimum(value: i32) -> i32 {
        value.wrapping_neg() ^ i32::MIN.wrapping_neg()
    }

    #[inline(never)]
    fn absolute_minimum(value: i64) -> i64 {
        value.wrapping_abs() ^ i64::MIN.wrapping_abs()
    }

    #[inline(never)]
    fn sign_bit(value: u32) -> bool {
        (value.cast_signed() < 0) == (value > i32::MAX.cast_unsigned())
    }

    #[inline(never)]
    fn minimum_shift() -> i64 {
        (i64::MIN >> 63) ^ i64::from(i32::MIN >> 31)
    }

    #[inline(never)]
    fn choices(lhs: i64, rhs: i64) -> u64 {
        lhs.min(rhs).cast_unsigned()
            ^ lhs.max(rhs).cast_unsigned()
            ^ lhs.cast_unsigned().min(rhs.cast_unsigned())
            ^ lhs.cast_unsigned().max(rhs.cast_unsigned())
    }

    #[inline(never)]
    fn extremes(value: i32) -> u32 {
        u32::from(value == i32::MIN)
            | u32::from(value == i32::MAX) << 1
            | u32::from(value == -1) << 2
    }

    holds!(
        negate_minimum,
        absolute_minimum,
        sign_bit,
        minimum_shift,
        choices,
        extremes
        => [Verilog]
    );
};

/// The unary units, the `Scan`, `Population`, `ByteSwap` and `Not`
/// spellings of `emit.rs`: a priority chain over the bits (`Xclz`, `Xctz`),
/// a sum of one-bit selects (`Xpopcnt`) and a reversal of the bytes
/// (`Bswap16`, `Bswap32`, `Bswap64`), each with its edge at zero and at all
/// ones.
const _: () = {
    #[inline(never)]
    fn scans(value: u64) -> u32 {
        value.leading_zeros() ^ value.trailing_zeros() ^ value.count_ones()
    }

    #[inline(never)]
    fn scan_edges() -> u32 {
        0_u32.leading_zeros()
            ^ 0_u32.trailing_zeros()
            ^ u32::MAX.count_ones()
            ^ u64::MAX.leading_zeros()
    }

    #[inline(never)]
    fn swaps(half: u16, word: u32, double: u64) -> u64 {
        u64::from(half.swap_bytes())
            ^ u64::from(word.swap_bytes())
            ^ double.swap_bytes()
    }

    #[inline(never)]
    fn complement(value: u32) -> u32 {
        !value ^ !0
    }

    holds!(scans, scan_edges, complement => [Verilog]);
    pending!(swaps => [Verilog]);
};

/// The memory port, `ADDRESS_BITS` and `DRIVEN_ADDRESS_BYTES` of
/// `consts.rs` and `access` of `decode.rs`: the port drives a 32-bit address
/// from a base register and a four-byte displacement, and answers loads and
/// stores of 1, 2, 4 and 8 bytes, sign- or zero-extended into the register.
/// An array of 16-byte elements takes two accesses of 8 bytes per element.
/// The first and the last element of a fixed array stand at displacements
/// the design fixes, and an index masked below the length of the array
/// stays within it.
const _: () = {
    #[inline(never)]
    fn widths(
        bytes: &[u8; 8],
        halves: &[u16; 4],
        words: &[u32; 2],
        doubles: &[u64; 1],
    ) -> u64 {
        u64::from(bytes[7])
            ^ u64::from(halves[3])
            ^ u64::from(words[1])
            ^ doubles[0]
    }

    #[inline(never)]
    fn signed_widths(
        bytes: &[i8; 2],
        halves: &[i16; 2],
        words: &[i32; 2],
    ) -> i64 {
        i64::from(bytes[1]) ^ i64::from(halves[1]) ^ i64::from(words[1])
    }

    #[inline(never)]
    fn stores(memory: &mut [u64; 4], value: u64) {
        memory[0] = value;
        memory[3] = !value;
    }

    #[inline(never)]
    fn quads(memory: &mut [u128; 2], value: u128) -> u128 {
        memory[1] = value;
        memory[0] ^ memory[1]
    }

    #[inline(never)]
    fn masked(memory: &[u32; 256], index: u32) -> u32 {
        memory[(index & 0xFF) as usize]
    }

    #[inline(never)]
    fn edges(memory: &mut [u8; 4096]) -> u8 {
        memory[4095] = memory[0];
        memory[4095]
    }

    holds!(widths, signed_widths, stores, quads, masked, edges => [Verilog]);
};

/// The select and the jump table, the `Conditional` spelling of `emit.rs`
/// and the `JumpTable` layout of `decode.rs`: a choice of two values spells
/// `(condition != 0) ? when_true : when_false`, and a dense `match` one
/// table with its default arm last.
const _: () = {
    #[inline(never)]
    fn select(condition: bool, when_true: u64, when_false: u64) -> u64 {
        if condition { when_true } else { when_false }
    }

    #[inline(never)]
    fn table(index: u8) -> u32 {
        match index {
            0 => 0x11,
            1 => 0x22,
            2 => 0x33,
            3 => 0x44,
            4 => 0x55,
            5 => 0x66,
            6 => 0x77,
            7 => 0x88,
            _ => 0,
        }
    }

    holds!(select, table => [Verilog]);
};
