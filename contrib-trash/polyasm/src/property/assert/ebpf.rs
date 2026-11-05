//! eBPF arithmetic, control flow and memory safety requirements.
//!
//! Every positive and negative requirement is evaluated by the default build.
//! Inputs describe scalar registers and borrowed memory regions. Each family
//! keeps its source program names and its positive or negative expectation.

mod alignment;
mod arithmetic;
mod atomic;
mod bounds;
mod byte_swap;
mod call;
mod checkers;
mod classic;
mod control_flow;
mod division;
mod dynptr;
mod exception;
mod global_function;
mod helper;
mod immediate;
mod initialization;
mod iterator;
mod jump;
mod liveness;
mod load;
mod r#loop;
mod map_value;
mod null_pointer;
mod packet;
mod precision;
mod scalar;
mod sign_extension;
mod spill_fill;
mod stack;
mod subregister;

use super::*;

/// `BPF_ADD`, the operation field `0x00` of an ALU instruction.
const BPF_ADD: u8 = 0x00;

/// `BPF_SUB`, the operation field `0x10` of an ALU instruction.
const BPF_SUB: u8 = 0x10;

/// `BPF_MUL`, the operation field `0x20` of an ALU instruction.
const BPF_MUL: u8 = 0x20;

/// `BPF_DIV`, the operation field `0x30` of an ALU instruction.
const BPF_DIV: u8 = 0x30;

/// `BPF_OR`, the operation field `0x40` of an ALU instruction.
const BPF_OR: u8 = 0x40;

/// `BPF_AND`, the operation field `0x50` of an ALU instruction.
const BPF_AND: u8 = 0x50;

/// `BPF_LSH`, the operation field `0x60` of an ALU instruction.
const BPF_LSH: u8 = 0x60;

/// `BPF_RSH`, the operation field `0x70` of an ALU instruction.
const BPF_RSH: u8 = 0x70;

/// `BPF_MOD`, the operation field `0x90` of an ALU instruction.
const BPF_MOD: u8 = 0x90;

/// `BPF_XOR`, the operation field `0xa0` of an ALU instruction.
const BPF_XOR: u8 = 0xa0;

/// `BPF_MOV`, the operation field `0xb0` of an ALU instruction.
const BPF_MOV: u8 = 0xb0;

/// `BPF_ARSH`, the operation field `0xc0` of an ALU instruction.
const BPF_ARSH: u8 = 0xc0;

/// `BPF_JEQ`, the operation field `0x10` of a jump instruction.
const BPF_JEQ: u8 = 0x10;

/// `BPF_JGT`, the operation field `0x20` of a jump instruction.
const BPF_JGT: u8 = 0x20;

/// `BPF_JGE`, the operation field `0x30` of a jump instruction.
const BPF_JGE: u8 = 0x30;

/// `BPF_JSET`, the operation field `0x40` of a jump instruction.
const BPF_JSET: u8 = 0x40;

/// `BPF_JNE`, the operation field `0x50` of a jump instruction.
const BPF_JNE: u8 = 0x50;

/// `BPF_JSGT`, the operation field `0x60` of a jump instruction.
const BPF_JSGT: u8 = 0x60;

/// `BPF_JSGE`, the operation field `0x70` of a jump instruction.
const BPF_JSGE: u8 = 0x70;

/// `BPF_JLT`, the operation field `0xa0` of a jump instruction.
const BPF_JLT: u8 = 0xa0;

/// `BPF_JLE`, the operation field `0xb0` of a jump instruction.
const BPF_JLE: u8 = 0xb0;

/// `BPF_JSLT`, the operation field `0xc0` of a jump instruction.
const BPF_JSLT: u8 = 0xc0;

/// `BPF_JSLE`, the operation field `0xd0` of a jump instruction.
const BPF_JSLE: u8 = 0xd0;

/// `F_ALU32` of `lib/test_bpf.c`: [`alu_result`] narrows both operands to
/// their low 32 bits.
const F_ALU32: u32 = 1;

/// `F_SIGNED` of `lib/test_bpf.c`: [`alu_result`] reads both operands
/// signed, and narrows them by sign extension under [`F_ALU32`].
const F_SIGNED: u32 = 2;

/// The signed 64-bit result lies in the required inclusive range.
#[inline(always)]
fn bounded(r0: u64, min: i64, max: i64) -> u64 {
    let value = r0.cast_signed();
    assert!(value >= min && value <= max);
    r0
}

/// The signed low 32 bits lie in the required inclusive range.
#[inline(always)]
fn bounded32(value: u64, min: i32, max: i32) -> u64 {
    let low = low32(value).cast_signed();
    assert!(low >= min && low <= max);
    value
}

#[inline(always)]
fn legacy_load<const N: usize>(packet: &[u8], off: i32) -> Option<u64> {
    let off = if (-0x200000..-0x100000).contains(&off) {
        off.wrapping_add(0x200000)
    } else {
        off
    };
    let start = usize::try_from(off).ok()?;
    let bytes = packet.get(start..start.checked_add(N)?)?;
    Some(
        bytes
            .iter()
            .fold(0, |value, &byte| (value << 8) | u64::from(byte)),
    )
}

/// `.rept` and the loop of a `.fill_helper`: the body once per unit of the
/// count, whose binary digits the brackets list lowest first, so `[0 1]`
/// spells 2 copies and `[1 0 1]` spells 5.
#[rustc_macro_transparency = "semiopaque"]
macro rept {
    ([] $($body:tt)*) => {},
    ([1] $($body:tt)*) => {
        $($body)*
    },
    ([0 $($bit:tt)*] $($body:tt)*) => {
        rept!([$($bit)*] $($body)* $($body)*)
    },
    ([1 $($bit:tt)*] $($body:tt)*) => {
        $($body)*
        rept!([$($bit)*] $($body)* $($body)*)
    },
}

/// The low 32 bits of a register, zero-extended: `(u32)v` of
/// `lib/test_bpf.c`.
const fn zext32(value: u64) -> u64 {
    value & 0xffff_ffff
}

/// The low 32 bits of a register, sign-extended: `(u64)(s32)v` of
/// `lib/test_bpf.c`.
const fn sext32(value: u64) -> u64 {
    let low = value & 0xffff_ffff;
    if low & 0x8000_0000 == 0 {
        low
    } else {
        low | 0xffff_ffff_0000_0000
    }
}

/// The shift amount a register holds, its low 32 bits.
const fn amount(value: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = value.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// `__bpf_alu_result` of `lib/test_bpf.c:565`: the value the helper expects
/// of `v1 <op> v2`, both operands narrowed first under [`F_ALU32`] (by sign
/// extension under [`F_SIGNED`]), and `None` where the helper writes no
/// group: a zero divisor, and the divisor `-1` of a signed division, which
/// the verifier handles.
const fn alu_result(v1: u64, v2: u64, op: u8, flags: u32) -> Option<u64> {
    let signed = flags & F_SIGNED != 0;
    let (v1, v2) = if flags & F_ALU32 == 0 {
        (v1, v2)
    } else if signed {
        (sext32(v1), sext32(v2))
    } else {
        (zext32(v1), zext32(v2))
    };
    match op {
        BPF_MOV => Some(v2),
        BPF_AND => Some(v1 & v2),
        BPF_OR => Some(v1 | v2),
        BPF_XOR => Some(v1 ^ v2),
        BPF_LSH => Some(v1.wrapping_shl(amount(v2))),
        BPF_RSH => Some(v1.wrapping_shr(amount(v2))),
        BPF_ARSH => {
            Some(v1.cast_signed().wrapping_shr(amount(v2)).cast_unsigned())
        }
        BPF_ADD => Some(v1.wrapping_add(v2)),
        BPF_SUB => Some(v1.wrapping_sub(v2)),
        BPF_MUL => Some(v1.wrapping_mul(v2)),
        BPF_DIV if v2 == 0 || (signed && v2.cast_signed() == -1) => None,
        BPF_DIV if signed => Some(
            v1.cast_signed()
                .wrapping_div(v2.cast_signed())
                .cast_unsigned(),
        ),
        BPF_DIV => Some(v1.wrapping_div(v2)),
        BPF_MOD if v2 == 0 || (signed && v2.cast_signed() == -1) => None,
        BPF_MOD if signed => Some(
            v1.cast_signed()
                .wrapping_rem(v2.cast_signed())
                .cast_unsigned(),
        ),
        BPF_MOD => Some(v1.wrapping_rem(v2)),
        _ => Some(0),
    }
}

/// `__bpf_match_jmp_cond` of `lib/test_bpf.c:2388`: whether `v1 <op> v2`
/// holds, the unsigned comparisons on the 64 bits of each operand and the
/// signed ones on its signed value.
const fn jmp_match(v1: i64, v2: i64, op: u8) -> bool {
    match op {
        BPF_JSET => v1 & v2 != 0,
        BPF_JEQ => v1 == v2,
        BPF_JNE => v1 != v2,
        BPF_JGT => v1.cast_unsigned() > v2.cast_unsigned(),
        BPF_JGE => v1.cast_unsigned() >= v2.cast_unsigned(),
        BPF_JLT => v1.cast_unsigned() < v2.cast_unsigned(),
        BPF_JLE => v1.cast_unsigned() <= v2.cast_unsigned(),
        BPF_JSGT => v1 > v2,
        BPF_JSGE => v1 >= v2,
        BPF_JSLT => v1 < v2,
        BPF_JSLE => v1 <= v2,
        _ => false,
    }
}

/// `value(msb, delta, sign)` of `lib/test_bpf.c:867`: `sign * (1 << msb) +
/// delta`, the operand `__bpf_fill_pattern` draws.
const fn pattern_value(msb: u32, delta: i64, sign: i64) -> i64 {
    sign.wrapping_mul(1_i64.wrapping_shl(msb))
        .wrapping_add(delta)
}

/// The loop of `__bpf_fill_pattern` (`lib/test_bpf.c:872`): `$emit` once per
/// operand pair the helper draws, `$dst` and `$src` the two operands. The
/// first pattern runs every destination magnitude below `$dbits - 1`, every
/// source magnitude below `$sbits - 1` and the four sign pairs, each with a
/// block of `$block1` values around each magnitude; the second runs every
/// magnitude below the larger width minus one, the four sign pairs and a
/// block of `$block2` values around the magnitude, taken modulo the width of
/// each operand.
#[rustc_macro_transparency = "semiopaque"]
macro fill_pattern(
    $dbits:literal, $sbits:literal, $block1:literal, $block2:literal,
    |$dst:ident, $src:ident| $emit:block
) {
    let mut di = 0_u32;
    while di < $dbits - 1 {
        let mut si = 0_u32;
        while si < $sbits - 1 {
            let mut k = 0_u32;
            while k < 4 {
                let dst_sign: i64 = if k < 2 { 1 } else { -1 };
                let src_sign: i64 = if k & 1 == 0 { 1 } else { -1 };
                let mut db: i64 = -($block1 / 2);
                while db < ($block1 + 1) / 2 {
                    let mut sb: i64 = -($block1 / 2);
                    while sb < ($block1 + 1) / 2 {
                        let $dst = pattern_value(di, db, dst_sign);
                        let $src = pattern_value(si, sb, src_sign);
                        $emit
                        sb = sb.wrapping_add(1);
                    }
                    db = db.wrapping_add(1);
                }
                k = k.wrapping_add(1);
            }
            si = si.wrapping_add(1);
        }
        di = di.wrapping_add(1);
    }
    let magnitudes: u32 = if $dbits > $sbits { $dbits - 1 } else { $sbits - 1 };
    let mut bt = 0_u32;
    while bt < magnitudes {
        let mut k = 0_u32;
        while k < 4 {
            let dst_sign: i64 = if k < 2 { 1 } else { -1 };
            let src_sign: i64 = if k & 1 == 0 { 1 } else { -1 };
            let mut db: i64 = -($block2 / 2);
            while db < ($block2 + 1) / 2 {
                let mut sb: i64 = -($block2 / 2);
                while sb < ($block2 + 1) / 2 {
                    let $dst = pattern_value(bt % $dbits, db, dst_sign);
                    let $src = pattern_value(bt % $sbits, sb, src_sign);
                    $emit
                    sb = sb.wrapping_add(1);
                }
                db = db.wrapping_add(1);
            }
            k = k.wrapping_add(1);
        }
        bt = bt.wrapping_add(1);
    }
}

/// The groups of `__bpf_fill_alu_imm_regs` (`lib/test_bpf.c:1301`), one per
/// register `R0` to `R9`: `rd = $dst ll`, the instruction `$insn` on `rd`,
/// then `if wd == (s32)$res goto +2`, `rd >>= 32` and `if wd == $res >> 32
/// goto +2`, each with `r0 = __LINE__; exit` (1349 and 1354) on its fall
/// through, and `r0 = 1; exit` past the last group.
#[rustc_macro_transparency = "semiopaque"]
macro fill_registers {
    ($dst:expr, $res:expr, |$r:ident| $insn:expr) => {
        fill_registers!(@groups ($dst, $res, |$r| $insn) r0 r1 r2 r3 r4 r5 r6 r7 r8 r9)
    },
    (@groups ($dst:expr, $res:expr, |$r:ident| $insn:expr) $($rd:ident)+) => {{
        $(
            let $rd: u64 = const { $dst };
            let $rd = {
                let $r = $rd;
                $insn
            };
            if low32($rd) != low32(const { $res }) {
                return 1349;
            }
            let $rd = $rd >> 32;
            if low32($rd) != low32(const { $res >> 32 }) {
                return 1354;
            }
        )+
        let r0: u64 = 1;
        r0
    }},
}

/// The groups of `__bpf_fill_alu_reg_pairs` (`lib/test_bpf.c:1516`), one per
/// pair of `rd` and `rs`, each of `R0` to `R9`: `rd = $dst ll`, `rs = $src
/// ll` (which overwrites `rd` where the two name one register), the
/// instruction `$insn` on `rd` and `rs`, then the two 32-bit comparisons of
/// [`fill_registers`] with `$same` where the pair names one register and
/// `$res` for every other pair, with `r0 = __LINE__; exit` (1562 and 1567).
#[rustc_macro_transparency = "semiopaque"]
macro fill_pairs {
    ($dst:expr, $src:expr, $res:expr, $same:expr, |$x:ident, $y:ident| $insn:expr) => {{
        let mut r0: u64;
        let mut r1: u64;
        let mut r2: u64;
        let mut r3: u64;
        let mut r4: u64;
        let mut r5: u64;
        let mut r6: u64;
        let mut r7: u64;
        let mut r8: u64;
        let mut r9: u64;
        fill_pairs!(@rd ($dst, $src, $res, $same, |$x, $y| $insn)
            [r0 0 r1 1 r2 2 r3 3 r4 4 r5 5 r6 6 r7 7 r8 8 r9 9]
            [r0 0 r1 1 r2 2 r3 3 r4 4 r5 5 r6 6 r7 7 r8 8 r9 9]);
        r0 = 1;
        r0
    }},
    (@rd $row:tt [$($rd:ident $rdi:literal)+] $sources:tt) => {
        $(fill_pairs!(@rs $row $rd $rdi $sources);)+
    },
    (
        @rs ($dst:expr, $src:expr, $res:expr, $same:expr, |$x:ident, $y:ident| $insn:expr)
        $rd:ident $rdi:literal [$($rs:ident $rsi:literal)+]
    ) => {
        $(
            $rd = const { $dst };
            $rs = const { $src };
            $rd = {
                let $x = $rd;
                let $y = $rs;
                $insn
            };
            if low32($rd) != low32(const { if $rdi == $rsi { $same } else { $res } }) {
                return 1562;
            }
            $rd >>= 32;
            if low32($rd) != low32(const { (if $rdi == $rsi { $same } else { $res }) >> 32 }) {
                return 1567;
            }
        )+
    },
}

/// `may_goto`: the jump where the counter the kernel keeps in 8 hidden bytes
/// of the frame stands at zero, and one step down of the counter where it
/// falls through, so every loop the program closes through it ends.
#[inline(always)]
fn may_goto(count: &mut u64) -> bool {
    if *count == 0 {
        return true;
    }
    *count -= 1;
    false
}

/// The low 32 bits of a register: the `w` register a 32-bit instruction
/// reads.
#[inline(always)]
fn low32(value: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = value.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// The low 16 bits of a register.
#[inline(always)]
fn low16(value: u64) -> u16 {
    let [b0, b1, ..] = value.to_le_bytes();
    u16::from_le_bytes([b0, b1])
}

/// The low 8 bits of a register.
#[inline(always)]
fn low8(value: u64) -> u8 {
    let [b0, ..] = value.to_le_bytes();
    b0
}

/// The address a pointer holds, as a register reads it.
#[inline(always)]
fn address<T>(pointer: *const T) -> u64 {
    u64::try_from(pointer.expose_provenance()).unwrap_or(u64::MAX)
}

/// A register offset as an index: an offset past the address space lands
/// on `usize::MAX`, outside every region.
#[inline(always)]
fn offset(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// `*(u8 *)(pointer + off)`: a load of 1 byte through a pointer the
/// program moves, zero-extended into the register.
#[inline(always)]
fn load8(pointer: *const u8, off: isize) -> u64 {
    // SAFETY: the load reads 1 byte at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    u64::from(unsafe { pointer.wrapping_offset(off).read() })
}

/// `*(u32 *)(pointer + off)`: a load of 4 bytes through a pointer the
/// program moves, zero-extended into the register.
#[inline(always)]
fn load32(pointer: *const u8, off: isize) -> u64 {
    // SAFETY: the load reads 4 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    u64::from(unsafe {
        pointer.wrapping_offset(off).cast::<u32>().read_unaligned()
    })
}

/// `*(u16 *)(pointer + off)`: a load of 2 bytes through a pointer the
/// program moves, zero-extended into the register.
#[inline(always)]
fn load16(pointer: *const u8, off: isize) -> u64 {
    // SAFETY: the load reads 2 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    u64::from(unsafe {
        pointer.wrapping_offset(off).cast::<u16>().read_unaligned()
    })
}

/// `*(u16 *)(pointer + off) = value`: a store of the low 2 bytes of the
/// register through a pointer the program moves.
#[inline(always)]
fn store16(pointer: *mut u8, off: isize, value: u64) {
    // SAFETY: the store writes 2 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    unsafe {
        pointer
            .wrapping_offset(off)
            .cast::<u16>()
            .write_unaligned(low16(value));
    }
}

/// `*(u32 *)(pointer + off) = value`: a store of the low 4 bytes of the
/// register through a pointer the program moves.
#[inline(always)]
fn store32(pointer: *mut u8, off: isize, value: u64) {
    // SAFETY: the store writes 4 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    unsafe {
        pointer
            .wrapping_offset(off)
            .cast::<u32>()
            .write_unaligned(low32(value));
    }
}

/// `*(u64 *)(pointer + off)`: a load of 8 bytes through a pointer the
/// program moves.
#[inline(always)]
fn load64(pointer: *const u8, off: isize) -> u64 {
    // SAFETY: the load reads 8 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    unsafe { pointer.wrapping_offset(off).cast::<u64>().read_unaligned() }
}

/// `*(u8 *)(pointer + off) = value`: a store of the low byte of the
/// register through a pointer the program moves.
#[inline(always)]
fn store8(pointer: *mut u8, off: isize, value: u64) {
    // SAFETY: the store writes 1 byte at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    unsafe { pointer.wrapping_offset(off).write(low8(value)) };
}

/// `*(u64 *)(pointer + off) = value`: a store of 8 bytes through a pointer
/// the program moves.
#[inline(always)]
fn store64(pointer: *mut u8, off: isize, value: u64) {
    // SAFETY: the store writes 8 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    unsafe {
        pointer
            .wrapping_offset(off)
            .cast::<u64>()
            .write_unaligned(value);
    }
}

/// `dst /= src` on the full registers: a zero divisor answers zero.
#[inline(always)]
fn div64(lhs: u64, rhs: u64) -> u64 {
    lhs.checked_div(rhs).unwrap_or(0)
}

/// `dst /= src` on the `w` registers: a zero divisor answers zero.
#[inline(always)]
fn div32(lhs: u32, rhs: u32) -> u32 {
    lhs.checked_div(rhs).unwrap_or(0)
}

/// `dst %= src` on the full registers: a zero divisor keeps the dividend.
#[inline(always)]
fn mod64(lhs: u64, rhs: u64) -> u64 {
    lhs.checked_rem(rhs).unwrap_or(lhs)
}

/// `dst %= src` on the `w` registers: a zero divisor keeps the dividend.
#[inline(always)]
fn mod32(lhs: u32, rhs: u32) -> u32 {
    lhs.checked_rem(rhs).unwrap_or(lhs)
}

/// `dst s/= src` on the full registers: a zero divisor answers zero, and
/// `-1` negates the dividend, so `i64::MIN s/ -1` answers `i64::MIN`.
#[inline(always)]
fn sdiv64(lhs: i64, rhs: i64) -> i64 {
    if rhs == -1 {
        lhs.wrapping_neg()
    } else {
        lhs.checked_div(rhs).unwrap_or(0)
    }
}

/// `dst s/= src` on the `w` registers: a zero divisor answers zero, and
/// `-1` negates the dividend, so `i32::MIN s/ -1` answers `i32::MIN`.
#[inline(always)]
fn sdiv32(lhs: i32, rhs: i32) -> i32 {
    if rhs == -1 {
        lhs.wrapping_neg()
    } else {
        lhs.checked_div(rhs).unwrap_or(0)
    }
}

/// `dst s%= src` on the full registers: a zero divisor keeps the dividend,
/// and `-1` answers zero.
#[inline(always)]
fn smod64(lhs: i64, rhs: i64) -> i64 {
    if rhs == -1 {
        0
    } else {
        lhs.checked_rem(rhs).unwrap_or(lhs)
    }
}

/// `dst s%= src` on the `w` registers: a zero divisor keeps the dividend,
/// and `-1` answers zero.
#[inline(always)]
fn smod32(lhs: i32, rhs: i32) -> i32 {
    if rhs == -1 {
        0
    } else {
        lhs.checked_rem(rhs).unwrap_or(lhs)
    }
}

/// A scalar stream supplied by the caller, followed by zeroes.
#[inline(never)]
fn next_scalar(scalars: &mut &[u64]) -> u64 {
    if let Some((&value, rest)) = scalars.split_first() {
        *scalars = rest;
        value
    } else {
        0
    }
}

/// Each successful step writes one signed integer into the caller's four-byte
/// slot.
#[inline(never)]
fn next_number(
    numbers: &mut core::ops::Range<i32>,
    value: &mut i32,
) -> *const u8 {
    match numbers.next() {
        Some(next) => {
            *value = next;
            core::ptr::from_ref(value).cast::<u8>()
        }
        None => core::ptr::null(),
    }
}
