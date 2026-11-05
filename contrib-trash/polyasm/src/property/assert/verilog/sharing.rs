//! Sharing: the selects of two results of one operator that `share` and
//! `opt_share` merge into one operator over selected operands, each design a
//! select the machine spells over the rows of the operator.
//!
//! The family gathers, below `tests`:
//!
//! - `various/share_keep.ys`: `top`.
//! - `opt_share/generate_mk.py`: the shape of its `uut_*` designs, `y = (s ? (a
//!   op b) : (a op c))` over 9-bit operands, for each of the 23 binary
//!   operators it draws.
//! - `share/generate_mk.py`: the shape of its `uut_*` designs, `y = (s ? (a op
//!   b) : (c op d))` for each of the 23 binary operators and `y = (s ? (op a) :
//!   (op b))` for each of the 3 unary operators it draws, over operands of up
//!   to 9 bits.
//!
//! A generator draws the widths, the signedness, the casts and the operand
//! order of each design from the seed of its run; each body here spells the
//! shape for one operator with every operand unsigned at the widest width the
//! generator draws, 9 bits, and the operands in the order the template names
//! them. `miter -equiv -flatten -ignore_gold_x` and `sat -set-def-inputs
//! -verify -prove trigger 0` prove the merged design equal to the design
//! before the pass: each design holds.

use super::*;

/// `various/share_keep.ys`, `top`: the product `a * b` drives the kept wire
/// `k` alone, and `y = s ? a * c : b * d`; `share -aggressive` merges the two
/// products of `y` and leaves the product of `k` standing (`select
/// -assert-count 2 t:$mul`, `select -assert-count 1 w:k %ci1 t:$mul %i`): the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, d: u8, s: bool) -> u8 {
        let (a, b, c, d) = (a & 0xF, b & 0xF, c & 0xF, d & 0xF);
        let _k = a.wrapping_mul(b);
        if s {
            a.wrapping_mul(c)
        } else {
            b.wrapping_mul(d)
        }
    }

    holds!(top => [Verilog]);
};

/// The binary operators both generators draw, each at 9 bits with a 9-bit
/// result: `+`, `-`, `*`, `/` and `%` (the divisor zero answering `x`), the
/// relations `<`, `<=`, `==`, `!=`, `===`, `!==`, `>=` and `>` (one bit),
/// the shifts `<<`, `>>`, `<<<` and `>>>` (zero past the width, `>>>`
/// logical over unsigned operands), the bitwise `|`, `&`, `^` and `~^`, and
/// the logical `||` and `&&` (one bit).
#[rustc_macro_transparency = "semiopaque"]
macro operators($callback:ident) {
    $callback!(
        add => |l, r| l.wrapping_add(r),
        sub => |l, r| l.wrapping_sub(r),
        mul => |l, r| l.wrapping_mul(r),
        div => |l, r| l.checked_div(r).unwrap_or(0),
        rem => |l, r| l.checked_rem(r).unwrap_or(0),
        lt => |l, r| u16::from(l < r),
        le => |l, r| u16::from(l <= r),
        eq => |l, r| u16::from(l == r),
        ne => |l, r| u16::from(l != r),
        eqx => |l, r| u16::from(l == r),
        nex => |l, r| u16::from(l != r),
        ge => |l, r| u16::from(l >= r),
        gt => |l, r| u16::from(l > r),
        shl => |l, r| l.checked_shl(u32::from(r)).unwrap_or(0),
        shr => |l, r| l.checked_shr(u32::from(r)).unwrap_or(0),
        sshl => |l, r| l.checked_shl(u32::from(r)).unwrap_or(0),
        sshr => |l, r| l.checked_shr(u32::from(r)).unwrap_or(0),
        or => |l, r| l | r,
        and => |l, r| l & r,
        xor => |l, r| l ^ r,
        xnor => |l, r| !(l ^ r),
        logic_or => |l, r| u16::from(l != 0 || r != 0),
        logic_and => |l, r| u16::from(l != 0 && r != 0),
    );
}

/// `opt_share/generate_mk.py`, the shape `y = (s ? (a op b) : (a op c))` of
/// its `uut_*` designs for each binary operator, `opt` and `opt_share`
/// merging the two operators into one over `s ? b : c`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro shared($($name:ident => |$l:ident, $r:ident| $value:expr),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(s: bool, a: u16, b: u16, c: u16) -> u16 {
                let (a, b, c) = (a & 0x1FF, b & 0x1FF, c & 0x1FF);
                let first = {
                    let ($l, $r) = (a, b);
                    $value
                };
                let second = {
                    let ($l, $r) = (a, c);
                    $value
                };
                (if s { first } else { second }) & 0x1FF
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    operators!(shared);
};

/// `share/generate_mk.py`, the shape `y = (s ? (a op b) : (c op d))` of its
/// binary `uut_*` designs for each binary operator, `wreduce` and `share
/// -aggressive` merging the two operators into one over selected operands.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro shared($($name:ident => |$l:ident, $r:ident| $value:expr),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(s: bool, operands: [u16; 4]) -> u16 {
                let [a, b, c, d] = operands;
                let (a, b, c, d) = (a & 0x1FF, b & 0x1FF, c & 0x1FF, d & 0x1FF);
                let first = {
                    let ($l, $r) = (a, b);
                    $value
                };
                let second = {
                    let ($l, $r) = (c, d);
                    $value
                };
                (if s { first } else { second }) & 0x1FF
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    operators!(shared);
};

/// `share/generate_mk.py`, the shape `y = (s ? (op a) : (op b))` of its
/// unary `uut_*` designs for `~`, `-` and `!` over 9-bit operands, `share
/// -aggressive` merging the two operators into one over `s ? a : b`.
const _: () = {
    #[inline(never)]
    fn not(s: bool, a: u16, b: u16) -> u16 {
        (if s { !a } else { !b }) & 0x1FF
    }

    #[inline(never)]
    fn neg(s: bool, a: u16, b: u16) -> u16 {
        (if s {
            (a & 0x1FF).wrapping_neg()
        } else {
            (b & 0x1FF).wrapping_neg()
        }) & 0x1FF
    }

    #[inline(never)]
    fn logic_not(s: bool, a: u16, b: u16) -> u16 {
        u16::from(if s { a & 0x1FF == 0 } else { b & 0x1FF == 0 })
    }

    holds!(not, neg, logic_not => [Verilog]);
};
