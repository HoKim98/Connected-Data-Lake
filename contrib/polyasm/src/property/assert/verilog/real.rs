//! Real numbers: the `real` parameters, the real constant expressions and the
//! real system functions Yosys folds at elaboration into the integer
//! constants of the netlist, each design a constant the machine spells as
//! one immediate row.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/realexpr.v`: `demo_001` to `demo_004`.
//! - `simple/real_cond.v`: `real_cond`.
//! - `verilog/real_bool_condition.ys`: `top`.
//! - `realmath/generate_mk.py`: the shape of its `uut_*` designs, `assign y =
//!   65536 * (expr)` over 64-bit outputs, for each prefix operator, infix
//!   operator, relation, system function and declaration kind it draws, and for
//!   each draw that folds to a value past the finite range.
//!
//! A value of type `real` reads as `f64`, and a real expression reads as a
//! `const` item the Rust compiler folds the way Yosys folds it, in IEEE 754
//! binary64 under round to nearest. A system function of reals (`$ln`,
//! `$sin`, `$pow`, ...) folds through the C library, whose functions the
//! Rust compiler leaves to run time, so a call of one reads as the `f64`
//! constant the C library answers for its operands, the operators around it
//! folding in Rust. A real converts to an integer target the way
//! `AstNode::realAsConst` converts it: `round` (half away from zero), the
//! low bits of the magnitude at the width of the target, then the two's
//! complement of a negative value; a value past the finite range (a NaN, an
//! infinity) converts to `x` bits, zero. An integer meets a real operand
//! converted at its own width and signedness, and a real condition takes the
//! branch of a value other than zero, `-0.0` reading zero. A parameter of
//! type `real` reads as an argument of a `const fn`, the Rust `const`
//! parameters holding integers alone, and an instance of its module as a
//! `const` item that calls it.
//!
//! `realmath/generate_mk.py` draws each operand from `uniform(-2, +2)`
//! printed through `%e`, `%f` or `%g` (`1.250000e+00`, `1.250000`, `1.25`
//! spell one value, and `%f` prints a draw below `5e-7` as `0.000000`),
//! nests three levels of operators, and declares 60 `localparam` items, the
//! first ten designs untyped and the rest `real`, `integer` or untyped by
//! the draw. Yosys reads each design (`read_verilog`), writes it back
//! (`write_verilog`), and Icarus Verilog compiles and runs the bench that
//! sets the source beside the design Yosys writes: each design holds.

use super::*;

/// The integer `AstNode::realAsConst` gives `value` at a target of 64 bits:
/// zero for a NaN and an infinity, whose `x` bits read zero, and otherwise
/// the low 64 bits of the magnitude rounded half away from zero, negated
/// for a negative value.
const fn real(value: f64) -> u64 {
    const SPAN: f64 = 18_446_744_073_709_551_616.0;
    if !value.is_finite() {
        return 0;
    }
    let magnitude = if value < 0.0 { -value } else { value };
    let low = if magnitude >= SPAN * SPAN {
        0.0
    } else {
        magnitude - (magnitude / SPAN) as u64 as f64 * SPAN
    };
    let whole = low as u64;
    let rounded = if low - whole as f64 >= 0.5 {
        whole.wrapping_add(1)
    } else {
        whole
    };
    if value < 0.0 {
        rounded.wrapping_neg()
    } else {
        rounded
    }
}

/// `simple/realexpr.v:1`, `demo_001`: the 8-bit outputs `y1` to `y4` take
/// `p + 0.2` for `localparam [7:0] p1 = 123.45` (the integer 123), the
/// `real` items `p2 = 123.45` and `p3 = 123` and the untyped `p4 = 123.45`
/// (a real by its value), so `y1 = 123.2`, `y2 = 123.65`, `y3 = 123.2` and
/// `y4 = 123.65` round to 123, 124, 123 and 124 (`converting real value
/// 1.236500e+02 to binary 124`). Yosys synthesizes the module and the
/// netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn demo_001() -> (u8, u8, u8, u8) {
        const P1: u8 = real(123.45) as u8;
        const P2: f64 = 123.45;
        const P3: f64 = 123.0;
        const P4: f64 = 123.45;
        const Y: (u8, u8, u8, u8) = (
            real(P1 as f64 + 0.2) as u8,
            real(P2 + 0.2) as u8,
            real(P3 + 0.2) as u8,
            real(P4 + 0.2) as u8,
        );
        Y
    }

    holds!(demo_001 => [Verilog]);
};

/// `simple/realexpr.v:15`, `demo_002`: the 64-bit outputs `y0 = 1'bx >= (-1
/// * -1.17)`, a relation over an `x` operand, which answers `x`, zero; `y1 =
/// 1 ? 1 ? -1 : 'd0 : 0.0`, whose inner `1 ? -1 : 'd0` stands unsigned at
/// its own 32 bits, `32'hFFFF_FFFF`, before it converts to the real
/// 4294967295 (`converting real value 4.294967e+09`); `y2 = 1 ? -1 : 1 ?
/// 'd0 : 0.0`, the signed `-1` converting to the real -1.0, all ones; and
/// `y3 = 1 ? -1 : 'd0`, an unsigned expression of 64 bits whose `-1`
/// negates the 64-bit `1`, all ones. Yosys synthesizes the module and the
/// netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn demo_002() -> (u64, u64, u64, u64) {
        const Y0: u64 = (0.0 >= -1.0 * -1.17) as u64;
        const Y1: u64 = real(if 1 != 0 {
            (if 1 != 0 { 1_u32.wrapping_neg() } else { 0 }) as f64
        } else {
            0.0
        });
        const Y2: u64 = real(if 1 != 0 {
            -1_i32 as f64
        } else if 1 != 0 {
            0.0
        } else {
            0.0
        });
        const Y3: u64 = if 1 != 0 { 1_u64.wrapping_neg() } else { 0 };
        (Y0, Y1, Y2, Y3)
    }

    holds!(demo_002 => [Verilog]);
};

/// `simple/realexpr.v:24` and `:30`, `demo_003` and `demo_004`: `demo_003`
/// holds the `parameter real p = 0` and answers `A = (p == 1.0)` and `B = (p !=
/// "1.000000")`, the string an unsigned 64-bit integer that converts to the
/// real 3.5397e18; `demo_004` instances it as `demo_real` with `#(1.0)` and
/// as `demo_int` with `#(1)`, the integer 1 converting to the real 1.0, so
/// `A`, `B`, `C` and `D` answer 1. Yosys synthesizes both modules and the
/// netlists simulate as the source does: each design holds.
const _: () = {
    const STRING: u64 = u64::from_be_bytes(*b"1.000000");

    const fn instance(p: f64) -> (bool, bool) {
        (p == 1.0, p != STRING as f64)
    }

    #[inline(never)]
    fn demo_003() -> (bool, bool) {
        const P: f64 = 0.0;
        const Y: (bool, bool) = instance(P);
        Y
    }

    #[inline(never)]
    fn demo_004() -> (bool, bool, bool, bool) {
        const DEMO_REAL: (bool, bool) = instance(1.0);
        const DEMO_INT: (bool, bool) = instance(1_i32 as f64);
        (DEMO_REAL.0, DEMO_REAL.1, DEMO_INT.0, DEMO_INT.1)
    }

    holds!(demo_003, demo_004 => [Verilog]);
};

/// `simple/real_cond.v:1`, `real_cond`: the `real` items `Q = 0.25` and `N =
/// -0.0` drive conditions, `a = Q ? 1 : 0` answering 1 and `b = N ? 1 : 0`
/// answering 0, and `always @* if (Q) r = i; else r = ~i` takes the branch
/// of `Q`, so `c = i`. Yosys synthesizes the module and the netlist
/// simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn real_cond(i: bool) -> (bool, bool, bool) {
        const Q: f64 = 0.25;
        const N: f64 = -0.0;
        const A: bool = (if Q != 0.0 { 1_u32 } else { 0 }) & 1 == 1;
        const B: bool = (if N != 0.0 { 1_u32 } else { 0 }) & 1 == 1;
        const TAKEN: bool = Q != 0.0;
        let r = if TAKEN { i } else { !i };
        (A, B, r)
    }

    holds!(real_cond => [Verilog]);
};

/// `verilog/real_bool_condition.ys`, `top`: the automatic function `f` loops
/// `while (i * 1.0)`, a real condition, decrements `i` and adds 1 under `if
/// (1.5)`, so `f(7)` answers 7; the generate condition `if (R)` over `real R
/// = 0.5` takes `assign y = f(7)` into the 4-bit `y`, and `always_comb
/// assert (y == 7)`. `proc`, `async2sync` and `sat -verify -prove-asserts`
/// prove the assertion: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> u8 {
        const R: f64 = 0.5;

        const fn f(inp: i32) -> i32 {
            let mut f = 0_i32;
            let mut i = inp;
            while i as f64 * 1.0 != 0.0 {
                i = i.wrapping_sub(1);
                if 1.5 != 0.0 {
                    f = f.wrapping_add(1);
                }
            }
            f
        }

        const Y: u8 = (if R != 0.0 { f(7) } else { f(0) }) as u8 & 0xF;
        asserted(Y == 7);
        Y
    }

    holds!(top => [Verilog]);
};

/// `realmath/generate_mk.py`, the prefix and infix operators it draws, each
/// at `assign y = 65536 * (expr)` over the operands `1.250000` and
/// `-0.750000`: `+(1.250000)` and `-(1.250000)` answer 81920 and -81920, and
/// `(1.250000 + -0.750000)`, `(1.250000 - -0.750000)`, `(1.250000 *
/// -0.750000)` and `(1.250000 / -0.750000)` answer 32768, 131072, -61440
/// and the rounded -109226.67, -109227. Each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro operators($($name:ident => $value:expr),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                const Y: u64 = real(65536.0 * $value);
                Y
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    operators!(
        plus => (1.25),
        minus => -(1.25),
        add => (1.25 + -0.75),
        sub => (1.25 - -0.75),
        mul => (1.25 * -0.75),
        div => (1.25 / -0.75),
    );
};

/// `realmath/generate_mk.py`, the system functions of one argument it
/// draws, each at `assign y = 65536 * (expr)` and each the value the C
/// library answers: `$ln(1.250000)`, `$log10(1.250000)`, `$exp(1.250000)`,
/// `$sqrt(1.250000)`, `$floor(-1.250000)`, `$ceil(-1.250000)`,
/// `$sin(1.250000)`, `$cos(1.250000)`, `$tan(1.250000)`, `$asin(0.750000)`,
/// `$acos(0.750000)`, `$atan(1.250000)`, `$sinh(1.250000)`,
/// `$cosh(1.250000)`, `$tanh(1.250000)`, `$asinh(1.250000)`,
/// `$acosh(1.500000)` and `$atanh(0.500000)`, which answer 14624, 6351,
/// 228743, 73271, -131072, -65536, 62193, 20665, 197235, 55579, 47365,
/// 58724, 104983, 123760, 55593, 68655, 63073 and 35999. Each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro functions($($name:ident => $value:literal),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                const Y: u64 = real(65536.0 * $value);
                Y
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    functions!(
        ln => 0.22314355131420976,
        log10 => 0.09691001300805642,
        exp => 3.4903429574618414,
        sqrt => 1.118033988749895,
        floor => -2.0,
        ceil => -1.0,
        sin => 0.9489846193555862,
        cos => 0.3153223623952687,
        tan => 3.0095696738628313,
        asin => 0.848062078981481,
        acos => 0.7227342478134157,
        atan => 0.8960553845713439,
        sinh => 1.6019190803008256,
        cosh => 1.8884238771610158,
        tanh => 0.8482836399575129,
        asinh => 1.0475930126492587,
        acosh => 0.9624236501192069,
        atanh => 0.5493061443340548,
    );
};

/// `realmath/generate_mk.py`, the system functions of two arguments it
/// draws, each at `assign y = 65536 * (expr)` and each the value the C
/// library answers: `$pow(1.500000, 1.250000)`, `$atan2(1.250000,
/// -0.750000)` and `$hypot(1.250000, -0.750000)`, which answer 108791,
/// 138361 and 95534. Each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro functions($($name:ident => $value:literal),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                const Y: u64 = real(65536.0 * $value);
                Y
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    functions!(
        pow => 1.6600228795504823,
        atan2 => 2.1112158270654806,
        hypot => 1.4577379737113252,
    );
};

/// `realmath/generate_mk.py`, the conditional it draws over each relation,
/// `1.250000 op -0.750000 ? 0.500000 : -1.500000` at `assign y = 65536 *
/// (expr)`: `<`, `<=` and `==` take -1.5 and answer -98304, and `!=`, `>=`
/// and `>` take 0.5 and answer 32768. Each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro relations($($name:ident => |$l:ident, $r:ident| $value:expr),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                const Y: u64 = {
                    let ($l, $r) = (1.25_f64, -0.75_f64);
                    real(65536.0 * if $value { 0.5 } else { -1.5 })
                };
                Y
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    relations!(
        lt => |l, r| l < r,
        le => |l, r| l <= r,
        eq => |l, r| l == r,
        ne => |l, r| l != r,
        ge => |l, r| l >= r,
        gt => |l, r| l > r,
    );
};

/// `realmath/generate_mk.py`, the declarations it draws, each read through
/// `assign y = 65536 * (p00)` or `65536 * (p30)`: the untyped `localparam
/// p00 = 1.250000`, a real by its value, answers 81920; `localparam real
/// p00 = -0.750000` answers -49152; `localparam integer p00 = 1.250000`
/// rounds to the integer 1 and answers 65536 through the signed 32-bit
/// product extended to 64 bits; `localparam integer p00 = -1.500000` rounds
/// half away from zero to -2 and answers -131072; and `localparam p30 =
/// (p00 * p01)` of the second group, over `p00 = 1.250000` and `p01 =
/// -0.750000`, answers -61440. Each design holds.
const _: () = {
    const fn integer(value: f64) -> i32 {
        real(value) as i32
    }

    #[inline(never)]
    fn localparam() -> u64 {
        const P00: f64 = 1.25;
        const Y: u64 = real(65536.0 * P00);
        Y
    }

    #[inline(never)]
    fn localparam_real() -> u64 {
        const P00: f64 = -0.75;
        const Y: u64 = real(65536.0 * P00);
        Y
    }

    #[inline(never)]
    fn localparam_integer() -> u64 {
        const P00: i32 = integer(1.25);
        const Y: u64 = 65536_i64.wrapping_mul(P00 as i64).cast_unsigned();
        Y
    }

    #[inline(never)]
    fn localparam_integer_half() -> u64 {
        const P00: i32 = integer(-1.5);
        const Y: u64 = 65536_i64.wrapping_mul(P00 as i64).cast_unsigned();
        Y
    }

    #[inline(never)]
    fn localparam_reference() -> u64 {
        const P00: f64 = 1.25;
        const P01: f64 = -0.75;
        const P30: f64 = P00 * P01;
        const Y: u64 = real(65536.0 * P30);
        Y
    }

    holds!(
        localparam,
        localparam_real,
        localparam_integer,
        localparam_integer_half,
        localparam_reference
        => [Verilog]
    );
};

/// `realmath/generate_mk.py`, the draws that fold past the finite range,
/// each at `assign y = 65536 * (expr)`: a NaN from `$ln(-0.750000)`,
/// `$log10(-1.250000)`, `$sqrt(-0.750000)`, `$asin(1.250000)`,
/// `$acos(-1.250000)`, `$acosh(0.750000)`, `$atanh(1.250000)` and
/// `$pow(-1.250000, 0.500000)`, an infinity from `$ln(0.000000)`,
/// `$atanh(1.000000)`, `(1.250000 / 0.000000)` and the three levels
/// `$exp($exp($exp(1.900000)))`, each converting to 64 `x` bits, zero; and
/// the finite `$pow(1.900000, $exp($exp(1.900000)))`, 1.9458679e223, whose
/// rounded magnitude holds zeros in its low 64 bits. Each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro edges($($name:ident => $value:expr),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                const Y: u64 = real(65536.0 * $value);
                Y
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    edges!(
        ln_negative => f64::NAN,
        log10_negative => f64::NAN,
        sqrt_negative => f64::NAN,
        asin_outside => f64::NAN,
        acos_outside => f64::NAN,
        acosh_below => f64::NAN,
        atanh_outside => f64::NAN,
        pow_negative => f64::NAN,
        ln_zero => f64::NEG_INFINITY,
        atanh_one => f64::INFINITY,
        div_zero => (1.25 / 0.0),
        exp_overflow => f64::INFINITY,
        pow_wide => 1.945867900516725e223,
    );
};
