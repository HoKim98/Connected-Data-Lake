//! Real numbers: the `real` parameters, the real constant expressions and the
//! real system functions Yosys folds at elaboration into the integer
//! constants of the netlist, each design a constant the machine spells as
//! one immediate row; and the IEEE 754 binary32 operators the pass `symfpu`
//! writes as gates, each design the integer rows of the operator.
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
//! - `symfpu/generate_mk.py`: the 50 scripts `<op>_<rm>_edges.ys` it writes,
//!   `symfpu -op <op> -rm <rm>` beside `symfpu/edges.sv` under the macros of
//!   the operation, for the operations `sqrt`, `add`, `sub`, `mul`, `div`,
//!   `muladd`, `altdiv` and `altsqrt` under each of `DYN`, `RNE`, `RNA`, `RTP`,
//!   `RTN` and `RTZ`, and `min` and `max` under `DYN`.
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
//!
//! The pass `symfpu` (`passes/cmds/symfpu.cc`) writes the module `symfpu`
//! through the library SymFPU (`libs/symfpu`): the inputs `a`, `b` and `c`
//! and the output `o` of 32 bits in the binary32 format (`-eb 8 -sb 24`),
//! the 5-bit input `rm` and the flags `NV`, `DZ`, `OF`, `UF` and `NX`. The
//! module reads as the Rust port of the library at 32 bits, each template
//! of `core/*.h` a function under its own name in snake case: `unpack`
//! turns a word into the unpacked float of a sign, an exponent and a
//! significand with its leading one, each operation computes the exact
//! value with its sticky bit, `customRounder_flagged` rounds it and sets
//! the flags, the special cases of the operation take the NaN, infinite and
//! zero operands, and `pack` writes the word. Each `PRECONDITION`,
//! `POSTCONDITION` and `INVARIANT` over the signals of the netlist, a
//! `$assert` cell of the module, reads as [`asserted`] at its place: the
//! `valid` of each operand and result, the `wellFormed` bounds of each
//! exact value, and the invariants of each operation and of the rounder. A
//! module of a fixed mode (`-rm RNE`) rounds under that mode and leaves `rm`
//! open; a module of `-rm DYN` rounds under all five and selects one through
//! the multiplexer chain over the bits of `rm`, the NaN with `NV` past the
//! last bit.
//!
//! A script reads as one body: the first `sat -prove-asserts -verify`,
//! which the script runs for a fixed mode and for `min` and `max`, holds the
//! cells of the module; `chformal -remove` drops them, and the second `sat
//! -set-assumes -prove-asserts -verify` holds the immediate assertions of
//! `edges` under its assumptions, the body returning at the first
//! assumption that fails; `cover` reads as nothing (`chformal -remove
//! -cover`). The macros of `generate_mk.py` select the blocks of `edges`
//! for the operation, and the mode macro (`-DRNE`) its assumption on `rm`,
//! `$onehot(rm)` under `-DDYN`. The scripts pass in the suite: each body
//! holds.

use super::*;

/// The leading one of an unpacked significand of the binary32 format.
const LEADING_ONE: u32 = 1 << 23;
/// The bias of the binary32 exponent.
const BIAS: i32 = 127;
/// The least normal exponent of the binary32 format.
const MIN_NORMAL: i32 = -126;
/// The greatest normal exponent of the binary32 format.
const MAX_NORMAL: i32 = 127;
/// The least subnormal exponent of the binary32 format.
const MIN_SUBNORMAL: i32 = -149;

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

/// A rounding mode of `symfpu`, under the bit of the 5-bit input `rm` that
/// selects it in a module of `-rm DYN`.
#[derive(Clone, Copy)]
enum Mode {
    /// `RNE`, `rm = 5'b00001`: to nearest, ties to even.
    Rne,
    /// `RNA`, `rm = 5'b00010`: to nearest, ties away from zero.
    Rna,
    /// `RTP`, `rm = 5'b00100`: toward positive.
    Rtp,
    /// `RTN`, `rm = 5'b01000`: toward negative.
    Rtn,
    /// `RTZ`, `rm = 5'b10000`: toward zero.
    Rtz,
}

/// An operation of `symfpu -op`.
#[derive(Clone, Copy)]
enum Op {
    /// `sqrt`: `o = sqrt(a)` through `sqrt_flagged`.
    Sqrt,
    /// `add`: `o = a + b` through `add_flagged` with `isAdd` set.
    Add,
    /// `sub`: `o = a - b` through `add_flagged` with `isAdd` clear.
    Sub,
    /// `mul`: `o = a * b` through `multiply_flagged`.
    Mul,
    /// `div`: `o = a / b` through `divide_flagged`.
    Div,
    /// `muladd`: `o = a * b + c` under one rounding through `fma_flagged`.
    Muladd,
    /// `altdiv`: `falseDivide_flagged` with `denorm` set, the difference of
    /// the significands in place of their quotient.
    Altdiv,
    /// `altsqrt`: `falseSqrt_flagged`, the significand with its lowest bit
    /// moved below the leading one in place of its root.
    Altsqrt,
    /// `min`: `o = min(a, b)` with `-0` below `+0`.
    Min,
    /// `max`: `o = max(a, b)` with `+0` above `-0`.
    Max,
}

/// The unpacked float of `core/unpackedFloat.h` in the binary32 format:
/// the class flags, the sign, the exponent less its bias and the 24-bit
/// significand with its leading one, a subnormal normalised up. A NaN, an
/// infinity and a zero carry the exponent 0 and the significand 1.0, and a
/// NaN carries the sign zero.
#[derive(Clone, Copy)]
struct Unpacked {
    nan: bool,
    inf: bool,
    zero: bool,
    sign: bool,
    exponent: i32,
    significand: u32,
}

impl Unpacked {
    /// `makeNaN`.
    fn nan() -> Self {
        Self {
            nan: true,
            inf: false,
            zero: false,
            sign: false,
            exponent: 0,
            significand: LEADING_ONE,
        }
    }

    /// `makeInf` of `sign`.
    fn inf(sign: bool) -> Self {
        Self {
            nan: false,
            inf: true,
            zero: false,
            sign,
            exponent: 0,
            significand: LEADING_ONE,
        }
    }

    /// `makeZero` of `sign`.
    fn zero(sign: bool) -> Self {
        Self {
            nan: false,
            inf: false,
            zero: true,
            sign,
            exponent: 0,
            significand: LEADING_ONE,
        }
    }

    /// The number of `sign`, `exponent` and `significand`.
    fn number(sign: bool, exponent: i32, significand: u32) -> Self {
        Self {
            nan: false,
            inf: false,
            zero: false,
            sign,
            exponent,
            significand,
        }
    }
}

/// `floatWithStatusFlags`: a value and the flags `NV`, `DZ`, `OF`, `UF` and
/// `NX`.
#[derive(Clone, Copy)]
struct Flagged {
    value: Unpacked,
    nv: bool,
    dz: bool,
    of: bool,
    uf: bool,
    nx: bool,
}

impl Flagged {
    /// `value` with every flag clear.
    fn plain(value: Unpacked) -> Self {
        Self {
            value,
            nv: false,
            dz: false,
            of: false,
            uf: false,
            nx: false,
        }
    }

    /// `makeNaN`: the NaN, with `NV` set from `nv`.
    fn nan(nv: bool) -> Self {
        Self {
            value: Unpacked::nan(),
            nv,
            dz: false,
            of: false,
            uf: false,
            nx: false,
        }
    }
}

/// `customRounderInfo`: the facts an operation states of the exact value it
/// hands the rounder.
#[derive(Clone, Copy)]
struct Known {
    no_overflow: bool,
    no_underflow: bool,
    exact: bool,
    subnormal_exact: bool,
    no_significand_overflow: bool,
}

impl Known {
    /// The facts of `rounder_flagged`, each one clear.
    const NONE: Self = Self {
        no_overflow: false,
        no_underflow: false,
        exact: false,
        subnormal_exact: false,
        no_significand_overflow: false,
    };
}

/// An exact value before the rounder: the zero flag, the sign, the exponent
/// and a significand with its leading one at bit 63, the bits of the
/// operation below it and its sticky bit in the lowest bit.
#[derive(Clone, Copy)]
struct Unrounded {
    zero: bool,
    sign: bool,
    exponent: i32,
    significand: u64,
}

/// The outputs of the module `symfpu`: the word `o` and the flags `NV`,
/// `DZ`, `OF`, `UF` and `NX`.
#[derive(Clone, Copy)]
struct Outputs {
    o: u32,
    nv: bool,
    dz: bool,
    of: bool,
    uf: bool,
    nx: bool,
}

/// A `$assert` cell `symfpu` places (`PRECONDITION`, `POSTCONDITION`,
/// `INVARIANT`): [`asserted`] on `condition` where `checks` keeps the cells,
/// the first `sat -prove-asserts` of a script, and nothing after `chformal
/// -remove`.
#[inline(always)]
fn check(checks: bool, condition: bool) {
    if checks {
        asserted(condition);
    }
}

/// `orderEncode` (`core/operations.h`) at `width` bits: the low `amount`
/// bits for an `amount` from 0 to `width`, and every bit for an `amount`
/// past either end, the value the modular shift gives it.
fn order_encode(amount: i32, width: u32) -> u64 {
    if (0..=width.cast_signed()).contains(&amount) {
        1_u64.wrapping_shl(amount.cast_unsigned()).wrapping_sub(1)
    } else {
        u64::MAX.wrapping_shr(64_u32.wrapping_sub(width))
    }
}

/// `normaliseShift` (`core/operations.h`): shifts `significand` up until its
/// bit 63 holds a one, in steps of 32, 16, 8, 4, 2 and 1 bits, and lowers
/// `exponent` by the shift.
fn normalise(significand: u64, exponent: i32) -> (u64, i32) {
    let mut significand = significand;
    let mut exponent = exponent;
    let mut step = 32_u32;
    while step != 0 {
        if significand.wrapping_shr(64_u32.wrapping_sub(step)) == 0 {
            significand = significand.wrapping_shl(step);
            exponent = exponent.wrapping_sub(step.cast_signed());
        }
        step >>= 1;
    }
    (significand, exponent)
}

/// `stickyRightShift` (`core/operations.h`): `value` shifted down by
/// `amount`, each bit it drops gathered into the lowest bit.
fn sticky_shift(value: u64, amount: u32) -> u64 {
    if amount >= 64 {
        u64::from(value != 0)
    } else {
        let lost = value & 1_u64.wrapping_shl(amount).wrapping_sub(1);
        value.wrapping_shr(amount) | u64::from(lost != 0)
    }
}

/// `wellFormed` of an exact value: the exponent 0 and the significand 1.0
/// under the zero flag, the exponent from `lower` to `upper`, and the
/// leading one of the significand.
fn well_formed(value: Unrounded, lower: i32, upper: i32) -> bool {
    let default = value.exponent == 0 && value.significand == 1 << 63;
    (!value.zero || default)
        && (lower..=upper).contains(&value.exponent)
        && value.significand >> 63 == 1
}

/// `valid` of an unpacked float: `wellFormed` from the least subnormal to
/// the greatest normal exponent, and the low bits a subnormal drops held
/// zero; the `INVARIANT` of its subnormal amount, from 0 to 24, stands at
/// its place.
fn valid(value: Unpacked, checks: bool) -> bool {
    let at_most_one = !(value.nan && value.inf)
        && !(value.nan && value.zero)
        && !(value.inf && value.zero);
    let flag = value.nan || value.inf || value.zero;
    let default = value.exponent == 0 && value.significand == LEADING_ONE;
    let well_formed = at_most_one
        && (!flag || default)
        && !(value.nan && value.sign)
        && (MIN_SUBNORMAL..=MAX_NORMAL).contains(&value.exponent)
        && value.significand & LEADING_ONE != 0;
    let amount = MIN_NORMAL.wrapping_sub(value.exponent).max(0);
    check(checks, amount <= 24);
    let mask = order_encode(amount, 24);
    let subnormal = value.exponent < MIN_NORMAL;
    well_formed && (!subnormal || u64::from(value.significand) & mask == 0)
}

/// `unpack` (`core/packing.h`): the unpacked float of the word `packed`.
fn unpack(packed: u32, checks: bool) -> Unpacked {
    let significand = packed & 0x7f_ffff;
    let exponent = packed >> 23 & 0xff;
    let sign = packed >> 31 == 1;
    let zero_exponent = exponent == 0;
    let ones_exponent = exponent == 0xff;
    let zero_significand = significand == 0;
    let is_zero = zero_exponent && zero_significand;
    let is_subnormal = zero_exponent && !zero_significand;
    let is_normal = !zero_exponent && !ones_exponent;
    let is_inf = ones_exponent && zero_significand;
    let is_nan = ones_exponent && !zero_significand;
    check(
        checks,
        is_zero || is_subnormal || is_normal || is_inf || is_nan,
    );
    let normal = Unpacked::number(
        sign,
        exponent.cast_signed().wrapping_sub(BIAS),
        significand | LEADING_ONE,
    );
    let (shifted, lowered) =
        normalise(u64::from(significand) << 40, MIN_NORMAL);
    let subnormal = Unpacked::number(sign, lowered, (shifted >> 40) as u32);
    let value = if is_nan {
        Unpacked::nan()
    } else if is_inf {
        Unpacked::inf(sign)
    } else if is_zero {
        Unpacked::zero(sign)
    } else if !is_subnormal {
        normal
    } else {
        subnormal
    };
    check(checks, valid(value, checks));
    value
}

/// `pack` (`core/packing.h`): the word of the unpacked float `value`, a NaN
/// written as the quiet NaN `32'h7fc00000`.
fn pack(value: Unpacked, checks: bool) -> u32 {
    check(checks, valid(value, checks));
    let in_normal_range = MIN_NORMAL <= value.exponent;
    let biased = value.exponent.wrapping_add(BIAS).cast_unsigned() & 0xff;
    let has_max_exponent = value.nan || value.inf;
    let has_min_exponent = value.zero || !in_normal_range;
    let exponent = if has_max_exponent {
        0xff
    } else if has_min_exponent {
        0
    } else {
        biased
    };
    let amount = MIN_NORMAL.wrapping_sub(value.exponent).max(0);
    let corrected = value
        .significand
        .checked_shr(amount.cast_unsigned())
        .unwrap_or(0)
        & 0x7f_ffff;
    let significand = if value.nan {
        1 << 22
    } else if value.inf || value.zero {
        0
    } else if in_normal_range {
        value.significand & 0x7f_ffff
    } else {
        corrected
    };
    u32::from(value.sign) << 31 | exponent << 23 | significand
}

/// `roundingDecision` (`core/rounder.h`): whether `mode` rounds up the
/// magnitude of `sign` with the guard and sticky bits, `even` stating the
/// lowest bit the rounding keeps, unless `known_round_down` holds.
fn decision(
    mode: Mode,
    sign: bool,
    even: bool,
    guard: bool,
    sticky: bool,
    known_round_down: bool,
) -> bool {
    let up = match mode {
        Mode::Rne => guard && (sticky || !even),
        Mode::Rna => guard,
        Mode::Rtp => !sign && (guard || sticky),
        Mode::Rtn => sign && (guard || sticky),
        Mode::Rtz => false,
    };
    !known_round_down && up
}

/// `customRounder_flagged` (`core/rounder.h`): rounds `value`, an exact
/// value of an operation whose significand spans `width` bits, to the
/// binary32 format under `mode`. `NX` takes the guard and sticky bits of the
/// position the value rounds at, normal or subnormal; `UF` takes an inexact
/// value of the subnormal range that stays tiny after rounding; an exponent
/// past either end takes the infinity or the greatest normal number with
/// `OF` and `NX`, or the zero or the least subnormal number with `UF` and
/// `NX`, by the mode and the sign.
fn round(
    mode: Mode,
    value: Unrounded,
    known: Known,
    width: i32,
    checks: bool,
) -> Flagged {
    let exponent = value.exponent;
    let significand = value.significand | 1 << 63;
    let early_overflow = exponent > MAX_NORMAL;
    let early_underflow = exponent < MIN_SUBNORMAL.wrapping_sub(1);
    let potential_late_overflow = exponent == MAX_NORMAL;
    let potential_late_underflow = exponent == MIN_SUBNORMAL.wrapping_sub(1);
    let normal_rounding_range = exponent >= MIN_NORMAL;
    let normal_rounding = normal_rounding_range || known.subnormal_exact;
    // The 24 bits of the binary32 significand, below the bit that catches
    // the carry of the rounding.
    let extracted = significand >> 40;
    let guard = significand >> 39 & 1 == 1;
    let sticky = significand & ((1 << 39) - 1) != 0;
    let subnormal_amount = MIN_NORMAL.wrapping_sub(exponent);
    check(
        checks,
        subnormal_amount < width.wrapping_sub(1) || early_underflow,
    );
    let mask = order_encode(subnormal_amount, 25);
    let sticky_mask = mask >> 1;
    let masked = extracted & !mask;
    let removed = extracted & mask;
    let subnormal_guard = removed & !sticky_mask != 0;
    let subnormal_sticky = guard || sticky || removed & sticky_mask != 0;
    let increment = (mask << 1) & 0x1ff_ffff & !mask;
    check(checks, increment != 0 || early_underflow || normal_rounding);
    let known_exact =
        known.exact || (known.subnormal_exact && !normal_rounding_range);
    let round_up_normal = decision(
        mode,
        value.sign,
        extracted & 1 == 0,
        guard,
        sticky,
        known_exact,
    );
    let round_up_subnormal = decision(
        mode,
        value.sign,
        extracted & increment == 0,
        subnormal_guard,
        subnormal_sticky,
        known_exact,
    );
    let chosen_guard = if normal_rounding {
        guard
    } else {
        subnormal_guard
    };
    let chosen_sticky = if normal_rounding {
        sticky
    } else {
        subnormal_sticky
    };
    let round_up = if normal_rounding {
        round_up_normal
    } else {
        round_up_subnormal
    };
    let raw = if normal_rounding {
        extracted.wrapping_add(u64::from(round_up))
    } else {
        masked.wrapping_add(if round_up { increment } else { 0 })
    };
    let significand_overflow = raw >> 24 & 1 == 1;
    check(checks, !significand_overflow || round_up);
    let extracted_rounded = raw & 0xff_ffff;
    check(checks, !significand_overflow || extracted_rounded == 0);
    let rounded_significand = extracted_rounded as u32 | LEADING_ONE;
    let increment_exponent_needed = round_up && significand_overflow;
    let increment_exponent =
        !known.no_significand_overflow && increment_exponent_needed;
    check(
        checks,
        !known.no_significand_overflow || !increment_exponent_needed,
    );
    let corrected = exponent.wrapping_add(i32::from(increment_exponent));
    let rounded_exponent = if corrected < MIN_SUBNORMAL {
        MIN_SUBNORMAL
    } else if MAX_NORMAL < corrected {
        MAX_NORMAL
    } else {
        corrected
    };
    let computed_overflow =
        potential_late_overflow && increment_exponent_needed;
    let computed_underflow =
        potential_late_underflow && !increment_exponent_needed;
    let late_overflow = !early_overflow && computed_overflow;
    let late_underflow = !early_underflow && computed_underflow;
    let overflow = !known.no_overflow && (late_overflow || early_overflow);
    let underflow = !known.no_underflow && (late_underflow || early_underflow);
    let rounded =
        Unpacked::number(value.sign, rounded_exponent, rounded_significand);
    let inexact = (chosen_guard || chosen_sticky) && !known_exact;
    let tiny_before_rounding = inexact && !normal_rounding;
    let rounded_subnormal = rounded_exponent < MIN_NORMAL;
    let round_to_max_correction =
        matches!(mode, Mode::Rtp | Mode::Rtn) && !chosen_guard;
    let still_tiny =
        rounded_subnormal || !round_up_normal || round_to_max_correction;
    let tiny_after_rounding = tiny_before_rounding && still_tiny;
    let return_inf = match mode {
        Mode::Rne | Mode::Rna => true,
        Mode::Rtp => !value.sign,
        Mode::Rtn => value.sign,
        Mode::Rtz => false,
    };
    let return_zero = match mode {
        Mode::Rne | Mode::Rna | Mode::Rtz => true,
        Mode::Rtp => value.sign,
        Mode::Rtn => !value.sign,
    };
    let zero = Unpacked::zero(value.sign);
    let result = if value.zero {
        Flagged::plain(zero)
    } else if underflow {
        Flagged {
            value: if return_zero {
                zero
            } else {
                Unpacked::number(value.sign, MIN_SUBNORMAL, LEADING_ONE)
            },
            nv: false,
            dz: false,
            of: false,
            uf: true,
            nx: true,
        }
    } else if overflow {
        Flagged {
            value: if return_inf {
                Unpacked::inf(value.sign)
            } else {
                Unpacked::number(value.sign, MAX_NORMAL, 0xff_ffff)
            },
            nv: false,
            dz: false,
            of: true,
            uf: false,
            nx: true,
        }
    } else {
        Flagged {
            value: rounded,
            nv: false,
            dz: false,
            of: false,
            uf: tiny_after_rounding,
            nx: inexact,
        }
    };
    check(checks, valid(result.value, checks));
    result
}

/// The exact value of an unpacked float, its significand moved up to bit
/// 63, for the adder (`extend` of `core/unpackedFloat.h`).
fn widen(value: Unpacked) -> Unrounded {
    Unrounded {
        zero: value.zero,
        sign: value.sign,
        exponent: value.exponent,
        significand: u64::from(value.significand) << 40,
    }
}

/// `arithmeticMultiply` (`core/multiply.h`): the exact product of the
/// significands, 48 bits, aligned to its top bit.
fn arithmetic_multiply(
    left: Unpacked,
    right: Unpacked,
    checks: bool,
) -> Unrounded {
    check(checks, valid(left, checks));
    check(checks, valid(right, checks));
    let sign = left.sign ^ right.sign;
    let product =
        u64::from(left.significand).wrapping_mul(u64::from(right.significand));
    let top = product >> 47 & 1 == 1;
    let next = product >> 46 & 1 == 1;
    check(checks, top || next);
    let aligned = if top { product } else { product << 1 };
    let exponent = left
        .exponent
        .wrapping_add(right.exponent)
        .wrapping_add(i32::from(top));
    let result = Unrounded {
        zero: false,
        sign,
        exponent,
        significand: aligned << 16,
    };
    check(
        checks,
        well_formed(
            result,
            MIN_SUBNORMAL.wrapping_mul(2),
            MAX_NORMAL.wrapping_mul(2).wrapping_add(1),
        ),
    );
    result
}

/// `addMultiplySpecialCases_flagged` (`core/multiply.h`): the NaN of a NaN
/// operand and of `inf * 0` (`NV`), the infinity and the zero of `sign`, and
/// `result` past them.
fn multiply_special_cases(
    left: Unpacked,
    right: Unpacked,
    sign: bool,
    result: Flagged,
) -> Flagged {
    let either_nan = left.nan || right.nan;
    let generate_nan = (left.inf && right.zero) || (left.zero && right.inf);
    if either_nan || generate_nan {
        Flagged::nan(generate_nan)
    } else if left.inf || right.inf {
        Flagged::plain(Unpacked::inf(sign))
    } else if left.zero || right.zero {
        Flagged::plain(Unpacked::zero(sign))
    } else {
        result
    }
}

/// `multiply_flagged` (`core/multiply.h`).
fn multiply(
    mode: Mode,
    left: Unpacked,
    right: Unpacked,
    checks: bool,
) -> Flagged {
    let product = arithmetic_multiply(left, right, checks);
    let rounded = round(mode, product, Known::NONE, 48, checks);
    let result =
        multiply_special_cases(left, right, rounded.value.sign, rounded);
    check(checks, valid(result.value, checks));
    result
}

/// `arithmeticDivide` (`core/divide.h`): `fixedPointDivide` of the
/// significands, each extended by two zero bits, a 26-bit quotient aligned
/// to its top bit with the remainder as its sticky bit.
fn arithmetic_divide(
    left: Unpacked,
    right: Unpacked,
    checks: bool,
) -> Unrounded {
    check(checks, valid(left, checks));
    check(checks, valid(right, checks));
    let sign = left.sign ^ right.sign;
    let numerator = u64::from(left.significand) << 25;
    let denominator = u64::from(right.significand);
    let quotient = numerator.checked_div(denominator).unwrap_or(0) & 0x3ff_ffff;
    let remainder = numerator.checked_rem(denominator).unwrap_or(0) != 0;
    let top = quotient >> 25 & 1 == 1;
    let next = quotient >> 24 & 1 == 1;
    check(checks, top || next);
    check(checks, top == (left.significand >= right.significand));
    let aligned = if top { quotient } else { quotient << 1 };
    let exponent = left
        .exponent
        .wrapping_sub(right.exponent)
        .wrapping_sub(i32::from(!top));
    let result = Unrounded {
        zero: false,
        sign,
        exponent,
        significand: (aligned | u64::from(remainder)) << 38,
    };
    check(
        checks,
        well_formed(
            result,
            MIN_SUBNORMAL.wrapping_sub(MAX_NORMAL).wrapping_sub(1),
            MAX_NORMAL.wrapping_sub(MIN_SUBNORMAL),
        ),
    );
    result
}

/// `falseDivide` (`core/divide.h`) with `denorm` set: the significand of
/// `left`, each subnormal shifted back down by its subnormal amount, below
/// the bits `2'b10`, less the significand of `right`, aligned to its top
/// bit.
fn false_divide_arithmetic(
    left: Unpacked,
    right: Unpacked,
    checks: bool,
) -> Unrounded {
    check(checks, valid(left, checks));
    check(checks, valid(right, checks));
    let sign = left.sign ^ right.sign;
    let left_shift = if left.exponent < MIN_NORMAL {
        MIN_NORMAL.wrapping_sub(left.exponent).cast_unsigned()
    } else {
        0
    };
    let right_shift = if right.exponent < MIN_NORMAL {
        MIN_NORMAL.wrapping_sub(right.exponent).cast_unsigned()
    } else {
        0
    };
    let denorm_left = 1 << 25
        | u64::from(left.significand)
            .checked_shr(left_shift)
            .unwrap_or(0);
    let denorm_right = u64::from(right.significand)
        .checked_shr(right_shift)
        .unwrap_or(0);
    let difference = denorm_left.wrapping_sub(denorm_right) & 0x3ff_ffff;
    let top = difference >> 25 & 1 == 1;
    let next = difference >> 24 & 1 == 1;
    check(checks, top || next);
    let aligned = if top { difference } else { difference << 1 };
    let exponent = left
        .exponent
        .wrapping_sub(right.exponent)
        .wrapping_sub(i32::from(!top));
    let result = Unrounded {
        zero: false,
        sign,
        exponent,
        significand: aligned << 38,
    };
    check(
        checks,
        well_formed(
            result,
            MIN_SUBNORMAL.wrapping_sub(MAX_NORMAL).wrapping_sub(1),
            MAX_NORMAL.wrapping_sub(MIN_SUBNORMAL),
        ),
    );
    result
}

/// `addDivideSpecialCases_flagged` (`core/divide.h`): the NaN of a NaN
/// operand and of `0 / 0` and `inf / inf` (`NV`), the infinity of a finite
/// value other than zero over zero (`DZ`), the infinity and the zero of
/// `sign`, and `result` past them.
fn divide_special_cases(
    left: Unpacked,
    right: Unpacked,
    sign: bool,
    result: Flagged,
) -> Flagged {
    let either_nan = left.nan || right.nan;
    let generate_nan = (left.inf && right.inf) || (left.zero && right.zero);
    let divide_zero = !left.zero && !left.inf && right.zero;
    let is_inf = left.inf && !right.inf;
    let is_zero = (!left.inf && right.inf) || (left.zero && !right.zero);
    if either_nan || generate_nan {
        Flagged::nan(generate_nan)
    } else if divide_zero {
        Flagged {
            value: Unpacked::inf(sign),
            nv: false,
            dz: true,
            of: false,
            uf: false,
            nx: false,
        }
    } else if is_inf {
        Flagged::plain(Unpacked::inf(sign))
    } else if is_zero {
        Flagged::plain(Unpacked::zero(sign))
    } else {
        result
    }
}

/// `divide_flagged` (`core/divide.h`), and `falseDivide_flagged` for
/// `fake`.
fn divide(
    mode: Mode,
    left: Unpacked,
    right: Unpacked,
    fake: bool,
    checks: bool,
) -> Flagged {
    let quotient = if fake {
        false_divide_arithmetic(left, right, checks)
    } else {
        arithmetic_divide(left, right, checks)
    };
    let rounded = round(mode, quotient, Known::NONE, 26, checks);
    let result = divide_special_cases(left, right, rounded.value.sign, rounded);
    check(checks, valid(result.value, checks));
    result
}

/// `arithmeticSqrt` (`core/sqrt.h`): the halved exponent, and
/// `fixedPointSqrt` of the significand at two integer bits, shifted up once
/// for an odd exponent: the 25-bit root bit by bit from the top, below its
/// leading one, and the remainder as its sticky bit.
fn arithmetic_sqrt(value: Unpacked, checks: bool) -> Unrounded {
    check(checks, valid(value, checks));
    let even = value.exponent & 1 == 0;
    let halved = value.exponent >> 1;
    let extended = u64::from(value.significand) << 1;
    let aligned = if even { extended } else { extended << 1 };
    let compared = aligned << 24;
    let mut working = 1_u64 << 24;
    let mut location = 24_u32;
    while location > 0 {
        let bit = 1_u64 << location.wrapping_sub(1);
        let candidate = working | bit;
        if candidate.wrapping_mul(candidate) <= compared {
            working |= bit;
        }
        location = location.wrapping_sub(1);
    }
    let remainder = working.wrapping_mul(working) != compared;
    check(checks, working >> 24 & 1 == 1);
    check(checks, working & 1 == 0 || remainder);
    let result = Unrounded {
        zero: false,
        sign: value.sign,
        exponent: halved,
        significand: (working << 1 | u64::from(remainder)) << 38,
    };
    check(
        checks,
        well_formed(result, MIN_SUBNORMAL >> 1, MAX_NORMAL >> 1),
    );
    result
}

/// `falseSqrt` (`core/sqrt.h`): the halved exponent, and the significand
/// with its lowest bit moved below its leading one, over a zero bit.
fn false_sqrt_arithmetic(value: Unpacked, checks: bool) -> Unrounded {
    check(checks, valid(value, checks));
    let halved = value.exponent >> 1;
    let significand = u64::from(value.significand);
    let result = (significand >> 23 & 1) << 25
        | (significand & 1) << 24
        | (significand & 0x7f_ffff) << 1;
    check(checks, result >> 25 & 1 == 1);
    let result = Unrounded {
        zero: false,
        sign: value.sign,
        exponent: halved,
        significand: result << 38,
    };
    check(
        checks,
        well_formed(result, MIN_SUBNORMAL >> 1, MAX_NORMAL >> 1),
    );
    result
}

/// `addSqrtSpecialCases_flagged` (`core/sqrt.h`): the NaN of a NaN and of a
/// value below zero other than `-0` (`NV`), `+inf` of `+inf`, the zero of
/// `sign`, and `result` past them.
fn sqrt_special_cases(value: Unpacked, sign: bool, result: Flagged) -> Flagged {
    let generate_nan = value.sign && !value.zero;
    if value.nan || generate_nan {
        Flagged::nan(generate_nan)
    } else if value.inf && !value.sign {
        Flagged::plain(Unpacked::inf(false))
    } else if value.zero {
        Flagged::plain(Unpacked::zero(sign))
    } else {
        result
    }
}

/// `sqrt_flagged` (`core/sqrt.h`), and `falseSqrt_flagged` for `fake`: the
/// rounder takes `noOverflow`, `noUnderflow` and `subnormalExact` set, and
/// `noSignificandOverflow` set for the true root under each mode other
/// than the directed rounding away from zero.
fn sqrt(mode: Mode, value: Unpacked, fake: bool, checks: bool) -> Flagged {
    check(checks, valid(value, checks));
    let root = if fake {
        false_sqrt_arithmetic(value, checks)
    } else {
        arithmetic_sqrt(value, checks)
    };
    let away = match mode {
        Mode::Rtp => !root.sign,
        Mode::Rtn => root.sign,
        Mode::Rne | Mode::Rna | Mode::Rtz => false,
    };
    let known = Known {
        no_overflow: true,
        no_underflow: true,
        exact: false,
        subnormal_exact: true,
        no_significand_overflow: !fake && !away,
    };
    let rounded = round(mode, root, known, 26, checks);
    let result = sqrt_special_cases(value, rounded.value.sign, rounded);
    check(checks, valid(result.value, checks));
    result
}

/// `arithmeticAdd` (`core/add.h`): the exact sum of `left` and `right`, or
/// of `left` and `-right` where `is_add` stays clear, for significands of
/// `precision` bits. The larger magnitude takes the sign; the smaller
/// operand shifts down by the difference of the exponents into a sticky
/// bit; a full cancellation gives the zero of the sign `RTN` takes. The
/// facts it hands the rounder: `noOverflow` for a subtraction,
/// `noUnderflow` and `subnormalExact` for every sum, `exact` for a
/// cancellation over a difference of 0 or 1, and `noSignificandOverflow`
/// for an addition over a difference of 0 and a subtraction over a
/// difference of 0 or 1.
fn arithmetic_add(
    mode: Mode,
    left: Unrounded,
    right: Unrounded,
    is_add: bool,
    precision: u32,
    checks: bool,
) -> (Unrounded, Known) {
    let effective_add = left.sign ^ right.sign ^ is_add;
    let left_is_max = left.exponent >= right.exponent;
    let left_larger = left_is_max
        && (left.exponent != right.exponent
            || left.significand >= right.significand);
    let (larger, smaller) = if left_larger {
        (left, right)
    } else {
        (right, left)
    };
    let sign = if left_larger {
        left.sign
    } else {
        !is_add ^ right.sign
    };
    let difference = larger
        .exponent
        .wrapping_sub(smaller.exponent)
        .cast_unsigned();
    let big = larger.significand >> 1;
    let small = sticky_shift(smaller.significand >> 1, difference);
    let sum = if effective_add {
        big.wrapping_add(small)
    } else {
        big.wrapping_sub(small)
    };
    let overflow = sum >> 63 == 1;
    let cancel = sum >> 62 == 0;
    let major_cancel = cancel && sum >> 61 & 1 == 0;
    let full_cancel = major_cancel && sum == 0;
    check(checks, !(effective_add && difference == 0) || overflow);
    check(
        checks,
        !overflow || (effective_add && difference <= precision),
    );
    check(checks, !cancel || !effective_add);
    check(checks, !major_cancel || difference <= 1);
    let result = if full_cancel {
        Unrounded {
            zero: true,
            sign: matches!(mode, Mode::Rtn),
            exponent: 0,
            significand: 1 << 63,
        }
    } else {
        let (significand, exponent) =
            normalise(sum, larger.exponent.wrapping_add(1));
        Unrounded {
            zero: false,
            sign,
            exponent,
            significand,
        }
    };
    let known = Known {
        no_overflow: !effective_add,
        no_underflow: true,
        exact: cancel && difference <= 1,
        subnormal_exact: true,
        no_significand_overflow: (effective_add && difference == 0)
            || (!effective_add && difference <= 1),
    };
    (result, known)
}

/// `addAdditionSpecialCasesComplete_flagged` (`core/add.h`): `right`, or
/// its negation for a subtraction, beside a zero `left`; `left_identity`
/// beside a zero `right`; the NaN of a NaN operand and of infinities of
/// opposite effective signs (`NV`); the infinity of an infinite operand;
/// the zero of two zeros, negative under `RTN` where either effective sign
/// stands negative and elsewhere where both do; and `sum` past them.
fn add_special_cases(
    mode: Mode,
    left: Unpacked,
    left_identity: Flagged,
    right: Unpacked,
    sum: Flagged,
    is_add: bool,
) -> Flagged {
    let either_nan = left.nan || right.nan;
    let both_infinity = left.inf && right.inf;
    let signs_match = left.sign == right.sign;
    let compatible_signs = is_add ^ !signs_match;
    let generates_nan = either_nan || (both_infinity && !compatible_signs);
    let generates_inf = (both_infinity && compatible_signs)
        || (left.inf && !right.inf)
        || (!left.inf && right.inf);
    let sign_of_inf = if left.inf {
        left.sign
    } else {
        is_add ^ !right.sign
    };
    let both_zero = left.zero && right.zero;
    let flip_right_sign = !is_add ^ right.sign;
    let sign_of_zero = if matches!(mode, Mode::Rtn) {
        left.sign || flip_right_sign
    } else {
        left.sign && flip_right_sign
    };
    let identity_left = !left.zero && right.zero;
    let identity_right = left.zero && !right.zero;
    if identity_right {
        Flagged::plain(if is_add || right.nan {
            right
        } else {
            Unpacked {
                sign: !right.sign,
                ..right
            }
        })
    } else if identity_left {
        left_identity
    } else if generates_nan {
        Flagged::nan(both_infinity && !compatible_signs)
    } else if generates_inf {
        Flagged::plain(Unpacked::inf(sign_of_inf))
    } else if both_zero {
        Flagged::plain(Unpacked::zero(sign_of_zero))
    } else {
        sum
    }
}

/// `add_flagged` (`core/add.h`): `left + right`, or `left - right` where
/// `is_add` stays clear.
fn add(
    mode: Mode,
    left: Unpacked,
    right: Unpacked,
    is_add: bool,
    checks: bool,
) -> Flagged {
    check(checks, valid(left, checks));
    check(checks, valid(right, checks));
    let (sum, known) =
        arithmetic_add(mode, widen(left), widen(right), is_add, 24, checks);
    check(
        checks,
        well_formed(sum, MIN_SUBNORMAL, MAX_NORMAL.wrapping_add(1)),
    );
    let rounded = round(mode, sum, known, 26, checks);
    let result = add_special_cases(
        mode,
        left,
        Flagged::plain(left),
        right,
        rounded,
        is_add,
    );
    check(checks, valid(result.value, checks));
    result
}

/// `fma_flagged` (`core/fma.h`): the exact product of `left` and `right`,
/// 48 bits, plus the addend under one rounding. The special cases of the
/// product stand first: `inf * 0` gives the NaN with `NV`, a zero product
/// beside an addend other than zero gives the addend, and an addend of zero
/// gives the product rounded alone with its own flags; the special cases of
/// the sum follow.
fn fma(
    mode: Mode,
    left: Unpacked,
    right: Unpacked,
    addend: Unpacked,
    checks: bool,
) -> Flagged {
    check(checks, valid(left, checks));
    check(checks, valid(right, checks));
    check(checks, valid(addend, checks));
    let product = arithmetic_multiply(left, right, checks);
    let lower = MIN_SUBNORMAL.wrapping_mul(2);
    let upper = MAX_NORMAL.wrapping_mul(2).wrapping_add(1);
    check(checks, well_formed(product, lower, upper));
    let (sum, _) =
        arithmetic_add(mode, product, widen(addend), true, 48, checks);
    check(checks, well_formed(sum, lower, upper));
    let rounded = round(mode, sum, Known::NONE, 50, checks);
    check(checks, valid(rounded.value, checks));
    let rounded_product = round(mode, product, Known::NONE, 48, checks);
    let full_product = multiply_special_cases(
        left,
        right,
        rounded_product.value.sign,
        rounded_product,
    );
    let product_class = multiply_special_cases(
        left,
        right,
        product.sign,
        Flagged::plain(Unpacked::number(false, 0, LEADING_ONE)),
    )
    .value;
    let result = if full_product.nv {
        Flagged::nan(true)
    } else {
        add_special_cases(
            mode,
            product_class,
            full_product,
            addend,
            rounded,
            true,
        )
    };
    check(checks, valid(result.value, checks));
    result
}

/// `ordering` (`core/compare.h`): `left < right`, or `left <= right` for
/// `equality`, both false beside a NaN, `-0` below `+0` under `equality`
/// alone.
fn ordering(
    left: Unpacked,
    right: Unpacked,
    equality: bool,
    checks: bool,
) -> bool {
    check(checks, valid(left, checks));
    check(checks, valid(right, checks));
    let neither_nan = !left.nan && !right.nan;
    let left_negative_inf = left.inf && left.sign;
    let left_positive_inf = left.inf && !left.sign;
    let right_negative_inf = right.inf && right.sign;
    let right_positive_inf = right.inf && !right.sign;
    let inf_case = (left_negative_inf && (equality || !right_negative_inf))
        || (right_positive_inf && (equality || !left_positive_inf))
        || (equality && left.inf && right.inf && left.sign == right.sign);
    let zero_case = (left.zero && !right.zero && !right.sign)
        || (right.zero && !left.zero && left.sign)
        || (equality && left.zero && right.zero);
    let normal_or_subnormal = !left.nan
        && !right.nan
        && !left.inf
        && !right.inf
        && !left.zero
        && !right.zero;
    let negative_less_than_positive =
        normal_or_subnormal && left.sign && !right.sign;
    let exponent_needed = normal_or_subnormal && left.sign == right.sign;
    let positive_case =
        !left.sign && !right.sign && left.exponent < right.exponent;
    let negative_case =
        left.sign && right.sign && left.exponent > right.exponent;
    let significand_needed = exponent_needed && left.exponent == right.exponent;
    let positive_equal_case =
        !left.sign && !right.sign && left.significand < right.significand;
    let negative_equal_case =
        left.sign && right.sign && left.significand > right.significand;
    let positive_equal_case_equal =
        !left.sign && !right.sign && left.significand <= right.significand;
    let negative_equal_case_equal =
        left.sign && right.sign && left.significand >= right.significand;
    if !normal_or_subnormal {
        neither_nan && (inf_case || zero_case)
    } else if !exponent_needed {
        negative_less_than_positive
    } else if !significand_needed {
        positive_case || negative_case
    } else if equality {
        positive_equal_case_equal || negative_equal_case_equal
    } else {
        positive_equal_case || negative_equal_case
    }
}

/// `min` and `max` (`core/compare.h`) with `zeroCase` the sign of `left`,
/// which sets `+0` above `-0` as IEEE 754-2019 does: the other operand
/// beside a NaN, and the lesser or the greater operand otherwise.
fn extreme(
    left: Unpacked,
    right: Unpacked,
    greater: bool,
    checks: bool,
) -> Unpacked {
    let ordered = ordering(left, right, left.sign, checks);
    if greater {
        if left.nan || ordered { right } else { left }
    } else if right.nan || ordered {
        left
    } else {
        right
    }
}

/// The operation `op` of `symfpu` under `mode`, the `make_op` of
/// `passes/cmds/symfpu.cc`.
fn operate(
    op: Op,
    mode: Mode,
    left: Unpacked,
    right: Unpacked,
    addend: Unpacked,
    checks: bool,
) -> Flagged {
    match op {
        Op::Sqrt => sqrt(mode, left, false, checks),
        Op::Add => add(mode, left, right, true, checks),
        Op::Sub => add(mode, left, right, false, checks),
        Op::Mul => multiply(mode, left, right, checks),
        Op::Div => divide(mode, left, right, false, checks),
        Op::Muladd => fma(mode, left, right, addend, checks),
        Op::Altdiv => divide(mode, left, right, true, checks),
        Op::Altsqrt => sqrt(mode, left, true, checks),
        Op::Min => Flagged::plain(extreme(left, right, false, checks)),
        Op::Max => Flagged::plain(extreme(left, right, true, checks)),
    }
}

/// The first item of `casez (rm)` over `5'bzzzz1`, `5'bzzz10`, `5'bzz100`,
/// `5'bz1000` and `5'b10000` that `rm` matches: the order of the
/// multiplexer chain `symfpu -rm DYN` writes over `rm[0]` to `rm[4]`.
fn casez(rm: u8) -> Option<Mode> {
    if rm & 1 == 1 {
        Some(Mode::Rne)
    } else if rm & 0b11 == 0b10 {
        Some(Mode::Rna)
    } else if rm & 0b111 == 0b100 {
        Some(Mode::Rtp)
    } else if rm & 0b1111 == 0b1000 {
        Some(Mode::Rtn)
    } else if rm & 0b1_1111 == 0b1_0000 {
        Some(Mode::Rtz)
    } else {
        None
    }
}

/// The module `symfpu` of `symfpu -op <op> -rm <rm>`, the mode `fixed` or
/// `None` for `DYN`, over the inputs `a`, `b`, `c` and `rm`; `checks` keeps
/// its `$assert` cells. A NaN operand whose bit 22 stays clear signals
/// `NV`, for each input the operation reads.
fn symfpu(
    op: Op,
    fixed: Option<Mode>,
    a: u32,
    b: u32,
    c: u32,
    rm: u8,
    checks: bool,
) -> Outputs {
    let left = unpack(a, checks);
    let right = unpack(b, checks);
    let addend = unpack(c, checks);
    let inputs = match op {
        Op::Sqrt | Op::Altsqrt => 1,
        Op::Muladd => 3,
        Op::Add
        | Op::Sub
        | Op::Mul
        | Op::Div
        | Op::Altdiv
        | Op::Min
        | Op::Max => 2,
    };
    let signals_invalid = (left.nan && a >> 22 & 1 == 0)
        || (right.nan && b >> 22 & 1 == 0 && inputs >= 2)
        || (addend.nan && c >> 22 & 1 == 0 && inputs >= 3);
    let result = match fixed {
        Some(mode) => operate(op, mode, left, right, addend, checks),
        None => {
            let rne = operate(op, Mode::Rne, left, right, addend, checks);
            let rna = operate(op, Mode::Rna, left, right, addend, checks);
            let rtp = operate(op, Mode::Rtp, left, right, addend, checks);
            let rtn = operate(op, Mode::Rtn, left, right, addend, checks);
            let rtz = operate(op, Mode::Rtz, left, right, addend, checks);
            match casez(rm) {
                Some(Mode::Rne) => rne,
                Some(Mode::Rna) => rna,
                Some(Mode::Rtp) => rtp,
                Some(Mode::Rtn) => rtn,
                Some(Mode::Rtz) => rtz,
                None => Flagged::nan(true),
            }
        }
    };
    Outputs {
        o: pack(result.value, checks),
        nv: result.nv || signals_invalid,
        dz: result.dz,
        of: result.of,
        uf: result.uf,
        nx: result.nx,
    }
}

/// The wires `edges` reads from one word `x`: `x_sign`, `x_unsigned`,
/// `x_exp`, `x_sig` and the classes over them, `x_qnan` a NaN whose bit 22
/// holds a one.
#[derive(Clone, Copy)]
struct Class {
    sign: bool,
    unsigned: u32,
    exp: u32,
    sig: u32,
    zero: bool,
    special: bool,
    inf: bool,
    nan: bool,
    qnan: bool,
    snan: bool,
    norm: bool,
    subnorm: bool,
    finite: bool,
}

/// The wires of [`Class`] over `value`.
fn class(value: u32) -> Class {
    let unsigned = value & 0x7fff_ffff;
    let exp = value >> 23 & 0xff;
    let sig = value & 0x7f_ffff;
    let special = exp == 0xff;
    let nan = special && sig != 0;
    let norm = exp > 0 && !special;
    let subnorm = exp == 0 && sig != 0;
    Class {
        sign: value >> 31 == 1,
        unsigned,
        exp,
        sig,
        zero: unsigned == 0,
        special,
        inf: special && sig == 0,
        nan,
        qnan: nan && sig >> 22 == 1,
        snan: nan && sig >> 22 == 0,
        norm,
        subnorm,
        finite: norm || subnorm,
    }
}

/// The module `edges` of `symfpu/edges.sv`, read with `-sv -formal` under
/// the macros `generate_mk.py` gives `op` and the mode macro of `fixed`
/// (`None` for `-DDYN`), through `chformal -remove -cover` and `chformal
/// -lower`, beside its instance of `symfpu` after `chformal -remove`: the
/// immediate assertions of its `always @*` block under `sat -set-assumes
/// -prove-asserts`.
fn edges(op: Op, fixed: Option<Mode>, a: u32, b: u32, c: u32, rm: u8) {
    let rm = rm & 0x1f;
    let out = symfpu(op, fixed, a, b, c, rm, false);
    let sqrts = matches!(op, Op::Sqrt | Op::Altsqrt);
    let divs = matches!(op, Op::Div | Op::Altdiv);
    let muls = matches!(op, Op::Mul | Op::Muladd);
    let addsub = matches!(op, Op::Add | Op::Sub);
    let adds = matches!(op, Op::Add | Op::Sub | Op::Muladd);
    let compares = matches!(op, Op::Min | Op::Max);
    let muladd = matches!(op, Op::Muladd);
    let mul = matches!(op, Op::Mul);
    let pos_max = 0x7f7f_ffff;
    let pos_inf = 0x7f80_0000;
    let neg_max = 0xff7f_ffff;
    let neg_inf = 0xff80_0000;
    let x = class(a);
    let y = class(b);
    let z = class(c);
    let o = class(out.o);
    // `a_qnan` alone asks for the payload `22'h0` below bit 22.
    let a_qnan = x.nan && x.sig == 0x40_0000;
    let o_clamped = o.unsigned == 0x7f7f_ffff;
    let o_unclamped = o.finite && !o_clamped;
    let o_ebmin = o.exp == 1 && o.sig == 0;
    // `$signed({1'b0, x_exp}) - 8'h7f` at 9 bits, and `>>> 1`.
    let a_sexp = x.exp.cast_signed().wrapping_sub(0x7f);
    let half_a_sexp = a_sexp >> 1;
    let o_sexp = o.exp.cast_signed().wrapping_sub(0x7f);
    let a_faux = 0b10 << 24 | u32::from(!x.subnorm) << 23 | x.sig;
    let b_faux = u32::from(!y.subnorm) << 23 | y.sig;
    let o_faux = a_faux.wrapping_sub(b_faux) & 0x3ff_ffff;
    let a_is_1 = a == 0x3f80_0000;
    let b_is_1 = b == 0x3f80_0000;
    let (use_lhs, lhs, rhs) = if muladd {
        (a_is_1 || b_is_1, if b_is_1 { x } else { y }, z)
    } else {
        (true, x, y)
    };
    let is_sub = if matches!(op, Op::Sub) {
        lhs.sign == rhs.sign
    } else {
        lhs.sign != rhs.sign
    };
    let lhs_dominates = lhs.exp > rhs.exp;
    let exp_diff = if lhs_dominates {
        lhs.exp.wrapping_sub(rhs.exp)
    } else {
        rhs.exp.wrapping_sub(lhs.exp)
    };
    let (round_p_001, round_p_011, round_n_001, round_n_011) = if mul {
        (
            false,
            a == 0x4040_0000 && b == 0x4000_0001,
            false,
            a == 0xc040_0000 && b == 0x4000_0001,
        )
    } else if matches!(op, Op::Add) {
        (
            a == 0x4c00_0000 && b == 0x4000_0000,
            a == 0x4c00_0001 && b == 0x4000_0000,
            a == 0xcc00_0000 && b == 0xc000_0000,
            a == 0xcc00_0001 && b == 0xc000_0000,
        )
    } else {
        (false, false, false, false)
    };
    let (rounded_100, rounded_010, rounded_000) = if mul {
        (0x40c0_0002, 0x40c0_0001, 0x40c0_0000)
    } else if matches!(op, Op::Add) {
        (0x4c00_0002, 0x4c00_0001, 0x4c00_0000)
    } else {
        (0, 0, 0)
    };
    let choose_max = matches!(op, Op::Max);
    let rm_rne = rm & 1 == 1;
    let rm_rna = rm & 0b11 == 0b10;
    let rm_rtp = rm & 0b111 == 0b100;
    let rm_rtn = rm & 0b1111 == 0b1000;
    let rm_rtz = rm == 0b1_0000;
    let c_muladd_turning = if rm_rne || rm_rna {
        z.sig <= 0x20_0000
    } else if rm_rtp {
        z.sig == 0
    } else if rm_rtn {
        z.sig < 0x40_0000
    } else {
        z.sig == 0
    };

    // The assumptions, each a constraint of `sat -set-assumes`.
    if (compares || divs || mul || addsub) && !z.zero {
        return;
    }
    let mode_holds = match fixed {
        Some(Mode::Rne) => rm_rne,
        Some(Mode::Rna) => rm_rna,
        Some(Mode::Rtp) => rm_rtp,
        Some(Mode::Rtn) => rm_rtn,
        Some(Mode::Rtz) => rm_rtz,
        None => rm != 0 && rm & rm.wrapping_sub(1) == 0,
    };
    if !mode_holds {
        return;
    }
    if sqrts && (!y.zero || !z.zero) {
        return;
    }

    if !compares {
        // An input NaN gives an output NaN and clears `DZ`, `OF`, `UF`
        // and `NX`.
        if x.nan || y.nan || z.nan {
            asserted(o.nan);
            asserted(!out.dz);
            asserted(!out.of);
            asserted(!out.uf);
            asserted(!out.nx);
        }
        // `NV` gives the quiet NaN.
        if out.nv {
            asserted(o.qnan);
        }
    }
    // A signalling NaN raises `NV`, and quiet NaN inputs leave it clear.
    if x.snan || y.snan {
        asserted(out.nv);
    }
    if a_qnan && y.qnan && z.qnan {
        asserted(!out.nv);
    }
    // `DZ` gives an infinity; `OF` and `UF` stand inexact; `UF` gives a
    // subnormal, a zero or `e^bmin`; an infinity beside a clear `OF` and a
    // subnormal beside a clear `UF` stand exact.
    if out.dz {
        asserted(o.inf);
    }
    if out.of {
        asserted(out.nx);
    }
    if out.uf {
        asserted(out.nx);
        asserted(o.subnorm || o.zero || o_ebmin);
    }
    if o.inf && !out.of {
        asserted(!out.nx);
    }
    if o.subnorm && !out.uf {
        asserted(!out.nx);
    }

    if compares {
        asserted(!out.of);
        asserted(!out.uf);
        asserted(!out.nx);
        asserted(!out.dz);
        if !x.nan && y.nan {
            asserted(out.o == a);
        } else if x.nan && !y.nan {
            asserted(out.o == b);
        } else if x.nan && y.nan {
            asserted(o.nan);
        } else {
            asserted(out.o == a || out.o == b);
            if x.inf {
                asserted(out.o == if x.sign == choose_max { b } else { a });
            }
            if y.inf {
                asserted(out.o == if y.sign == choose_max { a } else { b });
            }
        }
        if !x.special && !y.special {
            let other = if x.sign != y.sign {
                x.sign == choose_max
            } else if x.exp != y.exp {
                (x.exp > y.exp) ^ x.sign ^ choose_max
            } else {
                (x.sig > y.sig) ^ x.sign ^ choose_max
            };
            asserted(out.o == if other { b } else { a });
        }
    }

    if divs {
        // `DZ` exactly for a finite `a` over a zero `b`.
        asserted(out.dz == (x.finite && y.zero));
        // `0 / 0` and `inf / inf`.
        if (x.zero && y.zero) || (x.inf && y.inf) {
            asserted(out.nv);
        }
        // A quotient by a very small or a much smaller number overflows.
        if x.norm && x.exp > 0x80 && b == 0x0000_0001 {
            asserted(out.of);
        }
        if x.norm && y.finite && lhs_dominates && exp_diff > 0x80 {
            asserted(out.of);
        }
        // A quotient by a much larger number reaches the zero bias.
        if x.finite && y.norm && !lhs_dominates && exp_diff > 0x7f {
            asserted(o.exp == 0);
            if exp_diff > 0x95 {
                asserted(out.nx);
                asserted(out.uf || o.zero);
            }
        }
        // An exact value between the two `e^bmin` underflows into `e^bmin`.
        if x.unsigned == 0x0031_b7be && y.unsigned == 0x3ec6_def9 {
            asserted(out.uf);
        }
        if matches!(op, Op::Altdiv)
            && !out.nv
            && !out.nx
            && !x.special
            && y.finite
            && o.norm
        {
            let shifted = if o_faux >> 25 & 1 == 1 {
                o_faux >> 2
            } else {
                o_faux >> 1
            };
            asserted(o.sig == shifted & 0x7f_ffff);
        }
    }

    // An exact product between the two `e^bmin` underflows, and rounds to
    // `e^bmin` toward the infinity of its sign alone.
    if mul && x.unsigned == 0x0fff_fffd && y.unsigned == 0x3000_0001 {
        asserted(out.uf);
        asserted(o_ebmin == if o.sign { rm_rtn } else { rm_rtp });
    }

    if muls {
        if x.unsigned == 0x0fff_fffd && y.unsigned == 0x3000_0001 && z.subnorm {
            asserted(out.uf != (!z.sign ^ y.sign ^ x.sign));
        }
        // `0 * inf` and `inf * 0`.
        if (x.inf && y.zero) || (x.zero && y.inf) {
            asserted(out.nv);
        }
        // A very large product overflows.
        if x.unsigned == 0x7f40_0000 && y.unsigned == x.unsigned && !z.special {
            asserted(out.of);
        }
        // A small number times an even smaller one underflows.
        if x.norm && x.exp < 0x68 && y.subnorm && !z.special {
            asserted(out.nx);
            if muladd {
                asserted(
                    out.uf
                        || if z.zero {
                            o.zero
                        } else {
                            out.o == c
                                || out.o == c.wrapping_add(1)
                                || out.o == c.wrapping_sub(1)
                        },
                );
            } else {
                asserted(out.uf || o.zero);
                if o.zero {
                    asserted(o.sign == x.sign ^ y.sign);
                }
            }
        }
    }

    // An adder keeps `UF` clear: a subnormal sum stands exact.
    if addsub {
        asserted(!out.uf);
    }

    // The mode sets an overflow to the infinity or the greatest number.
    if out.of {
        match casez(rm) {
            Some(Mode::Rne | Mode::Rna) => asserted(o.inf),
            Some(Mode::Rtp) => asserted(out.o == pos_inf || out.o == neg_max),
            Some(Mode::Rtn) => asserted(out.o == pos_max || out.o == neg_inf),
            Some(Mode::Rtz) => asserted(out.o == pos_max || out.o == neg_max),
            None => {}
        }
    }

    // A directed mode reaches `e^bmin` and the infinity on its own side
    // alone, and `RTZ` stops at the least subnormal and the greatest normal
    // number.
    if out.uf && o_ebmin {
        asserted(rm_rne || rm_rna || if o.sign { rm_rtn } else { rm_rtp });
    }
    if out.of && o.inf {
        asserted(rm_rne || rm_rna || if o.sign { rm_rtn } else { rm_rtp });
    }

    // The rounding of two sums and two products at a tie or past it, one
    // value for each item of `casez (rm)`.
    let rounded = |values: [u32; 5]| {
        let value = match casez(rm) {
            Some(Mode::Rne) => values[0],
            Some(Mode::Rna) => values[1],
            Some(Mode::Rtp) => values[2],
            Some(Mode::Rtn) => values[3],
            Some(Mode::Rtz) => values[4],
            None => return,
        };
        asserted(o.unsigned == value);
    };
    if round_p_001 {
        rounded([
            rounded_000,
            rounded_010,
            rounded_010,
            rounded_000,
            rounded_000,
        ]);
    }
    if round_p_011 {
        rounded([
            rounded_100,
            rounded_100,
            rounded_100,
            rounded_010,
            rounded_010,
        ]);
    }
    if round_n_001 {
        rounded([
            rounded_000,
            rounded_010,
            rounded_000,
            rounded_010,
            rounded_000,
        ]);
    }
    if round_n_011 {
        rounded([
            rounded_100,
            rounded_100,
            rounded_010,
            rounded_100,
            rounded_010,
        ]);
    }

    if adds && use_lhs {
        // `inf - inf`.
        if lhs.inf && rhs.inf && is_sub {
            asserted(out.nv);
        }
        // A very large sum overflows.
        if lhs.unsigned == 0x7f40_0000
            && rhs.unsigned == lhs.unsigned
            && !is_sub
        {
            asserted(out.of);
        }
        // A difference of exponents past the significand stands inexact.
        if lhs.finite && rhs.finite && exp_diff > 24 {
            asserted(out.nx || out.of);
        }
        // A small difference of exponents over a low byte of zeros stands
        // exact.
        if !out.uf {
            if o_unclamped
                && lhs_dominates
                && exp_diff < 8
                && rhs.sig & 0xff == 0
                && lhs.sig & 0xff == 0
            {
                asserted(!out.nx);
            }
            if exp_diff == 0
                && !out.of
                && lhs.sig & 0xff == 0
                && rhs.sig & 0xff == 0
            {
                asserted(!out.nx);
            }
        }
        // A moderate difference of exponents over a low byte other than
        // zero stands inexact.
        if o.finite
            && lhs_dominates
            && exp_diff > 9
            && rhs.sig & 0xff != 0
            && lhs.sig & 0xff == 0
        {
            asserted(out.nx);
        }
    }

    if muladd {
        if (x.inf || y.inf)
            && !(x.nan || y.nan)
            && z.inf
            && (x.sign ^ y.sign ^ z.sign)
        {
            asserted(out.nv);
        }
        // A normal product whose sum overflows.
        if a == 0x5f40_0000 && b == a && c == 0x7f40_0000 {
            asserted(out.of);
        }
        // An overflowing product the addend brings back into range.
        if a == 0xc380_0001 && b == 0x7b80_0000 && !z.special {
            if z.sign || z.exp <= 0xe7 || (z.exp == 0xe8 && c_muladd_turning) {
                asserted(out.of);
            } else {
                asserted(!out.of);
            }
        }
    }

    if sqrts {
        asserted(!out.uf);
        asserted(!out.of);
        if x.sign {
            // A complex root raises `NV`.
            if x.norm || x.subnorm {
                asserted(out.nv);
            }
        } else if x.norm {
            // The root of a normal stands normal at half the exponent.
            asserted(o.norm);
            if rm_rtz {
                asserted(o_sexp == half_a_sexp);
            } else {
                asserted(
                    o_sexp == half_a_sexp
                        || o_sexp == half_a_sexp.wrapping_add(1),
                );
            }
            if matches!(op, Op::Altsqrt) && o_sexp == half_a_sexp {
                let low = o.sig & 0x3f_ffff;
                if out.nx {
                    asserted(x.sig & 1 == 1);
                    if rm_rtz || rm_rtn {
                        asserted(o.sig >> 22 == 1);
                        asserted(low == x.sig >> 1);
                    } else {
                        asserted((o.sig >> 22 == 1) != (x.sig == 0x7f_ffff));
                        if rm_rne && x.sig >> 1 & 1 == 0 {
                            asserted(low == x.sig >> 1);
                        } else {
                            asserted(
                                low == (x.sig >> 1).wrapping_add(1) & 0x3f_ffff,
                            );
                        }
                    }
                } else {
                    asserted(x.sig & 1 == 0);
                    asserted(o.sig >> 22 & 1 == x.sig & 1);
                    asserted(low == x.sig >> 1);
                }
            }
        } else if x.subnorm {
            // The root of a subnormal stands normal or exact.
            asserted(o.norm || !out.nx);
        }
    }
}

/// `symfpu/sqrt_<rm>_edges.ys`: `symfpu -op sqrt -rm <rm>` beside
/// `edges.sv` under `-DSQRT -DSQRTS -D<rm>`, the root of `a` under `assume
/// (b_zero)` and `assume (c_zero)`: `UF` and `OF` clear, `NV` for a number
/// below zero, the root of a normal a normal at half the exponent, one
/// above it at most (exactly half under `RTZ`), the root of a subnormal
/// normal or exact, beside the checks every operation shares. The first
/// `sat -prove-asserts -verify` holds the cells of each fixed mode, and the
/// second holds `edges` under each mode and under `$onehot(rm)`: each
/// script passes, so each body holds.
const _: () = {
    #[inline(never)]
    fn sqrt_dyn_edges(a: u32, b: u32, c: u32, rm: u8) {
        edges(Op::Sqrt, None, a, b, c, rm);
    }

    #[inline(never)]
    fn sqrt_rne_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Sqrt, Some(Mode::Rne), a, b, c, rm, true);
        edges(Op::Sqrt, Some(Mode::Rne), a, b, c, rm);
    }

    #[inline(never)]
    fn sqrt_rna_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Sqrt, Some(Mode::Rna), a, b, c, rm, true);
        edges(Op::Sqrt, Some(Mode::Rna), a, b, c, rm);
    }

    #[inline(never)]
    fn sqrt_rtp_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Sqrt, Some(Mode::Rtp), a, b, c, rm, true);
        edges(Op::Sqrt, Some(Mode::Rtp), a, b, c, rm);
    }

    #[inline(never)]
    fn sqrt_rtn_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Sqrt, Some(Mode::Rtn), a, b, c, rm, true);
        edges(Op::Sqrt, Some(Mode::Rtn), a, b, c, rm);
    }

    #[inline(never)]
    fn sqrt_rtz_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Sqrt, Some(Mode::Rtz), a, b, c, rm, true);
        edges(Op::Sqrt, Some(Mode::Rtz), a, b, c, rm);
    }

    pending!(
        sqrt_dyn_edges,
        sqrt_rne_edges,
        sqrt_rna_edges,
        sqrt_rtp_edges,
        sqrt_rtn_edges,
        sqrt_rtz_edges,
        => [Verilog]
    );
};

/// `symfpu/add_<rm>_edges.ys`: `symfpu -op add -rm <rm>` beside `edges.sv`
/// under `-DADD -DADDSUB -DADDS -D<rm>`, `a + b` under `assume (c_zero)`: no
/// `UF`, `NV` for `inf - inf`, `OF` for `32'h7f400000 + 32'h7f400000`, `NX`
/// or `OF` past a difference of 24 exponents, `NX` clear for a small
/// difference over a low byte of zeros and set for a moderate one over a
/// low byte other than zero, and the ties `32'h4c000000 + 32'h40000000` and
/// `32'h4c000001 + 32'h40000000` and their negations rounded by each mode
/// to `31'h4C000000`, `31'h4C000001` or `31'h4C000002`, beside the checks
/// every operation shares. Each script passes, so each body holds.
const _: () = {
    #[inline(never)]
    fn add_dyn_edges(a: u32, b: u32, c: u32, rm: u8) {
        edges(Op::Add, None, a, b, c, rm);
    }

    #[inline(never)]
    fn add_rne_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Add, Some(Mode::Rne), a, b, c, rm, true);
        edges(Op::Add, Some(Mode::Rne), a, b, c, rm);
    }

    #[inline(never)]
    fn add_rna_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Add, Some(Mode::Rna), a, b, c, rm, true);
        edges(Op::Add, Some(Mode::Rna), a, b, c, rm);
    }

    #[inline(never)]
    fn add_rtp_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Add, Some(Mode::Rtp), a, b, c, rm, true);
        edges(Op::Add, Some(Mode::Rtp), a, b, c, rm);
    }

    #[inline(never)]
    fn add_rtn_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Add, Some(Mode::Rtn), a, b, c, rm, true);
        edges(Op::Add, Some(Mode::Rtn), a, b, c, rm);
    }

    #[inline(never)]
    fn add_rtz_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Add, Some(Mode::Rtz), a, b, c, rm, true);
        edges(Op::Add, Some(Mode::Rtz), a, b, c, rm);
    }

    pending!(
        add_dyn_edges,
        add_rne_edges,
        add_rna_edges,
        add_rtp_edges,
        add_rtn_edges,
        add_rtz_edges,
        => [Verilog]
    );
};

/// `symfpu/sub_<rm>_edges.ys`: `symfpu -op sub -rm <rm>` beside `edges.sv`
/// under `-DSUB -DADDSUB -DADDS -D<rm>`, `a - b` under `assume (c_zero)`,
/// `is_sub` set for operands of one sign: the checks of the adder, its
/// ties aside, beside the checks every operation shares. Each script passes,
/// so each body holds.
const _: () = {
    #[inline(never)]
    fn sub_dyn_edges(a: u32, b: u32, c: u32, rm: u8) {
        edges(Op::Sub, None, a, b, c, rm);
    }

    #[inline(never)]
    fn sub_rne_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Sub, Some(Mode::Rne), a, b, c, rm, true);
        edges(Op::Sub, Some(Mode::Rne), a, b, c, rm);
    }

    #[inline(never)]
    fn sub_rna_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Sub, Some(Mode::Rna), a, b, c, rm, true);
        edges(Op::Sub, Some(Mode::Rna), a, b, c, rm);
    }

    #[inline(never)]
    fn sub_rtp_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Sub, Some(Mode::Rtp), a, b, c, rm, true);
        edges(Op::Sub, Some(Mode::Rtp), a, b, c, rm);
    }

    #[inline(never)]
    fn sub_rtn_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Sub, Some(Mode::Rtn), a, b, c, rm, true);
        edges(Op::Sub, Some(Mode::Rtn), a, b, c, rm);
    }

    #[inline(never)]
    fn sub_rtz_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Sub, Some(Mode::Rtz), a, b, c, rm, true);
        edges(Op::Sub, Some(Mode::Rtz), a, b, c, rm);
    }

    pending!(
        sub_dyn_edges,
        sub_rne_edges,
        sub_rna_edges,
        sub_rtp_edges,
        sub_rtn_edges,
        sub_rtz_edges,
        => [Verilog]
    );
};

/// `symfpu/mul_<rm>_edges.ys`: `symfpu -op mul -rm <rm>` beside `edges.sv`
/// under `-DMUL -DMULS -D<rm>`, `a * b` under `assume (c_zero)`: `UF` for
/// `31'h0ffffffd * 31'h30000001`, an exact product just below `e^bmin`
/// that rounds to `e^bmin` toward the infinity of its sign alone, `NV` for
/// `0 * inf`, `OF` for `31'h7f400000 * 31'h7f400000`, `NX` and `UF` or a
/// zero of the sign of the product for a normal below `8'h68` times a
/// subnormal, and the products `32'h40400000 * 32'h40000001` and its
/// negation rounded by each mode to `31'h40C00001` or `31'h40C00002`,
/// beside the checks every operation shares. Each script passes, so each
/// body holds.
const _: () = {
    #[inline(never)]
    fn mul_dyn_edges(a: u32, b: u32, c: u32, rm: u8) {
        edges(Op::Mul, None, a, b, c, rm);
    }

    #[inline(never)]
    fn mul_rne_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Mul, Some(Mode::Rne), a, b, c, rm, true);
        edges(Op::Mul, Some(Mode::Rne), a, b, c, rm);
    }

    #[inline(never)]
    fn mul_rna_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Mul, Some(Mode::Rna), a, b, c, rm, true);
        edges(Op::Mul, Some(Mode::Rna), a, b, c, rm);
    }

    #[inline(never)]
    fn mul_rtp_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Mul, Some(Mode::Rtp), a, b, c, rm, true);
        edges(Op::Mul, Some(Mode::Rtp), a, b, c, rm);
    }

    #[inline(never)]
    fn mul_rtn_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Mul, Some(Mode::Rtn), a, b, c, rm, true);
        edges(Op::Mul, Some(Mode::Rtn), a, b, c, rm);
    }

    #[inline(never)]
    fn mul_rtz_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Mul, Some(Mode::Rtz), a, b, c, rm, true);
        edges(Op::Mul, Some(Mode::Rtz), a, b, c, rm);
    }

    pending!(
        mul_dyn_edges,
        mul_rne_edges,
        mul_rna_edges,
        mul_rtp_edges,
        mul_rtn_edges,
        mul_rtz_edges,
        => [Verilog]
    );
};

/// `symfpu/div_<rm>_edges.ys`: `symfpu -op div -rm <rm>` beside `edges.sv`
/// under `-DDIV -DDIVS -D<rm>`, `a / b` under `assume (c_zero)`: `DZ`
/// exactly for a finite `a` over a zero `b`, `NV` for `0 / 0` and `inf /
/// inf`, `OF` over `32'h00000001` and over a divisor more than `8'h80`
/// exponents smaller, the zero exponent under a divisor more than `8'h7f`
/// exponents larger with `NX` and `UF` or zero past `8'h95`, and `UF` for
/// `31'h0031b7be / 31'h3ec6def9`, beside the checks every operation shares.
/// Each script passes, so each body holds.
const _: () = {
    #[inline(never)]
    fn div_dyn_edges(a: u32, b: u32, c: u32, rm: u8) {
        edges(Op::Div, None, a, b, c, rm);
    }

    #[inline(never)]
    fn div_rne_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Div, Some(Mode::Rne), a, b, c, rm, true);
        edges(Op::Div, Some(Mode::Rne), a, b, c, rm);
    }

    #[inline(never)]
    fn div_rna_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Div, Some(Mode::Rna), a, b, c, rm, true);
        edges(Op::Div, Some(Mode::Rna), a, b, c, rm);
    }

    #[inline(never)]
    fn div_rtp_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Div, Some(Mode::Rtp), a, b, c, rm, true);
        edges(Op::Div, Some(Mode::Rtp), a, b, c, rm);
    }

    #[inline(never)]
    fn div_rtn_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Div, Some(Mode::Rtn), a, b, c, rm, true);
        edges(Op::Div, Some(Mode::Rtn), a, b, c, rm);
    }

    #[inline(never)]
    fn div_rtz_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Div, Some(Mode::Rtz), a, b, c, rm, true);
        edges(Op::Div, Some(Mode::Rtz), a, b, c, rm);
    }

    pending!(
        div_dyn_edges,
        div_rne_edges,
        div_rna_edges,
        div_rtp_edges,
        div_rtn_edges,
        div_rtz_edges,
        => [Verilog]
    );
};

/// `symfpu/muladd_<rm>_edges.ys`: `symfpu -op muladd -rm <rm>` beside
/// `edges.sv` under `-DMULADD -DMULS -DADDS -D<rm>`, `a * b + c` under one
/// rounding: the checks of the multiplier over `c`, a product just below
/// `e^bmin` plus a subnormal `c` underflowing exactly for a `c` of the
/// other sign, the checks of the adder over `a` or `b` times `1.0` plus
/// `c`, `NV` for an infinite product beside an infinite `c` of the other
/// sign, `OF` for `32'h5f400000 * 32'h5f400000 + 32'h7f400000`, and the
/// product `32'hc3800001 * 32'h7b800000` past the range, which a positive
/// `c` above the turning exponent `8'he8` brings back into range, beside
/// the checks every operation shares. Each script passes, so each body
/// holds.
const _: () = {
    #[inline(never)]
    fn muladd_dyn_edges(a: u32, b: u32, c: u32, rm: u8) {
        edges(Op::Muladd, None, a, b, c, rm);
    }

    #[inline(never)]
    fn muladd_rne_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Muladd, Some(Mode::Rne), a, b, c, rm, true);
        edges(Op::Muladd, Some(Mode::Rne), a, b, c, rm);
    }

    #[inline(never)]
    fn muladd_rna_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Muladd, Some(Mode::Rna), a, b, c, rm, true);
        edges(Op::Muladd, Some(Mode::Rna), a, b, c, rm);
    }

    #[inline(never)]
    fn muladd_rtp_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Muladd, Some(Mode::Rtp), a, b, c, rm, true);
        edges(Op::Muladd, Some(Mode::Rtp), a, b, c, rm);
    }

    #[inline(never)]
    fn muladd_rtn_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Muladd, Some(Mode::Rtn), a, b, c, rm, true);
        edges(Op::Muladd, Some(Mode::Rtn), a, b, c, rm);
    }

    #[inline(never)]
    fn muladd_rtz_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Muladd, Some(Mode::Rtz), a, b, c, rm, true);
        edges(Op::Muladd, Some(Mode::Rtz), a, b, c, rm);
    }

    pending!(
        muladd_dyn_edges,
        muladd_rne_edges,
        muladd_rna_edges,
        muladd_rtp_edges,
        muladd_rtn_edges,
        muladd_rtz_edges,
        => [Verilog]
    );
};

/// `symfpu/altdiv_<rm>_edges.ys`: `symfpu -op altdiv -rm <rm>` beside
/// `edges.sv` under `-DALTDIV -DDIVS -D<rm>`, `falseDivide_flagged` with
/// `denorm` under `assume (c_zero)`: the checks of the divider, and an
/// exact normal quotient of a finite `a` whose significand stands `o_faux
/// = a_faux - b_faux` aligned to its top bit, beside the checks every
/// operation shares. Each script passes, so each body holds.
const _: () = {
    #[inline(never)]
    fn altdiv_dyn_edges(a: u32, b: u32, c: u32, rm: u8) {
        edges(Op::Altdiv, None, a, b, c, rm);
    }

    #[inline(never)]
    fn altdiv_rne_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Altdiv, Some(Mode::Rne), a, b, c, rm, true);
        edges(Op::Altdiv, Some(Mode::Rne), a, b, c, rm);
    }

    #[inline(never)]
    fn altdiv_rna_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Altdiv, Some(Mode::Rna), a, b, c, rm, true);
        edges(Op::Altdiv, Some(Mode::Rna), a, b, c, rm);
    }

    #[inline(never)]
    fn altdiv_rtp_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Altdiv, Some(Mode::Rtp), a, b, c, rm, true);
        edges(Op::Altdiv, Some(Mode::Rtp), a, b, c, rm);
    }

    #[inline(never)]
    fn altdiv_rtn_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Altdiv, Some(Mode::Rtn), a, b, c, rm, true);
        edges(Op::Altdiv, Some(Mode::Rtn), a, b, c, rm);
    }

    #[inline(never)]
    fn altdiv_rtz_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Altdiv, Some(Mode::Rtz), a, b, c, rm, true);
        edges(Op::Altdiv, Some(Mode::Rtz), a, b, c, rm);
    }

    pending!(
        altdiv_dyn_edges,
        altdiv_rne_edges,
        altdiv_rna_edges,
        altdiv_rtp_edges,
        altdiv_rtn_edges,
        altdiv_rtz_edges,
        => [Verilog]
    );
};

/// `symfpu/altsqrt_<rm>_edges.ys`: `symfpu -op altsqrt -rm <rm>` beside
/// `edges.sv` under `-DALTSQRT -DSQRTS -D<rm>`, `falseSqrt_flagged`: the
/// checks of the root, and at half the exponent a significand that keeps
/// `a_sig >> 1` below the lowest bit of `a_sig`, rounded up under `RNE`
/// for an odd `a_sig[1]` and under `RNA` and `RTP`, beside the checks
/// every operation shares. Each script passes, so each body holds.
const _: () = {
    #[inline(never)]
    fn altsqrt_dyn_edges(a: u32, b: u32, c: u32, rm: u8) {
        edges(Op::Altsqrt, None, a, b, c, rm);
    }

    #[inline(never)]
    fn altsqrt_rne_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Altsqrt, Some(Mode::Rne), a, b, c, rm, true);
        edges(Op::Altsqrt, Some(Mode::Rne), a, b, c, rm);
    }

    #[inline(never)]
    fn altsqrt_rna_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Altsqrt, Some(Mode::Rna), a, b, c, rm, true);
        edges(Op::Altsqrt, Some(Mode::Rna), a, b, c, rm);
    }

    #[inline(never)]
    fn altsqrt_rtp_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Altsqrt, Some(Mode::Rtp), a, b, c, rm, true);
        edges(Op::Altsqrt, Some(Mode::Rtp), a, b, c, rm);
    }

    #[inline(never)]
    fn altsqrt_rtn_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Altsqrt, Some(Mode::Rtn), a, b, c, rm, true);
        edges(Op::Altsqrt, Some(Mode::Rtn), a, b, c, rm);
    }

    #[inline(never)]
    fn altsqrt_rtz_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Altsqrt, Some(Mode::Rtz), a, b, c, rm, true);
        edges(Op::Altsqrt, Some(Mode::Rtz), a, b, c, rm);
    }

    pending!(
        altsqrt_dyn_edges,
        altsqrt_rne_edges,
        altsqrt_rna_edges,
        altsqrt_rtp_edges,
        altsqrt_rtn_edges,
        altsqrt_rtz_edges,
        => [Verilog]
    );
};

/// `symfpu/min_DYN_edges.ys` and `symfpu/max_DYN_edges.ys`: `symfpu -op
/// min -rm DYN` and `symfpu -op max -rm DYN`, whose operations stand apart
/// from the mode, so the scripts run the first `sat -prove-asserts -verify`
/// over `DYN` alone, beside `edges.sv` under `-DMIN -DCOMPARES -DDYN` and
/// `-DMAX -DCOMPARES -DDYN` under `assume (c_zero)`: `OF`, `UF`, `NX` and
/// `DZ` clear, the other
/// operand beside one NaN, a NaN beside two, one of the operands
/// otherwise, the finite operand beside an infinity on the side
/// `choose_max` leaves, and the order of the signs, the exponents and the
/// significands of two operands short of the special exponent, `-0` below
/// `+0`. Each script passes, so each body holds.
const _: () = {
    #[inline(never)]
    fn min_dyn_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Min, None, a, b, c, rm, true);
        edges(Op::Min, None, a, b, c, rm);
    }

    #[inline(never)]
    fn max_dyn_edges(a: u32, b: u32, c: u32, rm: u8) {
        symfpu(Op::Max, None, a, b, c, rm, true);
        edges(Op::Max, None, a, b, c, rm);
    }

    pending!(min_dyn_edges, max_dyn_edges => [Verilog]);
};
