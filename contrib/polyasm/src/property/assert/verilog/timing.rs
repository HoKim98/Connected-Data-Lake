//! Timing: the delays of continuous assignments, gate primitives, nets and
//! procedural statements, in single, rise and fall, and minimum, typical
//! and maximum forms, the time units of delay constants, the `specify`
//! blocks with their path delays, conditions, `ifnone` and timing checks,
//! and the `specparam` declarations, all of which Yosys leaves out of the
//! logic it builds (plain `read_verilog`) or keeps as the
//! `$specify2`, `$specify3` and `$specrule` cells beside it (`-specify`),
//! each design the logic the machine spells with every delay left out.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/specify.v`: `test_specify`.
//! - `verilog/delay_mintypmax.ys`: its thirteen designs `test`.
//! - `verilog/delay_risefall.ys`: its thirteen designs `test`.
//! - `verilog/delay_time_scale.ys`: `top`.
//! - `verilog/specify-ifnone.ys`: `dut1`, `dut2`.
//! - `various/specify.ys` (`specify.v`): `test`, `test2`, `issue01144`, `test3`
//!   to `test6`, and `test7` with the black box `test7_sub`.
//! - `various/bug1614.ys`: `testcase`; `various/sta.ys`: its five designs `top`
//!   with `buffer` and `const0`; `various/timeest.ys`: `top`, `top2`.
//!
//! A delay, a `specify` block and a `specparam` read as nothing, and a
//! process that waits on a delay alone (`always #10`) reads as one
//! evaluation of its body.

use super::*;

/// `simple/specify.v:1`, `test_specify`: the `specparam a=1`, an empty
/// `specify` block, a block of path delays `(A => B)`, `(A- => B)` and `(A+
/// => B)` of one, two, three, six and twelve values, and a block of
/// `specparam c=1:2:3`; the output `B` stays undriven. Yosys synthesizes the
/// module and the netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn test_specify(_a: bool) -> bool {
        false
    }

    holds!(test_specify => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its first design `test`: `assign #(12.5 : 14.5
/// : 20) y = ^(a ? b : c)` over the one-bit `a`, the signed 2-bit `b` and the
/// signed 3-bit `c`: the select reads at 3 bits and signed, its two signed
/// operands extending `b` with its sign, and the reduction reads the 3 bits.
/// Yosys leaves every delay, of minimum, typical and maximum values, out of the
/// logic, and `logger -expect-no-warnings` reads it with zero warnings:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool, b: u8, c: u8) -> bool {
        let b = ((b << 6).cast_signed() >> 6).cast_unsigned() & 0b111;
        let c = c & 0b111;
        let selected = if a { b } else { c };
        selected.count_ones() % 2 == 1
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its second design `test`: `assign #(20:20:25)
/// x = a + b, y = b + c, z = c + d` over 8-bit operands, three assignments
/// under one delay. Yosys leaves every delay, of minimum, typical and maximum
/// values, out of the logic, and `logger -expect-no-warnings` reads it with
/// zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8, c: u8, d: u8) -> (u8, u8, u8) {
        (a.wrapping_add(b), b.wrapping_add(c), c.wrapping_add(d))
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its third design `test`: `assign #(20:20:25,
/// 40:45:50, 60:65:75) x = a + b, y = b + c, z = c + d` over 8-bit
/// operands, three assignments under one delay. Yosys
/// leaves every delay, of minimum, typical and maximum values, out of the
/// logic, and `logger -expect-no-warnings` reads it with zero warnings:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8, c: u8, d: u8) -> (u8, u8, u8) {
        (a.wrapping_add(b), b.wrapping_add(c), c.wrapping_add(d))
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its fourth design `test`: `assign
/// #(TIME_STEP:TIME_STEP:TIME_STEP) y = (a >> b) >>> c` with the localparam
/// `TIME_STEP` 0.011, the signed 4-bit `a` extending with its sign into the 6
/// bits of `y`, `>>` filling zeros and `>>>` the sign of the signed `a >> b`,
/// each amount read unsigned. Yosys
/// leaves every delay, of minimum, typical and maximum values, out of the
/// logic, and `logger -expect-no-warnings` reads it with zero warnings:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8, c: u8) -> u8 {
        let a = ((a << 4).cast_signed() >> 4).cast_unsigned() & 0x3F;
        let shifted = a.checked_shr(u32::from(b & 0b11)).unwrap_or(0);
        let signed = (shifted << 2).cast_signed() >> 2;
        let filled = if signed < 0 { -1 } else { 0 };
        signed
            .checked_shr(u32::from(c & 0b11))
            .unwrap_or(filled)
            .cast_unsigned()
            & 0x3F
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its fifth design `test`: the gate primitive
/// `and #(1:2:3, 4:5:6) and_gate (o, a, b)` and the wire `x` declared with
/// `#(1:2:3, 4:5:6, 7:8:9)`, both driving `o`, over the undriven `a`, `b` and
/// `x`, in a module of zero ports. Yosys
/// leaves every delay, of minimum, typical and maximum values, out of the
/// logic, and `logger -expect-no-warnings` reads it with zero warnings:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn test() {
        let (a, b, x) = (false, false, false);
        let and_gate = a & b;
        let _o = and_gate & x;
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its sixth design `test`: the gate primitive
/// `and #(0:TIME_TYP:2) and_gate (o, a, b)` and the wire `x` declared with
/// `#(2:TIME_TYP:4)`, both driving `o`, over the undriven `a`, `b` and
/// `x`, in a module of zero ports. Yosys
/// leaves every delay, of minimum, typical and maximum values, out of the
/// logic, and `logger -expect-no-warnings` reads it with zero warnings:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn test() {
        let (a, b, x) = (false, false, false);
        let and_gate = a & b;
        let _o = and_gate & x;
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its seventh design `test`: `assign #(15:20:30)
/// c = (en) ? a : 1'bz`, whose `z` reads as zero, beside the unread 16-bit
/// `add0_res = a + b`; `logger -expect warning "Yosys has only limited support
/// for tri-state logic at the moment."` expects the one warning. Yosys
/// leaves every delay, of minimum, typical and maximum values, out of the
/// logic, and the read passes with that warning: the design holds.
const _: () = {
    #[inline(never)]
    fn test(en: bool, a: bool, b: bool) -> bool {
        let _add0_res = u16::from(a).wrapping_add(u16::from(b));
        if en { a } else { false }
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its eighth design `test`: the latch `o =
/// #(t_min : t : t_max, t_min : t : t_max) ~d` under `en` in an `always @*`
/// process, its delays given by inputs. Yosys
/// leaves every delay, of minimum, typical and maximum values, out of the
/// logic, and `logger -expect-no-warnings` reads it with zero warnings:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn test(
        en: bool,
        d: bool,
        _t_min: bool,
        _t: bool,
        _t_max: bool,
        o: bool,
    ) -> bool {
        if en { !d } else { o }
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its ninth design `test`: the arbiter of two
/// requests over the one-hot states `IDLE`, `GNT0` and `GNT1` with the
/// parameters `DELAY_RISE`, `DELAY_FALL` and `DELAY_Z`, every assignment of its
/// next-state process, its state process and its output process carrying a
/// delay (`#(DELAY_RISE-1 : DELAY_RISE : DELAY_RISE+1)` to `#(10:10:15,
/// 20:25:25)`). Yosys leaves every delay, of minimum, typical and maximum
/// values, out of the logic, and `logger -expect-no-warnings` reads it with
/// zero warnings: the design holds.
const _: () = {
    const IDLE: u8 = 0b001;
    const GNT0: u8 = 0b010;
    const GNT1: u8 = 0b100;

    #[inline(never)]
    fn test(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: u8,
    ) -> (u8, bool, bool) {
        let next_state = match state {
            IDLE => {
                if req_0 {
                    GNT0
                } else if req_1 {
                    GNT1
                } else {
                    IDLE
                }
            }
            GNT0 => {
                if req_0 {
                    GNT0
                } else {
                    IDLE
                }
            }
            GNT1 => {
                if req_1 {
                    GNT1
                } else {
                    IDLE
                }
            }
            _ => IDLE,
        };
        if reset {
            return (IDLE, false, false);
        }
        let (gnt_0, gnt_1) = match state {
            IDLE => (false, false),
            GNT0 => (true, false),
            GNT1 => (false, true),
            _ => (false, false),
        };
        (next_state, gnt_0, gnt_1)
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its tenth design `test`: the register `q` of a
/// module of zero ports, written `q = 1` and then, after `#(1:2:2)`, `q = 0` in
/// an `initial` block, so `q` starts at 0. Yosys leaves every delay, of
/// minimum, typical and maximum values, out of the logic, and `logger
/// -expect-no-warnings` reads it with zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test() {
        let _q = false;
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its eleventh design `test`: the parameter
/// `hyst` 16 and the output register `out`, initially 0, written in an `always
/// #(updatePeriod-5:updatePeriod:updatePeriod+5)` process: 0 under `rst`, 1
/// where `inA[0] > inA[1]`, and 0 where `inA[0] < inA[1] - hyst`, a comparison
/// at 32 bits unsigned since `inA[1]` is unsigned; `inA` is declared `[0:1]`,
/// so `inA[0]` is its high bit with the real parameter `updatePeriod` 100.0.
/// Yosys leaves every delay, of minimum, typical and maximum values, out of the
/// logic, and `logger -expect-no-warnings` reads it with zero warnings:
/// the design holds.
const _: () = {
    const HYST: u32 = 16;

    #[inline(never)]
    fn test(in_a: u8, rst: bool, out: bool) -> bool {
        let in_a_0 = in_a >> 1 & 1;
        let in_a_1 = in_a & 1;
        if rst {
            false
        } else if in_a_0 > in_a_1 {
            true
        } else if u32::from(in_a_0) < u32::from(in_a_1).wrapping_sub(HYST) {
            false
        } else {
            out
        }
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its twelfth design `test`: the register `clk`
/// of a module of zero ports, initially `1'b0` and written `clk = ~clk` in an
/// `always` process (`#(100:180:230)`). Yosys leaves every delay, of minimum,
/// typical and maximum values, out of the logic, and `logger
/// -expect-no-warnings` reads it with zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test(clk: bool) -> bool {
        !clk
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_mintypmax.ys`, its thirteenth design `test`: the register
/// `clk` of a module of zero ports, initially `1'b0` and written `always clk =
/// #(100:180:230, 100:180:230) ~clk`, beside the task `t_test`, which
/// writes the undeclared `sig_036_A`, `sig_036_B` and `sig_036_S` under
/// delays and which nothing calls. Yosys
/// leaves every delay, of minimum, typical and maximum values, out of the
/// logic, and `logger -expect-no-warnings` reads it with zero warnings:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn test(clk: bool) -> bool {
        !clk
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its first design `test`: `assign #(12.5, 14.5)
/// y = ^(a ? b : c)` over the one-bit `a`, the signed 2-bit `b` and the signed
/// 3-bit `c`: the select reads at 3 bits and signed, its two signed operands
/// extending `b` with its sign, and the reduction reads the 3 bits. Yosys
/// leaves every delay, of rise, fall and turn-off values, out of the logic, and
/// `logger -expect-no-warnings` reads it with zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool, b: u8, c: u8) -> bool {
        let b = ((b << 6).cast_signed() >> 6).cast_unsigned() & 0b111;
        let c = c & 0b111;
        let selected = if a { b } else { c };
        selected.count_ones() % 2 == 1
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its second design `test`: `assign #(20, 20, 25)
/// x = a + b, y = b + c, z = c + d` over 8-bit operands, three assignments
/// under one delay. Yosys leaves every delay, of rise, fall and turn-off
/// values, out of the logic, and `logger -expect-no-warnings` reads it with
/// zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8, c: u8, d: u8) -> (u8, u8, u8) {
        (a.wrapping_add(b), b.wrapping_add(c), c.wrapping_add(d))
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its third design `test`: `assign #(TIME_STEP,
/// TIME_STEP, TIME_STEP) y = (a >> b) >>> c` with the localparam `TIME_STEP`
/// 0.011, the signed 4-bit `a` extending with its sign into the 6 bits of
/// `y`, `>>` filling zeros and `>>>` the sign of the signed `a >> b`, each
/// amount read unsigned. Yosys
/// leaves every delay, of rise, fall and turn-off values, out of the logic, and
/// `logger -expect-no-warnings` reads it with zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8, c: u8) -> u8 {
        let a = ((a << 4).cast_signed() >> 4).cast_unsigned() & 0x3F;
        let shifted = a.checked_shr(u32::from(b & 0b11)).unwrap_or(0);
        let signed = (shifted << 2).cast_signed() >> 2;
        let filled = if signed < 0 { -1 } else { 0 };
        signed
            .checked_shr(u32::from(c & 0b11))
            .unwrap_or(filled)
            .cast_unsigned()
            & 0x3F
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its fourth design `test`: the gate primitive
/// `and #(TIME_STEP, 2) and_gate (o, a, b)` and the wire `x` declared with
/// `#(0, TIME_STEP, TIME_STEP)`, both driving `o`, over the undriven `a`, `b`
/// and `x`, in a module of zero ports. Yosys
/// leaves every delay, of rise, fall and turn-off values, out of the logic, and
/// `logger -expect-no-warnings` reads it with zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test() {
        let (a, b, x) = (false, false, false);
        let and_gate = a & b;
        let _o = and_gate & x;
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its fifth design `test`: `assign #(3, 3) c =
/// (en) ? a : 1'bz`, whose `z` reads as zero, beside the unread 16-bit
/// `add0_res = a + b`; `logger -expect warning "Yosys has only limited support
/// for tri-state logic at the moment."` expects the one warning. Yosys
/// leaves every delay, of rise, fall and turn-off values, out of the logic, and
/// the read passes with that warning: the design holds.
const _: () = {
    #[inline(never)]
    fn test(en: bool, a: bool, b: bool) -> bool {
        let _add0_res = u16::from(a).wrapping_add(u16::from(b));
        if en { a } else { false }
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its sixth design `test`: the latch `o =
/// #(t_rise, t_fall, 50) ~d` under `en` in an `always @*` process, its
/// delays given by inputs. Yosys
/// leaves every delay, of rise, fall and turn-off values, out of the logic, and
/// `logger -expect-no-warnings` reads it with zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test(en: bool, d: bool, _t_rise: bool, _t_fall: bool, o: bool) -> bool {
        if en { !d } else { o }
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its seventh design `test`: the arbiter of two
/// requests over the one-hot states `IDLE`, `GNT0` and `GNT1` with the
/// parameters `DELAY_RISE`, `DELAY_FALL` and `DELAY_Z`, every assignment of its
/// next-state process, its state process and its output process carrying a
/// delay (`#(DELAY_RISE * 2)` to `#(1, 3)`). Yosys leaves every delay, of rise,
/// fall and turn-off values, out of the logic, and `logger -expect-no-warnings`
/// reads it with zero warnings: the design holds.
const _: () = {
    const IDLE: u8 = 0b001;
    const GNT0: u8 = 0b010;
    const GNT1: u8 = 0b100;

    #[inline(never)]
    fn test(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: u8,
    ) -> (u8, bool, bool) {
        let next_state = match state {
            IDLE => {
                if req_0 {
                    GNT0
                } else if req_1 {
                    GNT1
                } else {
                    IDLE
                }
            }
            GNT0 => {
                if req_0 {
                    GNT0
                } else {
                    IDLE
                }
            }
            GNT1 => {
                if req_1 {
                    GNT1
                } else {
                    IDLE
                }
            }
            _ => IDLE,
        };
        if reset {
            return (IDLE, false, false);
        }
        let (gnt_0, gnt_1) = match state {
            IDLE => (false, false),
            GNT0 => (true, false),
            GNT1 => (false, true),
            _ => (false, false),
        };
        (next_state, gnt_0, gnt_1)
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its eighth design `test`: the register `q` of a
/// module of zero ports, written `q = 1` after `#(1,2)` in an `initial` block,
/// so `q` starts at 1. Yosys leaves every delay, of rise, fall and turn-off
/// values, out of the logic, and `logger -expect-no-warnings` reads it with
/// zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test() {
        let _q = true;
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its ninth design `test`: the parameter `hyst`
/// 16 and the output register `out`, initially 0, written in an `always
/// #updatePeriod` process: 0 under `rst`, 1 where `inA[0] > inA[1]`, and 0
/// where `inA[0] < inA[1] - hyst`, a comparison at 32 bits unsigned since
/// `inA[1]` is unsigned; `inA` is declared `[0:1]`, so `inA[0]` is its high bit
/// with the real parameter `updatePeriod` 100.0. Yosys leaves every delay, of
/// rise, fall and turn-off values, out of the logic, and `logger
/// -expect-no-warnings` reads it with zero warnings: the design holds.
const _: () = {
    const HYST: u32 = 16;

    #[inline(never)]
    fn test(in_a: u8, rst: bool, out: bool) -> bool {
        let in_a_0 = in_a >> 1 & 1;
        let in_a_1 = in_a & 1;
        if rst {
            false
        } else if in_a_0 > in_a_1 {
            true
        } else if u32::from(in_a_0) < u32::from(in_a_1).wrapping_sub(HYST) {
            false
        } else {
            out
        }
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its tenth design `test`: the parameter `hyst`
/// 16 and the output register `out`, initially 0, written in an `always
/// #updatePeriod` process: 0 under `rst`, 1 where `inA[0] > inA[1]`, and 0
/// where `inA[0] < inA[1] - hyst`, a comparison at 32 bits unsigned since
/// `inA[1]` is unsigned; `inA` is declared `[0:1]`, so `inA[0]` is its high bit
/// with the parameter `updatePeriod = (100:125:200)`. Yosys leaves every delay,
/// of rise, fall and turn-off values, out of the logic, and `logger
/// -expect-no-warnings` reads it with zero warnings: the design holds.
const _: () = {
    const HYST: u32 = 16;

    #[inline(never)]
    fn test(in_a: u8, rst: bool, out: bool) -> bool {
        let in_a_0 = in_a >> 1 & 1;
        let in_a_1 = in_a & 1;
        if rst {
            false
        } else if in_a_0 > in_a_1 {
            true
        } else if u32::from(in_a_0) < u32::from(in_a_1).wrapping_sub(HYST) {
            false
        } else {
            out
        }
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its eleventh design `test`: the register `clk`
/// of a module of zero ports, initially `1'b0` and written `clk = ~clk` in an
/// `always` process (`#(100, 180, 230)`). Yosys leaves every delay, of rise,
/// fall and turn-off values, out of the logic, and `logger -expect-no-warnings`
/// reads it with zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test(clk: bool) -> bool {
        !clk
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its twelfth design `test`: the register `clk`
/// of a module of zero ports, initially `1'b0` and written `always clk = #(100,
/// 180, 230) ~clk`, beside the task `t_test`, which writes the undeclared
/// `sig_036_A`, `sig_036_B` and `sig_036_S` under delays and which nothing
/// calls. Yosys leaves every delay, of rise, fall and turn-off values, out of
/// the logic, and `logger -expect-no-warnings` reads it with zero warnings:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn test(clk: bool) -> bool {
        !clk
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_risefall.ys`, its thirteenth design `test`: the register `p`
/// written `p <= #(5:15:25, 20, 30) i` under `en` and `#(5, 3:5:8, 10) p <= i`
/// otherwise, both writing `i`, and `assign #(10, 20, 15:20:30) o = p`. Yosys
/// leaves every delay, of rise, fall and turn-off values, out of the logic, and
/// `logger -expect-no-warnings` reads it with zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn test(_en: bool, i: bool, p: bool) -> (bool, bool) {
        (i, p)
    }

    holds!(test => [Verilog]);
};

/// `verilog/delay_time_scale.ys`, the design `top`: the `wand` net `x`
/// takes sixteen drivers `assign #time_scale x = 1` within generate `if`
/// blocks, one per delay of the units `s`, `ms`, `us`, `ns`, `ps` and `fs`,
/// parenthesized and spaced, and of the fractions `1.0s`, `1.1s`, `1.0e-1s`
/// and `1e-1s`, so `x` takes the conjunction of its drivers;
/// `logger -expect-no-warnings` reads the design with zero warnings: the
/// design holds.
const _: () = {
    const DRIVERS: [bool; 16] = [true; 16];

    #[inline(never)]
    fn top() -> bool {
        DRIVERS[0]
            & DRIVERS[1]
            & DRIVERS[2]
            & DRIVERS[3]
            & DRIVERS[4]
            & DRIVERS[5]
            & DRIVERS[6]
            & DRIVERS[7]
            & DRIVERS[8]
            & DRIVERS[9]
            & DRIVERS[10]
            & DRIVERS[11]
            & DRIVERS[12]
            & DRIVERS[13]
            & DRIVERS[14]
            & DRIVERS[15]
    }

    holds!(top => [Verilog]);
};

/// `verilog/specify-ifnone.ys`, `dut1`: a `specify` block of the
/// conditional path `if (a ^ (* meow *) 1 == 1'b0) (i => o) = 1` and of
/// `ifnone (i => o) = 0`, which plain `read_verilog` parses
/// and leaves out under `logger -expect-no-warnings`; `o` stays undriven:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn dut1(_i: bool) -> bool {
        false
    }

    holds!(dut1 => [Verilog]);
};

/// `verilog/specify-ifnone.ys`, `dut2`: the same block under `read_verilog
/// -specify`, which ends the read at `ifnone` (`syntax error`, `logger
/// -expect error`), a failure of the option of the script: the block reads
/// as nothing in the flow of the Verilog lane, where the design holds.
const _: () = {
    #[inline(never)]
    fn dut2(_i: bool) -> bool {
        false
    }

    holds!(dut2 => [Verilog]);
};

/// `various/specify.ys` (`specify.v`): `test` loads the 4-bit `Q` from `D`
/// under `EN` beside the conditional path `if (EN) (posedge CLK *> (Q :
/// D)) = (1, 2:3:4)` and the checks `$setup` and `$hold`; `test2` answers
/// the `xor` of `A` and `B` beside two path delays, one of them through the
/// macros `T_rise` and `T_fall`; `issue01144` and `test3` to `test6` hold
/// edge-sensitive paths and timing checks alone, their outputs undriven.
/// `prep` counts one `$specify3` and two `$specrule` cells in `test` and two
/// `$specify2` cells in `test2`, `write_verilog` and a second read keep the
/// same counts, and `equiv_make`, `equiv_struct`, `equiv_induct
/// -ignore-unknown-cells -seq 5` and `equiv_status -assert` prove each
/// written module equal to the source: each design holds.
const _: () = {
    #[inline(never)]
    fn test(en: bool, d: u8, q: u8) -> u8 {
        if en { d & 0xF } else { q }
    }

    #[inline(never)]
    fn test2(a: bool, b: bool) -> bool {
        a ^ b
    }

    #[inline(never)]
    fn issue01144(_d: bool) -> bool {
        false
    }

    #[inline(never)]
    fn test3(_d: u8) -> u8 {
        0
    }

    #[inline(never)]
    fn test4(_d: bool) -> bool {
        false
    }

    #[inline(never)]
    fn test5(_d: bool, _e: bool) -> bool {
        false
    }

    #[inline(never)]
    fn test6(_d: bool, _e: bool) -> bool {
        false
    }

    holds!(test, test2, issue01144, test3, test4, test5, test6 => [Verilog]);
};

/// `various/specify.ys`, `test7`: the black box `test7_sub` (`(* blackbox
/// *)`), whose `specify` block and `assign o = ~i` Yosys keeps outside the
/// design, drives `o` through the instance `used`, and `clean` removes the
/// instance `unused` (`select -assert-count 1 c:used`). Yosys passes the
/// design, and the machine ends the call of the black box (`no host
/// call`): the design breaks.
const _: () = {
    unsafe extern "C" {
        safe fn test7_sub(i: bool) -> bool;
    }

    #[inline(never)]
    fn test7(i: bool) -> bool {
        test7_sub(i)
    }

    breaks!(test7 => [Verilog]);
};

/// `various/bug1614.ys`, the design `testcase`, no port: `wire [3:0] #1 a =
/// 4'b0000`, a delay on a net declaration with its value. `read_verilog`
/// reads it: the design holds.
const _: () = {
    #[inline(never)]
    fn testcase() {
        let _a = 0b0000_u8;
    }

    holds!(testcase => [Verilog]);
};

/// `various/sta.ys`, its five designs under `read_verilog -specify`: `buffer`
/// carries the path `(i => o) = 10` alone, so `o` stays undriven, zero; `top`
/// reads `w` through `b` without an output (`Critical-path does not
/// terminate in a recognised endpoint.`), answers `o = i` (`No timing paths
/// found.`), answers `o` through `b`, answers `p` through the cell `c` of the
/// unknown type `const0`, an argument of the body (`Cell type 'const0' not
/// recognised! Ignoring.`), and answers `p` through the empty module
/// `const0`. `sta` logs what the script expects: each design holds.
const _: () = {
    #[inline(never)]
    fn buffer(i: bool) -> bool {
        let _ = i;
        false
    }

    #[inline(never)]
    fn no_endpoint(i: bool) {
        let _w = buffer(i);
    }

    #[inline(never)]
    fn no_path(i: bool) -> (bool, bool) {
        (i, false)
    }

    #[inline(never)]
    fn path(i: bool) -> (bool, bool) {
        (buffer(i), false)
    }

    #[inline(never)]
    fn unknown(i: bool, c_o: bool) -> (bool, bool) {
        (buffer(i), c_o)
    }

    #[inline(never)]
    fn const0() -> bool {
        false
    }

    #[inline(never)]
    fn known(i: bool) -> (bool, bool) {
        (buffer(i), const0())
    }

    holds!(buffer, no_endpoint, no_path, path, unknown, const0, known => [Verilog]);
};

/// `various/timeest.ys`, the designs `top`, `y = a * b` of the 4-bit operands
/// into 8 bits, and `top2`, of the 8-bit operands into 16 bits. `synth` and
/// `timeest` estimate the paths: each design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> u8 {
        (a & 0xF).wrapping_mul(b & 0xF)
    }

    #[inline(never)]
    fn top2(a: u8, b: u8) -> u16 {
        u16::from(a).wrapping_mul(u16::from(b))
    }

    holds!(top, top2 => [Verilog]);
};
