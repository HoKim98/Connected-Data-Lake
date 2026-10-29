//! Simulations: the flip-flops and latches `sim` replays from the traces of
//! Icarus Verilog and compares (`-sim-cmp`), the replays of `vcd` and `fst`
//! traces, the counter and the computer `sat` simulates over its clocks, and
//! the cells `xprop` drives with `0`, `1` and `x` through `sim`, the Verilog
//! simulators, `sat` and `opt_expr`, each design the rows the machine spells
//! for one clock edge or for the run of its clocks.
//!
//! The family gathers, below `tests`:
//!
//! - `sim/sim_dff.ys`, `sim/sim_dffe.ys`, `sim/sim_sdff.ys`,
//!   `sim/sim_sdffe.ys`, `sim/sim_sdffce.ys`, `sim/sim_adff.ys`,
//!   `sim/sim_adffe.ys`, `sim/sim_aldff.ys`, `sim/sim_aldffe.ys`,
//!   `sim/sim_dffsr.ys`, `sim/sim_dlatch.ys`, `sim/sim_adlatch.ys` and
//!   `sim/sim_dlatchsr.ys`: the designs of `sim/dff.v`, `sim/dffe.v`,
//!   `sim/sdff.v`, `sim/sdffe.v`, `sim/sdffce.v`, `sim/adff.v`, `sim/adffe.v`,
//!   `sim/aldff.v`, `sim/aldffe.v`, `sim/dffsr.v`, `sim/dlatch.v`,
//!   `sim/adlatch.v` and `sim/dlatchsr.v` against the traces
//!   `sim/generate_mk.py` writes from the benches `sim/tb/tb_*.v`.
//! - `sim/sim_cycles.ys`: `dff` of `sim/dff.v`.
//! - `sim/assume_x_first_step.ys`: `simple_assign` of `sim/simple_assign.v`
//!   against `sim/simple_assign.vcd`.
//! - `sim/undriven_replay.ys`, `sim/undriven_replay_warn.ys` and
//!   `sim/undriven_replay_nocheck.ys`: `undriven_replay` of
//!   `sim/undriven_replay.v` against `sim/undriven_replay.vcd`.
//! - `sim/vcd_var_reference_whitespace.ys`: `vector_assign` of
//!   `sim/vector_assign.il` against `sim/var_reference_with_whitespace.vcd` and
//!   `sim/var_reference_without_whitespace.vcd`.
//! - `sat/sim_counter.ys`: its two designs `top`.
//! - `sat/grom.ys`: `grom_computer` of `sat/grom_computer.v` with `grom_cpu` of
//!   `sat/grom_cpu.v`, `alu` of `sat/alu.v` and `ram_memory` of
//!   `sat/ram_memory.v`.
//! - `xprop/generate_mk.py` and `xprop/test.py`: the 115 designs `uut` the
//!   script writes without `--more`, each under the name it passes to
//!   `add_test`.
//! - `various/sim_const.ys`: `top`.
//!
//! A comparison of a simulation with a trace reads as the design, the trace
//! standing in the doc; a comparison that reads `x` bits (`-sim-gold`,
//! `-sim-gate`) reads each value as its ones and its `x` bits. `xprop/test.py`
//! drives each input of a combinational design with every pattern of `0`,
//! `1` and `x` up to its count and each input of a sequential design with
//! random patterns, and compares the outputs of `sim`, `sim -x`, Icarus
//! Verilog with and without `xprop` and its `-expr` mode, `sat` and
//! `opt_expr`: every flow answers alike, so each design holds. A cell of `x`
//! semantics (`$eqx`, `$nex`, `$bweqx`) takes its operands as their ones and
//! their `x` bits, and every other cell reads `x` as zero. A name spells
//! the widths and signedness of the cell (`add_5s3_3` adds the signed 5-bit
//! `A` and the signed 3-bit `B` into the 3-bit `Y`), and each value reads at
//! the width and signedness `simlib.v` gives it.
//!
//! Each simulation and each comparison runs through and matches, each
//! design holding, except where a block states the error Yosys ends with.

use super::*;

/// `sim/sim_dff.ys`, `sim/sim_dffe.ys`, `sim/sim_sdff.ys`,
/// `sim/sim_sdffe.ys` and `sim/sim_sdffce.ys`, the designs of `sim/dff.v`,
/// `sim/dffe.v`, `sim/sdff.v`, `sim/sdffe.v` and `sim/sdffce.v`: `q <= d` on
/// each rising edge, under `en`, with the synchronous reset `rst` first, and
/// with the reset under `en` (`sdffce`). `proc` and `opt_dff` leave one
/// `$dff`, `$dffe`, `$sdff`, `$sdffe` and `$sdffce` (`select -assert-count
/// 1`), and `sim -clock clk -r tb_*.fst -scope tb_*.uut -sim-cmp` matches the
/// trace of each bench: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        d
    }

    #[inline(never)]
    fn dffe(en: bool, d: bool, q: bool) -> bool {
        if en { d } else { q }
    }

    #[inline(never)]
    fn sdff(d: bool, rst: bool) -> bool {
        if rst { false } else { d }
    }

    #[inline(never)]
    fn sdffe(d: bool, rst: bool, en: bool, q: bool) -> bool {
        if rst {
            false
        } else if en {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn sdffce(d: bool, rst: bool, en: bool, q: bool) -> bool {
        if en { if rst { false } else { d } } else { q }
    }

    holds!(dff, dffe, sdff, sdffe, sdffce => [Verilog]);
};

/// `sim/sim_adff.ys`, `sim/sim_adffe.ys`, `sim/sim_aldff.ys`,
/// `sim/sim_aldffe.ys` and `sim/sim_dffsr.ys`, the designs of `sim/adff.v`,
/// `sim/adffe.v`, `sim/aldff.v`, `sim/aldffe.v` and `sim/dffsr.v`: the
/// asynchronous reset `rst` to 0, the asynchronous load `aload` of the
/// ascending 4-bit `ad` into the ascending `q [0:3]`, under `en`, and the
/// asynchronous `clr` and `set` with `clr` first. `proc` and `opt_dff` leave
/// one `$adff`, `$adffe`, `$aldff`, `$aldffe` and `$dffsr`, and `sim -clock
/// clk -r tb_*.fst -scope tb_*.uut -sim-cmp` matches the trace of each bench:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, rst: bool) -> bool {
        if rst { false } else { d }
    }

    #[inline(never)]
    fn adffe(d: bool, rst: bool, en: bool, q: bool) -> bool {
        if rst {
            false
        } else if en {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn aldff(d: u8, ad: u8, aload: bool) -> u8 {
        if aload { ad & 0xF } else { d & 0xF }
    }

    #[inline(never)]
    fn aldffe(d: u8, ad: u8, aload: bool, en: bool, q: u8) -> u8 {
        if aload {
            ad & 0xF
        } else if en {
            d & 0xF
        } else {
            q & 0xF
        }
    }

    #[inline(never)]
    fn dffsr(d: bool, clr: bool, set: bool) -> bool {
        if clr {
            false
        } else if set {
            true
        } else {
            d
        }
    }

    holds!(adff, adffe, aldff, aldffe, dffsr => [Verilog]);
};

/// `sim/sim_dlatch.ys`, `sim/sim_adlatch.ys` and `sim/sim_dlatchsr.ys`: the
/// latch `dlatch` of `sim/dlatch.v`, open under `en`; `adlatch`, the
/// `$adlatch` cell of `EN_POLARITY 1`, `ARST_POLARITY 1` and `ARST_VALUE 0`;
/// and `dlatchsr`, the `$dlatchsr` cell of `EN_POLARITY`, `CLR_POLARITY` and
/// `SET_POLARITY 1`, `clr` first. `proc` and `opt_dff` leave one `$dlatch`,
/// `$adlatch` and `$dlatchsr`, and `sim -r tb_*.fst -scope tb_*.uut
/// -sim-cmp` matches the trace of each bench: each design holds.
const _: () = {
    #[inline(never)]
    fn dlatch(d: bool, en: bool, q: bool) -> bool {
        if en { d } else { q }
    }

    #[inline(never)]
    fn adlatch(d: bool, rst: bool, en: bool, q: bool) -> bool {
        if rst {
            false
        } else if en {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn dlatchsr(d: bool, set: bool, clr: bool, en: bool, q: bool) -> bool {
        if clr {
            false
        } else if set {
            true
        } else if en {
            d
        } else {
            q
        }
    }

    holds!(dlatch, adlatch, dlatchsr => [Verilog]);
};

/// `sim/sim_cycles.ys`, the design `dff` of `sim/dff.v`: `sim -clock clk
/// -fst sim_cycles.fst -width 2 -n 20` writes 20 clock cycles, 41 samples,
/// and the replays with `-n 21`, `-stop 41`, `-n 30`, `-stop 50`, `-n 20`,
/// `-stop 40`, `-n 10`, `-stop 20`, `-n 1`, `-stop 2`, `-n 0` and `-stop 0`
/// co-simulate up to the cycles `logger -expect log "Co-simulating cycle
/// 41"`, `40`, `20`, `2` and `0` state, the stop past the end of the trace
/// warning `Stop time is after simulation file end time`: the design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: u8) -> u8 {
        d & 0b11
    }

    holds!(dff => [Verilog]);
};

/// `sim/assume_x_first_step.ys`, the design `simple_assign` of
/// `sim/simple_assign.v`, `out = in`: the trace `sim/simple_assign.vcd`
/// leaves both signals out of its first step `#0` and sets them at `#5` and
/// `#10`, and `sim -r simple_assign.vcd -scope simple_assign` reads the first
/// step as `x` and replays the trace: the design holds.
const _: () = {
    #[inline(never)]
    fn simple_assign(r#in: bool) -> bool {
        r#in
    }

    holds!(simple_assign => [Verilog]);
};

/// `sim/undriven_replay.ys`, the design `undriven_replay` of
/// `sim/undriven_replay.v`: `out = in` and the output `undrv`, which nothing
/// drives; the trace `sim/undriven_replay.vcd` sets `undrv` to 1 and 0, and
/// `sim -r undriven_replay.vcd -scope undriven_replay -q` ends with `Found 1
/// undriven signal in the replay trace` (`logger -expect error`): the replay
/// of `undrv` reads [`ended`], and the design breaks.
const _: () = {
    #[inline(never)]
    fn undriven_replay(r#in: bool) -> (bool, bool) {
        ended();
        (r#in, false)
    }

    breaks!(undriven_replay => [Verilog]);
};

/// `sim/undriven_replay_warn.ys` and `sim/undriven_replay_nocheck.ys`, the
/// design `undriven_replay` of `sim/undriven_replay.v` against
/// `sim/undriven_replay.vcd`: `sim -undriven-warn` warns `Input trace
/// contains undriven signal` once (`logger -expect warning`) and `sim
/// -no-undriven-check` skips the check, and both replay the trace, `undrv`
/// reading zero: the design holds.
const _: () = {
    #[inline(never)]
    fn undriven_replay(r#in: bool) -> (bool, bool) {
        (r#in, false)
    }

    holds!(undriven_replay => [Verilog]);
};

/// `sim/vcd_var_reference_whitespace.ys`, the RTLIL design `vector_assign`
/// of `sim/vector_assign.il`, written from `tests/verific/vector_assign.vhd`:
/// the 4-bit output `b` (port 1) takes the input `a` (port 2) through a
/// `$pos`; `sim -r` replays the GHDL traces whose `$var` lines spell the
/// range `[3:0]` with and without a space before it, under the scope
/// `tb.uut`: the design holds.
const _: () = {
    #[inline(never)]
    fn vector_assign(a: u8) -> u8 {
        a & 0xF
    }

    holds!(vector_assign => [Verilog]);
};

/// `sat/sim_counter.ys`, its first design `top`, the 8-bit register `cnt`
/// that nothing drives, which reads zero; `prep -top top` and `sim -clock clk
/// -reset reset -fst stimulus.fst -n 10` write the stimulus of 10 clocks,
/// `reset` high over the first, `cnt` all `x`: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> u8 {
        0
    }

    holds!(top => [Verilog]);
};

/// `sat/sim_counter.ys`, its second design `top`: the 8-bit `cnt`, without
/// an initial value, takes `cnt = cnt + 1` under `!reset` and 0 under
/// `reset` on each rising edge. `sim -clock clk -scope top -r stimulus.fst`
/// replays the stimulus, `reset` high over the first clock, and `sim
/// -sim-gate` compares `cnt` with the trace, whose `x` bits match every
/// value: the design holds. Each value reads as its ones and its `x` bits.
const _: () = {
    const RESET: [bool; 10] = [
        true, false, false, false, false, false, false, false, false, false,
    ];

    #[inline(never)]
    fn top() -> u8 {
        let trace = (0_u8, 0xFF_u8);
        let mut cnt = (0_u8, 0xFF_u8);
        let mut step = 0_usize;
        while step < 10 {
            let mismatch = !trace.1 & !cnt.1 & (trace.0 ^ cnt.0);
            asserted(mismatch == 0);
            cnt = if RESET[step] {
                (0, 0)
            } else {
                (cnt.0.wrapping_add(1), if cnt.1 != 0 { 0xFF } else { 0 })
            };
            step = step.wrapping_add(1);
        }
        cnt.0
    }

    holds!(top => [Verilog]);
};

/// `sat/sim_counter.ys`, its second design `top` under `sim -clock clk
/// -scope top -r stimulus.fst -sim-gold`, which matches an `x` bit of the
/// simulation against every value of the trace and a value of the
/// simulation against the same value alone: after the first clock `cnt`
/// holds 0 against the `x` bits of the trace, and Yosys ends with `Signal
/// difference` (`logger -expect error`): the design breaks.
const _: () = {
    const RESET: [bool; 10] = [
        true, false, false, false, false, false, false, false, false, false,
    ];

    #[inline(never)]
    fn top() -> u8 {
        let trace = (0_u8, 0xFF_u8);
        let mut cnt = (0_u8, 0xFF_u8);
        let mut step = 0_usize;
        while step < 10 {
            let mismatch = !cnt.1 & (trace.1 | (trace.0 ^ cnt.0));
            asserted(mismatch == 0);
            cnt = if RESET[step] {
                (0, 0)
            } else {
                (cnt.0.wrapping_add(1), if cnt.1 != 0 { 0xFF } else { 0 })
            };
            step = step.wrapping_add(1);
        }
        cnt.0
    }

    breaks!(top => [Verilog]);
};

/// The value an input of `width` bits holds at a wider width, extended with
/// its sign where `signed` holds and with zeros elsewhere.
#[inline(always)]
fn ext(value: u8, width: u32, signed: bool) -> u64 {
    if signed {
        sext(u64::from(value), width)
    } else {
        low(u64::from(value), width)
    }
}

/// The low `width` bits of `value`, the value an output of `width` bits
/// holds.
#[inline(always)]
fn cut(value: u64, width: u32) -> u8 {
    low(value, width) as u8
}

/// `xprop/generate_mk.py`, the unary and bitwise cells: `$not`, `$pos` and
/// `$neg` of a signed 3-bit `A` into a 5-bit `Y` (`not_3s_5`, `pos_3s_5`,
/// `neg_3s_5`), which extend `A` with its sign, and `$and`, `$or`, `$xor` and
/// `$xnor` of two 1-bit operands into 1 bit (`_1u1_1`), of two signed 1-bit
/// operands into 2 bits (`_1s1_2`), which read `1` as `-1`, and of two 2-bit
/// operands into 2 bits (`_2u2_2`). `xprop/test.py` compares the flows over
/// every pattern: each design holds.
const _: () = {
    #[inline(never)]
    fn not_3s_5(a: u8) -> u8 {
        cut(!ext(a, 3, true), 5)
    }

    #[inline(never)]
    fn pos_3s_5(a: u8) -> u8 {
        cut(ext(a, 3, true), 5)
    }

    #[inline(never)]
    fn neg_3s_5(a: u8) -> u8 {
        cut(ext(a, 3, true).wrapping_neg(), 5)
    }

    #[inline(never)]
    fn and_1u1_1(a: u8, b: u8) -> u8 {
        cut(ext(a, 1, false) & ext(b, 1, false), 1)
    }

    #[inline(never)]
    fn and_1s1_2(a: u8, b: u8) -> u8 {
        cut(ext(a, 1, true) & ext(b, 1, true), 2)
    }

    #[inline(never)]
    fn and_2u2_2(a: u8, b: u8) -> u8 {
        cut(ext(a, 2, false) & ext(b, 2, false), 2)
    }

    #[inline(never)]
    fn or_1u1_1(a: u8, b: u8) -> u8 {
        cut(ext(a, 1, false) | ext(b, 1, false), 1)
    }

    #[inline(never)]
    fn or_1s1_2(a: u8, b: u8) -> u8 {
        cut(ext(a, 1, true) | ext(b, 1, true), 2)
    }

    #[inline(never)]
    fn or_2u2_2(a: u8, b: u8) -> u8 {
        cut(ext(a, 2, false) | ext(b, 2, false), 2)
    }

    #[inline(never)]
    fn xor_1u1_1(a: u8, b: u8) -> u8 {
        cut(ext(a, 1, false) ^ ext(b, 1, false), 1)
    }

    #[inline(never)]
    fn xor_1s1_2(a: u8, b: u8) -> u8 {
        cut(ext(a, 1, true) ^ ext(b, 1, true), 2)
    }

    #[inline(never)]
    fn xor_2u2_2(a: u8, b: u8) -> u8 {
        cut(ext(a, 2, false) ^ ext(b, 2, false), 2)
    }

    #[inline(never)]
    fn xnor_1u1_1(a: u8, b: u8) -> u8 {
        cut(!(ext(a, 1, false) ^ ext(b, 1, false)), 1)
    }

    #[inline(never)]
    fn xnor_1s1_2(a: u8, b: u8) -> u8 {
        cut(!(ext(a, 1, true) ^ ext(b, 1, true)), 2)
    }

    #[inline(never)]
    fn xnor_2u2_2(a: u8, b: u8) -> u8 {
        cut(!(ext(a, 2, false) ^ ext(b, 2, false)), 2)
    }

    holds!(
        not_3s_5, pos_3s_5, neg_3s_5, and_1u1_1, and_1s1_2, and_2u2_2,
        or_1u1_1, or_1s1_2, or_2u2_2, xor_1u1_1, xor_1s1_2, xor_2u2_2,
        xnor_1u1_1, xnor_1s1_2, xnor_2u2_2
        => [Verilog]
    );
};

/// `xprop/generate_mk.py`, the arithmetic cells `$add`, `$sub`, `$mul`,
/// `$div`, `$mod`, `$divfloor` and `$modfloor` of a 5-bit `A` and a 3-bit `B`
/// into a 3-bit `Y`, unsigned (`_5u3_3`) and signed (`_5s3_3`), each at the 5
/// bits of `A` with `B` extended and the answer cut to 3 bits; a division by
/// zero answers `x`, zero, `$div` truncates toward zero, `$mod` takes the
/// sign of `A`, `$divfloor` rounds toward minus infinity and `$modfloor`
/// takes the sign of `B`. `xprop/test.py` compares the flows over every
/// pattern: each design holds.
const _: () = {
    #[inline(always)]
    fn operands(a: u8, b: u8, signed: bool) -> (i64, i64) {
        (
            ext(a, 5, signed).cast_signed(),
            ext(b, 3, signed).cast_signed(),
        )
    }

    #[inline(always)]
    fn floor_div(a: i64, b: i64) -> i64 {
        let quotient = a.wrapping_div(b);
        if a.wrapping_rem(b) != 0 && (a < 0) != (b < 0) {
            quotient.wrapping_sub(1)
        } else {
            quotient
        }
    }

    #[inline(always)]
    fn floor_mod(a: i64, b: i64) -> i64 {
        let remainder = a.wrapping_rem(b);
        if remainder != 0 && (a < 0) != (b < 0) {
            remainder.wrapping_add(b)
        } else {
            remainder
        }
    }

    #[inline(never)]
    fn add_5u3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        cut(a.wrapping_add(b).cast_unsigned(), 3)
    }

    #[inline(never)]
    fn add_5s3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        cut(a.wrapping_add(b).cast_unsigned(), 3)
    }

    #[inline(never)]
    fn sub_5u3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        cut(a.wrapping_sub(b).cast_unsigned(), 3)
    }

    #[inline(never)]
    fn sub_5s3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        cut(a.wrapping_sub(b).cast_unsigned(), 3)
    }

    #[inline(never)]
    fn mul_5u3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        cut(a.wrapping_mul(b).cast_unsigned(), 3)
    }

    #[inline(never)]
    fn mul_5s3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        cut(a.wrapping_mul(b).cast_unsigned(), 3)
    }

    #[inline(never)]
    fn div_5u3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        if b == 0 {
            0
        } else {
            cut(a.wrapping_div(b).cast_unsigned(), 3)
        }
    }

    #[inline(never)]
    fn div_5s3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        if b == 0 {
            0
        } else {
            cut(a.wrapping_div(b).cast_unsigned(), 3)
        }
    }

    #[inline(never)]
    fn mod_5u3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        if b == 0 {
            0
        } else {
            cut(a.wrapping_rem(b).cast_unsigned(), 3)
        }
    }

    #[inline(never)]
    fn mod_5s3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        if b == 0 {
            0
        } else {
            cut(a.wrapping_rem(b).cast_unsigned(), 3)
        }
    }

    #[inline(never)]
    fn divfloor_5u3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        if b == 0 {
            0
        } else {
            cut(a.wrapping_div(b).cast_unsigned(), 3)
        }
    }

    #[inline(never)]
    fn divfloor_5s3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        if b == 0 {
            0
        } else {
            cut(floor_div(a, b).cast_unsigned(), 3)
        }
    }

    #[inline(never)]
    fn modfloor_5u3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        if b == 0 {
            0
        } else {
            cut(a.wrapping_rem(b).cast_unsigned(), 3)
        }
    }

    #[inline(never)]
    fn modfloor_5s3_3(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        if b == 0 {
            0
        } else {
            cut(floor_mod(a, b).cast_unsigned(), 3)
        }
    }

    holds!(
        add_5u3_3, add_5s3_3, sub_5u3_3, sub_5s3_3, mul_5u3_3, mul_5s3_3,
        div_5u3_3, div_5s3_3, mod_5u3_3, mod_5s3_3, divfloor_5u3_3,
        divfloor_5s3_3, modfloor_5u3_3, modfloor_5s3_3
        => [Verilog]
    );
};

/// `xprop/generate_mk.py`, the comparison cells `$lt`, `$le`, `$eq`, `$ne`,
/// `$eqx`, `$nex`, `$ge` and `$gt` of a 5-bit `A` and a 3-bit `B` into a
/// 2-bit `Y`, unsigned (`_5u3_2`) and signed (`_5s3_2`), each over the 5
/// bits of `A` with `B` extended, the answer of one bit zero-extended into
/// `Y`. `$eqx` and `$nex` compare the ones and the `x` bits of the operands,
/// an `x` sign bit extending into `x` bits. `xprop/test.py` compares the
/// flows over every pattern: each design holds.
const _: () = {
    #[inline(always)]
    fn operands(a: u8, b: u8, signed: bool) -> (i64, i64) {
        (
            ext(a, 5, signed).cast_signed(),
            ext(b, 3, signed).cast_signed(),
        )
    }

    #[inline(always)]
    fn identical(a: (u8, u8), b: (u8, u8), signed: bool) -> bool {
        let a_ones = ext(a.0 & !a.1, 5, signed);
        let a_x = ext(a.1, 5, signed);
        let b_ones = ext(b.0 & !b.1, 3, signed);
        let b_x = ext(b.1, 3, signed);
        low(a_ones, 5) == low(b_ones, 5) && low(a_x, 5) == low(b_x, 5)
    }

    #[inline(never)]
    fn lt_5u3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        u8::from(a < b)
    }

    #[inline(never)]
    fn lt_5s3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        u8::from(a < b)
    }

    #[inline(never)]
    fn le_5u3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        u8::from(a <= b)
    }

    #[inline(never)]
    fn le_5s3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        u8::from(a <= b)
    }

    #[inline(never)]
    fn eq_5u3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        u8::from(a == b)
    }

    #[inline(never)]
    fn eq_5s3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        u8::from(a == b)
    }

    #[inline(never)]
    fn ne_5u3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        u8::from(a != b)
    }

    #[inline(never)]
    fn ne_5s3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        u8::from(a != b)
    }

    #[inline(never)]
    fn eqx_5u3_2(a: (u8, u8), b: (u8, u8)) -> u8 {
        u8::from(identical(a, b, false))
    }

    #[inline(never)]
    fn eqx_5s3_2(a: (u8, u8), b: (u8, u8)) -> u8 {
        u8::from(identical(a, b, true))
    }

    #[inline(never)]
    fn nex_5u3_2(a: (u8, u8), b: (u8, u8)) -> u8 {
        u8::from(!identical(a, b, false))
    }

    #[inline(never)]
    fn nex_5s3_2(a: (u8, u8), b: (u8, u8)) -> u8 {
        u8::from(!identical(a, b, true))
    }

    #[inline(never)]
    fn ge_5u3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        u8::from(a >= b)
    }

    #[inline(never)]
    fn ge_5s3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        u8::from(a >= b)
    }

    #[inline(never)]
    fn gt_5u3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, false);
        u8::from(a > b)
    }

    #[inline(never)]
    fn gt_5s3_2(a: u8, b: u8) -> u8 {
        let (a, b) = operands(a, b, true);
        u8::from(a > b)
    }

    holds!(
        lt_5u3_2, lt_5s3_2, le_5u3_2, le_5s3_2, eq_5u3_2, eq_5s3_2, ne_5u3_2,
        ne_5s3_2, eqx_5u3_2, eqx_5s3_2, nex_5u3_2, nex_5s3_2, ge_5u3_2,
        ge_5s3_2, gt_5u3_2, gt_5s3_2
        => [Verilog]
    );
};

/// `xprop/generate_mk.py`, the reduction and logic cells: `$reduce_and`,
/// `$reduce_or`, `$reduce_xor` and `$reduce_xnor` of a 3-bit `A` into 3 bits,
/// unsigned and signed (`_3u_3`, `_3s_3`); `$reduce_bool` and `$logic_not`
/// of a 1-bit `A` into 1 bit and of a 3-bit `A` into 3 bits and into 1 bit
/// (`_1u_1`, `_3u_3`, `_3s_3`, `_3s_1`); `$logic_and` and `$logic_or` of
/// two operands of 1 and 3 bits (`_1u1_1`, `_3u3_3`, `_3s3_3`, `_3s3_1`).
/// Each answer of one bit zero-extends into `Y`, whatever the signedness of
/// `A`. `xprop/test.py` compares the flows over every pattern: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn reduce_and_3u_3(a: u8) -> u8 {
        u8::from(a & 0b111 == 0b111)
    }

    #[inline(never)]
    fn reduce_and_3s_3(a: u8) -> u8 {
        u8::from(a & 0b111 == 0b111)
    }

    #[inline(never)]
    fn reduce_or_3u_3(a: u8) -> u8 {
        u8::from(a & 0b111 != 0)
    }

    #[inline(never)]
    fn reduce_or_3s_3(a: u8) -> u8 {
        u8::from(a & 0b111 != 0)
    }

    #[inline(never)]
    fn reduce_xor_3u_3(a: u8) -> u8 {
        ((a & 0b111).count_ones() & 1) as u8
    }

    #[inline(never)]
    fn reduce_xor_3s_3(a: u8) -> u8 {
        ((a & 0b111).count_ones() & 1) as u8
    }

    #[inline(never)]
    fn reduce_xnor_3u_3(a: u8) -> u8 {
        (!(a & 0b111).count_ones() & 1) as u8
    }

    #[inline(never)]
    fn reduce_xnor_3s_3(a: u8) -> u8 {
        (!(a & 0b111).count_ones() & 1) as u8
    }

    #[inline(never)]
    fn reduce_bool_1u_1(a: u8) -> u8 {
        u8::from(a & 0b1 != 0)
    }

    #[inline(never)]
    fn reduce_bool_3u_3(a: u8) -> u8 {
        u8::from(a & 0b111 != 0)
    }

    #[inline(never)]
    fn reduce_bool_3s_3(a: u8) -> u8 {
        u8::from(a & 0b111 != 0)
    }

    #[inline(never)]
    fn reduce_bool_3s_1(a: u8) -> u8 {
        u8::from(a & 0b111 != 0)
    }

    #[inline(never)]
    fn logic_not_1u_1(a: u8) -> u8 {
        u8::from(a & 0b1 == 0)
    }

    #[inline(never)]
    fn logic_not_3u_3(a: u8) -> u8 {
        u8::from(a & 0b111 == 0)
    }

    #[inline(never)]
    fn logic_not_3s_3(a: u8) -> u8 {
        u8::from(a & 0b111 == 0)
    }

    #[inline(never)]
    fn logic_not_3s_1(a: u8) -> u8 {
        u8::from(a & 0b111 == 0)
    }

    #[inline(never)]
    fn logic_and_1u1_1(a: u8, b: u8) -> u8 {
        u8::from(a & 0b1 != 0 && b & 0b1 != 0)
    }

    #[inline(never)]
    fn logic_and_3u3_3(a: u8, b: u8) -> u8 {
        u8::from(a & 0b111 != 0 && b & 0b111 != 0)
    }

    #[inline(never)]
    fn logic_and_3s3_3(a: u8, b: u8) -> u8 {
        u8::from(a & 0b111 != 0 && b & 0b111 != 0)
    }

    #[inline(never)]
    fn logic_and_3s3_1(a: u8, b: u8) -> u8 {
        u8::from(a & 0b111 != 0 && b & 0b111 != 0)
    }

    #[inline(never)]
    fn logic_or_1u1_1(a: u8, b: u8) -> u8 {
        u8::from(a & 0b1 != 0 || b & 0b1 != 0)
    }

    #[inline(never)]
    fn logic_or_3u3_3(a: u8, b: u8) -> u8 {
        u8::from(a & 0b111 != 0 || b & 0b111 != 0)
    }

    #[inline(never)]
    fn logic_or_3s3_3(a: u8, b: u8) -> u8 {
        u8::from(a & 0b111 != 0 || b & 0b111 != 0)
    }

    #[inline(never)]
    fn logic_or_3s3_1(a: u8, b: u8) -> u8 {
        u8::from(a & 0b111 != 0 || b & 0b111 != 0)
    }

    holds!(
        reduce_and_3u_3, reduce_and_3s_3, reduce_or_3u_3, reduce_or_3s_3,
        reduce_xor_3u_3, reduce_xor_3s_3, reduce_xnor_3u_3, reduce_xnor_3s_3,
        reduce_bool_1u_1, reduce_bool_3u_3, reduce_bool_3s_3, reduce_bool_3s_1,
        logic_not_1u_1, logic_not_3u_3, logic_not_3s_3, logic_not_3s_1,
        logic_and_1u1_1, logic_and_3u3_3, logic_and_3s3_3, logic_and_3s3_1,
        logic_or_1u1_1, logic_or_3u3_3, logic_or_3s3_3, logic_or_3s3_1
        => [Verilog]
    );
};

/// `xprop/generate_mk.py`, the shift cells: `$shl`, `$shr`, `$sshl`, `$sshr`
/// and `$shift` of a 4-bit `A`, unsigned and signed, by an unsigned 3-bit `B`
/// into a 3-bit `Y` (`_4u3u_3`, `_4s3u_3`), each at the 4 bits of `A`, `$shr`
/// and `$shift` logical and `$sshr` of a signed `A` arithmetic; `$shift` by a
/// signed `B`, which shifts left by `-B` where `B` is negative, of 2 bits
/// into 8 bits (`_4u2s_8`, `_4s2s_8`), `A` extended to the 8 bits of `Y`
/// with its sign where it is signed, and of 3 bits into 3 bits (`_4u3s_3`,
/// `_4s3s_3`); and `$shiftx`, `A[B +: Y_WIDTH]` of a signed `B` whose bits
/// past `A` read `x`, zero (`_4u2s_8`, `_4u3s_3`). `xprop/test.py` compares
/// the flows over every pattern: each design holds.
const _: () = {
    #[inline(always)]
    fn shifted(value: u64, amount: i64) -> u64 {
        if amount < 0 {
            value.wrapping_shl(amount.unsigned_abs() as u32)
        } else {
            value.wrapping_shr(amount.cast_unsigned() as u32)
        }
    }

    #[inline(never)]
    fn shl_4u3u_3(a: u8, b: u8) -> u8 {
        cut(ext(a, 4, false).wrapping_shl(u32::from(b & 0b111)), 3)
    }

    #[inline(never)]
    fn shl_4s3u_3(a: u8, b: u8) -> u8 {
        cut(ext(a, 4, true).wrapping_shl(u32::from(b & 0b111)), 3)
    }

    #[inline(never)]
    fn shr_4u3u_3(a: u8, b: u8) -> u8 {
        cut(
            low(ext(a, 4, false), 4).wrapping_shr(u32::from(b & 0b111)),
            3,
        )
    }

    #[inline(never)]
    fn shr_4s3u_3(a: u8, b: u8) -> u8 {
        cut(
            low(ext(a, 4, true), 4).wrapping_shr(u32::from(b & 0b111)),
            3,
        )
    }

    #[inline(never)]
    fn sshl_4u3u_3(a: u8, b: u8) -> u8 {
        cut(ext(a, 4, false).wrapping_shl(u32::from(b & 0b111)), 3)
    }

    #[inline(never)]
    fn sshl_4s3u_3(a: u8, b: u8) -> u8 {
        cut(ext(a, 4, true).wrapping_shl(u32::from(b & 0b111)), 3)
    }

    #[inline(never)]
    fn sshr_4u3u_3(a: u8, b: u8) -> u8 {
        cut(
            low(ext(a, 4, false), 4).wrapping_shr(u32::from(b & 0b111)),
            3,
        )
    }

    #[inline(never)]
    fn sshr_4s3u_3(a: u8, b: u8) -> u8 {
        let value = ext(a, 4, true).cast_signed();
        cut(value.wrapping_shr(u32::from(b & 0b111)).cast_unsigned(), 3)
    }

    #[inline(never)]
    fn shift_4u3u_3(a: u8, b: u8) -> u8 {
        cut(
            low(ext(a, 4, false), 4).wrapping_shr(u32::from(b & 0b111)),
            3,
        )
    }

    #[inline(never)]
    fn shift_4s3u_3(a: u8, b: u8) -> u8 {
        cut(
            low(ext(a, 4, true), 4).wrapping_shr(u32::from(b & 0b111)),
            3,
        )
    }

    #[inline(never)]
    fn shift_4u2s_8(a: u8, b: u8) -> u8 {
        let amount = ext(b, 2, true).cast_signed();
        cut(shifted(low(ext(a, 4, false), 8), amount), 8)
    }

    #[inline(never)]
    fn shift_4s2s_8(a: u8, b: u8) -> u8 {
        let amount = ext(b, 2, true).cast_signed();
        cut(shifted(low(ext(a, 4, true), 8), amount), 8)
    }

    #[inline(never)]
    fn shift_4u3s_3(a: u8, b: u8) -> u8 {
        let amount = ext(b, 3, true).cast_signed();
        cut(shifted(low(ext(a, 4, false), 4), amount), 3)
    }

    #[inline(never)]
    fn shift_4s3s_3(a: u8, b: u8) -> u8 {
        let amount = ext(b, 3, true).cast_signed();
        cut(shifted(low(ext(a, 4, true), 4), amount), 3)
    }

    #[inline(never)]
    fn shiftx_4u2s_8(a: u8, b: u8) -> u8 {
        let amount = ext(b, 2, true).cast_signed();
        cut(shifted(ext(a, 4, false), amount), 8)
    }

    #[inline(never)]
    fn shiftx_4u3s_3(a: u8, b: u8) -> u8 {
        let amount = ext(b, 3, true).cast_signed();
        cut(shifted(ext(a, 4, false), amount), 3)
    }

    holds!(
        shl_4u3u_3, shl_4s3u_3, shr_4u3u_3, shr_4s3u_3, sshl_4u3u_3,
        sshl_4s3u_3, sshr_4u3u_3, sshr_4s3u_3, shift_4u3u_3, shift_4s3u_3,
        shift_4u2s_8, shift_4s2s_8, shift_4u3s_3, shift_4s3s_3, shiftx_4u2s_8,
        shiftx_4u3s_3
        => [Verilog]
    );
};

/// `xprop/generate_mk.py`, the selection cells: `$mux` of 1 and 3 bits
/// (`mux_1`, `mux_3`); `$bmux` of `WIDTH` 1, 2 and 3 over an `S` of 2, 2 and
/// 1 bits, `Y = A[S*WIDTH +: WIDTH]` (`bmux_1_2`, `bmux_2_2`, `bmux_3_1`);
/// `$demux`, which places `A` at the field `S` of `Y` and zeros elsewhere
/// (`demux_1_2`, `demux_2_2`, `demux_3_1`); `$pmux` of `WIDTH` 1, 2, 3 and 4
/// over an `S` of 4, 2, 1 and 4 bits, `A` for `S = 0`, the field `i` of `B`
/// for the one bit `i` of `S`, and `x`, zero, for several bits
/// (`pmux_1_4`, `pmux_2_2`, `pmux_3_1`, `pmux_4_4`); `$bwmux`, bit by bit `S
/// ? B : A` (`bwmux_1`, `bwmux_3`); and `$bweqx`, bit by bit `A === B`
/// over the ones and the `x` bits (`bweqx_1`, `bweqx_3`). `xprop/test.py`
/// compares the flows over every pattern: each design holds.
const _: () = {
    #[inline(always)]
    fn pmux(a: u16, b: u16, s: u16, width: u32, count: u32) -> u16 {
        let s = s & u16::MAX.wrapping_shr(16_u32.wrapping_sub(count));
        let mask = u16::MAX.wrapping_shr(16_u32.wrapping_sub(width));
        if s == 0 {
            a & mask
        } else if s.count_ones() == 1 {
            b.wrapping_shr(s.trailing_zeros().wrapping_mul(width)) & mask
        } else {
            0
        }
    }

    #[inline(never)]
    fn mux_1(a: u8, b: u8, s: u8) -> u8 {
        if s & 1 != 0 { b & 0b1 } else { a & 0b1 }
    }

    #[inline(never)]
    fn mux_3(a: u8, b: u8, s: u8) -> u8 {
        if s & 1 != 0 { b & 0b111 } else { a & 0b111 }
    }

    #[inline(never)]
    fn bmux_1_2(a: u8, s: u8) -> u8 {
        (a & 0xF).wrapping_shr(u32::from(s & 0b11)) & 0b1
    }

    #[inline(never)]
    fn bmux_2_2(a: u8, s: u8) -> u8 {
        a.wrapping_shr(u32::from(s & 0b11).wrapping_mul(2)) & 0b11
    }

    #[inline(never)]
    fn bmux_3_1(a: u8, s: u8) -> u8 {
        (a & 0x3F).wrapping_shr(u32::from(s & 0b1).wrapping_mul(3)) & 0b111
    }

    #[inline(never)]
    fn demux_1_2(a: u8, s: u8) -> u8 {
        (a & 0b1).wrapping_shl(u32::from(s & 0b11))
    }

    #[inline(never)]
    fn demux_2_2(a: u8, s: u8) -> u8 {
        (a & 0b11).wrapping_shl(u32::from(s & 0b11).wrapping_mul(2))
    }

    #[inline(never)]
    fn demux_3_1(a: u8, s: u8) -> u8 {
        (a & 0b111).wrapping_shl(u32::from(s & 0b1).wrapping_mul(3))
    }

    #[inline(never)]
    fn pmux_1_4(a: u8, b: u8, s: u8) -> u8 {
        pmux(u16::from(a), u16::from(b), u16::from(s), 1, 4) as u8
    }

    #[inline(never)]
    fn pmux_2_2(a: u8, b: u8, s: u8) -> u8 {
        pmux(u16::from(a), u16::from(b), u16::from(s), 2, 2) as u8
    }

    #[inline(never)]
    fn pmux_3_1(a: u8, b: u8, s: u8) -> u8 {
        pmux(u16::from(a), u16::from(b), u16::from(s), 3, 1) as u8
    }

    #[inline(never)]
    fn pmux_4_4(a: u8, b: u16, s: u8) -> u8 {
        pmux(u16::from(a), b, u16::from(s), 4, 4) as u8
    }

    #[inline(never)]
    fn bwmux_1(a: u8, b: u8, s: u8) -> u8 {
        ((a & !s) | (b & s)) & 0b1
    }

    #[inline(never)]
    fn bwmux_3(a: u8, b: u8, s: u8) -> u8 {
        ((a & !s) | (b & s)) & 0b111
    }

    #[inline(never)]
    fn bweqx_1(a: (u8, u8), b: (u8, u8)) -> u8 {
        let ones = (a.0 & !a.1) ^ (b.0 & !b.1);
        !(ones | (a.1 ^ b.1)) & 0b1
    }

    #[inline(never)]
    fn bweqx_3(a: (u8, u8), b: (u8, u8)) -> u8 {
        let ones = (a.0 & !a.1) ^ (b.0 & !b.1);
        !(ones | (a.1 ^ b.1)) & 0b111
    }

    holds!(
        mux_1, mux_3, bmux_1_2, bmux_2_2, bmux_3_1, demux_1_2, demux_2_2,
        demux_3_1, pmux_1_4, pmux_2_2, pmux_3_1, pmux_4_4, bwmux_1, bwmux_3,
        bweqx_1, bweqx_3
        => [Verilog]
    );
};

/// `xprop/generate_mk.py`, the sequential cells `xprop/test.py -s` drives
/// with random patterns: `$ff` of 1 and 3 bits, which takes `D` on each
/// step of the global clock (`ff_1`, `ff_3`); `$dff` of a rising and a
/// falling `CLK_POLARITY`, its clock connected as `CLK !== 0` (`dff_1pd`,
/// `dff_1nd`, `dff_3pd`, `dff_3nd`); and `$dffe` of each `CLK_POLARITY` and
/// `EN_POLARITY` (`dffe_1pnd`, `dffe_1nnd`, `dffe_3pnd`, `dffe_3nnd`,
/// `dffe_1ppd`, `dffe_1npd`, `dffe_3ppd`, `dffe_3npd`), an `EN_POLARITY` of
/// 0 enabling under `EN = 0`. Each body reads one edge. `xprop/test.py`
/// compares the flows over the patterns: each design holds.
const _: () = {
    #[inline(never)]
    fn ff_1(d: u8) -> u8 {
        d & 0b1
    }

    #[inline(never)]
    fn ff_3(d: u8) -> u8 {
        d & 0b111
    }

    #[inline(never)]
    fn dff_1pd(d: u8) -> u8 {
        d & 0b1
    }

    #[inline(never)]
    fn dff_1nd(d: u8) -> u8 {
        d & 0b1
    }

    #[inline(never)]
    fn dff_3pd(d: u8) -> u8 {
        d & 0b111
    }

    #[inline(never)]
    fn dff_3nd(d: u8) -> u8 {
        d & 0b111
    }

    #[inline(never)]
    fn dffe_1pnd(en: bool, d: u8, q: u8) -> u8 {
        if !en { d & 0b1 } else { q & 0b1 }
    }

    #[inline(never)]
    fn dffe_1nnd(en: bool, d: u8, q: u8) -> u8 {
        if !en { d & 0b1 } else { q & 0b1 }
    }

    #[inline(never)]
    fn dffe_3pnd(en: bool, d: u8, q: u8) -> u8 {
        if !en { d & 0b111 } else { q & 0b111 }
    }

    #[inline(never)]
    fn dffe_3nnd(en: bool, d: u8, q: u8) -> u8 {
        if !en { d & 0b111 } else { q & 0b111 }
    }

    #[inline(never)]
    fn dffe_1ppd(en: bool, d: u8, q: u8) -> u8 {
        if en { d & 0b1 } else { q & 0b1 }
    }

    #[inline(never)]
    fn dffe_1npd(en: bool, d: u8, q: u8) -> u8 {
        if en { d & 0b1 } else { q & 0b1 }
    }

    #[inline(never)]
    fn dffe_3ppd(en: bool, d: u8, q: u8) -> u8 {
        if en { d & 0b111 } else { q & 0b111 }
    }

    #[inline(never)]
    fn dffe_3npd(en: bool, d: u8, q: u8) -> u8 {
        if en { d & 0b111 } else { q & 0b111 }
    }

    holds!(
        ff_1, ff_3, dff_1pd, dff_1nd, dff_3pd, dff_3nd, dffe_1pnd, dffe_1nnd,
        dffe_3pnd, dffe_3nnd, dffe_1ppd, dffe_1npd, dffe_3ppd, dffe_3npd
        => [Verilog]
    );
};

/// `sat/grom.ys`, the design `grom_computer` of `sat/grom_computer.v`: the
/// 8-bit processor `grom_cpu` of `sat/grom_cpu.v`, a state machine of 18
/// states over the program counter `PC`, the instruction register `IR`, the
/// segments `CS` and `DS`, the stack pointer `SP` and the registers `R[0:3]`,
/// with the clocked `alu` of `sat/alu.v` (16 operations, the flags `CF`,
/// `ZF` and `SF`), the clocked `ram_memory` of `sat/ram_memory.v` (4096
/// bytes, `store[0]` to `store[11]` the program `MOV DS,2`, `LOAD
/// R1,[R0]`, `INC R1` twice, `STORE [R0],R1`, `OUT [0],R1`, `INC R1`, `CALL
/// 0x100`, `HLT`, and `store[256]` to `store[258]` the routine `OUT [0],R1`,
/// `RET`), and `display_out`, which takes `memory_in` under `ioreq` and `we`.
/// `prep -top grom_computer` and `sim -clock clk -reset reset -n 80` run 80
/// clocks with `reset` high over the first, and the replays of the trace with
/// `-start 25ns -stop 100ns -sim-cmp`, `-sim-gold` and `-n 10 -sim-gate`
/// match it: the design holds. Each register without an initial value reads
/// zero.
const _: () = {
    const STATE_RESET: u8 = 0b00000;
    const STATE_FETCH_PREP: u8 = 0b00001;
    const STATE_FETCH_WAIT: u8 = 0b00010;
    const STATE_FETCH: u8 = 0b00011;
    const STATE_EXECUTE: u8 = 0b00100;
    const STATE_FETCH_VALUE_PREP: u8 = 0b00101;
    const STATE_FETCH_VALUE: u8 = 0b00110;
    const STATE_EXECUTE_DBL: u8 = 0b00111;
    const STATE_LOAD_VALUE: u8 = 0b01000;
    const STATE_LOAD_VALUE_WAIT: u8 = 0b01001;
    const STATE_ALU_RESULT_WAIT: u8 = 0b01010;
    const STATE_ALU_RESULT: u8 = 0b01011;
    const STATE_PUSH_PC_LOW: u8 = 0b01100;
    const STATE_JUMP: u8 = 0b01101;
    const STATE_RET_VALUE_WAIT: u8 = 0b01110;
    const STATE_RET_VALUE: u8 = 0b01111;
    const STATE_RET_VALUE_WAIT2: u8 = 0b10000;
    const STATE_RET_VALUE2: u8 = 0b10001;

    const ALU_OP_ADD: u8 = 0b0000;
    const ALU_OP_SUB: u8 = 0b0001;
    const ALU_OP_ADC: u8 = 0b0010;
    const ALU_OP_SBC: u8 = 0b0011;
    const ALU_OP_AND: u8 = 0b0100;
    const ALU_OP_OR: u8 = 0b0101;
    const ALU_OP_NOT: u8 = 0b0110;
    const ALU_OP_XOR: u8 = 0b0111;
    const ALU_OP_SHL: u8 = 0b1000;
    const ALU_OP_SHR: u8 = 0b1001;
    const ALU_OP_SAL: u8 = 0b1010;
    const ALU_OP_SAR: u8 = 0b1011;
    const ALU_OP_ROL: u8 = 0b1100;
    const ALU_OP_ROR: u8 = 0b1101;
    const ALU_OP_RCL: u8 = 0b1110;

    /// One edge of `alu`: the 9-bit `tmp` of the operation, then `result`,
    /// `CF`, `ZF` and `SF`.
    #[inline(always)]
    fn alu(a: u8, b: u8, operation: u8, cf: bool) -> (u8, bool, bool, bool) {
        let (a16, b16, c) = (u16::from(a), u16::from(b), u16::from(cf));
        let a0 = u16::from(a & 1);
        let a7 = u16::from(a >> 7);
        let tmp = match operation & 0xF {
            ALU_OP_ADD => a16.wrapping_add(b16),
            ALU_OP_SUB => a16.wrapping_sub(b16),
            ALU_OP_ADC => a16.wrapping_add(b16).wrapping_add(c),
            ALU_OP_SBC => a16.wrapping_sub(b16).wrapping_sub(c),
            ALU_OP_AND => a16 & b16,
            ALU_OP_OR => a16 | b16,
            ALU_OP_NOT => !b16 & 0xFF,
            ALU_OP_XOR => a16 ^ b16,
            ALU_OP_SHL | ALU_OP_SAL => a16 << 1,
            ALU_OP_SHR => a0 << 8 | a16 >> 1,
            ALU_OP_SAR => a0 << 8 | a7 << 7 | a16 >> 1,
            ALU_OP_ROL => a16 << 1 | a7,
            ALU_OP_ROR => a0 << 8 | a0 << 7 | a16 >> 1,
            ALU_OP_RCL => a16 << 1 | c,
            _ => a0 << 8 | c << 7 | a16 >> 1,
        } & 0x1FF;
        (
            tmp as u8,
            tmp & 0x100 != 0,
            tmp & 0xFF == 0,
            tmp & 0x80 != 0,
        )
    }

    #[inline(never)]
    fn grom_computer() -> (bool, u8) {
        let mut store = [0_u8; 4096];
        store[0] = 0b11100001;
        store[1] = 0b00000010;
        store[2] = 0b01010100;
        store[3] = 0b00110001;
        store[4] = 0b00110001;
        store[5] = 0b01100001;
        store[6] = 0b11010001;
        store[7] = 0b00000000;
        store[8] = 0b00110001;
        store[9] = 0b10100001;
        store[10] = 0b00000000;
        store[11] = 0b01111111;
        store[256] = 0b11010001;
        store[257] = 0b00000000;
        store[258] = 0b01111110;
        store[512] = 0b00000000;

        let (mut pc, mut ir, mut value) = (0_u16, 0_u8, 0_u8);
        let (mut cs, mut ds, mut sp) = (0_u8, 0_u8, 0_u16);
        let mut r = [0_u8; 4];
        let mut future_pc = 0_u16;
        let mut state = STATE_RESET;
        let (mut alu_a, mut alu_b, mut alu_op) = (0_u8, 0_u8, 0_u8);
        let mut result_reg = 0_usize;
        let (mut addr, mut data_out) = (0_u16, 0_u8);
        let (mut we, mut ioreq, mut hlt) = (false, false, false);
        let mut jump;
        let (mut alu_res, mut alu_cf, mut alu_zf, mut alu_sf) =
            (0_u8, false, false, false);
        let (mut memory_out, mut display_out) = (0_u8, 0_u8);

        let mut cycle = 0_u32;
        while cycle < 80 {
            let reset = cycle == 0;
            let data_in = memory_out;
            let memory_in = data_out;
            let mem_enable = we & !ioreq;
            let index = usize::from(addr & 0xFFF);
            let next_memory_out = if mem_enable {
                store[index] = memory_in;
                memory_out
            } else {
                store[index]
            };
            if ioreq && we {
                display_out = memory_in;
            }
            let next_alu = alu(alu_a, alu_b, alu_op, alu_cf);

            let (mut n_pc, mut n_ir, mut n_value) = (pc, ir, value);
            let (mut n_cs, mut n_ds, mut n_sp) = (cs, ds, sp);
            let mut n_r = r;
            let mut n_future_pc = future_pc;
            let n_state;
            let (mut n_alu_a, mut n_alu_b, mut n_alu_op) =
                (alu_a, alu_b, alu_op);
            let mut n_result_reg = result_reg;
            let (mut n_addr, mut n_data_out) = (addr, data_out);
            let (mut n_we, mut n_ioreq, mut n_hlt) = (we, ioreq, hlt);
            let low2 = usize::from(ir & 0b11);
            let high2 = usize::from(ir >> 2 & 0b11);
            let target = u16::from(ir & 0xF) << 8 | u16::from(value);

            if reset {
                n_state = STATE_RESET;
                n_hlt = false;
            } else {
                match state {
                    STATE_RESET => {
                        n_pc = 0x000;
                        n_state = STATE_FETCH_PREP;
                        n_cs = 0x0;
                        n_ds = 0x0;
                        n_r = [0x00; 4];
                        n_sp = 0xfff;
                    }
                    STATE_FETCH_PREP => {
                        n_addr = pc;
                        n_we = false;
                        n_ioreq = false;
                        n_state = STATE_FETCH_WAIT;
                    }
                    STATE_FETCH_WAIT => {
                        n_state =
                            if hlt { STATE_FETCH_PREP } else { STATE_FETCH };
                    }
                    STATE_FETCH => {
                        n_ir = data_in;
                        n_pc = pc.wrapping_add(1) & 0xFFF;
                        n_state = STATE_EXECUTE;
                    }
                    STATE_EXECUTE => {
                        if ir & 0x80 != 0 {
                            n_addr = pc;
                            n_state = STATE_FETCH_VALUE_PREP;
                            n_pc = pc.wrapping_add(1) & 0xFFF;
                        } else {
                            match ir >> 4 & 0b111 {
                                0b000 => {
                                    n_r[high2] = r[low2];
                                    n_state = STATE_FETCH_PREP;
                                }
                                0b001 => {
                                    n_alu_a = r[0];
                                    n_alu_b = r[low2];
                                    n_result_reg = 0;
                                    n_alu_op = high2 as u8;
                                    n_state = STATE_ALU_RESULT_WAIT;
                                }
                                0b010 => {
                                    n_alu_a = r[0];
                                    n_alu_b = r[low2];
                                    n_result_reg = 0;
                                    n_alu_op = 0b0100 | high2 as u8;
                                    n_state = STATE_ALU_RESULT_WAIT;
                                }
                                0b011 => {
                                    let compare = ir & 0b1000 != 0;
                                    n_result_reg = low2;
                                    n_state = if compare {
                                        STATE_FETCH_PREP
                                    } else {
                                        STATE_ALU_RESULT_WAIT
                                    };
                                    n_alu_a =
                                        if compare { r[0] } else { r[low2] };
                                    n_alu_b = if compare {
                                        r[low2]
                                    } else {
                                        0b00000001
                                    };
                                    n_alu_op = match high2 {
                                        0b00 => 0b0000,
                                        0b01 => 0b0001,
                                        0b10 => 0b0001,
                                        _ => 0b0100,
                                    };
                                }
                                0b100 => {
                                    if ir & 0b1000 == 0 {
                                        n_alu_a = r[0];
                                        n_result_reg = 0;
                                        n_alu_op = 0b1000 | ir & 0b111;
                                        n_state = STATE_ALU_RESULT_WAIT;
                                    } else if ir & 0b100 == 0 {
                                        n_addr = sp;
                                        n_we = true;
                                        n_ioreq = false;
                                        n_data_out = r[low2];
                                        n_sp = sp.wrapping_sub(1) & 0xFFF;
                                        n_state = STATE_FETCH_PREP;
                                    } else {
                                        n_addr = sp.wrapping_add(1) & 0xFFF;
                                        n_we = false;
                                        n_ioreq = false;
                                        n_result_reg = low2;
                                        n_sp = sp.wrapping_add(1) & 0xFFF;
                                        n_state = STATE_LOAD_VALUE_WAIT;
                                    }
                                }
                                0b101 => {
                                    n_addr =
                                        u16::from(ds) << 8 | u16::from(r[low2]);
                                    n_we = false;
                                    n_ioreq = false;
                                    n_result_reg = high2;
                                    n_state = STATE_LOAD_VALUE_WAIT;
                                }
                                0b110 => {
                                    n_addr = u16::from(ds) << 8
                                        | u16::from(r[high2]);
                                    n_we = true;
                                    n_ioreq = false;
                                    n_data_out = r[low2];
                                    n_state = STATE_FETCH_PREP;
                                }
                                _ => match high2 {
                                    0b00 => {
                                        n_cs = r[low2] & 0xF;
                                        n_state = STATE_FETCH_PREP;
                                    }
                                    0b01 => {
                                        n_ds = r[low2] & 0xF;
                                        n_state = STATE_FETCH_PREP;
                                    }
                                    0b10 => {
                                        match low2 {
                                            0b00 => {
                                                n_addr = sp;
                                                n_we = true;
                                                n_ioreq = false;
                                                n_data_out = cs;
                                                n_sp =
                                                    sp.wrapping_sub(1) & 0xFFF;
                                            }
                                            0b01 => {
                                                n_addr = sp;
                                                n_we = true;
                                                n_ioreq = false;
                                                n_data_out = ds;
                                                n_sp =
                                                    sp.wrapping_sub(1) & 0xFFF;
                                            }
                                            _ => {}
                                        }
                                        n_state = STATE_FETCH_PREP;
                                    }
                                    _ => match low2 {
                                        0b10 => {
                                            n_addr = sp.wrapping_add(1) & 0xFFF;
                                            n_we = false;
                                            n_ioreq = false;
                                            n_sp = sp.wrapping_add(1) & 0xFFF;
                                            n_state = STATE_RET_VALUE_WAIT;
                                        }
                                        0b11 => {
                                            n_hlt = true;
                                            n_state = STATE_FETCH_PREP;
                                        }
                                        _ => n_state = STATE_FETCH_PREP,
                                    },
                                },
                            }
                        }
                    }
                    STATE_FETCH_VALUE_PREP => n_state = STATE_FETCH_VALUE,
                    STATE_FETCH_VALUE => {
                        n_value = data_in;
                        n_state = STATE_EXECUTE_DBL;
                    }
                    STATE_EXECUTE_DBL => match ir >> 4 & 0b111 {
                        0b000 => {
                            jump = match ir & 0b111 {
                                0b000 => true,
                                0b001 => alu_cf,
                                0b010 => !alu_cf,
                                0b011 => alu_sf,
                                0b100 => !alu_sf,
                                0b101 => alu_zf,
                                0b110 => !alu_zf,
                                _ => false,
                            };
                            if jump {
                                let destination = if ir & 0b1000 == 0 {
                                    u16::from(cs) << 8 | u16::from(value)
                                } else {
                                    let extended = if value & 0x80 != 0 {
                                        0xF00 | u16::from(value)
                                    } else {
                                        u16::from(value)
                                    };
                                    pc.wrapping_add(extended) & 0xFFF
                                };
                                n_pc = destination;
                                n_addr = destination;
                                n_we = false;
                                n_ioreq = false;
                            }
                            n_state = STATE_FETCH_PREP;
                        }
                        0b001 => {
                            n_pc = target;
                            n_addr = target;
                            n_we = false;
                            n_ioreq = false;
                            n_state = STATE_FETCH_PREP;
                        }
                        0b010 => {
                            n_future_pc = target;
                            n_addr = sp;
                            n_we = true;
                            n_ioreq = false;
                            n_data_out = (pc >> 8 & 0xF) as u8;
                            n_sp = sp.wrapping_sub(1) & 0xFFF;
                            n_state = STATE_PUSH_PC_LOW;
                        }
                        0b011 => {
                            n_sp = target;
                            n_state = STATE_FETCH_PREP;
                        }
                        0b100 => {
                            n_ioreq = true;
                            n_we = false;
                            n_addr = u16::from(value);
                            n_result_reg = low2;
                            n_state = STATE_LOAD_VALUE_WAIT;
                        }
                        0b101 => {
                            n_ioreq = true;
                            n_we = true;
                            n_addr = u16::from(value);
                            n_data_out = r[low2];
                            n_state = STATE_FETCH_PREP;
                        }
                        0b110 => {
                            match low2 {
                                0b00 => n_cs = value & 0xF,
                                0b01 => n_ds = value & 0xF,
                                _ => {}
                            }
                            n_state = STATE_FETCH_PREP;
                        }
                        _ => match high2 {
                            0b00 => {
                                n_r[low2] = value;
                                n_state = STATE_FETCH_PREP;
                            }
                            0b01 => {
                                n_addr = u16::from(ds) << 8 | u16::from(value);
                                n_we = false;
                                n_ioreq = false;
                                n_result_reg = low2;
                                n_state = STATE_LOAD_VALUE_WAIT;
                            }
                            0b10 => {
                                n_addr = u16::from(ds) << 8 | u16::from(value);
                                n_we = true;
                                n_ioreq = false;
                                n_data_out = r[low2];
                                n_state = STATE_FETCH_PREP;
                            }
                            _ => n_state = STATE_FETCH_PREP,
                        },
                    },
                    STATE_LOAD_VALUE_WAIT => n_state = STATE_LOAD_VALUE,
                    STATE_LOAD_VALUE => {
                        n_r[result_reg] = data_in;
                        n_we = false;
                        n_state = STATE_FETCH_PREP;
                    }
                    STATE_ALU_RESULT_WAIT => n_state = STATE_ALU_RESULT,
                    STATE_ALU_RESULT => {
                        n_r[result_reg] = alu_res;
                        n_state = STATE_FETCH_PREP;
                    }
                    STATE_PUSH_PC_LOW => {
                        n_addr = sp;
                        n_we = true;
                        n_ioreq = false;
                        n_data_out = pc as u8;
                        n_sp = sp.wrapping_sub(1) & 0xFFF;
                        n_state = STATE_JUMP;
                    }
                    STATE_JUMP => {
                        n_pc = future_pc;
                        n_state = STATE_FETCH_PREP;
                    }
                    STATE_RET_VALUE_WAIT => n_state = STATE_RET_VALUE,
                    STATE_RET_VALUE => {
                        n_future_pc = u16::from(data_in);
                        n_we = false;
                        n_state = STATE_RET_VALUE_WAIT2;
                        n_addr = sp.wrapping_add(1) & 0xFFF;
                        n_ioreq = false;
                        n_sp = sp.wrapping_add(1) & 0xFFF;
                    }
                    STATE_RET_VALUE_WAIT2 => n_state = STATE_RET_VALUE2,
                    STATE_RET_VALUE2 => {
                        n_future_pc =
                            (future_pc | u16::from(data_in) << 8) & 0xFFF;
                        n_we = false;
                        n_state = STATE_JUMP;
                    }
                    _ => n_state = STATE_FETCH_PREP,
                }
            }

            (pc, ir, value, cs, ds, sp) =
                (n_pc, n_ir, n_value, n_cs, n_ds, n_sp);
            r = n_r;
            future_pc = n_future_pc;
            state = n_state;
            (alu_a, alu_b, alu_op) = (n_alu_a, n_alu_b, n_alu_op);
            result_reg = n_result_reg;
            (addr, data_out) = (n_addr, n_data_out);
            (we, ioreq, hlt) = (n_we, n_ioreq, n_hlt);
            (alu_res, alu_cf, alu_zf, alu_sf) = next_alu;
            memory_out = next_memory_out;
            cycle = cycle.wrapping_add(1);
        }
        (hlt, display_out)
    }

    holds!(grom_computer => [Verilog]);
};

/// `various/sim_const.ys`, the design `top`: on `posedge clk`, `q <= x &
/// 2'b11` of the constant `x = 2'b10`. `proc` and `sim -clock clk -n 1 -w top`
/// write the value of the step as `init 2'b10` on `q`: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> u8 {
        let x = 0b10_u8;
        x & 0b11
    }

    holds!(top => [Verilog]);
};
