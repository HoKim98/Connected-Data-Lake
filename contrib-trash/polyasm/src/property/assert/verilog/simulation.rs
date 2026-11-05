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
//! - `functional/rtlil_cells.py`, `functional/test_functional.py` and
//!   `functional/conftest.py`: the cell `UUT` of each module `gold` that
//!   `generate_test_cases` draws, every entry of `rtlil_cells` but
//!   `PicorvCell`, each under the id pytest gives it, through `test_cxx`, the
//!   one test `functional/generate_mk.py` runs (`pytest -m "not smt and not
//!   rkt"`).
//! - `functional/picorv32.v` with `functional/picorv32_tb.v`: the design `gold`
//!   that `PicorvCell` (the pytest id `picorv`) and `test_print_graph` read,
//!   under the id `picorv`.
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
//! `functional/test_functional.py` writes each cell of `rtlil_cells` as the
//! cell `UUT` of the module `gold`, whose ports carry the names and widths of
//! the cell, turns it into C++ through `clk2fflogic` and
//! `write_functional_cxx`, runs the model over 1000 steps of random
//! two-valued inputs (`vcd_harness.cc`), and replays the trace through `sim
//! -r functional.vcd -scope gold -sim-gold`. A pytest id reads with each `-`
//! as `_` and `S` and `U` in lower case (`add-16-32-48-S-S` reads
//! `add_16_32_48_s_s`), and each value at the width and signedness the
//! functions `RTLIL::const_*` of `kernel/calc.cc` give it, which `sim` and
//! the functional backend share. The `LUT` that the seed of a run draws for
//! `$lut` reads as the last argument of the body.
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
/// of `undrv` retains the undriven trace entry, and the design breaks.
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

/// `functional/rtlil_cells.py:288`, `UnaryCell("not", unary_widths)`: the cell
/// `$not`, `Y = ~A`, `A` extended to `Y_WIDTH`, with its sign where `A_SIGNED`,
/// and cut to `Y_WIDTH`, at the `A_WIDTH`, `Y_WIDTH` and `A_SIGNED` of each
/// entry of `unary_widths` (`not-6-12-S`, `not-6-12-U`, `not-32-16-S`,
/// `not-32-16-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn not_6_12_s(a: u8) -> u16 {
        let a = sext(u64::from(a), 6);
        low(!a, 12) as u16
    }

    #[inline(never)]
    fn not_6_12_u(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        low(!a, 12) as u16
    }

    #[inline(never)]
    fn not_32_16_s(a: u32) -> u16 {
        let a = sext(u64::from(a), 32);
        !a as u16
    }

    #[inline(never)]
    fn not_32_16_u(a: u32) -> u16 {
        let a = u64::from(a);
        !a as u16
    }

    holds!(not_6_12_s, not_6_12_u, not_32_16_s, not_32_16_u => [Verilog]);
};

/// `functional/rtlil_cells.py:289`, `UnaryCell("pos", unary_widths)`: the cell
/// `$pos`, `Y = A`, `A` extended to `Y_WIDTH`, with its sign where `A_SIGNED`,
/// and cut to `Y_WIDTH`, at the `A_WIDTH`, `Y_WIDTH` and `A_SIGNED` of each
/// entry of `unary_widths` (`pos-6-12-S`, `pos-6-12-U`, `pos-32-16-S`,
/// `pos-32-16-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn pos_6_12_s(a: u8) -> u16 {
        let a = sext(u64::from(a), 6);
        low(a, 12) as u16
    }

    #[inline(never)]
    fn pos_6_12_u(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        low(a, 12) as u16
    }

    #[inline(never)]
    fn pos_32_16_s(a: u32) -> u16 {
        let a = sext(u64::from(a), 32);
        a as u16
    }

    #[inline(never)]
    fn pos_32_16_u(a: u32) -> u16 {
        let a = u64::from(a);
        a as u16
    }

    holds!(pos_6_12_s, pos_6_12_u, pos_32_16_s, pos_32_16_u => [Verilog]);
};

/// `functional/rtlil_cells.py:290`, `UnaryCell("neg", unary_widths)`: the cell
/// `$neg`, `Y = -A`, `A` extended to `Y_WIDTH`, with its sign where `A_SIGNED`,
/// and cut to `Y_WIDTH`, at the `A_WIDTH`, `Y_WIDTH` and `A_SIGNED` of each
/// entry of `unary_widths` (`neg-6-12-S`, `neg-6-12-U`, `neg-32-16-S`,
/// `neg-32-16-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn neg_6_12_s(a: u8) -> u16 {
        let a = sext(u64::from(a), 6);
        low(a.wrapping_neg(), 12) as u16
    }

    #[inline(never)]
    fn neg_6_12_u(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        low(a.wrapping_neg(), 12) as u16
    }

    #[inline(never)]
    fn neg_32_16_s(a: u32) -> u16 {
        let a = sext(u64::from(a), 32);
        a.wrapping_neg() as u16
    }

    #[inline(never)]
    fn neg_32_16_u(a: u32) -> u16 {
        let a = u64::from(a);
        a.wrapping_neg() as u16
    }

    holds!(neg_6_12_s, neg_6_12_u, neg_32_16_s, neg_32_16_u => [Verilog]);
};

/// `functional/rtlil_cells.py:291`, `BinaryCell("and", binary_widths)`: the
/// cell `$and`, `Y = A & B`, `A` and `B` extended to the widest of `A_WIDTH`,
/// `B_WIDTH` and `Y_WIDTH`, with their signs where `A_SIGNED` and `B_SIGNED`,
/// and the answer cut to `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`,
/// `A_SIGNED` and `B_SIGNED` of each entry of `binary_widths`
/// (`and-16-32-48-S-S`, `and-16-32-48-U-U`, `and-32-16-48-S-S`,
/// `and-32-16-48-U-U`, `and-32-32-16-S-S`, `and-32-32-16-U-U`, `and-4-4-8-S-S`,
/// `and-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn and_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (sext(u64::from(a), 16), sext(u64::from(b), 32));
        low(a & b, 48)
    }

    #[inline(never)]
    fn and_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a & b, 48)
    }

    #[inline(never)]
    fn and_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 16));
        low(a & b, 48)
    }

    #[inline(never)]
    fn and_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a & b, 48)
    }

    #[inline(never)]
    fn and_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 32));
        (a & b) as u16
    }

    #[inline(never)]
    fn and_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        (a & b) as u16
    }

    #[inline(never)]
    fn and_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (sext(u64::from(a), 4), sext(u64::from(b), 4));
        (a & b) as u8
    }

    #[inline(never)]
    fn and_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        (a & b) as u8
    }

    holds!(
        and_16_32_48_s_s, and_16_32_48_u_u, and_32_16_48_s_s, and_32_16_48_u_u,
        and_32_32_16_s_s, and_32_32_16_u_u, and_4_4_8_s_s, and_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:292`, `BinaryCell("or", binary_widths)`: the cell
/// `$or`, `Y = A | B`, `A` and `B` extended to the widest of `A_WIDTH`,
/// `B_WIDTH` and `Y_WIDTH`, with their signs where `A_SIGNED` and `B_SIGNED`,
/// and the answer cut to `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`,
/// `A_SIGNED` and `B_SIGNED` of each entry of `binary_widths`
/// (`or-16-32-48-S-S`, `or-16-32-48-U-U`, `or-32-16-48-S-S`, `or-32-16-48-U-U`,
/// `or-32-32-16-S-S`, `or-32-32-16-U-U`, `or-4-4-8-S-S`, `or-4-4-8-U-U`).
/// `test_cxx` writes the cell `UUT` into the module `gold`; `read_rtlil`,
/// `clk2fflogic` and `write_functional_cxx` turn it into C++, and the replay
/// `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps the model
/// runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn or_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (sext(u64::from(a), 16), sext(u64::from(b), 32));
        low(a | b, 48)
    }

    #[inline(never)]
    fn or_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a | b, 48)
    }

    #[inline(never)]
    fn or_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 16));
        low(a | b, 48)
    }

    #[inline(never)]
    fn or_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a | b, 48)
    }

    #[inline(never)]
    fn or_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 32));
        (a | b) as u16
    }

    #[inline(never)]
    fn or_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        (a | b) as u16
    }

    #[inline(never)]
    fn or_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (sext(u64::from(a), 4), sext(u64::from(b), 4));
        (a | b) as u8
    }

    #[inline(never)]
    fn or_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        (a | b) as u8
    }

    holds!(
        or_16_32_48_s_s, or_16_32_48_u_u, or_32_16_48_s_s, or_32_16_48_u_u,
        or_32_32_16_s_s, or_32_32_16_u_u, or_4_4_8_s_s, or_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:293`, `BinaryCell("xor", binary_widths)`: the
/// cell `$xor`, `Y = A ^ B`, `A` and `B` extended to the widest of `A_WIDTH`,
/// `B_WIDTH` and `Y_WIDTH`, with their signs where `A_SIGNED` and `B_SIGNED`,
/// and the answer cut to `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`,
/// `A_SIGNED` and `B_SIGNED` of each entry of `binary_widths`
/// (`xor-16-32-48-S-S`, `xor-16-32-48-U-U`, `xor-32-16-48-S-S`,
/// `xor-32-16-48-U-U`, `xor-32-32-16-S-S`, `xor-32-32-16-U-U`, `xor-4-4-8-S-S`,
/// `xor-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn xor_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (sext(u64::from(a), 16), sext(u64::from(b), 32));
        low(a ^ b, 48)
    }

    #[inline(never)]
    fn xor_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a ^ b, 48)
    }

    #[inline(never)]
    fn xor_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 16));
        low(a ^ b, 48)
    }

    #[inline(never)]
    fn xor_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a ^ b, 48)
    }

    #[inline(never)]
    fn xor_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 32));
        (a ^ b) as u16
    }

    #[inline(never)]
    fn xor_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        (a ^ b) as u16
    }

    #[inline(never)]
    fn xor_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (sext(u64::from(a), 4), sext(u64::from(b), 4));
        (a ^ b) as u8
    }

    #[inline(never)]
    fn xor_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        (a ^ b) as u8
    }

    holds!(
        xor_16_32_48_s_s, xor_16_32_48_u_u, xor_32_16_48_s_s, xor_32_16_48_u_u,
        xor_32_32_16_s_s, xor_32_32_16_u_u, xor_4_4_8_s_s, xor_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:294`, `BinaryCell("xnor", binary_widths)`: the
/// cell `$xnor`, `Y = A ~^ B`, `A` and `B` extended to the widest of `A_WIDTH`,
/// `B_WIDTH` and `Y_WIDTH`, with their signs where `A_SIGNED` and `B_SIGNED`,
/// and the answer cut to `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`,
/// `A_SIGNED` and `B_SIGNED` of each entry of `binary_widths`
/// (`xnor-16-32-48-S-S`, `xnor-16-32-48-U-U`, `xnor-32-16-48-S-S`,
/// `xnor-32-16-48-U-U`, `xnor-32-32-16-S-S`, `xnor-32-32-16-U-U`,
/// `xnor-4-4-8-S-S`, `xnor-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into
/// the module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx`
/// turn it into C++, and the replay `sim -r functional.vcd -scope gold
/// -sim-gold` of the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn xnor_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (sext(u64::from(a), 16), sext(u64::from(b), 32));
        low(!(a ^ b), 48)
    }

    #[inline(never)]
    fn xnor_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(!(a ^ b), 48)
    }

    #[inline(never)]
    fn xnor_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 16));
        low(!(a ^ b), 48)
    }

    #[inline(never)]
    fn xnor_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(!(a ^ b), 48)
    }

    #[inline(never)]
    fn xnor_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 32));
        !(a ^ b) as u16
    }

    #[inline(never)]
    fn xnor_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        !(a ^ b) as u16
    }

    #[inline(never)]
    fn xnor_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (sext(u64::from(a), 4), sext(u64::from(b), 4));
        !(a ^ b) as u8
    }

    #[inline(never)]
    fn xnor_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        !(a ^ b) as u8
    }

    holds!(
        xnor_16_32_48_s_s, xnor_16_32_48_u_u, xnor_32_16_48_s_s,
        xnor_32_16_48_u_u, xnor_32_32_16_s_s, xnor_32_32_16_u_u, xnor_4_4_8_s_s,
        xnor_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:295`, `UnaryCell("reduce_and", unary_widths)`:
/// the cell `$reduce_and`, `Y = &A`, one bit extended with zeros to `Y_WIDTH`,
/// at the `A_WIDTH`, `Y_WIDTH` and `A_SIGNED` of each entry of `unary_widths`
/// (`reduce_and-6-12-S`, `reduce_and-6-12-U`, `reduce_and-32-16-S`,
/// `reduce_and-32-16-U`). `test_cxx` writes the cell `UUT` into the module
/// `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into
/// C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of the
/// 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn reduce_and_6_12_s(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        u16::from(a == 0x3F)
    }

    #[inline(never)]
    fn reduce_and_6_12_u(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        u16::from(a == 0x3F)
    }

    #[inline(never)]
    fn reduce_and_32_16_s(a: u32) -> u16 {
        let a = u64::from(a);
        u16::from(a == 0xFFFF_FFFF)
    }

    #[inline(never)]
    fn reduce_and_32_16_u(a: u32) -> u16 {
        let a = u64::from(a);
        u16::from(a == 0xFFFF_FFFF)
    }

    holds!(
        reduce_and_6_12_s, reduce_and_6_12_u, reduce_and_32_16_s,
        reduce_and_32_16_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:296`, `UnaryCell("reduce_or", unary_widths)`: the
/// cell `$reduce_or`, `Y = |A`, one bit extended with zeros to `Y_WIDTH`, at
/// the `A_WIDTH`, `Y_WIDTH` and `A_SIGNED` of each entry of `unary_widths`
/// (`reduce_or-6-12-S`, `reduce_or-6-12-U`, `reduce_or-32-16-S`,
/// `reduce_or-32-16-U`). `test_cxx` writes the cell `UUT` into the module
/// `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into
/// C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of the
/// 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn reduce_or_6_12_s(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        u16::from(a != 0)
    }

    #[inline(never)]
    fn reduce_or_6_12_u(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        u16::from(a != 0)
    }

    #[inline(never)]
    fn reduce_or_32_16_s(a: u32) -> u16 {
        let a = u64::from(a);
        u16::from(a != 0)
    }

    #[inline(never)]
    fn reduce_or_32_16_u(a: u32) -> u16 {
        let a = u64::from(a);
        u16::from(a != 0)
    }

    holds!(
        reduce_or_6_12_s, reduce_or_6_12_u, reduce_or_32_16_s, reduce_or_32_16_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:297`, `UnaryCell("reduce_xor", unary_widths)`:
/// the cell `$reduce_xor`, `Y = ^A`, one bit extended with zeros to `Y_WIDTH`,
/// at the `A_WIDTH`, `Y_WIDTH` and `A_SIGNED` of each entry of `unary_widths`
/// (`reduce_xor-6-12-S`, `reduce_xor-6-12-U`, `reduce_xor-32-16-S`,
/// `reduce_xor-32-16-U`). `test_cxx` writes the cell `UUT` into the module
/// `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into
/// C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of the
/// 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn reduce_xor_6_12_s(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        (a.count_ones() & 1) as u16
    }

    #[inline(never)]
    fn reduce_xor_6_12_u(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        (a.count_ones() & 1) as u16
    }

    #[inline(never)]
    fn reduce_xor_32_16_s(a: u32) -> u16 {
        let a = u64::from(a);
        (a.count_ones() & 1) as u16
    }

    #[inline(never)]
    fn reduce_xor_32_16_u(a: u32) -> u16 {
        let a = u64::from(a);
        (a.count_ones() & 1) as u16
    }

    holds!(
        reduce_xor_6_12_s, reduce_xor_6_12_u, reduce_xor_32_16_s,
        reduce_xor_32_16_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:298`, `UnaryCell("reduce_xnor", unary_widths)`:
/// the cell `$reduce_xnor`, `Y = ~^A`, one bit extended with zeros to
/// `Y_WIDTH`, at the `A_WIDTH`, `Y_WIDTH` and `A_SIGNED` of each entry of
/// `unary_widths` (`reduce_xnor-6-12-S`, `reduce_xnor-6-12-U`,
/// `reduce_xnor-32-16-S`, `reduce_xnor-32-16-U`). `test_cxx` writes the cell
/// `UUT` into the module `gold`; `read_rtlil`, `clk2fflogic` and
/// `write_functional_cxx` turn it into C++, and the replay `sim -r
/// functional.vcd -scope gold -sim-gold` of the 1000 steps the model runs
/// matches: each design holds.
const _: () = {
    #[inline(never)]
    fn reduce_xnor_6_12_s(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        (!a.count_ones() & 1) as u16
    }

    #[inline(never)]
    fn reduce_xnor_6_12_u(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        (!a.count_ones() & 1) as u16
    }

    #[inline(never)]
    fn reduce_xnor_32_16_s(a: u32) -> u16 {
        let a = u64::from(a);
        (!a.count_ones() & 1) as u16
    }

    #[inline(never)]
    fn reduce_xnor_32_16_u(a: u32) -> u16 {
        let a = u64::from(a);
        (!a.count_ones() & 1) as u16
    }

    holds!(
        reduce_xnor_6_12_s, reduce_xnor_6_12_u, reduce_xnor_32_16_s,
        reduce_xnor_32_16_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:299`, `UnaryCell("reduce_bool", unary_widths)`:
/// the cell `$reduce_bool`, `Y = A != 0`, one bit extended with zeros to
/// `Y_WIDTH`, at the `A_WIDTH`, `Y_WIDTH` and `A_SIGNED` of each entry of
/// `unary_widths` (`reduce_bool-6-12-S`, `reduce_bool-6-12-U`,
/// `reduce_bool-32-16-S`, `reduce_bool-32-16-U`). `test_cxx` writes the cell
/// `UUT` into the module `gold`; `read_rtlil`, `clk2fflogic` and
/// `write_functional_cxx` turn it into C++, and the replay `sim -r
/// functional.vcd -scope gold -sim-gold` of the 1000 steps the model runs
/// matches: each design holds.
const _: () = {
    #[inline(never)]
    fn reduce_bool_6_12_s(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        u16::from(a != 0)
    }

    #[inline(never)]
    fn reduce_bool_6_12_u(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        u16::from(a != 0)
    }

    #[inline(never)]
    fn reduce_bool_32_16_s(a: u32) -> u16 {
        let a = u64::from(a);
        u16::from(a != 0)
    }

    #[inline(never)]
    fn reduce_bool_32_16_u(a: u32) -> u16 {
        let a = u64::from(a);
        u16::from(a != 0)
    }

    holds!(
        reduce_bool_6_12_s, reduce_bool_6_12_u, reduce_bool_32_16_s,
        reduce_bool_32_16_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:300`, `ShiftCell("shl", shift_widths)`: the cell
/// `$shl`, `Y = A << B`, `A` extended to `Y_WIDTH` with its sign where
/// `A_SIGNED` (`RTLIL::const_shl`) and shifted by the unsigned `B`, a shift of
/// `Y_WIDTH` or more answering zero, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`,
/// `A_SIGNED` and `B_SIGNED` of each entry of `shift_widths`
/// (`shl-32-6-64-S-U`, `shl-32-6-64-U-U`, `shl-32-32-64-S-U`,
/// `shl-32-32-64-U-U`, `shl-32-6-16-U-U`, `shl-1-4-1-U-U`, `shl-1-4-1-S-U`).
/// `test_cxx` writes the cell `UUT` into the module `gold`; `read_rtlil`,
/// `clk2fflogic` and `write_functional_cxx` turn it into C++, and the replay
/// `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps the model
/// runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn shl_32_6_64_s_u(a: u32, b: u8) -> u64 {
        let a = sext(u64::from(a), 32);
        a.checked_shl(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shl_32_6_64_u_u(a: u32, b: u8) -> u64 {
        let a = u64::from(a);
        a.checked_shl(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shl_32_32_64_s_u(a: u32, b: u32) -> u64 {
        let a = sext(u64::from(a), 32);
        a.checked_shl(b).unwrap_or(0)
    }

    #[inline(never)]
    fn shl_32_32_64_u_u(a: u32, b: u32) -> u64 {
        let a = u64::from(a);
        a.checked_shl(b).unwrap_or(0)
    }

    #[inline(never)]
    fn shl_32_6_16_u_u(a: u32, b: u8) -> u16 {
        let a = u64::from(a);
        a.checked_shl(u32::from(b & 0x3F)).unwrap_or(0) as u16
    }

    #[inline(never)]
    fn shl_1_4_1_u_u(a: bool, b: u8) -> bool {
        let a = u64::from(a);
        low(a.checked_shl(u32::from(b & 0xF)).unwrap_or(0), 1) != 0
    }

    #[inline(never)]
    fn shl_1_4_1_s_u(a: bool, b: u8) -> bool {
        let a = sext(u64::from(a), 1);
        low(a.checked_shl(u32::from(b & 0xF)).unwrap_or(0), 1) != 0
    }

    holds!(
        shl_32_6_64_s_u, shl_32_6_64_u_u, shl_32_32_64_s_u, shl_32_32_64_u_u,
        shl_32_6_16_u_u, shl_1_4_1_u_u, shl_1_4_1_s_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:301`, `ShiftCell("shr", shift_widths)`: the cell
/// `$shr`, `Y = A >> B`, `A` extended to the wider of `A_WIDTH` and `Y_WIDTH`
/// with its sign where `A_SIGNED` (`RTLIL::const_shr`), shifted right by the
/// unsigned `B` with zeros and cut to `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`,
/// `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each entry of `shift_widths`
/// (`shr-32-6-64-S-U`, `shr-32-6-64-U-U`, `shr-32-32-64-S-U`,
/// `shr-32-32-64-U-U`, `shr-32-6-16-U-U`, `shr-1-4-1-U-U`, `shr-1-4-1-S-U`).
/// `test_cxx` writes the cell `UUT` into the module `gold`; `read_rtlil`,
/// `clk2fflogic` and `write_functional_cxx` turn it into C++, and the replay
/// `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps the model
/// runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn shr_32_6_64_s_u(a: u32, b: u8) -> u64 {
        let a = sext(u64::from(a), 32);
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shr_32_6_64_u_u(a: u32, b: u8) -> u64 {
        let a = u64::from(a);
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shr_32_32_64_s_u(a: u32, b: u32) -> u64 {
        let a = sext(u64::from(a), 32);
        a.checked_shr(b).unwrap_or(0)
    }

    #[inline(never)]
    fn shr_32_32_64_u_u(a: u32, b: u32) -> u64 {
        let a = u64::from(a);
        a.checked_shr(b).unwrap_or(0)
    }

    #[inline(never)]
    fn shr_32_6_16_u_u(a: u32, b: u8) -> u16 {
        let a = u64::from(a);
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0) as u16
    }

    #[inline(never)]
    fn shr_1_4_1_u_u(a: bool, b: u8) -> bool {
        let a = u64::from(a);
        low(a.checked_shr(u32::from(b & 0xF)).unwrap_or(0), 1) != 0
    }

    #[inline(never)]
    fn shr_1_4_1_s_u(a: bool, b: u8) -> bool {
        let a = low(sext(u64::from(a), 1), 1);
        low(a.checked_shr(u32::from(b & 0xF)).unwrap_or(0), 1) != 0
    }

    holds!(
        shr_32_6_64_s_u, shr_32_6_64_u_u, shr_32_32_64_s_u, shr_32_32_64_u_u,
        shr_32_6_16_u_u, shr_1_4_1_u_u, shr_1_4_1_s_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:302`, `ShiftCell("sshl", shift_widths)`: the cell
/// `$sshl`, `Y = A <<< B`, the shift of `$shl` (`RTLIL::const_sshl`), every bit
/// past `A_WIDTH` reading the sign where `A_SIGNED`, at the `A_WIDTH`,
/// `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each entry of
/// `shift_widths` (`sshl-32-6-64-S-U`, `sshl-32-6-64-U-U`, `sshl-32-32-64-S-U`,
/// `sshl-32-32-64-U-U`, `sshl-32-6-16-U-U`, `sshl-1-4-1-U-U`,
/// `sshl-1-4-1-S-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn sshl_32_6_64_s_u(a: u32, b: u8) -> u64 {
        let a = sext(u64::from(a), 32);
        a.checked_shl(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn sshl_32_6_64_u_u(a: u32, b: u8) -> u64 {
        let a = u64::from(a);
        a.checked_shl(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn sshl_32_32_64_s_u(a: u32, b: u32) -> u64 {
        let a = sext(u64::from(a), 32);
        a.checked_shl(b).unwrap_or(0)
    }

    #[inline(never)]
    fn sshl_32_32_64_u_u(a: u32, b: u32) -> u64 {
        let a = u64::from(a);
        a.checked_shl(b).unwrap_or(0)
    }

    #[inline(never)]
    fn sshl_32_6_16_u_u(a: u32, b: u8) -> u16 {
        let a = u64::from(a);
        a.checked_shl(u32::from(b & 0x3F)).unwrap_or(0) as u16
    }

    #[inline(never)]
    fn sshl_1_4_1_u_u(a: bool, b: u8) -> bool {
        let a = u64::from(a);
        low(a.checked_shl(u32::from(b & 0xF)).unwrap_or(0), 1) != 0
    }

    #[inline(never)]
    fn sshl_1_4_1_s_u(a: bool, b: u8) -> bool {
        let a = sext(u64::from(a), 1);
        low(a.checked_shl(u32::from(b & 0xF)).unwrap_or(0), 1) != 0
    }

    holds!(
        sshl_32_6_64_s_u, sshl_32_6_64_u_u, sshl_32_32_64_s_u,
        sshl_32_32_64_u_u, sshl_32_6_16_u_u, sshl_1_4_1_u_u, sshl_1_4_1_s_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:303`, `ShiftCell("sshr", shift_widths)`: the cell
/// `$sshr`, `Y = A >>> B`, the shift of `$shr` for an unsigned `A` and for a
/// signed `A` the shift that fills with its sign bit (`RTLIL::const_sshr`), the
/// shifts of 63 bits or more reading 63, at the `A_WIDTH`, `B_WIDTH`,
/// `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each entry of `shift_widths`
/// (`sshr-32-6-64-S-U`, `sshr-32-6-64-U-U`, `sshr-32-32-64-S-U`,
/// `sshr-32-32-64-U-U`, `sshr-32-6-16-U-U`, `sshr-1-4-1-U-U`,
/// `sshr-1-4-1-S-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn sshr_32_6_64_s_u(a: u32, b: u8) -> u64 {
        let a = sext(u64::from(a), 32).cast_signed();
        a.wrapping_shr(u32::from(b & 0x3F).min(63)).cast_unsigned()
    }

    #[inline(never)]
    fn sshr_32_6_64_u_u(a: u32, b: u8) -> u64 {
        let a = u64::from(a);
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn sshr_32_32_64_s_u(a: u32, b: u32) -> u64 {
        let a = sext(u64::from(a), 32).cast_signed();
        a.wrapping_shr(b.min(63)).cast_unsigned()
    }

    #[inline(never)]
    fn sshr_32_32_64_u_u(a: u32, b: u32) -> u64 {
        let a = u64::from(a);
        a.checked_shr(b).unwrap_or(0)
    }

    #[inline(never)]
    fn sshr_32_6_16_u_u(a: u32, b: u8) -> u16 {
        let a = u64::from(a);
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0) as u16
    }

    #[inline(never)]
    fn sshr_1_4_1_u_u(a: bool, b: u8) -> bool {
        let a = u64::from(a);
        low(a.checked_shr(u32::from(b & 0xF)).unwrap_or(0), 1) != 0
    }

    #[inline(never)]
    fn sshr_1_4_1_s_u(a: bool, b: u8) -> bool {
        let a = sext(u64::from(a), 1).cast_signed();
        low(
            a.wrapping_shr(u32::from(b & 0xF).min(63)).cast_unsigned(),
            1,
        ) != 0
    }

    holds!(
        sshr_32_6_64_s_u, sshr_32_6_64_u_u, sshr_32_32_64_s_u,
        sshr_32_32_64_u_u, sshr_32_6_16_u_u, sshr_1_4_1_u_u, sshr_1_4_1_s_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:304`, `ShiftCell("shift", shift_widths)`: the
/// cell `$shift`, `Y = B < 0 ? A << -B : A >> B` for a signed `B` and `Y = A >>
/// B` for an unsigned `B` (`RTLIL::const_shift`), `A` extended to the wider of
/// `A_WIDTH` and `Y_WIDTH` with its sign where `A_SIGNED` and every vacated bit
/// zero, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of
/// each entry of `shift_widths` (`shift-32-6-64-S-U`, `shift-32-6-64-U-U`,
/// `shift-32-6-64-S-S`, `shift-32-6-64-U-S`, `shift-32-32-64-S-U`,
/// `shift-32-32-64-U-U`, `shift-32-32-64-S-S`, `shift-32-32-64-U-S`,
/// `shift-32-6-16-U-U`, `shift-1-4-1-U-U`, `shift-1-4-1-S-U`). `test_cxx`
/// writes the cell `UUT` into the module `gold`; `read_rtlil`, `clk2fflogic`
/// and `write_functional_cxx` turn it into C++, and the replay `sim -r
/// functional.vcd -scope gold -sim-gold` of the 1000 steps the model runs
/// matches: each design holds.
const _: () = {
    #[inline(never)]
    fn shift_32_6_64_s_u(a: u32, b: u8) -> u64 {
        let a = sext(u64::from(a), 32);
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shift_32_6_64_u_u(a: u32, b: u8) -> u64 {
        let a = u64::from(a);
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shift_32_6_64_s_s(a: u32, b: u8) -> u64 {
        let a = sext(u64::from(a), 32);
        let b = sext(u64::from(b), 6).cast_signed();
        let y = if b < 0 {
            a.checked_shl(b.unsigned_abs() as u32).unwrap_or(0)
        } else {
            a.checked_shr(b.cast_unsigned() as u32).unwrap_or(0)
        };
        y
    }

    #[inline(never)]
    fn shift_32_6_64_u_s(a: u32, b: u8) -> u64 {
        let a = u64::from(a);
        let b = sext(u64::from(b), 6).cast_signed();
        let y = if b < 0 {
            a.checked_shl(b.unsigned_abs() as u32).unwrap_or(0)
        } else {
            a.checked_shr(b.cast_unsigned() as u32).unwrap_or(0)
        };
        y
    }

    #[inline(never)]
    fn shift_32_32_64_s_u(a: u32, b: u32) -> u64 {
        let a = sext(u64::from(a), 32);
        a.checked_shr(b).unwrap_or(0)
    }

    #[inline(never)]
    fn shift_32_32_64_u_u(a: u32, b: u32) -> u64 {
        let a = u64::from(a);
        a.checked_shr(b).unwrap_or(0)
    }

    #[inline(never)]
    fn shift_32_32_64_s_s(a: u32, b: u32) -> u64 {
        let a = sext(u64::from(a), 32);
        let b = sext(u64::from(b), 32).cast_signed();
        let y = if b < 0 {
            a.checked_shl(b.unsigned_abs() as u32).unwrap_or(0)
        } else {
            a.checked_shr(b.cast_unsigned() as u32).unwrap_or(0)
        };
        y
    }

    #[inline(never)]
    fn shift_32_32_64_u_s(a: u32, b: u32) -> u64 {
        let a = u64::from(a);
        let b = sext(u64::from(b), 32).cast_signed();
        let y = if b < 0 {
            a.checked_shl(b.unsigned_abs() as u32).unwrap_or(0)
        } else {
            a.checked_shr(b.cast_unsigned() as u32).unwrap_or(0)
        };
        y
    }

    #[inline(never)]
    fn shift_32_6_16_u_u(a: u32, b: u8) -> u16 {
        let a = u64::from(a);
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0) as u16
    }

    #[inline(never)]
    fn shift_1_4_1_u_u(a: bool, b: u8) -> bool {
        let a = u64::from(a);
        low(a.checked_shr(u32::from(b & 0xF)).unwrap_or(0), 1) != 0
    }

    #[inline(never)]
    fn shift_1_4_1_s_u(a: bool, b: u8) -> bool {
        let a = low(sext(u64::from(a), 1), 1);
        low(a.checked_shr(u32::from(b & 0xF)).unwrap_or(0), 1) != 0
    }

    holds!(
        shift_32_6_64_s_u, shift_32_6_64_u_u, shift_32_6_64_s_s,
        shift_32_6_64_u_s, shift_32_32_64_s_u, shift_32_32_64_u_u,
        shift_32_32_64_s_s, shift_32_32_64_u_s, shift_32_6_16_u_u,
        shift_1_4_1_u_u, shift_1_4_1_s_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:305`, `ShiftCell("shiftx", shift_widths)`: the
/// cell `$shiftx`, the shift of `$shift` over an unsigned `A` (`is_test_valid`
/// drops each signed `A`), every bit outside `A` reading `x`, zero
/// (`RTLIL::const_shiftx`), at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED`
/// and `B_SIGNED` of each entry of `shift_widths` (`shiftx-32-6-64-U-U`,
/// `shiftx-32-6-64-U-S`, `shiftx-32-32-64-U-U`, `shiftx-32-32-64-U-S`,
/// `shiftx-32-6-16-U-U`, `shiftx-1-4-1-U-U`). `test_cxx` writes the cell `UUT`
/// into the module `gold`; `read_rtlil`, `clk2fflogic` and
/// `write_functional_cxx` turn it into C++, and the replay `sim -r
/// functional.vcd -scope gold -sim-gold` of the 1000 steps the model runs
/// matches: each design holds.
const _: () = {
    #[inline(never)]
    fn shiftx_32_6_64_u_u(a: u32, b: u8) -> u64 {
        let a = u64::from(a);
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shiftx_32_6_64_u_s(a: u32, b: u8) -> u64 {
        let a = u64::from(a);
        let b = sext(u64::from(b), 6).cast_signed();
        let y = if b < 0 {
            a.checked_shl(b.unsigned_abs() as u32).unwrap_or(0)
        } else {
            a.checked_shr(b.cast_unsigned() as u32).unwrap_or(0)
        };
        y
    }

    #[inline(never)]
    fn shiftx_32_32_64_u_u(a: u32, b: u32) -> u64 {
        let a = u64::from(a);
        a.checked_shr(b).unwrap_or(0)
    }

    #[inline(never)]
    fn shiftx_32_32_64_u_s(a: u32, b: u32) -> u64 {
        let a = u64::from(a);
        let b = sext(u64::from(b), 32).cast_signed();
        let y = if b < 0 {
            a.checked_shl(b.unsigned_abs() as u32).unwrap_or(0)
        } else {
            a.checked_shr(b.cast_unsigned() as u32).unwrap_or(0)
        };
        y
    }

    #[inline(never)]
    fn shiftx_32_6_16_u_u(a: u32, b: u8) -> u16 {
        let a = u64::from(a);
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0) as u16
    }

    #[inline(never)]
    fn shiftx_1_4_1_u_u(a: bool, b: u8) -> bool {
        let a = u64::from(a);
        low(a.checked_shr(u32::from(b & 0xF)).unwrap_or(0), 1) != 0
    }

    holds!(
        shiftx_32_6_64_u_u, shiftx_32_6_64_u_s, shiftx_32_32_64_u_u,
        shiftx_32_32_64_u_s, shiftx_32_6_16_u_u, shiftx_1_4_1_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:308`, `ALUCell("alu", binary_widths)`: the cell
/// `$alu`, `X = AA ^ BB`, `Y = AA + BB + CI` and `CO[i]` the carry out of bit
/// `i`, where `AA` is `A` and `BB` is `B`, inverted under `BI`, each extended
/// to `Y_WIDTH` with their signs where `A_SIGNED` and `B_SIGNED` and cut to
/// `Y_WIDTH`; the replay runs `sim` after `techmap`, at the `A_WIDTH`,
/// `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each entry of
/// `binary_widths` (`alu-16-32-48-S-S`, `alu-16-32-48-U-U`, `alu-32-16-48-S-S`,
/// `alu-32-16-48-U-U`, `alu-32-32-16-S-S`, `alu-32-32-16-U-U`, `alu-4-4-8-S-S`,
/// `alu-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn alu_16_32_48_s_s(a: u16, b: u32, ci: bool, bi: bool) -> (u64, u64, u64) {
        let (aa, bb) = (sext(u64::from(a), 16), sext(u64::from(b), 32));
        let bb = if bi { !bb } else { bb };
        let (aa, bb) = (low(aa, 48), low(bb, 48));
        let x = aa ^ bb;
        let y = low(aa.wrapping_add(bb).wrapping_add(u64::from(ci)), 48);
        let co = low((aa & bb) | (x & (y ^ x)), 48);
        (x, y, co)
    }

    #[inline(never)]
    fn alu_16_32_48_u_u(a: u16, b: u32, ci: bool, bi: bool) -> (u64, u64, u64) {
        let (aa, bb) = (u64::from(a), u64::from(b));
        let bb = if bi { !bb } else { bb };
        let (aa, bb) = (low(aa, 48), low(bb, 48));
        let x = aa ^ bb;
        let y = low(aa.wrapping_add(bb).wrapping_add(u64::from(ci)), 48);
        let co = low((aa & bb) | (x & (y ^ x)), 48);
        (x, y, co)
    }

    #[inline(never)]
    fn alu_32_16_48_s_s(a: u32, b: u16, ci: bool, bi: bool) -> (u64, u64, u64) {
        let (aa, bb) = (sext(u64::from(a), 32), sext(u64::from(b), 16));
        let bb = if bi { !bb } else { bb };
        let (aa, bb) = (low(aa, 48), low(bb, 48));
        let x = aa ^ bb;
        let y = low(aa.wrapping_add(bb).wrapping_add(u64::from(ci)), 48);
        let co = low((aa & bb) | (x & (y ^ x)), 48);
        (x, y, co)
    }

    #[inline(never)]
    fn alu_32_16_48_u_u(a: u32, b: u16, ci: bool, bi: bool) -> (u64, u64, u64) {
        let (aa, bb) = (u64::from(a), u64::from(b));
        let bb = if bi { !bb } else { bb };
        let (aa, bb) = (low(aa, 48), low(bb, 48));
        let x = aa ^ bb;
        let y = low(aa.wrapping_add(bb).wrapping_add(u64::from(ci)), 48);
        let co = low((aa & bb) | (x & (y ^ x)), 48);
        (x, y, co)
    }

    #[inline(never)]
    fn alu_32_32_16_s_s(a: u32, b: u32, ci: bool, bi: bool) -> (u16, u16, u16) {
        let (aa, bb) = (sext(u64::from(a), 32), sext(u64::from(b), 32));
        let bb = if bi { !bb } else { bb };
        let (aa, bb) = (low(aa, 16), low(bb, 16));
        let x = aa ^ bb;
        let y = low(aa.wrapping_add(bb).wrapping_add(u64::from(ci)), 16);
        let co = low((aa & bb) | (x & (y ^ x)), 16);
        (x as u16, y as u16, co as u16)
    }

    #[inline(never)]
    fn alu_32_32_16_u_u(a: u32, b: u32, ci: bool, bi: bool) -> (u16, u16, u16) {
        let (aa, bb) = (u64::from(a), u64::from(b));
        let bb = if bi { !bb } else { bb };
        let (aa, bb) = (low(aa, 16), low(bb, 16));
        let x = aa ^ bb;
        let y = low(aa.wrapping_add(bb).wrapping_add(u64::from(ci)), 16);
        let co = low((aa & bb) | (x & (y ^ x)), 16);
        (x as u16, y as u16, co as u16)
    }

    #[inline(never)]
    fn alu_4_4_8_s_s(a: u8, b: u8, ci: bool, bi: bool) -> (u8, u8, u8) {
        let (aa, bb) = (sext(u64::from(a), 4), sext(u64::from(b), 4));
        let bb = if bi { !bb } else { bb };
        let (aa, bb) = (low(aa, 8), low(bb, 8));
        let x = aa ^ bb;
        let y = low(aa.wrapping_add(bb).wrapping_add(u64::from(ci)), 8);
        let co = low((aa & bb) | (x & (y ^ x)), 8);
        (x as u8, y as u8, co as u8)
    }

    #[inline(never)]
    fn alu_4_4_8_u_u(a: u8, b: u8, ci: bool, bi: bool) -> (u8, u8, u8) {
        let (aa, bb) = (low(u64::from(a), 4), low(u64::from(b), 4));
        let bb = if bi { !bb } else { bb };
        let (aa, bb) = (low(aa, 8), low(bb, 8));
        let x = aa ^ bb;
        let y = low(aa.wrapping_add(bb).wrapping_add(u64::from(ci)), 8);
        let co = low((aa & bb) | (x & (y ^ x)), 8);
        (x as u8, y as u8, co as u8)
    }

    holds!(
        alu_16_32_48_s_s, alu_16_32_48_u_u, alu_32_16_48_s_s, alu_32_16_48_u_u,
        alu_32_32_16_s_s, alu_32_32_16_u_u, alu_4_4_8_s_s, alu_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:309`, `BinaryCell("lt", binary_widths)`: the cell
/// `$lt`, `Y = A < B` over `A` and `B` at the wider of their widths, signed
/// where `A_SIGNED` and `B_SIGNED`, one bit extended with zeros to `Y_WIDTH`,
/// at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each
/// entry of `binary_widths` (`lt-16-32-48-S-S`, `lt-16-32-48-U-U`,
/// `lt-32-16-48-S-S`, `lt-32-16-48-U-U`, `lt-32-32-16-S-S`, `lt-32-32-16-U-U`,
/// `lt-4-4-8-S-S`, `lt-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the
/// module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn
/// it into C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of
/// the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn lt_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u64::from(a < b)
    }

    #[inline(never)]
    fn lt_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a < b)
    }

    #[inline(never)]
    fn lt_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        u64::from(a < b)
    }

    #[inline(never)]
    fn lt_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a < b)
    }

    #[inline(never)]
    fn lt_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u16::from(a < b)
    }

    #[inline(never)]
    fn lt_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a < b)
    }

    #[inline(never)]
    fn lt_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        u8::from(a < b)
    }

    #[inline(never)]
    fn lt_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a < b)
    }

    holds!(
        lt_16_32_48_s_s, lt_16_32_48_u_u, lt_32_16_48_s_s, lt_32_16_48_u_u,
        lt_32_32_16_s_s, lt_32_32_16_u_u, lt_4_4_8_s_s, lt_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:310`, `BinaryCell("le", binary_widths)`: the cell
/// `$le`, `Y = A <= B` over `A` and `B` at the wider of their widths, signed
/// where `A_SIGNED` and `B_SIGNED`, one bit extended with zeros to `Y_WIDTH`,
/// at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each
/// entry of `binary_widths` (`le-16-32-48-S-S`, `le-16-32-48-U-U`,
/// `le-32-16-48-S-S`, `le-32-16-48-U-U`, `le-32-32-16-S-S`, `le-32-32-16-U-U`,
/// `le-4-4-8-S-S`, `le-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the
/// module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn
/// it into C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of
/// the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn le_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u64::from(a <= b)
    }

    #[inline(never)]
    fn le_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a <= b)
    }

    #[inline(never)]
    fn le_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        u64::from(a <= b)
    }

    #[inline(never)]
    fn le_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a <= b)
    }

    #[inline(never)]
    fn le_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u16::from(a <= b)
    }

    #[inline(never)]
    fn le_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a <= b)
    }

    #[inline(never)]
    fn le_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        u8::from(a <= b)
    }

    #[inline(never)]
    fn le_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a <= b)
    }

    holds!(
        le_16_32_48_s_s, le_16_32_48_u_u, le_32_16_48_s_s, le_32_16_48_u_u,
        le_32_32_16_s_s, le_32_32_16_u_u, le_4_4_8_s_s, le_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:311`, `BinaryCell("eq", binary_widths)`: the cell
/// `$eq`, `Y = A == B` over `A` and `B` at the wider of their widths, signed
/// where `A_SIGNED` and `B_SIGNED`, one bit extended with zeros to `Y_WIDTH`,
/// at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each
/// entry of `binary_widths` (`eq-16-32-48-S-S`, `eq-16-32-48-U-U`,
/// `eq-32-16-48-S-S`, `eq-32-16-48-U-U`, `eq-32-32-16-S-S`, `eq-32-32-16-U-U`,
/// `eq-4-4-8-S-S`, `eq-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the
/// module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn
/// it into C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of
/// the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn eq_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u64::from(a == b)
    }

    #[inline(never)]
    fn eq_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a == b)
    }

    #[inline(never)]
    fn eq_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        u64::from(a == b)
    }

    #[inline(never)]
    fn eq_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a == b)
    }

    #[inline(never)]
    fn eq_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u16::from(a == b)
    }

    #[inline(never)]
    fn eq_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a == b)
    }

    #[inline(never)]
    fn eq_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        u8::from(a == b)
    }

    #[inline(never)]
    fn eq_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a == b)
    }

    holds!(
        eq_16_32_48_s_s, eq_16_32_48_u_u, eq_32_16_48_s_s, eq_32_16_48_u_u,
        eq_32_32_16_s_s, eq_32_32_16_u_u, eq_4_4_8_s_s, eq_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:312`, `BinaryCell("ne", binary_widths)`: the cell
/// `$ne`, `Y = A != B` over `A` and `B` at the wider of their widths, signed
/// where `A_SIGNED` and `B_SIGNED`, one bit extended with zeros to `Y_WIDTH`,
/// at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each
/// entry of `binary_widths` (`ne-16-32-48-S-S`, `ne-16-32-48-U-U`,
/// `ne-32-16-48-S-S`, `ne-32-16-48-U-U`, `ne-32-32-16-S-S`, `ne-32-32-16-U-U`,
/// `ne-4-4-8-S-S`, `ne-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the
/// module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn
/// it into C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of
/// the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn ne_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u64::from(a != b)
    }

    #[inline(never)]
    fn ne_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != b)
    }

    #[inline(never)]
    fn ne_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        u64::from(a != b)
    }

    #[inline(never)]
    fn ne_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != b)
    }

    #[inline(never)]
    fn ne_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u16::from(a != b)
    }

    #[inline(never)]
    fn ne_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a != b)
    }

    #[inline(never)]
    fn ne_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        u8::from(a != b)
    }

    #[inline(never)]
    fn ne_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a != b)
    }

    holds!(
        ne_16_32_48_s_s, ne_16_32_48_u_u, ne_32_16_48_s_s, ne_32_16_48_u_u,
        ne_32_32_16_s_s, ne_32_32_16_u_u, ne_4_4_8_s_s, ne_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:313`, `BinaryCell("eqx", binary_widths)`: the
/// cell `$eqx`, `Y = A === B`, which over the two-valued inputs of
/// `vcd_harness.cc` reads `A == B`, over `A` and `B` at the wider of their
/// widths, signed where `A_SIGNED` and `B_SIGNED`, one bit extended with zeros
/// to `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and
/// `B_SIGNED` of each entry of `binary_widths` (`eqx-16-32-48-S-S`,
/// `eqx-16-32-48-U-U`, `eqx-32-16-48-S-S`, `eqx-32-16-48-U-U`,
/// `eqx-32-32-16-S-S`, `eqx-32-32-16-U-U`, `eqx-4-4-8-S-S`, `eqx-4-4-8-U-U`).
/// `test_cxx` writes the cell `UUT` into the module `gold`; `read_rtlil`,
/// `clk2fflogic` and `write_functional_cxx` turn it into C++, and the replay
/// `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps the model
/// runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn eqx_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u64::from(a == b)
    }

    #[inline(never)]
    fn eqx_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a == b)
    }

    #[inline(never)]
    fn eqx_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        u64::from(a == b)
    }

    #[inline(never)]
    fn eqx_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a == b)
    }

    #[inline(never)]
    fn eqx_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u16::from(a == b)
    }

    #[inline(never)]
    fn eqx_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a == b)
    }

    #[inline(never)]
    fn eqx_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        u8::from(a == b)
    }

    #[inline(never)]
    fn eqx_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a == b)
    }

    holds!(
        eqx_16_32_48_s_s, eqx_16_32_48_u_u, eqx_32_16_48_s_s, eqx_32_16_48_u_u,
        eqx_32_32_16_s_s, eqx_32_32_16_u_u, eqx_4_4_8_s_s, eqx_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:314`, `BinaryCell("nex", binary_widths)`: the
/// cell `$nex`, `Y = A !== B`, which over the two-valued inputs of
/// `vcd_harness.cc` reads `A != B`, over `A` and `B` at the wider of their
/// widths, signed where `A_SIGNED` and `B_SIGNED`, one bit extended with zeros
/// to `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and
/// `B_SIGNED` of each entry of `binary_widths` (`nex-16-32-48-S-S`,
/// `nex-16-32-48-U-U`, `nex-32-16-48-S-S`, `nex-32-16-48-U-U`,
/// `nex-32-32-16-S-S`, `nex-32-32-16-U-U`, `nex-4-4-8-S-S`, `nex-4-4-8-U-U`).
/// `test_cxx` writes the cell `UUT` into the module `gold`; `read_rtlil`,
/// `clk2fflogic` and `write_functional_cxx` turn it into C++, and the replay
/// `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps the model
/// runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn nex_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u64::from(a != b)
    }

    #[inline(never)]
    fn nex_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != b)
    }

    #[inline(never)]
    fn nex_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        u64::from(a != b)
    }

    #[inline(never)]
    fn nex_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != b)
    }

    #[inline(never)]
    fn nex_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u16::from(a != b)
    }

    #[inline(never)]
    fn nex_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a != b)
    }

    #[inline(never)]
    fn nex_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        u8::from(a != b)
    }

    #[inline(never)]
    fn nex_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a != b)
    }

    holds!(
        nex_16_32_48_s_s, nex_16_32_48_u_u, nex_32_16_48_s_s, nex_32_16_48_u_u,
        nex_32_32_16_s_s, nex_32_32_16_u_u, nex_4_4_8_s_s, nex_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:315`, `BinaryCell("ge", binary_widths)`: the cell
/// `$ge`, `Y = A >= B` over `A` and `B` at the wider of their widths, signed
/// where `A_SIGNED` and `B_SIGNED`, one bit extended with zeros to `Y_WIDTH`,
/// at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each
/// entry of `binary_widths` (`ge-16-32-48-S-S`, `ge-16-32-48-U-U`,
/// `ge-32-16-48-S-S`, `ge-32-16-48-U-U`, `ge-32-32-16-S-S`, `ge-32-32-16-U-U`,
/// `ge-4-4-8-S-S`, `ge-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the
/// module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn
/// it into C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of
/// the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn ge_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u64::from(a >= b)
    }

    #[inline(never)]
    fn ge_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a >= b)
    }

    #[inline(never)]
    fn ge_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        u64::from(a >= b)
    }

    #[inline(never)]
    fn ge_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a >= b)
    }

    #[inline(never)]
    fn ge_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u16::from(a >= b)
    }

    #[inline(never)]
    fn ge_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a >= b)
    }

    #[inline(never)]
    fn ge_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        u8::from(a >= b)
    }

    #[inline(never)]
    fn ge_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a >= b)
    }

    holds!(
        ge_16_32_48_s_s, ge_16_32_48_u_u, ge_32_16_48_s_s, ge_32_16_48_u_u,
        ge_32_32_16_s_s, ge_32_32_16_u_u, ge_4_4_8_s_s, ge_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:316`, `BinaryCell("gt", binary_widths)`: the cell
/// `$gt`, `Y = A > B` over `A` and `B` at the wider of their widths, signed
/// where `A_SIGNED` and `B_SIGNED`, one bit extended with zeros to `Y_WIDTH`,
/// at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each
/// entry of `binary_widths` (`gt-16-32-48-S-S`, `gt-16-32-48-U-U`,
/// `gt-32-16-48-S-S`, `gt-32-16-48-U-U`, `gt-32-32-16-S-S`, `gt-32-32-16-U-U`,
/// `gt-4-4-8-S-S`, `gt-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the
/// module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn
/// it into C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of
/// the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn gt_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u64::from(a > b)
    }

    #[inline(never)]
    fn gt_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a > b)
    }

    #[inline(never)]
    fn gt_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        u64::from(a > b)
    }

    #[inline(never)]
    fn gt_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a > b)
    }

    #[inline(never)]
    fn gt_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        u16::from(a > b)
    }

    #[inline(never)]
    fn gt_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a > b)
    }

    #[inline(never)]
    fn gt_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        u8::from(a > b)
    }

    #[inline(never)]
    fn gt_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a > b)
    }

    holds!(
        gt_16_32_48_s_s, gt_16_32_48_u_u, gt_32_16_48_s_s, gt_32_16_48_u_u,
        gt_32_32_16_s_s, gt_32_32_16_u_u, gt_4_4_8_s_s, gt_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:317`, `BinaryCell("add", binary_widths)`: the
/// cell `$add`, `Y = A + B`, `A` and `B` extended to the widest of `A_WIDTH`,
/// `B_WIDTH` and `Y_WIDTH`, with their signs where `A_SIGNED` and `B_SIGNED`,
/// and the answer cut to `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`,
/// `A_SIGNED` and `B_SIGNED` of each entry of `binary_widths`
/// (`add-16-32-48-S-S`, `add-16-32-48-U-U`, `add-32-16-48-S-S`,
/// `add-32-16-48-U-U`, `add-32-32-16-S-S`, `add-32-32-16-U-U`, `add-4-4-8-S-S`,
/// `add-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn add_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (sext(u64::from(a), 16), sext(u64::from(b), 32));
        low(a.wrapping_add(b), 48)
    }

    #[inline(never)]
    fn add_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.wrapping_add(b), 48)
    }

    #[inline(never)]
    fn add_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 16));
        low(a.wrapping_add(b), 48)
    }

    #[inline(never)]
    fn add_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.wrapping_add(b), 48)
    }

    #[inline(never)]
    fn add_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 32));
        a.wrapping_add(b) as u16
    }

    #[inline(never)]
    fn add_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        a.wrapping_add(b) as u16
    }

    #[inline(never)]
    fn add_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (sext(u64::from(a), 4), sext(u64::from(b), 4));
        a.wrapping_add(b) as u8
    }

    #[inline(never)]
    fn add_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        a.wrapping_add(b) as u8
    }

    holds!(
        add_16_32_48_s_s, add_16_32_48_u_u, add_32_16_48_s_s, add_32_16_48_u_u,
        add_32_32_16_s_s, add_32_32_16_u_u, add_4_4_8_s_s, add_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:318`, `BinaryCell("sub", binary_widths)`: the
/// cell `$sub`, `Y = A - B`, `A` and `B` extended to the widest of `A_WIDTH`,
/// `B_WIDTH` and `Y_WIDTH`, with their signs where `A_SIGNED` and `B_SIGNED`,
/// and the answer cut to `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`,
/// `A_SIGNED` and `B_SIGNED` of each entry of `binary_widths`
/// (`sub-16-32-48-S-S`, `sub-16-32-48-U-U`, `sub-32-16-48-S-S`,
/// `sub-32-16-48-U-U`, `sub-32-32-16-S-S`, `sub-32-32-16-U-U`, `sub-4-4-8-S-S`,
/// `sub-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn sub_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (sext(u64::from(a), 16), sext(u64::from(b), 32));
        low(a.wrapping_sub(b), 48)
    }

    #[inline(never)]
    fn sub_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.wrapping_sub(b), 48)
    }

    #[inline(never)]
    fn sub_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 16));
        low(a.wrapping_sub(b), 48)
    }

    #[inline(never)]
    fn sub_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.wrapping_sub(b), 48)
    }

    #[inline(never)]
    fn sub_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 32));
        a.wrapping_sub(b) as u16
    }

    #[inline(never)]
    fn sub_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        a.wrapping_sub(b) as u16
    }

    #[inline(never)]
    fn sub_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (sext(u64::from(a), 4), sext(u64::from(b), 4));
        a.wrapping_sub(b) as u8
    }

    #[inline(never)]
    fn sub_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        a.wrapping_sub(b) as u8
    }

    holds!(
        sub_16_32_48_s_s, sub_16_32_48_u_u, sub_32_16_48_s_s, sub_32_16_48_u_u,
        sub_32_32_16_s_s, sub_32_32_16_u_u, sub_4_4_8_s_s, sub_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:319`, `BinaryCell("mul", binary_widths)`: the
/// cell `$mul`, `Y = A * B`, `A` and `B` extended to the widest of `A_WIDTH`,
/// `B_WIDTH` and `Y_WIDTH`, with their signs where `A_SIGNED` and `B_SIGNED`,
/// and the answer cut to `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`,
/// `A_SIGNED` and `B_SIGNED` of each entry of `binary_widths`
/// (`mul-16-32-48-S-S`, `mul-16-32-48-U-U`, `mul-32-16-48-S-S`,
/// `mul-32-16-48-U-U`, `mul-32-32-16-S-S`, `mul-32-32-16-U-U`, `mul-4-4-8-S-S`,
/// `mul-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn mul_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (sext(u64::from(a), 16), sext(u64::from(b), 32));
        low(a.wrapping_mul(b), 48)
    }

    #[inline(never)]
    fn mul_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.wrapping_mul(b), 48)
    }

    #[inline(never)]
    fn mul_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 16));
        low(a.wrapping_mul(b), 48)
    }

    #[inline(never)]
    fn mul_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.wrapping_mul(b), 48)
    }

    #[inline(never)]
    fn mul_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (sext(u64::from(a), 32), sext(u64::from(b), 32));
        a.wrapping_mul(b) as u16
    }

    #[inline(never)]
    fn mul_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        a.wrapping_mul(b) as u16
    }

    #[inline(never)]
    fn mul_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (sext(u64::from(a), 4), sext(u64::from(b), 4));
        a.wrapping_mul(b) as u8
    }

    #[inline(never)]
    fn mul_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        a.wrapping_mul(b) as u8
    }

    holds!(
        mul_16_32_48_s_s, mul_16_32_48_u_u, mul_32_16_48_s_s, mul_32_16_48_u_u,
        mul_32_32_16_s_s, mul_32_32_16_u_u, mul_4_4_8_s_s, mul_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:321`, `BinaryCell("div", binary_widths)`: the
/// cell `$div`, `Y = A / B` truncated toward zero (`RTLIL::const_div`) over the
/// values of `A` and `B`, signed where `A_SIGNED` and `B_SIGNED`, cut to
/// `Y_WIDTH`, and `B == 0` answering `x`, zero, at the `A_WIDTH`, `B_WIDTH`,
/// `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each entry of `binary_widths`
/// (`div-16-32-48-S-S`, `div-16-32-48-U-U`, `div-32-16-48-S-S`,
/// `div-32-16-48-U-U`, `div-32-32-16-S-S`, `div-32-32-16-U-U`, `div-4-4-8-S-S`,
/// `div-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn div_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        low(a.wrapping_div(b).cast_unsigned(), 48)
    }

    #[inline(never)]
    fn div_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.checked_div(b).unwrap_or(0), 48)
    }

    #[inline(never)]
    fn div_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        low(a.wrapping_div(b).cast_unsigned(), 48)
    }

    #[inline(never)]
    fn div_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.checked_div(b).unwrap_or(0), 48)
    }

    #[inline(never)]
    fn div_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        a.wrapping_div(b).cast_unsigned() as u16
    }

    #[inline(never)]
    fn div_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        a.checked_div(b).unwrap_or(0) as u16
    }

    #[inline(never)]
    fn div_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        a.wrapping_div(b).cast_unsigned() as u8
    }

    #[inline(never)]
    fn div_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        a.checked_div(b).unwrap_or(0) as u8
    }

    holds!(
        div_16_32_48_u_u,
        div_32_16_48_u_u,
        div_32_32_16_u_u,
        div_4_4_8_s_s,
        div_4_4_8_u_u,
        => [Verilog]
    );
    holds!(div_16_32_48_s_s, div_32_16_48_s_s, div_32_32_16_s_s => [Verilog]);
};

/// `functional/rtlil_cells.py:322`, `BinaryCell("mod", binary_widths)`: the
/// cell `$mod`, `Y = A % B`, the remainder that takes the sign of `A`
/// (`RTLIL::const_mod`), over the values of `A` and `B`, signed where
/// `A_SIGNED` and `B_SIGNED`, cut to `Y_WIDTH`, and `B == 0` answering `x`,
/// zero, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of
/// each entry of `binary_widths` (`mod-16-32-48-S-S`, `mod-16-32-48-U-U`,
/// `mod-32-16-48-S-S`, `mod-32-16-48-U-U`, `mod-32-32-16-S-S`,
/// `mod-32-32-16-U-U`, `mod-4-4-8-S-S`, `mod-4-4-8-U-U`). `test_cxx` writes the
/// cell `UUT` into the module `gold`; `read_rtlil`, `clk2fflogic` and
/// `write_functional_cxx` turn it into C++, and the replay `sim -r
/// functional.vcd -scope gold -sim-gold` of the 1000 steps the model runs
/// matches: each design holds.
const _: () = {
    #[inline(never)]
    fn mod_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        low(a.wrapping_rem(b).cast_unsigned(), 48)
    }

    #[inline(never)]
    fn mod_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.checked_rem(b).unwrap_or(0), 48)
    }

    #[inline(never)]
    fn mod_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        low(a.wrapping_rem(b).cast_unsigned(), 48)
    }

    #[inline(never)]
    fn mod_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.checked_rem(b).unwrap_or(0), 48)
    }

    #[inline(never)]
    fn mod_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        a.wrapping_rem(b).cast_unsigned() as u16
    }

    #[inline(never)]
    fn mod_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        a.checked_rem(b).unwrap_or(0) as u16
    }

    #[inline(never)]
    fn mod_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        a.wrapping_rem(b).cast_unsigned() as u8
    }

    #[inline(never)]
    fn mod_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        a.checked_rem(b).unwrap_or(0) as u8
    }

    holds!(
        mod_16_32_48_u_u,
        mod_32_16_48_u_u,
        mod_32_32_16_u_u,
        mod_4_4_8_s_s,
        mod_4_4_8_u_u,
        => [Verilog]
    );
    holds!(mod_16_32_48_s_s, mod_32_16_48_s_s, mod_32_32_16_s_s => [Verilog]);
};

/// `functional/rtlil_cells.py:323`, `BinaryCell("divfloor", binary_widths)`:
/// the cell `$divfloor`, `Y = A / B` rounded toward minus infinity
/// (`RTLIL::const_divfloor`) over the values of `A` and `B`, signed where
/// `A_SIGNED` and `B_SIGNED`, cut to `Y_WIDTH`, and `B == 0` answering `x`,
/// zero, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of
/// each entry of `binary_widths` (`divfloor-16-32-48-S-S`,
/// `divfloor-16-32-48-U-U`, `divfloor-32-16-48-S-S`, `divfloor-32-16-48-U-U`,
/// `divfloor-32-32-16-S-S`, `divfloor-32-32-16-U-U`, `divfloor-4-4-8-S-S`,
/// `divfloor-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module
/// `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into
/// C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of the
/// 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn divfloor_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        let quotient = a.wrapping_div(b);
        let floor = if a.wrapping_rem(b) != 0 && (a < 0) != (b < 0) {
            quotient.wrapping_sub(1)
        } else {
            quotient
        };
        low(floor.cast_unsigned(), 48)
    }

    #[inline(never)]
    fn divfloor_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.checked_div(b).unwrap_or(0), 48)
    }

    #[inline(never)]
    fn divfloor_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        let quotient = a.wrapping_div(b);
        let floor = if a.wrapping_rem(b) != 0 && (a < 0) != (b < 0) {
            quotient.wrapping_sub(1)
        } else {
            quotient
        };
        low(floor.cast_unsigned(), 48)
    }

    #[inline(never)]
    fn divfloor_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.checked_div(b).unwrap_or(0), 48)
    }

    #[inline(never)]
    fn divfloor_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        let quotient = a.wrapping_div(b);
        let floor = if a.wrapping_rem(b) != 0 && (a < 0) != (b < 0) {
            quotient.wrapping_sub(1)
        } else {
            quotient
        };
        floor.cast_unsigned() as u16
    }

    #[inline(never)]
    fn divfloor_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        a.checked_div(b).unwrap_or(0) as u16
    }

    #[inline(never)]
    fn divfloor_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        let quotient = a.wrapping_div(b);
        let floor = if a.wrapping_rem(b) != 0 && (a < 0) != (b < 0) {
            quotient.wrapping_sub(1)
        } else {
            quotient
        };
        floor.cast_unsigned() as u8
    }

    #[inline(never)]
    fn divfloor_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        a.checked_div(b).unwrap_or(0) as u8
    }

    holds!(
        divfloor_16_32_48_u_u,
        divfloor_32_16_48_u_u,
        divfloor_32_32_16_u_u,
        divfloor_4_4_8_s_s,
        divfloor_4_4_8_u_u,
        => [Verilog]
    );
    holds!(
        divfloor_16_32_48_s_s,
        divfloor_32_16_48_s_s,
        divfloor_32_32_16_s_s,
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:324`, `BinaryCell("modfloor", binary_widths)`:
/// the cell `$modfloor`, `Y = A % B`, the remainder that takes the sign of `B`
/// (`RTLIL::const_modfloor`), over the values of `A` and `B`, signed where
/// `A_SIGNED` and `B_SIGNED`, cut to `Y_WIDTH`, and `B == 0` answering `x`,
/// zero, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of
/// each entry of `binary_widths` (`modfloor-16-32-48-S-S`,
/// `modfloor-16-32-48-U-U`, `modfloor-32-16-48-S-S`, `modfloor-32-16-48-U-U`,
/// `modfloor-32-32-16-S-S`, `modfloor-32-32-16-U-U`, `modfloor-4-4-8-S-S`,
/// `modfloor-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module
/// `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into
/// C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of the
/// 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn modfloor_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 16).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        let remainder = a.wrapping_rem(b);
        let floor = if remainder != 0 && (remainder < 0) != (b < 0) {
            remainder.wrapping_add(b)
        } else {
            remainder
        };
        low(floor.cast_unsigned(), 48)
    }

    #[inline(never)]
    fn modfloor_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.checked_rem(b).unwrap_or(0), 48)
    }

    #[inline(never)]
    fn modfloor_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 16).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        let remainder = a.wrapping_rem(b);
        let floor = if remainder != 0 && (remainder < 0) != (b < 0) {
            remainder.wrapping_add(b)
        } else {
            remainder
        };
        low(floor.cast_unsigned(), 48)
    }

    #[inline(never)]
    fn modfloor_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        low(a.checked_rem(b).unwrap_or(0), 48)
    }

    #[inline(never)]
    fn modfloor_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (
            sext(u64::from(a), 32).cast_signed(),
            sext(u64::from(b), 32).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        let remainder = a.wrapping_rem(b);
        let floor = if remainder != 0 && (remainder < 0) != (b < 0) {
            remainder.wrapping_add(b)
        } else {
            remainder
        };
        floor.cast_unsigned() as u16
    }

    #[inline(never)]
    fn modfloor_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        a.checked_rem(b).unwrap_or(0) as u16
    }

    #[inline(never)]
    fn modfloor_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (
            sext(u64::from(a), 4).cast_signed(),
            sext(u64::from(b), 4).cast_signed(),
        );
        if b == 0 {
            return 0;
        }
        let remainder = a.wrapping_rem(b);
        let floor = if remainder != 0 && (remainder < 0) != (b < 0) {
            remainder.wrapping_add(b)
        } else {
            remainder
        };
        floor.cast_unsigned() as u8
    }

    #[inline(never)]
    fn modfloor_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        a.checked_rem(b).unwrap_or(0) as u8
    }

    holds!(
        modfloor_16_32_48_u_u,
        modfloor_32_16_48_u_u,
        modfloor_32_32_16_u_u,
        modfloor_4_4_8_s_s,
        modfloor_4_4_8_u_u,
        => [Verilog]
    );
    holds!(
        modfloor_16_32_48_s_s,
        modfloor_32_16_48_s_s,
        modfloor_32_32_16_s_s,
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:325`, `BinaryCell("pow", binary_widths)`: the
/// cell `$pow`, `Y = A ** B` at `Y_WIDTH` over the values of `A` and `B`,
/// signed where `A_SIGNED` and `B_SIGNED` (`RTLIL::const_pow`): 1 for `B == 0`,
/// and for a negative `B` 1 for `A == 1`, `±1` for `A == -1` by the parity of
/// `B`, `x`, zero, for `A == 0`, and 0 for every other `A`, at the `A_WIDTH`,
/// `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED` of each entry of
/// `binary_widths` (`pow-16-32-48-S-S`, `pow-16-32-48-U-U`, `pow-32-16-48-S-S`,
/// `pow-32-16-48-U-U`, `pow-32-32-16-S-S`, `pow-32-32-16-U-U`, `pow-4-4-8-S-S`,
/// `pow-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++, and
/// the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps
/// the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn pow_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) =
            (sext(u64::from(a), 16), sext(u64::from(b), 32).cast_signed());
        let y = if b < 0 {
            match a.cast_signed() {
                1 => 1,
                -1 if b & 1 == 0 => 1,
                -1 => u64::MAX,
                _ => 0,
            }
        } else {
            let (mut base, mut exponent, mut y) = (a, b.cast_unsigned(), 1_u64);
            while exponent != 0 {
                if exponent & 1 != 0 {
                    y = y.wrapping_mul(base);
                }
                base = base.wrapping_mul(base);
                exponent >>= 1;
            }
            y
        };
        low(y, 48)
    }

    #[inline(never)]
    fn pow_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        let y = {
            let (mut base, mut exponent, mut y) = (a, b, 1_u64);
            while exponent != 0 {
                if exponent & 1 != 0 {
                    y = y.wrapping_mul(base);
                }
                base = base.wrapping_mul(base);
                exponent >>= 1;
            }
            y
        };
        low(y, 48)
    }

    #[inline(never)]
    fn pow_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) =
            (sext(u64::from(a), 32), sext(u64::from(b), 16).cast_signed());
        let y = if b < 0 {
            match a.cast_signed() {
                1 => 1,
                -1 if b & 1 == 0 => 1,
                -1 => u64::MAX,
                _ => 0,
            }
        } else {
            let (mut base, mut exponent, mut y) = (a, b.cast_unsigned(), 1_u64);
            while exponent != 0 {
                if exponent & 1 != 0 {
                    y = y.wrapping_mul(base);
                }
                base = base.wrapping_mul(base);
                exponent >>= 1;
            }
            y
        };
        low(y, 48)
    }

    #[inline(never)]
    fn pow_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        let y = {
            let (mut base, mut exponent, mut y) = (a, b, 1_u64);
            while exponent != 0 {
                if exponent & 1 != 0 {
                    y = y.wrapping_mul(base);
                }
                base = base.wrapping_mul(base);
                exponent >>= 1;
            }
            y
        };
        low(y, 48)
    }

    #[inline(never)]
    fn pow_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) =
            (sext(u64::from(a), 32), sext(u64::from(b), 32).cast_signed());
        let y = if b < 0 {
            match a.cast_signed() {
                1 => 1,
                -1 if b & 1 == 0 => 1,
                -1 => u64::MAX,
                _ => 0,
            }
        } else {
            let (mut base, mut exponent, mut y) = (a, b.cast_unsigned(), 1_u64);
            while exponent != 0 {
                if exponent & 1 != 0 {
                    y = y.wrapping_mul(base);
                }
                base = base.wrapping_mul(base);
                exponent >>= 1;
            }
            y
        };
        y as u16
    }

    #[inline(never)]
    fn pow_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        let y = {
            let (mut base, mut exponent, mut y) = (a, b, 1_u64);
            while exponent != 0 {
                if exponent & 1 != 0 {
                    y = y.wrapping_mul(base);
                }
                base = base.wrapping_mul(base);
                exponent >>= 1;
            }
            y
        };
        y as u16
    }

    #[inline(never)]
    fn pow_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) =
            (sext(u64::from(a), 4), sext(u64::from(b), 4).cast_signed());
        let y = if b < 0 {
            match a.cast_signed() {
                1 => 1,
                -1 if b & 1 == 0 => 1,
                -1 => u64::MAX,
                _ => 0,
            }
        } else {
            let (mut base, mut exponent, mut y) = (a, b.cast_unsigned(), 1_u64);
            while exponent != 0 {
                if exponent & 1 != 0 {
                    y = y.wrapping_mul(base);
                }
                base = base.wrapping_mul(base);
                exponent >>= 1;
            }
            y
        };
        y as u8
    }

    #[inline(never)]
    fn pow_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        let y = {
            let (mut base, mut exponent, mut y) = (a, b, 1_u64);
            while exponent != 0 {
                if exponent & 1 != 0 {
                    y = y.wrapping_mul(base);
                }
                base = base.wrapping_mul(base);
                exponent >>= 1;
            }
            y
        };
        y as u8
    }

    holds!(
        pow_16_32_48_s_s, pow_16_32_48_u_u, pow_32_16_48_s_s, pow_32_16_48_u_u,
        pow_32_32_16_s_s, pow_32_32_16_u_u, pow_4_4_8_s_s, pow_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:326`, `UnaryCell("logic_not", unary_widths)`: the
/// cell `$logic_not`, `Y = !A`, one bit extended with zeros to `Y_WIDTH`, at
/// the `A_WIDTH`, `Y_WIDTH` and `A_SIGNED` of each entry of `unary_widths`
/// (`logic_not-6-12-S`, `logic_not-6-12-U`, `logic_not-32-16-S`,
/// `logic_not-32-16-U`). `test_cxx` writes the cell `UUT` into the module
/// `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into
/// C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of the
/// 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn logic_not_6_12_s(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        u16::from(a == 0)
    }

    #[inline(never)]
    fn logic_not_6_12_u(a: u8) -> u16 {
        let a = low(u64::from(a), 6);
        u16::from(a == 0)
    }

    #[inline(never)]
    fn logic_not_32_16_s(a: u32) -> u16 {
        let a = u64::from(a);
        u16::from(a == 0)
    }

    #[inline(never)]
    fn logic_not_32_16_u(a: u32) -> u16 {
        let a = u64::from(a);
        u16::from(a == 0)
    }

    holds!(
        logic_not_6_12_s, logic_not_6_12_u, logic_not_32_16_s, logic_not_32_16_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:327`, `BinaryCell("logic_and", binary_widths)`:
/// the cell `$logic_and`, `Y = A && B`, one bit extended with zeros to
/// `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED`
/// of each entry of `binary_widths` (`logic_and-16-32-48-S-S`,
/// `logic_and-16-32-48-U-U`, `logic_and-32-16-48-S-S`,
/// `logic_and-32-16-48-U-U`, `logic_and-32-32-16-S-S`,
/// `logic_and-32-32-16-U-U`, `logic_and-4-4-8-S-S`, `logic_and-4-4-8-U-U`).
/// `test_cxx` writes the cell `UUT` into the module `gold`; `read_rtlil`,
/// `clk2fflogic` and `write_functional_cxx` turn it into C++, and the replay
/// `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps the model
/// runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn logic_and_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != 0 && b != 0)
    }

    #[inline(never)]
    fn logic_and_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != 0 && b != 0)
    }

    #[inline(never)]
    fn logic_and_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != 0 && b != 0)
    }

    #[inline(never)]
    fn logic_and_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != 0 && b != 0)
    }

    #[inline(never)]
    fn logic_and_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a != 0 && b != 0)
    }

    #[inline(never)]
    fn logic_and_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a != 0 && b != 0)
    }

    #[inline(never)]
    fn logic_and_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a != 0 && b != 0)
    }

    #[inline(never)]
    fn logic_and_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a != 0 && b != 0)
    }

    holds!(
        logic_and_16_32_48_s_s, logic_and_16_32_48_u_u, logic_and_32_16_48_s_s,
        logic_and_32_16_48_u_u, logic_and_32_32_16_s_s, logic_and_32_32_16_u_u,
        logic_and_4_4_8_s_s, logic_and_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:328`, `BinaryCell("logic_or", binary_widths)`:
/// the cell `$logic_or`, `Y = A || B`, one bit extended with zeros to
/// `Y_WIDTH`, at the `A_WIDTH`, `B_WIDTH`, `Y_WIDTH`, `A_SIGNED` and `B_SIGNED`
/// of each entry of `binary_widths` (`logic_or-16-32-48-S-S`,
/// `logic_or-16-32-48-U-U`, `logic_or-32-16-48-S-S`, `logic_or-32-16-48-U-U`,
/// `logic_or-32-32-16-S-S`, `logic_or-32-32-16-U-U`, `logic_or-4-4-8-S-S`,
/// `logic_or-4-4-8-U-U`). `test_cxx` writes the cell `UUT` into the module
/// `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into
/// C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of the
/// 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn logic_or_16_32_48_s_s(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != 0 || b != 0)
    }

    #[inline(never)]
    fn logic_or_16_32_48_u_u(a: u16, b: u32) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != 0 || b != 0)
    }

    #[inline(never)]
    fn logic_or_32_16_48_s_s(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != 0 || b != 0)
    }

    #[inline(never)]
    fn logic_or_32_16_48_u_u(a: u32, b: u16) -> u64 {
        let (a, b) = (u64::from(a), u64::from(b));
        u64::from(a != 0 || b != 0)
    }

    #[inline(never)]
    fn logic_or_32_32_16_s_s(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a != 0 || b != 0)
    }

    #[inline(never)]
    fn logic_or_32_32_16_u_u(a: u32, b: u32) -> u16 {
        let (a, b) = (u64::from(a), u64::from(b));
        u16::from(a != 0 || b != 0)
    }

    #[inline(never)]
    fn logic_or_4_4_8_s_s(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a != 0 || b != 0)
    }

    #[inline(never)]
    fn logic_or_4_4_8_u_u(a: u8, b: u8) -> u8 {
        let (a, b) = (low(u64::from(a), 4), low(u64::from(b), 4));
        u8::from(a != 0 || b != 0)
    }

    holds!(
        logic_or_16_32_48_s_s, logic_or_16_32_48_u_u, logic_or_32_16_48_s_s,
        logic_or_32_16_48_u_u, logic_or_32_32_16_s_s, logic_or_32_32_16_u_u,
        logic_or_4_4_8_s_s, logic_or_4_4_8_u_u
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:306`, `FACell("fa", [8, 20])`: the cell `$fa`,
/// `Y = A ^ B ^ C` and `X` the carries `(A & B) | (C & (A ^ B))`, at the
/// `WIDTH` of each entry (`fa-8`, `fa-20`); the replay runs `sim` after
/// `techmap`. `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++,
/// and the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000
/// steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn fa_8(a: u8, b: u8, c: u8) -> (u8, u8) {
        let t1 = a ^ b;
        ((a & b) | (c & t1), t1 ^ c)
    }

    #[inline(never)]
    fn fa_20(a: u32, b: u32, c: u32) -> (u32, u32) {
        let (a, b, c) = (a & 0xF_FFFF, b & 0xF_FFFF, c & 0xF_FFFF);
        let t1 = a ^ b;
        ((a & b) | (c & t1), t1 ^ c)
    }

    holds!(fa_8, fa_20 => [Verilog]);
};

/// `functional/rtlil_cells.py:307`, `LCUCell("lcu", [1, 10])`: the cell
/// `$lcu`, `CO[i] = G[i] | (P[i] & CO[i-1])` from `CO[-1] = CI`, at the
/// `WIDTH` of each entry (`lcu-1`, `lcu-10`); the replay runs `sim` after
/// `techmap`. `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++,
/// and the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000
/// steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn lcu_1(p: bool, g: bool, ci: bool) -> bool {
        g || (p && ci)
    }

    #[inline(never)]
    fn lcu_10(p: u16, g: u16, ci: bool) -> u16 {
        let mut co = 0_u16;
        let mut carry = ci;
        let mut i = 0_u32;
        while i < 10 {
            carry = g.wrapping_shr(i) & 1 != 0
                || (p.wrapping_shr(i) & 1 != 0 && carry);
            co |= u16::from(carry).wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        co
    }

    holds!(lcu_1, lcu_10 => [Verilog]);
};

/// `functional/rtlil_cells.py:329`, `SliceCell("slice", [(32, 10, 15), (8,
/// 0, 4), (10, 0, 10)])`: the cell `$slice`, `Y = A[OFFSET +: Y_WIDTH]`, at
/// the `A_WIDTH`, `OFFSET` and `Y_WIDTH` of each entry (`slice-32-10-15`,
/// `slice-8-0-4`, `slice-10-0-10`). `test_cxx` writes the cell `UUT` into
/// the module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx`
/// turn it into C++, and the replay `sim -r functional.vcd -scope gold
/// -sim-gold` of the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn slice_32_10_15(a: u32) -> u16 {
        low(u64::from(a) >> 10, 15) as u16
    }

    #[inline(never)]
    fn slice_8_0_4(a: u8) -> u8 {
        low(u64::from(a), 4) as u8
    }

    #[inline(never)]
    fn slice_10_0_10(a: u16) -> u16 {
        low(u64::from(a), 10) as u16
    }

    holds!(slice_32_10_15, slice_8_0_4, slice_10_0_10 => [Verilog]);
};

/// `functional/rtlil_cells.py:330`, `ConcatCell("concat", [(16, 16), (8,
/// 14), (20, 10)])`: the cell `$concat`, `Y = {B, A}` of `A_WIDTH +
/// B_WIDTH` bits, at the `A_WIDTH` and `B_WIDTH` of each entry
/// (`concat-16-16`, `concat-8-14`, `concat-20-10`). `test_cxx` writes the
/// cell `UUT` into the module `gold`; `read_rtlil`, `clk2fflogic` and
/// `write_functional_cxx` turn it into C++, and the replay `sim -r
/// functional.vcd -scope gold -sim-gold` of the 1000 steps the model runs
/// matches: each design holds.
const _: () = {
    #[inline(never)]
    fn concat_16_16(a: u16, b: u16) -> u32 {
        u32::from(b) << 16 | u32::from(a)
    }

    #[inline(never)]
    fn concat_8_14(a: u8, b: u16) -> u32 {
        u32::from(b & 0x3FFF) << 8 | u32::from(a)
    }

    #[inline(never)]
    fn concat_20_10(a: u32, b: u16) -> u32 {
        u32::from(b & 0x3FF) << 20 | (a & 0xF_FFFF)
    }

    holds!(concat_16_16, concat_8_14, concat_20_10 => [Verilog]);
};

/// `functional/rtlil_cells.py:331`, `MuxCell("mux", [10, 16, 40])`: the cell
/// `$mux`, `Y = S ? B : A`, at the `WIDTH` of each entry (`mux-10`,
/// `mux-16`, `mux-40`). `test_cxx` writes the cell `UUT` into the module
/// `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it
/// into C++, and the replay `sim -r functional.vcd -scope gold -sim-gold` of
/// the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn mux_10(a: u16, b: u16, s: bool) -> u16 {
        if s { b & 0x3FF } else { a & 0x3FF }
    }

    #[inline(never)]
    fn mux_16(a: u16, b: u16, s: bool) -> u16 {
        if s { b } else { a }
    }

    #[inline(never)]
    fn mux_40(a: u64, b: u64, s: bool) -> u64 {
        if s {
            b & 0xFF_FFFF_FFFF
        } else {
            a & 0xFF_FFFF_FFFF
        }
    }

    holds!(mux_10, mux_16, mux_40 => [Verilog]);
};

/// `functional/rtlil_cells.py:332`, `BMuxCell("bmux", [(10, 1), (10, 2),
/// (10, 4)])`: the cell `$bmux`, `Y = A[S * WIDTH +: WIDTH]` over an `A` of
/// `WIDTH << S_WIDTH` bits, at the `WIDTH` and `S_WIDTH` of each entry
/// (`bmux-10-1`, `bmux-10-2`, `bmux-10-4`), the 160 bits of `bmux-10-4` read
/// as three words. `test_cxx` writes the cell `UUT` into the module `gold`;
/// `read_rtlil`, `clk2fflogic` and `write_functional_cxx` turn it into C++,
/// and the replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000
/// steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn bmux_10_1(a: u32, s: bool) -> u16 {
        let a = a & 0xF_FFFF;
        (a.wrapping_shr(u32::from(s).wrapping_mul(10)) & 0x3FF) as u16
    }

    #[inline(never)]
    fn bmux_10_2(a: u64, s: u8) -> u16 {
        let a = a & 0xFF_FFFF_FFFF;
        (a.wrapping_shr(u32::from(s & 0x3).wrapping_mul(10)) & 0x3FF) as u16
    }

    #[inline(never)]
    fn bmux_10_4(a: [u64; 3], s: u8) -> u16 {
        let a = [a[0], a[1], a[2] & 0xFFFF_FFFF];
        let offset = u32::from(s & 0xF).wrapping_mul(10);
        let mut y = 0_u64;
        let mut i = 0_u32;
        while i < 3 {
            let base = i.wrapping_mul(64);
            y |= if offset >= base {
                a[i as usize]
                    .checked_shr(offset.wrapping_sub(base))
                    .unwrap_or(0)
            } else {
                a[i as usize]
                    .checked_shl(base.wrapping_sub(offset))
                    .unwrap_or(0)
            };
            i = i.wrapping_add(1);
        }
        (y & 0x3FF) as u16
    }

    holds!(bmux_10_1, bmux_10_2, bmux_10_4 => [Verilog]);
};

/// `functional/rtlil_cells.py:333`, `PMuxCell("pmux", [(10, 1), (10, 4),
/// (20, 4)])`: the cell `$pmux`, `Y = A` for `S == 0`, the slice `B[i *
/// WIDTH +: WIDTH]` for an `S` of the one bit `i`, and `x`, zero, for an `S`
/// of several bits (`RTLIL::const_pmux`), over a `B` of `WIDTH * S_WIDTH`
/// bits, at the `WIDTH` and `S_WIDTH` of each entry (`pmux-10-1`,
/// `pmux-10-4`, `pmux-20-4`). `test_cxx` writes the cell `UUT` into the
/// module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx`
/// turn it into C++, and the replay `sim -r functional.vcd -scope gold
/// -sim-gold` of the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn pmux_10_1(a: u16, b: u16, s: bool) -> u16 {
        if s { b & 0x3FF } else { a & 0x3FF }
    }

    #[inline(never)]
    fn pmux_10_4(a: u16, b: u64, s: u8) -> u16 {
        match s & 0xF {
            0 => a & 0x3FF,
            0b0001 => (b & 0x3FF) as u16,
            0b0010 => ((b >> 10) & 0x3FF) as u16,
            0b0100 => ((b >> 20) & 0x3FF) as u16,
            0b1000 => ((b >> 30) & 0x3FF) as u16,
            _ => 0,
        }
    }

    #[inline(never)]
    fn pmux_20_4(a: u32, b: u128, s: u8) -> u32 {
        match s & 0xF {
            0 => a & 0xF_FFFF,
            0b0001 => (b & 0xF_FFFF) as u32,
            0b0010 => ((b >> 20) & 0xF_FFFF) as u32,
            0b0100 => ((b >> 40) & 0xF_FFFF) as u32,
            0b1000 => ((b >> 60) & 0xF_FFFF) as u32,
            _ => 0,
        }
    }

    holds!(pmux_10_1, pmux_10_4, pmux_20_4 => [Verilog]);
};

/// `functional/rtlil_cells.py:334`, `DemuxCell("demux", [(10, 1), (32, 2),
/// (16, 4)])`: the cell `$demux`, a `Y` of `WIDTH << S_WIDTH` bits, zero but
/// the slice `Y[S * WIDTH +: WIDTH] = A`, at the `WIDTH` and `S_WIDTH` of
/// each entry (`demux-10-1`, `demux-32-2`, `demux-16-4`), the 256 bits of
/// `demux-16-4` read as four words. `test_cxx` writes the cell `UUT` into
/// the module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx`
/// turn it into C++, and the replay `sim -r functional.vcd -scope gold
/// -sim-gold` of the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn demux_10_1(a: u16, s: bool) -> u32 {
        let a = u32::from(a & 0x3FF);
        if s { a << 10 } else { a }
    }

    #[inline(never)]
    fn demux_32_2(a: u32, s: u8) -> u128 {
        u128::from(a).wrapping_shl(u32::from(s & 0x3).wrapping_mul(32))
    }

    #[inline(never)]
    fn demux_16_4(a: u16, s: u8) -> [u64; 4] {
        let s = s & 0xF;
        let mut y = [0_u64; 4];
        y[usize::from(s >> 2)] =
            u64::from(a).wrapping_shl(u32::from(s & 0x3).wrapping_mul(16));
        y
    }

    holds!(demux_10_1, demux_32_2, demux_16_4 => [Verilog]);
};

/// `functional/rtlil_cells.py:335`, `LUTCell("lut", [4, 6, 8])`: the cell
/// `$lut`, `Y = LUT[A]` over the `LUT` of `2 ** WIDTH` bits that
/// `rnd(f'lut-{width}').getrandbits(2**width)` draws from the seed of the
/// run, at the `WIDTH` of each entry (`lut-4`, `lut-6`, `lut-8`), the 256
/// bits of `lut-8` read as four words. `test_cxx` writes the cell `UUT` into
/// the module `gold`; `read_rtlil`, `clk2fflogic` and `write_functional_cxx`
/// turn it into C++, and the replay `sim -r functional.vcd -scope gold
/// -sim-gold` of the 1000 steps the model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn lut_4(a: u8, lut: u16) -> bool {
        lut.wrapping_shr(u32::from(a & 0xF)) & 1 != 0
    }

    #[inline(never)]
    fn lut_6(a: u8, lut: u64) -> bool {
        lut.wrapping_shr(u32::from(a & 0x3F)) & 1 != 0
    }

    #[inline(never)]
    fn lut_8(a: u8, lut: [u64; 4]) -> bool {
        lut[usize::from(a >> 6)].wrapping_shr(u32::from(a & 0x3F)) & 1 != 0
    }

    holds!(lut_4, lut_6, lut_8 => [Verilog]);
};

/// `functional/rtlil_cells.py:341` and `:342`, `BWCell("bweqx", [10, 16,
/// 40])` and `BWCell("bwmux", [10, 16, 40])`: the cell `$bweqx`, `Y[i] =
/// A[i] === B[i]`, which over the two-valued inputs of `vcd_harness.cc`
/// reads `~(A ^ B)`, and the cell `$bwmux`, `Y[i] = S[i] ? B[i] : A[i]`, at
/// the `WIDTH` of each entry (`bweqx-10`, `bweqx-16`, `bweqx-40`,
/// `bwmux-10`, `bwmux-16`, `bwmux-40`). `test_cxx` writes the cell `UUT`
/// into the module `gold`; `read_rtlil`, `clk2fflogic` and
/// `write_functional_cxx` turn it into C++, and the replay `sim -r
/// functional.vcd -scope gold -sim-gold` of the 1000 steps the model runs
/// matches: each design holds.
const _: () = {
    #[inline(never)]
    fn bweqx_10(a: u16, b: u16) -> u16 {
        !(a ^ b) & 0x3FF
    }

    #[inline(never)]
    fn bweqx_16(a: u16, b: u16) -> u16 {
        !(a ^ b)
    }

    #[inline(never)]
    fn bweqx_40(a: u64, b: u64) -> u64 {
        !(a ^ b) & 0xFF_FFFF_FFFF
    }

    #[inline(never)]
    fn bwmux_10(a: u16, b: u16, s: u16) -> u16 {
        ((a & !s) | (b & s)) & 0x3FF
    }

    #[inline(never)]
    fn bwmux_16(a: u16, b: u16, s: u16) -> u16 {
        (a & !s) | (b & s)
    }

    #[inline(never)]
    fn bwmux_40(a: u64, b: u64, s: u64) -> u64 {
        ((a & !s) | (b & s)) & 0xFF_FFFF_FFFF
    }

    holds!(
        bweqx_10, bweqx_16, bweqx_40, bwmux_10, bwmux_16, bwmux_40
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:343`, `FFCell("ff", [10, 20, 40])`: the module
/// `gold` that `FFCell.write_rtlil_file` writes and `yosys_synth`
/// (`read_verilog; prep; setundef -undriven -undef; write_rtlil`) reads, `Q <=
/// D` on `posedge clk` from `initial Q = {width}'b{("101" * width)[:width]}`,
/// at the `WIDTH` of each entry (`ff-10`, `ff-20`, `ff-40`): each body is one
/// edge, and its `_initial` twin answers the initial `Q` (`10'b1011011011`,
/// `20'b10110110110110110110`, `40'b1011011011011011011011011011011011011011`).
/// `test_cxx` runs `clk2fflogic` and `write_functional_cxx` over it, and the
/// replay `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps the
/// model runs matches: each design holds.
const _: () = {
    #[inline(never)]
    fn ff_10(d: u16) -> u16 {
        d & 0x3FF
    }

    #[inline(never)]
    fn ff_10_initial() -> u16 {
        0b1011011011
    }

    #[inline(never)]
    fn ff_20(d: u32) -> u32 {
        d & 0xF_FFFF
    }

    #[inline(never)]
    fn ff_20_initial() -> u32 {
        0b10110110110110110110
    }

    #[inline(never)]
    fn ff_40(d: u64) -> u64 {
        d & 0xFF_FFFF_FFFF
    }

    #[inline(never)]
    fn ff_40_initial() -> u64 {
        0b1011011011011011011011011011011011011011
    }

    holds!(
        ff_10, ff_10_initial, ff_20, ff_20_initial, ff_40, ff_40_initial
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:344` and `:345`, `MemCell("mem", [(16, 4)])`
/// and `MemDualCell("mem-dual", [(16, 4)])`: the modules `gold` that
/// `MemCell.write_rtlil_file` and `MemDualCell.write_rtlil_file` write and
/// `yosys_synth` reads, a memory `reg [15:0] mem[0:15]` that `initial for(i
/// = 0; i <= 15; i = i + 1) mem[i] = 9192 * (i + 1);` fills, read
/// continuously (`RD = mem[RA]`, and `RD1 = mem[RA1]`, `RD2 = mem[RA2]`) and
/// written on `posedge clk` (`mem[WA] <= WD`, and `mem[WA1] <= WD1; mem[WA2]
/// <= WD2;`, the later write winning), at the `DATA_WIDTH` 16 and
/// `ADDR_WIDTH` 4 of the entry (`mem-16-4`, `mem-dual-16-4`): each body is
/// one edge, and its `_initial` twin answers the initial words. `test_cxx`
/// runs `clk2fflogic` and `write_functional_cxx` over it, and the replay
/// `sim -r functional.vcd -scope gold -sim-gold` of the 1000 steps the model
/// runs matches, after `memory_map` for `mem-dual-16-4`: each design holds.
const _: () = {
    #[inline(never)]
    fn mem_16_4_initial() -> [u16; 16] {
        let mut mem = [0_u16; 16];
        let mut i = 0_u32;
        while i <= 15 {
            mem[i as usize] = 9192_u32.wrapping_mul(i.wrapping_add(1)) as u16;
            i = i.wrapping_add(1);
        }
        mem
    }

    #[inline(never)]
    fn mem_16_4(wa: u8, wd: u16, ra: u8, mem: &mut [u16; 16]) -> u16 {
        let rd = mem[usize::from(ra & 0xF)];
        mem[usize::from(wa & 0xF)] = wd;
        rd
    }

    #[inline(never)]
    fn mem_dual_16_4_initial() -> [u16; 16] {
        mem_16_4_initial()
    }

    #[inline(never)]
    fn mem_dual_16_4(
        wa1: u8,
        wd1: u16,
        wa2: u8,
        wd2: u16,
        ra1: u8,
        ra2: u8,
        mem: &mut [u16; 16],
    ) -> (u16, u16) {
        let (rd1, rd2) =
            (mem[usize::from(ra1 & 0xF)], mem[usize::from(ra2 & 0xF)]);
        mem[usize::from(wa1 & 0xF)] = wd1;
        mem[usize::from(wa2 & 0xF)] = wd2;
        (rd1, rd2)
    }

    holds!(
        mem_16_4_initial, mem_16_4, mem_dual_16_4_initial, mem_dual_16_4
        => [Verilog]
    );
};

/// `functional/rtlil_cells.py:236`, `PicorvCell()`, the pytest id `picorv`,
/// and `functional/test_functional.py:92`, `test_print_graph`: the module
/// `gold` of `functional/picorv32_tb.v` with the core `picorv32` of
/// `functional/picorv32.v` at its default parameters (`ENABLE_COUNTERS`,
/// `ENABLE_COUNTERS64`, `ENABLE_REGS_16_31`, `ENABLE_REGS_DUALPORT`,
/// `TWO_STAGE_SHIFT`, `CATCH_MISALIGN` and `CATCH_ILLINSN` on, every other
/// feature off, `PROGADDR_RESET = 32'h 0000_0000`, `STACKADDR = 32'h
/// ffff_ffff`). `gold` holds `resetn` low for its first edge
/// (`initial resetn = 1'b0`, `always @(posedge clk) resetn <= 1'b1`), ties
/// `mem_ready` high and every PCPI and IRQ input low, and answers
/// `mem_rdata = rom[mem_addr[5:2]]` from the twelve words its `initial`
/// block writes into `rom`, `rom[12]` to `rom[15]` reading `x`, zero. One
/// call is one rising edge of `clk`: the body takes `resetn` and the
/// registers of `picorv32` that reach an output of `gold` before the edge
/// and answers them after the edge, followed by the outputs `resetn`,
/// `trap`, `mem_valid`, `mem_instr`, `mem_ready`, `mem_addr`, `mem_wdata`,
/// `mem_wstrb` (the 4 bits of the core in the 32 bits of `gold`) and
/// `mem_rdata`. The debug registers (`dbg_*`, `q_*`, `cached_*`,
/// `next_insn_opcode`) and the registers of the features the parameters
/// turn off (IRQ, PCPI, trace, compressed instructions, the two-cycle ALU)
/// drive only each other, so `prep` removes them and the body spells the
/// rest; a `'bx` the source assigns reads zero, and a `full_case` statement
/// whose items all miss leaves the registers of its clocked process as they
/// stand.
/// `PicorvCell` writes the netlist of `prep -top gold; flatten`, which
/// `clk2fflogic` and `write_functional_cxx` turn into C++ that runs 1000
/// steps against `sim -sim-gold`, and `test_print_graph` reads the design
/// through `prep -top gold; setundef -undriven -undef; flatten; clk2fflogic;
/// test_generic`: both runs pass, so the design holds.
const _: () = {
    /// The registers of the instance `picorv32_i` that reach an output of
    /// `gold`, each under the name `picorv32.v` gives it, and the 32 words of
    /// its register file `cpuregs`.
    #[derive(Copy, Clone)]
    struct Picorv32 {
        mem_state: u8,
        mem_wordsize: u8,
        mem_rdata_q: u32,
        mem_do_prefetch: bool,
        mem_do_rinst: bool,
        mem_do_rdata: bool,
        mem_do_wdata: bool,
        mem_valid: bool,
        mem_instr: bool,
        mem_addr: u32,
        mem_wdata: u32,
        mem_wstrb: u8,
        instr_lui: bool,
        instr_auipc: bool,
        instr_jal: bool,
        instr_jalr: bool,
        instr_beq: bool,
        instr_bne: bool,
        instr_blt: bool,
        instr_bge: bool,
        instr_bltu: bool,
        instr_bgeu: bool,
        instr_lb: bool,
        instr_lh: bool,
        instr_lw: bool,
        instr_lbu: bool,
        instr_lhu: bool,
        instr_sb: bool,
        instr_sh: bool,
        instr_sw: bool,
        instr_addi: bool,
        instr_slti: bool,
        instr_sltiu: bool,
        instr_xori: bool,
        instr_ori: bool,
        instr_andi: bool,
        instr_slli: bool,
        instr_srli: bool,
        instr_srai: bool,
        instr_add: bool,
        instr_sub: bool,
        instr_sll: bool,
        instr_slt: bool,
        instr_sltu: bool,
        instr_xor: bool,
        instr_srl: bool,
        instr_sra: bool,
        instr_or: bool,
        instr_and: bool,
        instr_rdcycle: bool,
        instr_rdcycleh: bool,
        instr_rdinstr: bool,
        instr_rdinstrh: bool,
        instr_getq: bool,
        instr_setq: bool,
        instr_retirq: bool,
        instr_maskirq: bool,
        instr_waitirq: bool,
        instr_timer: bool,
        decoded_rd: u8,
        decoded_rs1: u8,
        decoded_rs2: u8,
        decoded_imm: u32,
        decoded_imm_j: u32,
        decoder_trigger: bool,
        decoder_pseudo_trigger: bool,
        compressed_instr: bool,
        is_lui_auipc_jal: bool,
        is_lb_lh_lw_lbu_lhu: bool,
        is_slli_srli_srai: bool,
        is_jalr_addi_slti_sltiu_xori_ori_andi: bool,
        is_sb_sh_sw: bool,
        is_sll_srl_sra: bool,
        is_lui_auipc_jal_jalr_addi_add_sub: bool,
        is_slti_blt_slt: bool,
        is_sltiu_bltu_sltu: bool,
        is_beq_bne_blt_bge_bltu_bgeu: bool,
        is_lbu_lhu_lw: bool,
        is_alu_reg_imm: bool,
        is_alu_reg_reg: bool,
        is_compare: bool,
        cpu_state: u8,
        latched_store: bool,
        latched_stalu: bool,
        latched_branch: bool,
        latched_compr: bool,
        latched_is_lu: bool,
        latched_is_lh: bool,
        latched_is_lb: bool,
        latched_rd: u8,
        reg_pc: u32,
        reg_next_pc: u32,
        reg_op1: u32,
        reg_op2: u32,
        reg_out: u32,
        reg_sh: u8,
        alu_out_q: u32,
        count_cycle: u64,
        count_instr: u64,
        trap: bool,
        do_waitirq: bool,
        cpuregs: [u32; 32],
    }

    /// The outputs of `gold`: `resetn`, `trap`, `mem_valid`, `mem_instr`,
    /// `mem_ready`, `mem_addr`, `mem_wdata`, `mem_wstrb` and `mem_rdata`.
    type Outputs = (bool, bool, bool, bool, bool, u32, u32, u32, u32);

    const CPU_STATE_TRAP: u8 = 0b10000000;
    const CPU_STATE_FETCH: u8 = 0b01000000;
    const CPU_STATE_LD_RS1: u8 = 0b00100000;
    const CPU_STATE_LD_RS2: u8 = 0b00010000;
    const CPU_STATE_EXEC: u8 = 0b00001000;
    const CPU_STATE_SHIFT: u8 = 0b00000100;
    const CPU_STATE_STMEM: u8 = 0b00000010;
    const CPU_STATE_LDMEM: u8 = 0b00000001;

    /// `rom` of `gold`: the twelve words of its `initial` block, and `x`,
    /// zero, in `rom[12]` to `rom[15]`.
    const ROM: [u32; 16] = [
        0x00200093, 0x00200113, 0x00111863, 0x00102023, 0x00108093, 0xfe0008e3,
        0x00008193, 0x402181b3, 0xfe304ee3, 0xfe0186e3, 0x00110113, 0xfc000ee3,
        0, 0, 0, 0,
    ];

    /// `mem_rdata = rom[mem_addr[5:2]]`.
    #[inline(always)]
    fn rom(mem_addr: u32) -> u32 {
        ROM[((mem_addr >> 2) & 0xF) as usize]
    }

    /// `x` of `width` bits, its sign extended into 32 bits (`$signed`).
    #[inline(always)]
    fn signed(x: u32, width: u32) -> u32 {
        let shift = 32_u32.wrapping_sub(width);
        x.wrapping_shl(shift)
            .cast_signed()
            .wrapping_shr(shift)
            .cast_unsigned()
    }

    #[inline(never)]
    fn picorv(resetn: bool, cpu: Picorv32) -> (bool, Picorv32, Outputs) {
        let cpu = Picorv32 {
            mem_state: cpu.mem_state & 0b11,
            mem_wordsize: cpu.mem_wordsize & 0b11,
            mem_wstrb: cpu.mem_wstrb & 0xF,
            decoded_rd: cpu.decoded_rd & 0x1F,
            decoded_rs1: cpu.decoded_rs1 & 0x1F,
            decoded_rs2: cpu.decoded_rs2 & 0x1F,
            latched_rd: cpu.latched_rd & 0x1F,
            reg_sh: cpu.reg_sh & 0x1F,
            ..cpu
        };

        // The wires of `gold` and `picorv32` before the edge.
        let mem_ready = true;
        let mem_rdata = rom(cpu.mem_addr);
        let mem_xfer = cpu.mem_valid && mem_ready;
        let mem_done = resetn
            && ((mem_xfer
                && cpu.mem_state != 0
                && (cpu.mem_do_rinst || cpu.mem_do_rdata || cpu.mem_do_wdata))
                || (cpu.mem_state == 0b11 && cpu.mem_do_rinst));
        let mem_la_write = resetn && cpu.mem_state == 0 && cpu.mem_do_wdata;
        let mem_la_read = resetn
            && cpu.mem_state == 0
            && (cpu.mem_do_rinst || cpu.mem_do_prefetch || cpu.mem_do_rdata);
        let next_pc = if cpu.latched_store && cpu.latched_branch {
            cpu.reg_out & !1
        } else {
            cpu.reg_next_pc
        };
        let mem_la_addr = if cpu.mem_do_prefetch || cpu.mem_do_rinst {
            next_pc & !0b11
        } else {
            cpu.reg_op1 & !0b11
        };
        let mem_rdata_latched =
            if mem_xfer { mem_rdata } else { cpu.mem_rdata_q };
        let (mem_la_wdata, mem_la_wstrb, mem_rdata_word) = match cpu
            .mem_wordsize
        {
            0 => (cpu.reg_op2, 0b1111, mem_rdata),
            1 => (
                (cpu.reg_op2 & 0xFFFF) << 16 | (cpu.reg_op2 & 0xFFFF),
                if (cpu.reg_op1 >> 1) & 1 == 1 {
                    0b1100
                } else {
                    0b0011
                },
                if (cpu.reg_op1 >> 1) & 1 == 0 {
                    mem_rdata & 0xFFFF
                } else {
                    mem_rdata >> 16
                },
            ),
            2 => {
                let byte = cpu.reg_op2 & 0xFF;
                (
                    byte << 24 | byte << 16 | byte << 8 | byte,
                    0b0001_u8.wrapping_shl(cpu.reg_op1 & 0b11),
                    mem_rdata.wrapping_shr((cpu.reg_op1 & 0b11) << 3) & 0xFF,
                )
            }
            _ => (0, 0, 0),
        };
        let alu_add_sub = if cpu.instr_sub {
            cpu.reg_op1.wrapping_sub(cpu.reg_op2)
        } else {
            cpu.reg_op1.wrapping_add(cpu.reg_op2)
        };
        let alu_eq = cpu.reg_op1 == cpu.reg_op2;
        let alu_lts = cpu.reg_op1.cast_signed() < cpu.reg_op2.cast_signed();
        let alu_ltu = cpu.reg_op1 < cpu.reg_op2;
        let alu_out_0 = if cpu.instr_beq {
            alu_eq
        } else if cpu.instr_bne {
            !alu_eq
        } else if cpu.instr_bge {
            !alu_lts
        } else if cpu.instr_bgeu {
            !alu_ltu
        } else if cpu.is_slti_blt_slt {
            alu_lts
        } else {
            cpu.is_sltiu_bltu_sltu && alu_ltu
        };
        let alu_out = if cpu.is_lui_auipc_jal_jalr_addi_add_sub {
            alu_add_sub
        } else if cpu.is_compare {
            u32::from(alu_out_0)
        } else if cpu.instr_xori || cpu.instr_xor {
            cpu.reg_op1 ^ cpu.reg_op2
        } else if cpu.instr_ori || cpu.instr_or {
            cpu.reg_op1 | cpu.reg_op2
        } else if cpu.instr_andi || cpu.instr_and {
            cpu.reg_op1 & cpu.reg_op2
        } else {
            0
        };
        let (cpuregs_write, cpuregs_wrdata) = if cpu.cpu_state
            != CPU_STATE_FETCH
        {
            (false, 0)
        } else if cpu.latched_branch {
            (
                true,
                cpu.reg_pc
                    .wrapping_add(if cpu.latched_compr { 2 } else { 4 }),
            )
        } else if cpu.latched_store {
            (
                true,
                if cpu.latched_stalu {
                    cpu.alu_out_q
                } else {
                    cpu.reg_out
                },
            )
        } else {
            (false, 0)
        };
        let cpuregs_rs1 = if cpu.decoded_rs1 != 0 {
            cpu.cpuregs[usize::from(cpu.decoded_rs1 & 0x1F)]
        } else {
            0
        };
        let cpuregs_rs2 = if cpu.decoded_rs2 != 0 {
            cpu.cpuregs[usize::from(cpu.decoded_rs2 & 0x1F)]
        } else {
            0
        };
        let instr_trap = !(cpu.instr_lui
            || cpu.instr_auipc
            || cpu.instr_jal
            || cpu.instr_jalr
            || cpu.instr_beq
            || cpu.instr_bne
            || cpu.instr_blt
            || cpu.instr_bge
            || cpu.instr_bltu
            || cpu.instr_bgeu
            || cpu.instr_lb
            || cpu.instr_lh
            || cpu.instr_lw
            || cpu.instr_lbu
            || cpu.instr_lhu
            || cpu.instr_sb
            || cpu.instr_sh
            || cpu.instr_sw
            || cpu.instr_addi
            || cpu.instr_slti
            || cpu.instr_sltiu
            || cpu.instr_xori
            || cpu.instr_ori
            || cpu.instr_andi
            || cpu.instr_slli
            || cpu.instr_srli
            || cpu.instr_srai
            || cpu.instr_add
            || cpu.instr_sub
            || cpu.instr_sll
            || cpu.instr_slt
            || cpu.instr_sltu
            || cpu.instr_xor
            || cpu.instr_srl
            || cpu.instr_sra
            || cpu.instr_or
            || cpu.instr_and
            || cpu.instr_rdcycle
            || cpu.instr_rdcycleh
            || cpu.instr_rdinstr
            || cpu.instr_rdinstrh
            || cpu.instr_getq
            || cpu.instr_setq
            || cpu.instr_retirq
            || cpu.instr_maskirq
            || cpu.instr_waitirq
            || cpu.instr_timer);
        let is_rdcycle_rdcycleh_rdinstr_rdinstrh = cpu.instr_rdcycle
            || cpu.instr_rdcycleh
            || cpu.instr_rdinstr
            || cpu.instr_rdinstrh;

        let mut next = cpu;

        // `mem_rdata_q`, `picorv32.v:430`.
        if mem_xfer {
            next.mem_rdata_q = mem_rdata;
        }

        // The memory interface, `picorv32.v:565`.
        if !resetn || cpu.trap {
            if !resetn {
                next.mem_state = 0;
            }
            if !resetn || mem_ready {
                next.mem_valid = false;
            }
        } else {
            if mem_la_read || mem_la_write {
                next.mem_addr = mem_la_addr;
                next.mem_wstrb =
                    mem_la_wstrb & if mem_la_write { 0b1111 } else { 0 };
            }
            if mem_la_write {
                next.mem_wdata = mem_la_wdata;
            }
            match cpu.mem_state {
                0 => {
                    if cpu.mem_do_prefetch
                        || cpu.mem_do_rinst
                        || cpu.mem_do_rdata
                    {
                        next.mem_valid = true;
                        next.mem_instr =
                            cpu.mem_do_prefetch || cpu.mem_do_rinst;
                        next.mem_wstrb = 0;
                        next.mem_state = 1;
                    }
                    if cpu.mem_do_wdata {
                        next.mem_valid = true;
                        next.mem_instr = false;
                        next.mem_state = 2;
                    }
                }
                1 => {
                    if mem_xfer {
                        next.mem_valid = false;
                        next.mem_state = if cpu.mem_do_rinst || cpu.mem_do_rdata
                        {
                            0
                        } else {
                            3
                        };
                    }
                }
                2 => {
                    if mem_xfer {
                        next.mem_valid = false;
                        next.mem_state = 0;
                    }
                }
                _ => {
                    if cpu.mem_do_rinst {
                        next.mem_state = 0;
                    }
                }
            }
        }

        // The instruction decoder, `picorv32.v:856`.
        next.is_lui_auipc_jal =
            cpu.instr_lui || cpu.instr_auipc || cpu.instr_jal;
        next.is_lui_auipc_jal_jalr_addi_add_sub = cpu.instr_lui
            || cpu.instr_auipc
            || cpu.instr_jal
            || cpu.instr_jalr
            || cpu.instr_addi
            || cpu.instr_add
            || cpu.instr_sub;
        next.is_slti_blt_slt = cpu.instr_slti || cpu.instr_blt || cpu.instr_slt;
        next.is_sltiu_bltu_sltu =
            cpu.instr_sltiu || cpu.instr_bltu || cpu.instr_sltu;
        next.is_lbu_lhu_lw = cpu.instr_lbu || cpu.instr_lhu || cpu.instr_lw;
        next.is_compare = cpu.is_beq_bne_blt_bge_bltu_bgeu
            || cpu.instr_slti
            || cpu.instr_slt
            || cpu.instr_sltiu
            || cpu.instr_sltu;
        if cpu.mem_do_rinst && mem_done {
            let opcode = mem_rdata_latched & 0x7F;
            let funct3 = (mem_rdata_latched >> 12) & 0b111;
            next.instr_lui = opcode == 0b0110111;
            next.instr_auipc = opcode == 0b0010111;
            next.instr_jal = opcode == 0b1101111;
            next.instr_jalr = opcode == 0b1100111 && funct3 == 0b000;
            next.instr_retirq = false;
            next.instr_waitirq = false;
            next.is_beq_bne_blt_bge_bltu_bgeu = opcode == 0b1100011;
            next.is_lb_lh_lw_lbu_lhu = opcode == 0b0000011;
            next.is_sb_sh_sw = opcode == 0b0100011;
            next.is_alu_reg_imm = opcode == 0b0010011;
            next.is_alu_reg_reg = opcode == 0b0110011;
            let j = signed(mem_rdata_latched >> 11 & !1, 21);
            next.decoded_imm_j = (j & 0xFFF0_0000)
                | (j >> 9 & 0x7FE)
                | (j >> 9 & 1) << 11
                | (j << 11 & 0xF_F000)
                | (j & 1);
            next.decoded_rd = ((mem_rdata_latched >> 7) & 0x1F) as u8;
            next.decoded_rs1 = ((mem_rdata_latched >> 15) & 0x1F) as u8;
            next.decoded_rs2 = ((mem_rdata_latched >> 20) & 0x1F) as u8;
            next.compressed_instr = false;
        }
        if cpu.decoder_trigger && !cpu.decoder_pseudo_trigger {
            let q = cpu.mem_rdata_q;
            let opcode = q & 0x7F;
            let funct3 = (q >> 12) & 0b111;
            let funct7 = q >> 25;
            let system = opcode == 0b1110011;
            let branch = cpu.is_beq_bne_blt_bge_bltu_bgeu;
            let load = cpu.is_lb_lh_lw_lbu_lhu;
            let store = cpu.is_sb_sh_sw;
            let imm = cpu.is_alu_reg_imm;
            let reg = cpu.is_alu_reg_reg;
            next.instr_beq = branch && funct3 == 0b000;
            next.instr_bne = branch && funct3 == 0b001;
            next.instr_blt = branch && funct3 == 0b100;
            next.instr_bge = branch && funct3 == 0b101;
            next.instr_bltu = branch && funct3 == 0b110;
            next.instr_bgeu = branch && funct3 == 0b111;
            next.instr_lb = load && funct3 == 0b000;
            next.instr_lh = load && funct3 == 0b001;
            next.instr_lw = load && funct3 == 0b010;
            next.instr_lbu = load && funct3 == 0b100;
            next.instr_lhu = load && funct3 == 0b101;
            next.instr_sb = store && funct3 == 0b000;
            next.instr_sh = store && funct3 == 0b001;
            next.instr_sw = store && funct3 == 0b010;
            next.instr_addi = imm && funct3 == 0b000;
            next.instr_slti = imm && funct3 == 0b010;
            next.instr_sltiu = imm && funct3 == 0b011;
            next.instr_xori = imm && funct3 == 0b100;
            next.instr_ori = imm && funct3 == 0b110;
            next.instr_andi = imm && funct3 == 0b111;
            next.instr_slli = imm && funct3 == 0b001 && funct7 == 0b0000000;
            next.instr_srli = imm && funct3 == 0b101 && funct7 == 0b0000000;
            next.instr_srai = imm && funct3 == 0b101 && funct7 == 0b0100000;
            next.instr_add = reg && funct3 == 0b000 && funct7 == 0b0000000;
            next.instr_sub = reg && funct3 == 0b000 && funct7 == 0b0100000;
            next.instr_sll = reg && funct3 == 0b001 && funct7 == 0b0000000;
            next.instr_slt = reg && funct3 == 0b010 && funct7 == 0b0000000;
            next.instr_sltu = reg && funct3 == 0b011 && funct7 == 0b0000000;
            next.instr_xor = reg && funct3 == 0b100 && funct7 == 0b0000000;
            next.instr_srl = reg && funct3 == 0b101 && funct7 == 0b0000000;
            next.instr_sra = reg && funct3 == 0b101 && funct7 == 0b0100000;
            next.instr_or = reg && funct3 == 0b110 && funct7 == 0b0000000;
            next.instr_and = reg && funct3 == 0b111 && funct7 == 0b0000000;
            next.instr_rdcycle = (system && q >> 12 == 0b11000000000000000010)
                || (system && q >> 12 == 0b11000000000100000010);
            next.instr_rdcycleh = (system && q >> 12 == 0b11001000000000000010)
                || (system && q >> 12 == 0b11001000000100000010);
            next.instr_rdinstr = system && q >> 12 == 0b11000000001000000010;
            next.instr_rdinstrh = system && q >> 12 == 0b11001000001000000010;
            next.instr_getq = false;
            next.instr_setq = false;
            next.instr_maskirq = false;
            next.instr_timer = false;
            next.is_slli_srli_srai = imm
                && ((funct3 == 0b001 && funct7 == 0b0000000)
                    || (funct3 == 0b101 && funct7 == 0b0000000)
                    || (funct3 == 0b101 && funct7 == 0b0100000));
            next.is_jalr_addi_slti_sltiu_xori_ori_andi = cpu.instr_jalr
                || imm
                    && (funct3 == 0b000
                        || funct3 == 0b010
                        || funct3 == 0b011
                        || funct3 == 0b100
                        || funct3 == 0b110
                        || funct3 == 0b111);
            next.is_sll_srl_sra = reg
                && ((funct3 == 0b001 && funct7 == 0b0000000)
                    || (funct3 == 0b101 && funct7 == 0b0000000)
                    || (funct3 == 0b101 && funct7 == 0b0100000));
            next.is_lui_auipc_jal_jalr_addi_add_sub = false;
            next.is_compare = false;
            next.decoded_imm = if cpu.instr_jal {
                cpu.decoded_imm_j
            } else if cpu.instr_lui || cpu.instr_auipc {
                q >> 12 << 12
            } else if cpu.instr_jalr || load || imm {
                signed(q >> 20, 12)
            } else if branch {
                signed(
                    (q >> 31) << 12
                        | (q >> 7 & 1) << 11
                        | (q >> 25 & 0x3F) << 5
                        | (q >> 8 & 0xF) << 1,
                    13,
                )
            } else if store {
                signed((q >> 25) << 5 | (q >> 7 & 0x1F), 12)
            } else {
                0
            };
        }
        if !resetn {
            next.is_beq_bne_blt_bge_bltu_bgeu = false;
            next.is_compare = false;
            next.instr_beq = false;
            next.instr_bne = false;
            next.instr_blt = false;
            next.instr_bge = false;
            next.instr_bltu = false;
            next.instr_bgeu = false;
            next.instr_addi = false;
            next.instr_slti = false;
            next.instr_sltiu = false;
            next.instr_xori = false;
            next.instr_ori = false;
            next.instr_andi = false;
            next.instr_add = false;
            next.instr_sub = false;
            next.instr_sll = false;
            next.instr_slt = false;
            next.instr_sltu = false;
            next.instr_xor = false;
            next.instr_srl = false;
            next.instr_sra = false;
            next.instr_or = false;
            next.instr_and = false;
        }

        // The main state machine, `picorv32.v:1397`.
        next.trap = false;
        next.reg_sh = 0;
        next.reg_out = 0;
        let mut set_mem_do_rinst = false;
        let mut set_mem_do_rdata = false;
        let mut set_mem_do_wdata = false;
        next.alu_out_q = alu_out;
        next.count_cycle = if resetn {
            cpu.count_cycle.wrapping_add(1)
        } else {
            0
        };
        next.decoder_trigger = cpu.mem_do_rinst && mem_done;
        next.decoder_pseudo_trigger = false;
        next.do_waitirq = false;
        if !resetn {
            next.reg_pc = 0x0000_0000;
            next.reg_next_pc = 0x0000_0000;
            next.count_instr = 0;
            next.latched_store = false;
            next.latched_stalu = false;
            next.latched_branch = false;
            next.latched_is_lu = false;
            next.latched_is_lh = false;
            next.latched_is_lb = false;
            next.cpu_state = CPU_STATE_FETCH;
        } else {
            match cpu.cpu_state {
                CPU_STATE_TRAP => next.trap = true,
                CPU_STATE_FETCH => {
                    next.mem_do_rinst = !cpu.decoder_trigger && !cpu.do_waitirq;
                    next.mem_wordsize = 0;
                    let current_pc = if cpu.latched_branch && cpu.latched_store
                    {
                        (if cpu.latched_stalu {
                            cpu.alu_out_q
                        } else {
                            cpu.reg_out
                        }) & !1
                    } else {
                        cpu.reg_next_pc
                    };
                    next.reg_pc = current_pc;
                    next.reg_next_pc = current_pc;
                    next.latched_store = false;
                    next.latched_stalu = false;
                    next.latched_branch = false;
                    next.latched_is_lu = false;
                    next.latched_is_lh = false;
                    next.latched_is_lb = false;
                    next.latched_rd = cpu.decoded_rd;
                    next.latched_compr = cpu.compressed_instr;
                    if cpu.decoder_trigger {
                        next.reg_next_pc =
                            current_pc.wrapping_add(if cpu.compressed_instr {
                                2
                            } else {
                                4
                            });
                        next.count_instr = cpu.count_instr.wrapping_add(1);
                        if cpu.instr_jal {
                            next.mem_do_rinst = true;
                            next.reg_next_pc =
                                current_pc.wrapping_add(cpu.decoded_imm_j);
                            next.latched_branch = true;
                        } else {
                            next.mem_do_rinst = false;
                            next.mem_do_prefetch =
                                !cpu.instr_jalr && !cpu.instr_retirq;
                            next.cpu_state = CPU_STATE_LD_RS1;
                        }
                    }
                }
                CPU_STATE_LD_RS1 => {
                    next.reg_op1 = 0;
                    next.reg_op2 = 0;
                    if instr_trap {
                        next.cpu_state = CPU_STATE_TRAP;
                    } else if is_rdcycle_rdcycleh_rdinstr_rdinstrh {
                        if cpu.instr_rdcycle {
                            next.reg_out = cpu.count_cycle as u32;
                        } else if cpu.instr_rdcycleh {
                            next.reg_out = (cpu.count_cycle >> 32) as u32;
                        } else if cpu.instr_rdinstr {
                            next.reg_out = cpu.count_instr as u32;
                        } else if cpu.instr_rdinstrh {
                            next.reg_out = (cpu.count_instr >> 32) as u32;
                        }
                        next.latched_store = true;
                        next.cpu_state = CPU_STATE_FETCH;
                    } else if cpu.is_lui_auipc_jal {
                        next.reg_op1 =
                            if cpu.instr_lui { 0 } else { cpu.reg_pc };
                        next.reg_op2 = cpu.decoded_imm;
                        next.mem_do_rinst = cpu.mem_do_prefetch;
                        next.cpu_state = CPU_STATE_EXEC;
                    } else if cpu.is_lb_lh_lw_lbu_lhu && !instr_trap {
                        next.reg_op1 = cpuregs_rs1;
                        next.cpu_state = CPU_STATE_LDMEM;
                        next.mem_do_rinst = true;
                    } else if cpu.is_slli_srli_srai {
                        next.reg_op1 = cpuregs_rs1;
                        next.reg_sh = cpu.decoded_rs2;
                        next.cpu_state = CPU_STATE_SHIFT;
                    } else if cpu.is_jalr_addi_slti_sltiu_xori_ori_andi {
                        next.reg_op1 = cpuregs_rs1;
                        next.reg_op2 = cpu.decoded_imm;
                        next.mem_do_rinst = cpu.mem_do_prefetch;
                        next.cpu_state = CPU_STATE_EXEC;
                    } else {
                        next.reg_op1 = cpuregs_rs1;
                        next.reg_sh = (cpuregs_rs2 & 0x1F) as u8;
                        next.reg_op2 = cpuregs_rs2;
                        if cpu.is_sb_sh_sw {
                            next.cpu_state = CPU_STATE_STMEM;
                            next.mem_do_rinst = true;
                        } else if cpu.is_sll_srl_sra {
                            next.cpu_state = CPU_STATE_SHIFT;
                        } else {
                            next.mem_do_rinst = cpu.mem_do_prefetch;
                            next.cpu_state = CPU_STATE_EXEC;
                        }
                    }
                }
                CPU_STATE_LD_RS2 => {
                    next.reg_sh = (cpuregs_rs2 & 0x1F) as u8;
                    next.reg_op2 = cpuregs_rs2;
                    if cpu.is_sb_sh_sw {
                        next.cpu_state = CPU_STATE_STMEM;
                        next.mem_do_rinst = true;
                    } else if cpu.is_sll_srl_sra {
                        next.cpu_state = CPU_STATE_SHIFT;
                    } else {
                        next.mem_do_rinst = cpu.mem_do_prefetch;
                        next.cpu_state = CPU_STATE_EXEC;
                    }
                }
                CPU_STATE_EXEC => {
                    next.reg_out = cpu.reg_pc.wrapping_add(cpu.decoded_imm);
                    if cpu.is_beq_bne_blt_bge_bltu_bgeu {
                        next.latched_rd = 0;
                        next.latched_store = alu_out_0;
                        next.latched_branch = alu_out_0;
                        if mem_done {
                            next.cpu_state = CPU_STATE_FETCH;
                        }
                        if alu_out_0 {
                            next.decoder_trigger = false;
                            set_mem_do_rinst = true;
                        }
                    } else {
                        next.latched_branch = cpu.instr_jalr;
                        next.latched_store = true;
                        next.latched_stalu = true;
                        next.cpu_state = CPU_STATE_FETCH;
                    }
                }
                CPU_STATE_SHIFT => {
                    next.latched_store = true;
                    if cpu.reg_sh == 0 {
                        next.reg_out = cpu.reg_op1;
                        next.mem_do_rinst = cpu.mem_do_prefetch;
                        next.cpu_state = CPU_STATE_FETCH;
                    } else {
                        let step: u8 = if cpu.reg_sh >= 4 { 4 } else { 1 };
                        if cpu.instr_slli || cpu.instr_sll {
                            next.reg_op1 =
                                cpu.reg_op1.wrapping_shl(u32::from(step));
                        } else if cpu.instr_srli || cpu.instr_srl {
                            next.reg_op1 =
                                cpu.reg_op1.wrapping_shr(u32::from(step));
                        } else if cpu.instr_srai || cpu.instr_sra {
                            next.reg_op1 = cpu
                                .reg_op1
                                .cast_signed()
                                .wrapping_shr(u32::from(step))
                                .cast_unsigned();
                        }
                        next.reg_sh = cpu.reg_sh.wrapping_sub(step) & 0x1F;
                    }
                }
                CPU_STATE_STMEM => {
                    if !cpu.mem_do_prefetch || mem_done {
                        if !cpu.mem_do_wdata {
                            if cpu.instr_sb {
                                next.mem_wordsize = 2;
                            } else if cpu.instr_sh {
                                next.mem_wordsize = 1;
                            } else if cpu.instr_sw {
                                next.mem_wordsize = 0;
                            }
                            next.reg_op1 =
                                cpu.reg_op1.wrapping_add(cpu.decoded_imm);
                            set_mem_do_wdata = true;
                        }
                        if !cpu.mem_do_prefetch && mem_done {
                            next.cpu_state = CPU_STATE_FETCH;
                            next.decoder_trigger = true;
                            next.decoder_pseudo_trigger = true;
                        }
                    }
                }
                CPU_STATE_LDMEM => {
                    next.latched_store = true;
                    if !cpu.mem_do_prefetch || mem_done {
                        if !cpu.mem_do_rdata {
                            if cpu.instr_lb || cpu.instr_lbu {
                                next.mem_wordsize = 2;
                            } else if cpu.instr_lh || cpu.instr_lhu {
                                next.mem_wordsize = 1;
                            } else if cpu.instr_lw {
                                next.mem_wordsize = 0;
                            }
                            next.latched_is_lu = cpu.is_lbu_lhu_lw;
                            next.latched_is_lh = cpu.instr_lh;
                            next.latched_is_lb = cpu.instr_lb;
                            next.reg_op1 =
                                cpu.reg_op1.wrapping_add(cpu.decoded_imm);
                            set_mem_do_rdata = true;
                        }
                        if !cpu.mem_do_prefetch && mem_done {
                            if cpu.latched_is_lu {
                                next.reg_out = mem_rdata_word;
                            } else if cpu.latched_is_lh {
                                next.reg_out =
                                    signed(mem_rdata_word & 0xFFFF, 16);
                            } else if cpu.latched_is_lb {
                                next.reg_out = signed(mem_rdata_word & 0xFF, 8);
                            }
                            next.decoder_trigger = true;
                            next.decoder_pseudo_trigger = true;
                            next.cpu_state = CPU_STATE_FETCH;
                        }
                    }
                }
                _ => {}
            }
        }
        if resetn && (cpu.mem_do_rdata || cpu.mem_do_wdata) {
            if cpu.mem_wordsize == 0 && cpu.reg_op1 & 0b11 != 0 {
                next.cpu_state = CPU_STATE_TRAP;
            }
            if cpu.mem_wordsize == 1 && cpu.reg_op1 & 1 != 0 {
                next.cpu_state = CPU_STATE_TRAP;
            }
        }
        if resetn && cpu.mem_do_rinst && cpu.reg_pc & 0b11 != 0 {
            next.cpu_state = CPU_STATE_TRAP;
        }
        if !resetn || mem_done {
            next.mem_do_prefetch = false;
            next.mem_do_rinst = false;
            next.mem_do_rdata = false;
            next.mem_do_wdata = false;
        }
        if set_mem_do_rinst {
            next.mem_do_rinst = true;
        }
        if set_mem_do_rdata {
            next.mem_do_rdata = true;
        }
        if set_mem_do_wdata {
            next.mem_do_wdata = true;
        }

        // The register file, `picorv32.v:1332`.
        if resetn && cpuregs_write && cpu.latched_rd != 0 {
            next.cpuregs[usize::from(cpu.latched_rd & 0x1F)] = cpuregs_wrdata;
        }

        // `gold`: `resetn <= 1'b1` and the outputs after the edge.
        let next_resetn = true;
        let outputs = (
            next_resetn,
            next.trap,
            next.mem_valid,
            next.mem_instr,
            mem_ready,
            next.mem_addr,
            next.mem_wdata,
            u32::from(next.mem_wstrb),
            rom(next.mem_addr),
        );
        (next_resetn, next, outputs)
    }

    holds!(picorv => [Verilog]);
};
