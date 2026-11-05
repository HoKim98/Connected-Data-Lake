//! Registers: the flip-flops of clocked processes with their synchronous and
//! asynchronous resets, sets and loads, the blocking and nonblocking
//! assignments within one edge, the initial values, and the latches of
//! level-sensitive processes, each design one step of state the machine
//! spells as the registers of one record.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/always01.v`: `uut_always01`.
//! - `simple/always02.v`: `uut_always02`.
//! - `simple/always03.v`: `uut_always03`.
//! - `simple/dff_different_styles.v`: `dff`, `dffa`, `dffa1`, `dffa2`, `dffa3`,
//!   `dffa4`, `dffsr1`, `dffsr2`, `dffsr2_sub`.
//! - `simple/dff_init.v`: `dff0_test`, `dff1_test`, `dff0a_test`, `dff1a_test`,
//!   `dff_test_997`.
//! - `simple/process.v`: `blocking_cond`, `uut`, `uart`.
//! - `simple/retime.v`: `retime_test`.
//! - `verilog/const_arst.ys`, `verilog/const_sr.ys`: `test`.
//! - `verilog/always_comb_latch_1.ys` to `verilog/always_comb_latch_4.ys`,
//!   `verilog/always_comb_nolatch_1.ys` to `verilog/always_comb_nolatch_6.ys`:
//!   `top`.
//! - `proc/proc_dff.ys`: its three designs `top`.
//! - `proc/proc_dlatch.ys`: its five designs `top` and its two pairs `gold` and
//!   `gate`.
//! - `proc/proc_latches.ys`: its four designs `top`, the first two one latch
//!   under two logger levels.
//! - `proc/yosys_latch.ys` (`yosys_latch.sv`, YosysHQ/yosys issue 5910):
//!   `yosys_latch`.
//! - `hana/test_simulation_seq.v`, `hana/test_simulation_always.v`: every
//!   module of each file; `hana/test_intermout.v`: its processes `f1_test` to
//!   `f4_test`, `f5_NonBlockingEx`, `f6_FlipFlop`, `f7_FlipFlop`, `f8_inc`,
//!   `f9_NegEdgeClock`, `f10_MyCounter`, `f11_test`;
//!   `hana/test_parse2synthtrans.v`: `f9_test`; `hana/test_parser.v`:
//!   `f7_test`.
//! - `asicworld/code_hdl_models_dff_async_reset.v`,
//!   `code_hdl_models_dff_sync_reset.v`, `code_hdl_models_tff_async_reset.v`,
//!   `code_hdl_models_tff_sync_reset.v`, `code_tidbits_asyn_reset.v`,
//!   `code_tidbits_syn_reset.v`, `code_tidbits_reg_seq_example.v`,
//!   `code_verilog_tutorial_flip_flop.v`, `code_verilog_tutorial_d_ff.v`,
//!   `code_verilog_tutorial_which_clock.v`, `code_tidbits_blocking.v`,
//!   `code_tidbits_nonblocking.v`, `code_hdl_models_d_ff_gates.v`,
//!   `code_hdl_models_d_latch_gates.v`: the flip-flops and latches.
//! - `asicworld/code_hdl_models_up_counter.v`,
//!   `code_hdl_models_up_counter_load.v`, `code_hdl_models_up_down_counter.v`,
//!   `code_verilog_tutorial_counter.v`,
//!   `code_verilog_tutorial_first_counter.v`, `code_hdl_models_one_hot_cnt.v`,
//!   `code_hdl_models_gray_counter.v`, `code_hdl_models_GrayCounter.v`: the
//!   counters, which `code_verilog_tutorial_counter_tb.v` and
//!   `code_verilog_tutorial_first_counter_tb.v` drive.
//! - `asicworld/code_hdl_models_lfsr.v`, `code_hdl_models_lfsr_updown.v`,
//!   `code_hdl_models_serial_crc.v`, `code_hdl_models_parallel_crc.v`: the
//!   shift registers.
//! - `asicworld/code_hdl_models_clk_div.v`, `code_hdl_models_clk_div_45.v`: the
//!   clock dividers.
//! - `asicworld/code_verilog_tutorial_always_example.v`,
//!   `code_verilog_tutorial_if_else.v`, `code_verilog_tutorial_parallel_if.v`,
//!   `code_verilog_tutorial_simple_if.v`, `code_verilog_tutorial_explicit.v`:
//!   the tutorial modules of zero ports, and `dff`.
//! - `asicworld/code_specman_switch_fabric.v`: `switch_fabric`, `switch`.
//! - `asicworld/code_hdl_models_cam.v`: `cam`.
//! - `asicworld/code_hdl_models_arbiter.v`: `arbiter`, which
//!   `code_hdl_models_arbiter_tb.v` drives.
//! - `asicworld/code_hdl_models_uart.v`: `uart`.
//! - `simple/aes_kexp128.v`: `aes_key_expand_128`.
//! - `proc/bug_1268.ys` (`bug_1268.v`): `gold`, `gate`.
//! - `proc/bug2619.ys`, `proc/bug2656.ys`, `proc/bug2962.ys`,
//!   `proc/bug4712.ys`, `proc/bug6243.ys`: `top`.
//! - `verilog/past_signedness.ys`: its two designs `top`.
//! - `verilog/issue4402.ys`: `top`.
//! - `various/bug1531.ys`: `top` and `gold`; `various/synth_latch_warning.ys`:
//!   its three runs of `top`; `various/svalways.sh`: its six designs `top`;
//!   `various/reg_wire_error.ys` (`various/reg_wire_error.sv`): `test`;
//!   `various/async.sh` (`various/async.v`): `uut`.
//!
//! A latch reads as one evaluation of its level-sensitive process: the body
//! takes the value the latch holds, as it takes a register, and answers the
//! value the process leaves, the held value on the paths that leave it
//! unwritten. An asynchronous reset, set or load reads as one more input the
//! step reads before the clock, and a combinational assertion over a
//! register reads the value the step answers. A latch an `always_comb`
//! process infers, and a latch under `proc -latches error`, end the design
//! at `proc`. The original process kind and conditional assignments form
//! the structural requirement.

use super::*;

/// `simple/always01.v:1`, `uut_always01`, and `simple/always02.v:1`,
/// `uut_always02`: a 4-bit counter `count` clocked by `clock` that takes
/// `count + 1`, and 0 under `reset`, written as one conditional and as an
/// assignment the later `if (reset)` overrides. Yosys synthesizes the
/// modules and the netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn uut_always01(reset: bool, count: u8) -> u8 {
        if reset {
            0
        } else {
            count.wrapping_add(1) & 0xF
        }
    }

    #[inline(never)]
    fn uut_always02(reset: bool, count: u8) -> u8 {
        let mut next = count.wrapping_add(1) & 0xF;
        if reset {
            next = 0;
        }
        next
    }

    holds!(uut_always01, uut_always02 => [Verilog]);
};

/// `simple/always03.v:1`, `uut_always03`: one clocked process mixing the
/// blocking `out1` with the nonblocking `out2` and `out3`: `out2 <= out1`
/// reads the blocking value, `out2 <= out2` under `in3` overrides it with
/// the value before the edge, `out3` keeps its value where `in4` clears, and
/// the closing `out1 = out1 ^ out2` reads `out2` before the edge. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn uut_always03(
        inputs: [bool; 7],
        out2: bool,
        out3: bool,
    ) -> (bool, bool, bool) {
        let [in1, in2, in3, in4, in5, in6, in7] = inputs;
        let mut out1 = in1;
        if in2 {
            out1 = !out1;
        }
        let mut next_out2 = out1;
        if in3 {
            next_out2 = out2;
        }
        let mut next_out3 = out3;
        if in4 {
            next_out3 = if in5 { in6 } else { in7 };
        }
        out1 ^= out2;
        (out1, next_out2, next_out3)
    }

    holds!(uut_always03 => [Verilog]);
};

/// `simple/dff_different_styles.v`, the flip-flop styles: `dff` (`:2`), the
/// asynchronous resets to 1 on `posedge arst` (`dffa`, `:9`), to 0 on
/// `negedge arst` spelled as `~arst`, `!arst` and `~(!arst)` (`dffa1` to
/// `dffa3`, `:20` to `:42`), three resets on mixed edges (`dffa4`, `:53`),
/// the reset to the constant `d^d` (`dffsr1`, `:72`), and the set and clear
/// of `dffsr2_sub` (`:92`) that `dffsr2` (`:83`) drives with `preset &&
/// !clear` and `!preset && clear`. Yosys synthesizes the modules and the
/// netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        d
    }

    #[inline(never)]
    fn dffa(arst: bool, d: bool) -> bool {
        if arst { true } else { d }
    }

    #[inline(never)]
    fn dffa1(arst: bool, d: bool) -> bool {
        if !arst { false } else { d }
    }

    #[inline(never)]
    fn dffa2(arst: bool, d: bool) -> bool {
        if !arst { false } else { d }
    }

    #[inline(never)]
    #[expect(clippy::nonminimal_bool, reason = "the source spells `~(!arst)`")]
    fn dffa3(arst: bool, d: bool) -> bool {
        if !(!arst) { d } else { true }
    }

    #[inline(never)]
    fn dffa4(arst1: bool, arst2: bool, arst3: bool, d: bool) -> bool {
        if arst1 || arst2 || !arst3 { false } else { d }
    }

    #[inline(never)]
    #[expect(clippy::eq_op, reason = "the source spells `d^d`")]
    fn dffsr1(arst: bool, d: bool) -> bool {
        if arst { d ^ d } else { d }
    }

    #[inline(never)]
    fn dffsr2_sub(preset: bool, clear: bool, d: bool) -> bool {
        if preset {
            true
        } else if clear {
            false
        } else {
            d
        }
    }

    #[inline(never)]
    fn dffsr2(preset: bool, clear: bool, d: bool) -> bool {
        dffsr2_sub(preset && !clear, !preset && clear, d)
    }

    holds!(
        dff, dffa, dffa1, dffa2, dffa3, dffa4, dffsr1, dffsr2, dffsr2_sub
        => [Verilog]
    );
};

/// `simple/dff_init.v`, the initial values: `dff0_test` (`:1`),
/// `dff1_test` (`:11`), `dff0a_test` (`:22`) and `dff1a_test` (`:33`) toggle
/// `n1` through `n1_inv = ~n1` from the initial values `32'd0` and `32'd1`,
/// with a matching `init` attribute and with the initializer alone;
/// `dff_test_997` (`:44`, YosysHQ/yosys issue 997) clocks the signed 1-bit
/// `wire4` into the 2-bit `reg10`, which extends it with its sign. The initial
/// value stands as the value the first step takes. Yosys synthesizes the
/// modules and the netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(always)]
    fn toggle(n1: bool) -> (bool, bool) {
        let n1_inv = !n1;
        (n1_inv, !n1_inv)
    }

    #[inline(never)]
    fn dff0_test(n1: bool) -> (bool, bool) {
        toggle(n1)
    }

    #[inline(never)]
    fn dff1_test(n1: bool) -> (bool, bool) {
        toggle(n1)
    }

    #[inline(never)]
    fn dff0a_test(n1: bool) -> (bool, bool) {
        toggle(n1)
    }

    #[inline(never)]
    fn dff1a_test(n1: bool) -> (bool, bool) {
        toggle(n1)
    }

    #[inline(never)]
    fn dff_test_997(wire4: bool) -> u8 {
        ((u8::from(wire4) << 7).cast_signed() >> 7).cast_unsigned() & 0b11
    }

    holds!(
        dff0_test, dff1_test, dff0a_test, dff1a_test, dff_test_997
        => [Verilog]
    );
};

/// `simple/process.v`, the `proc` designs: `blocking_cond` (`:2`) matches
/// `case (1'b1)` against the blocking `tmp = 1` before `tmp = 0`; `uut`
/// (`:21`) adds `9`, `13`, `2`, `1`, `8`, `10` and `14` to the 4-bit `out1`
/// and flips it with `7` through blocking assignments under `a`, the `case`
/// statements over `{b, c}` and `{e, f}` and `d`, all under the asynchronous
/// reset `arst`; `uart` (`:61`, from `asicworld/code_hdl_models_uart.v`)
/// clocks `tx_empty` and the 4-bit `tx_cnt` on `txclk`. Yosys synthesizes
/// the modules and the netlists simulate as the source does: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn blocking_cond(r#in: bool) -> bool {
        let mut tmp = true;
        let mut out = false;
        if tmp {
            out = r#in;
        }
        tmp = false;
        let _ = tmp;
        out
    }

    #[inline(never)]
    fn uut(arst: bool, inputs: [bool; 6], out1: u8) -> u8 {
        let [a, b, c, d, e, f] = inputs;
        if arst {
            return 0;
        }
        let mut out1 = out1;
        if a {
            match u8::from(b) << 1 | u8::from(c) {
                0b00 => out1 = out1.wrapping_add(9) & 0xF,
                0b01 | 0b10 => out1 = out1.wrapping_add(13) & 0xF,
                _ => {}
            }
            if d {
                out1 = out1.wrapping_add(2) & 0xF;
                out1 = out1.wrapping_add(1) & 0xF;
            }
            match u8::from(e) << 1 | u8::from(f) {
                0b11 => out1 = out1.wrapping_add(8) & 0xF,
                0b00 => {}
                _ => out1 = out1.wrapping_add(10) & 0xF,
            }
            out1 ^= 7;
        }
        out1.wrapping_add(14) & 0xF
    }

    #[inline(never)]
    fn uart(
        reset: bool,
        ld_tx_data: bool,
        tx_empty: bool,
        tx_cnt: u8,
    ) -> (bool, u8) {
        if reset {
            return (true, 0);
        }
        let mut next_empty = tx_empty;
        let mut next_cnt = tx_cnt;
        if ld_tx_data {
            next_empty = false;
        }
        if !tx_empty {
            next_cnt = tx_cnt.wrapping_add(1) & 0xF;
        }
        (next_empty, next_cnt)
    }

    holds!(blocking_cond, uut, uart => [Verilog]);
};

/// `simple/retime.v:1`, `retime_test`: the 8-bit shift register `ff`,
/// initially `8'hF5`, shifts in the parity `^a` and answers its top bit as
/// `z`. Yosys synthesizes the module and the netlist simulates as the source
/// does: the design holds.
const _: () = {
    #[inline(never)]
    fn retime_test(a: u8, ff: u8) -> (u8, bool) {
        let ff = ff << 1 | u8::from(a.count_ones() % 2 == 1);
        (ff, ff >> 7 != 0)
    }

    holds!(retime_test => [Verilog]);
};

/// `verilog/const_arst.ys` and `verilog/const_sr.ys`, the design `test`: a
/// flip-flop whose asynchronous reset (`posedge nop`), and set beside the
/// reset `rst`, is the constant wire `nop = 1'h0`. `prep -top test`,
/// `write_verilog` and a second `read_verilog` round the design through
/// Verilog, and `miter -equiv -flatten -make_assert gold gate miter`,
/// `clk2fflogic` and `sat -set-init-zero -tempinduct -prove-asserts
/// -verify` prove the round equal to the source: each design holds.
const _: () = {
    #[inline(never)]
    fn const_arst(d: bool) -> bool {
        let nop = false;
        if nop { false } else { d }
    }

    #[inline(never)]
    fn const_sr(rst: bool, d: bool) -> bool {
        let nop = false;
        if rst {
            false
        } else if nop {
            true
        } else {
            d
        }
    }

    holds!(const_arst, const_sr => [Verilog]);
};

/// `verilog/always_comb_latch_1.ys` to `verilog/always_comb_latch_4.ys`, the
/// design `top`: an `always_comb` process leaves its block variable `y`
/// unwritten where `x` clears (`_1`), where `x` sets (`_2`), where the
/// `case (x)` misses its one item (`_3`), and where `z` clears beside a loop
/// whose bound `AVOID_LATCH = 0` runs it zero times (`_4`). Yosys ends each
/// design at `proc` (`Latch inferred for signal
/// `\top.$unnamed_block$1.y' from always_comb process`, `logger -expect
/// error`): each design breaks.
const _: () = {
    const AVOID_LATCH: i32 = 0;

    #[inline(never)]
    fn always_comb_latch_1(x: bool, y: bool) -> bool {
        ended();
        let mut y = y;
        if x {
            y = true;
        }
        y
    }

    #[inline(never)]
    fn always_comb_latch_2(x: bool, y: bool) -> bool {
        ended();
        let mut x = x;
        let mut y = y;
        if x {
            x = true;
        } else {
            y = true;
        }
        let _ = x;
        y
    }

    #[inline(never)]
    fn always_comb_latch_3(x: bool, y: bool) -> bool {
        ended();
        let z = true;
        let mut y = y;
        if !x {
            y = true;
        }
        if z { y } else { false }
    }

    #[inline(never)]
    fn always_comb_latch_4(y: bool) -> bool {
        ended();
        let z = true;
        let mut y = y;
        if z {
            y = false;
        }
        let mut i = 1;
        while i == AVOID_LATCH {
            y = true;
            i = i.wrapping_add(1);
        }
        if z { y } else { false }
    }

    breaks!(
        always_comb_latch_1,
        always_comb_latch_2,
        always_comb_latch_3,
        always_comb_latch_4
        => [Verilog]
    );
};

/// `verilog/always_comb_nolatch_1.ys` to `verilog/always_comb_nolatch_6.ys`,
/// the design `top`: an `always_comb` process writes `x = '0` before a loop
/// over its 5 bits under `z` (`_1`, `_2` with the index declared in the
/// block, `_5` in named blocks), writes `y` on both arms of its `case`
/// (`_3`), writes `y` in a loop that `AVOID_LATCH = 1` runs once (`_4`), and
/// selects `f(x)`, whose loop writes `f` once, or 0 (`_6`). `proc` infers no
/// latch: each design holds.
const _: () = {
    const AVOID_LATCH: i32 = 1;

    #[inline(always)]
    fn ones() -> u8 {
        let z = true;
        let mut x = 0;
        if z {
            let mut i = 0;
            while i < 5 {
                x |= 1_u8.wrapping_shl(i);
                i = i.wrapping_add(1);
            }
        }
        x
    }

    #[inline(never)]
    fn always_comb_nolatch_1() -> u8 {
        ones()
    }

    #[inline(never)]
    fn always_comb_nolatch_2() -> u8 {
        ones()
    }

    #[inline(never)]
    fn always_comb_nolatch_3(x: bool) -> bool {
        let z = true;
        let y = !x;
        if z { y } else { false }
    }

    #[inline(never)]
    fn always_comb_nolatch_4() -> bool {
        let z = true;
        let mut y = false;
        if z {
            y = false;
        }
        let mut i = 1;
        while i == AVOID_LATCH {
            y = true;
            i = i.wrapping_add(1);
        }
        if z { y } else { false }
    }

    #[inline(never)]
    fn always_comb_nolatch_5() -> u8 {
        ones()
    }

    #[inline(always)]
    fn f(inp: bool) -> bool {
        let mut f = false;
        let mut i = 0_i32;
        while i < 1 {
            f = inp;
            i = i.wrapping_add(1);
        }
        f
    }

    #[inline(never)]
    fn always_comb_nolatch_6(x: bool, y: bool) -> bool {
        if y { f(x) } else { false }
    }

    holds!(
        always_comb_nolatch_1,
        always_comb_nolatch_2,
        always_comb_nolatch_3,
        always_comb_nolatch_4,
        always_comb_nolatch_5,
        always_comb_nolatch_6
        => [Verilog]
    );
};

/// `proc/proc_dff.ys` (YosysHQ/yosys pull 4568), its first design `top`:
/// the 2-bit `q` with the asynchronous resets `a`, `b` and `c` to `'0`,
/// `2'b10` and `'0`, asserting `q` while each reset holds. `proc` builds one
/// `$dffsr` (`select -assert-count 1 t:$dffsr`), `clk2fflogic` keeps three
/// `$assert` cells, and `sat -tempinduct -verify -prove-asserts` proves
/// every assertion: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: u8) -> u8 {
        let q = if a {
            0
        } else if b {
            0b10
        } else if c {
            0
        } else {
            d & 3
        };
        if a {
            asserted(q == 0);
        } else if b {
            asserted(q == 0b10);
        } else if c {
            asserted(q == 0);
        }
        q
    }

    holds!(top => [Verilog]);
};

/// `proc/proc_dff.ys`, its second design `top`: the 2-bit `q` with the
/// reset `rst` and the asynchronous load of `l` under `negedge aload_n`,
/// which `proc` folds into the set and reset of one `$dffsr`, asserting `q`
/// while each holds; `sat -tempinduct -verify -prove-asserts` proves both
/// assertions after `clk2fflogic`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(rst: bool, aload_n: bool, l: u8, d: u8) -> u8 {
        let q = if rst {
            0
        } else if !aload_n {
            l & 3
        } else {
            d & 3
        };
        if rst {
            asserted(q == 0);
        } else if !aload_n {
            asserted(q == l & 3);
        }
        q
    }

    holds!(top => [Verilog]);
};

/// `proc/proc_dff.ys`, its third design `top`: the 2-bit `q` with three
/// resets to `'1` on `posedge rst_a`, `posedge rst_b` and `negedge rst_c`,
/// which `proc` merges into one `$adff`, asserting `q == '1` while any
/// holds; `sat -tempinduct -verify -prove-asserts` proves the assertion
/// after `clk2fflogic`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(rst_a: bool, rst_b: bool, rst_c: bool, d: u8) -> u8 {
        let q = if rst_a || rst_b || !rst_c {
            0b11
        } else {
            d & 3
        };
        if rst_a || rst_b || !rst_c {
            asserted(q == 0b11);
        }
        q
    }

    holds!(top => [Verilog]);
};

/// `proc/proc_dlatch.ys`, its latches with assertions, each design `top`:
/// the asynchronous reset `~rn` of a latch on `g` (one `$adlatch`, mapped
/// to `$_DLATCH_PN0_` by `simplemap`), asserting `q` while the reset or the
/// gate holds; `sat -tempinduct -verify -prove-asserts` proves both
/// assertions after `clk2fflogic`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(g: bool, rn: bool, d: bool, q: bool) -> bool {
        let q = if !rn {
            false
        } else if g {
            d
        } else {
            q
        };
        if !rn {
            asserted(!q);
        } else if g {
            asserted(q == d);
        }
        q
    }

    holds!(top => [Verilog]);
};

/// `proc/proc_dlatch.ys`, the design `top` of the reset `rn == 0` on the
/// gate `gn == 0` (one `$adlatch`, mapped to `$_DLATCH_NN0_`), asserting `q`
/// while the reset or the gate holds; `sat -tempinduct -verify
/// -prove-asserts` proves both assertions after `clk2fflogic`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(gn: bool, rn: bool, d: bool, q: bool) -> bool {
        let q = if !rn {
            false
        } else if !gn {
            d
        } else {
            q
        };
        if !rn {
            asserted(!q);
        } else if !gn {
            asserted(q == d);
        }
        q
    }

    holds!(top => [Verilog]);
};

/// `proc/proc_dlatch.ys`, the design `top` of the set `~sn` on the gate `g`
/// (one `$adlatch`, mapped to `$_DLATCH_PN1_`), asserting `q` while the set
/// or the gate holds; `sat -tempinduct -verify -prove-asserts` proves both
/// assertions after `clk2fflogic`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(g: bool, sn: bool, d: bool, q: bool) -> bool {
        let q = if !sn {
            true
        } else if g {
            d
        } else {
            q
        };
        if !sn {
            asserted(q);
        } else if g {
            asserted(q == d);
        }
        q
    }

    holds!(top => [Verilog]);
};

/// `proc/proc_dlatch.ys`, the design `top` of the reset `~rn` and the set
/// `~sn` together on the gate `g`, which `proc` builds as one `$dlatch`
/// over the asserted values (`select -assert-count 0 t:$adlatch`, `0
/// t:$dlatchsr`, `1 t:$dlatch`), asserting `q` while each holds; `sat
/// -tempinduct -verify -prove-asserts` proves the three assertions after
/// `clk2fflogic`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(g: bool, sn: bool, rn: bool, d: bool, q: bool) -> bool {
        let q = if !rn {
            false
        } else if !sn {
            true
        } else if g {
            d
        } else {
            q
        };
        if !rn {
            asserted(!q);
        } else if !sn {
            asserted(q);
        } else if g {
            asserted(q == d);
        }
        q
    }

    holds!(top => [Verilog]);
};

/// `proc/proc_dlatch.ys`, the design `top` of the plain latch `if (g) q <=
/// d`, which `proc` builds as one `$dlatch` and zero `$adlatch`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(g: bool, d: bool, q: bool) -> bool {
        if g { d } else { q }
    }

    holds!(top => [Verilog]);
};

/// `proc/proc_dlatch.ys`, its first pair: `gold` folds the reset `~rn` into
/// the gate of one `$dlatch` and answers `zero` under the assumption `zero
/// == 1'b0`, and `gate` writes the reset of one `$adlatch`; `equiv_make gold
/// gate equiv`, `clk2fflogic`, `equiv_induct -set-assumes` and
/// `equiv_status -assert` prove the two modules equal: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(g: bool, rn: bool, d: bool, zero: bool, q: bool) -> bool {
        if !rn | g {
            if !rn { zero } else { d }
        } else {
            q
        }
    }

    #[inline(never)]
    fn gate(g: bool, rn: bool, d: bool, q: bool) -> bool {
        if !rn {
            false
        } else if g {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn proc_dlatch(g: bool, rn: bool, d: bool, q: bool) {
        let zero = false;
        asserted(gold(g, rn, d, zero, q) == gate(g, rn, d, q));
    }

    holds!(proc_dlatch => [Verilog]);
};

/// `proc/proc_dlatch.ys`, its second pair: `gold` folds the set `~sn` into
/// the gate of one `$dlatch` and answers `one` under the assumption `one ==
/// 1'b1`, and `gate` writes the set of one `$adlatch`; `equiv_make gold gate
/// equiv`, `clk2fflogic`, `equiv_induct -set-assumes` and `equiv_status
/// -assert` prove the two modules equal: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(g: bool, sn: bool, d: bool, one: bool, q: bool) -> bool {
        if !sn | g {
            if !sn { one } else { d }
        } else {
            q
        }
    }

    #[inline(never)]
    fn gate(g: bool, sn: bool, d: bool, q: bool) -> bool {
        if !sn {
            true
        } else if g {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn proc_dlatch(g: bool, sn: bool, d: bool, q: bool) {
        let one = true;
        asserted(gold(g, sn, d, one, q) == gate(g, sn, d, q));
    }

    holds!(proc_dlatch => [Verilog]);
};

/// `proc/proc_latches.ys`, its first three designs `top`: the latch `if
/// (~rn) q <= 0; else if (g) q <= d` under `proc`, which warns (`Latch
/// inferred for signal`, `logger -expect warning`), the same latch under
/// `proc -latches info`, which logs it at the info level, and the
/// `always_latch` of `g`, which `proc -latches error` admits (one `$dlatch`
/// with the `always_latch` attribute): each design holds.
const _: () = {
    #[inline(never)]
    fn top(g: bool, rn: bool, d: bool, q: bool) -> bool {
        if !rn {
            false
        } else if g {
            d
        } else {
            q
        }
    }

    holds!(top => [Verilog]);
};

/// `proc/proc_latches.ys`, its `always_latch` design `top`: `always_latch
/// if (g) q <= d`, which `proc -latches error` admits: the design holds.
const _: () = {
    #[inline(never)]
    fn top(g: bool, d: bool, q: bool) -> bool {
        if g { d } else { q }
    }

    holds!(top => [Verilog]);
};

/// `proc/proc_latches.ys`, its last design `top`: the latch `if (~rn) q <=
/// 0; else if (g) q <= d` of an `always @*` process under `proc -latches
/// error`, which ends the design (`logger -expect error "Latch inferred for
/// signal"`), a failure of the option of the script: the design takes the
/// verdict of the flow of the Verilog lane, where it holds.
const _: () = {
    #[inline(never)]
    fn top(g: bool, rn: bool, d: bool, q: bool) -> bool {
        if !rn {
            false
        } else if g {
            d
        } else {
            q
        }
    }

    holds!(top => [Verilog]);
};

/// `proc/yosys_latch.ys` (`yosys_latch.sv`, YosysHQ/yosys issue 5910),
/// `yosys_latch`: two `always_latch` latches on `dlatch_p_g` and on
/// `~dlatch_n_gn`, a latch with the reset `~dlatch_pn0_rn`, and an `always
/// @*` latch with the reset `dlatch_nn0_rn == 1'b0` on `dlatch_nn0_gn ==
/// 1'b0`. `opt` leaves two `$adlatch` and two `$dlatch`, `simplemap` maps
/// them to one `$_DLATCH_P_`, `$_DLATCH_N_`, `$_DLATCH_PN0_` and
/// `$_DLATCH_NN0_` each, and `equiv_opt -assert -multiclock simplemap`
/// proves the map: the design holds.
const _: () = {
    #[inline(never)]
    fn yosys_latch(inputs: [bool; 10], held: [bool; 4]) -> [bool; 4] {
        let [
            dlatch_p_d,
            dlatch_p_g,
            dlatch_n_d,
            dlatch_n_gn,
            dlatch_pn0_d,
            dlatch_pn0_rn,
            dlatch_pn0_g,
            dlatch_nn0_d,
            dlatch_nn0_rn,
            dlatch_nn0_gn,
        ] = inputs;
        let [dlatch_p_q, dlatch_n_q, dlatch_pn0_q, dlatch_nn0_q] = held;
        [
            if dlatch_p_g { dlatch_p_d } else { dlatch_p_q },
            if !dlatch_n_gn { dlatch_n_d } else { dlatch_n_q },
            if !dlatch_pn0_rn {
                false
            } else if dlatch_pn0_g {
                dlatch_pn0_d
            } else {
                dlatch_pn0_q
            },
            if !dlatch_nn0_rn {
                false
            } else if !dlatch_nn0_gn {
                dlatch_nn0_d
            } else {
                dlatch_nn0_q
            },
        ]
    }

    holds!(yosys_latch => [Verilog]);
};

/// `hana/test_simulation_seq.v`, the flip-flops of the hana suite, which
/// `hana/generate_mk.py` runs through `autotest.sh -l hana_vlib.v -n 300 -e`:
/// `f1_test` (`test_simulation_seq_ff_1_test.v`) clocks `out <= in` on
/// `posedge clk` and `f2_test` (`_ff_2_test.v`) on `negedge clk`. Yosys
/// synthesizes each module and the netlist simulates as the source does:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn f1_test(r#in: bool) -> bool {
        r#in
    }

    #[inline(never)]
    fn f2_test(r#in: bool) -> bool {
        r#in
    }

    holds!(f1_test, f2_test => [Verilog]);
};

/// `hana/test_simulation_always.v`, the processes of the hana suite:
/// `f1_test` and `f5_test` (`test_simulation_always_15_test.v`, `_1_test.v`)
/// pass `in` through `always @(in)`, `f2_test` (`_17_test.v`) joins four bits
/// with `^` through the blocking `temp1` and `temp2`, `f3_test`
/// (`_18_test.v`) answers the greater of two bits, `f4_test` (`_19_test.v`)
/// selects `in1 & in2` or `in1 | in2` by `ctrl`, and `f11_test` (`_29_test.v`)
/// writes the one bit `in` into the 2-bit `out` and adds `in` to it; the
/// clocked `f6_NonBlockingEx` (`_20_test.v`) reads the value of `fcr` before
/// the edge into `claim`, `f7_FlipFlop` (`_21_test.v`) clocks the 8-bit `cs`
/// into the `integer is` and answers its low 8 bits, `f8_inc` (`_22_test.v`)
/// counts an 8-bit `counter`, `f9_MyCounter` (`_23_test.v`) loads
/// `presetdata` or counts the 2-bit `counter` up or down, and `f10_FlipFlop`
/// (`_27_test.v`) chains two nonblocking registers. Yosys synthesizes each
/// module and the netlist simulates as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn f1_test(r#in: u8) -> u8 {
        r#in & 3
    }

    #[inline(never)]
    fn f2_test(a: bool, b: bool, c: bool, d: bool) -> bool {
        let temp1 = a ^ b;
        let temp2 = c ^ d;
        temp1 ^ temp2
    }

    #[inline(never)]
    fn f3_test(in1: bool, in2: bool) -> bool {
        if in1 > in2 { in1 } else { in2 }
    }

    #[inline(never)]
    fn f4_test(ctrl: bool, in1: bool, in2: bool) -> bool {
        if ctrl { in1 & in2 } else { in1 | in2 }
    }

    #[inline(never)]
    fn f5_test(r#in: bool) -> bool {
        r#in
    }

    #[inline(never)]
    fn f6_non_blocking_ex(
        merge: bool,
        er: bool,
        xmit: bool,
        fddi: bool,
        fcr: bool,
    ) -> (bool, bool) {
        let next_fcr = er | xmit;
        let claim = if merge { fcr & fddi } else { fddi };
        (next_fcr, claim)
    }

    #[inline(never)]
    fn f7_flip_flop(cs: u8, is: u32) -> (u32, u8) {
        (u32::from(cs), is as u8)
    }

    #[inline(never)]
    fn f8_inc(counter: u8) -> u8 {
        counter.wrapping_add(1)
    }

    #[inline(never)]
    fn f9_my_counter(
        preset: bool,
        updown: bool,
        presetdata: u8,
        counter: u8,
    ) -> u8 {
        if preset {
            presetdata & 3
        } else if updown {
            counter.wrapping_add(1) & 3
        } else {
            counter.wrapping_sub(1) & 3
        }
    }

    #[inline(never)]
    fn f10_flip_flop(cs: bool, temp: bool) -> (bool, bool) {
        (cs, temp)
    }

    #[inline(never)]
    fn f11_test(r#in: bool) -> u8 {
        let mut out = u8::from(r#in);
        out = out.wrapping_add(u8::from(r#in)) & 3;
        out
    }

    holds!(
        f1_test,
        f2_test,
        f3_test,
        f4_test,
        f5_test,
        f6_non_blocking_ex,
        f7_flip_flop,
        f8_inc,
        f9_my_counter,
        f10_flip_flop,
        f11_test
        => [Verilog]
    );
};

/// `hana/test_intermout.v`, the processes the hana suite checks on the
/// intermediate netlist: `f1_test` to `f4_test`
/// (`test_intermout_always_comb_1_test.v` to `_5_test.v`) are the
/// combinational processes, `f3_test` writing `a = b` and then `a = c`;
/// `f5_NonBlockingEx` (`_always_ff_3_test.v`) writes `fcr` and `claim` with
/// blocking assignments, so `claim` reads the value of `fcr` after the
/// edge; `f6_FlipFlop` (`_ff_4_test.v`) clocks the 32-bit `cs` into the
/// `integer is`, `f7_FlipFlop` (`_ff_5_test.v`) writes `temp = cs` and `ns =
/// temp` with blocking assignments, `f8_inc` (`_ff_6_test.v`) counts 4 bits,
/// `f9_NegEdgeClock` (`_ff_8_test.v`) clears `q` on `negedge reset`,
/// `f10_MyCounter` (`_ff_9_test.v`) loads or counts 2 bits, and `f11_test`
/// (`_always_latch_1_test.v`) latches the 3-bit `in + 1` while `en` holds.
/// Yosys synthesizes each module and the netlist simulates as the source
/// does: each design holds.
const _: () = {
    #[inline(never)]
    fn f1_test(a: bool, b: bool, c: bool, d: bool) -> bool {
        let temp1 = a ^ b;
        let temp2 = c ^ d;
        temp1 ^ temp2
    }

    #[inline(never)]
    fn f2_test(in1: bool, in2: bool) -> bool {
        if in1 > in2 { in1 } else { in2 }
    }

    #[inline(never)]
    fn f3_test(b: bool, c: bool) -> bool {
        let mut a = b;
        let _ = a;
        a = c;
        a
    }

    #[inline(never)]
    fn f4_test(ctrl: bool, in1: bool, in2: bool) -> bool {
        if ctrl { in1 & in2 } else { in1 | in2 }
    }

    #[inline(never)]
    fn f5_non_blocking_ex(
        merge: bool,
        er: bool,
        xmit: bool,
        fddi: bool,
    ) -> (bool, bool) {
        let fcr = er | xmit;
        let claim = if merge { fcr & fddi } else { fddi };
        (fcr, claim)
    }

    #[inline(never)]
    fn f6_flip_flop(cs: u32, is: u32) -> (u32, u32) {
        (cs, is)
    }

    #[inline(never)]
    fn f7_flip_flop(cs: u8) -> (u8, u8) {
        let temp = cs & 0xF;
        let ns = temp;
        (temp, ns)
    }

    #[inline(never)]
    fn f8_inc(counter: u8) -> u8 {
        counter.wrapping_add(1) & 0xF
    }

    #[inline(never)]
    fn f9_neg_edge_clock(d: bool, reset: bool) -> bool {
        if !reset { false } else { d }
    }

    #[inline(never)]
    fn f10_my_counter(
        preset: bool,
        updown: bool,
        presetdata: u8,
        counter: u8,
    ) -> u8 {
        if preset {
            presetdata & 3
        } else if updown {
            counter.wrapping_add(1) & 3
        } else {
            counter.wrapping_sub(1) & 3
        }
    }

    #[inline(never)]
    fn f11_test(en: bool, r#in: u8, out: u8) -> u8 {
        if en {
            (r#in & 3).wrapping_add(1) & 7
        } else {
            out
        }
    }

    holds!(
        f1_test,
        f2_test,
        f3_test,
        f4_test,
        f5_non_blocking_ex,
        f6_flip_flop,
        f7_flip_flop,
        f8_inc,
        f9_neg_edge_clock,
        f10_my_counter,
        f11_test
        => [Verilog]
    );
};

/// `hana/test_parse2synthtrans.v`, `f9_test`
/// (`test_parse2synthtrans_v2k_comb_logic_sens_list_test.v`), and
/// `hana/test_parser.v`, `f7_test`
/// (`test_parser_v2k_comma_sep_sens_list_test.v`): the flip-flop `q <= d` with
/// the asynchronous reset to 0 on `negedge reset`, its sensitivity list
/// separated by commas. Yosys synthesizes each module and the netlist simulates
/// as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn f9_test(d: bool, reset: bool) -> bool {
        if !reset { false } else { d }
    }

    #[inline(never)]
    fn f7_test(d: bool, reset: bool) -> bool {
        if !reset { false } else { d }
    }

    holds!(f9_test, f7_test => [Verilog]);
};

/// The flip-flops of the asic-world examples, which
/// `asicworld/generate_mk.py` runs through `autotest.sh -e` against the
/// stimulus of `*_tb.v` where one stands beside the design:
/// `asicworld/code_hdl_models_dff_async_reset.v`, `dff_async_reset`, and
/// `asicworld/code_hdl_models_dff_sync_reset.v`, `dff_sync_reset`, clear on
/// `~reset`, asynchronously on `negedge reset` and synchronously;
/// `asicworld/code_hdl_models_tff_async_reset.v`, `tff_async_reset`, and
/// `asicworld/code_hdl_models_tff_sync_reset.v`, `tff_sync_reset`, toggle on
/// `data`; `asicworld/code_tidbits_asyn_reset.v`, `asyn_reset`,
/// `asicworld/code_tidbits_syn_reset.v`, `syn_reset`, and
/// `asicworld/code_tidbits_reg_seq_example.v`, `reg_seq_example`, clear on
/// `reset`; `asicworld/code_verilog_tutorial_flip_flop.v`, `flif_flop`,
/// clears on `reset == 1`; `asicworld/code_verilog_tutorial_d_ff.v`, `d_ff`,
/// clocks `d` and `!d`; and `asicworld/code_verilog_tutorial_which_clock.v`,
/// `which_clock`, clears on `posedge x` and clocks `d` on `posedge y`. Yosys
/// synthesizes each module and the netlist simulates as the source does:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn dff_async_reset(data: bool, reset: bool) -> bool {
        if !reset { false } else { data }
    }

    #[inline(never)]
    fn dff_sync_reset(data: bool, reset: bool) -> bool {
        if !reset { false } else { data }
    }

    #[inline(never)]
    fn tff_async_reset(data: bool, reset: bool, q: bool) -> bool {
        if !reset {
            false
        } else if data {
            !q
        } else {
            q
        }
    }

    #[inline(never)]
    fn tff_sync_reset(data: bool, reset: bool, q: bool) -> bool {
        if !reset {
            false
        } else if data {
            !q
        } else {
            q
        }
    }

    #[inline(never)]
    fn asyn_reset(reset: bool, a: bool) -> bool {
        if reset { false } else { a }
    }

    #[inline(never)]
    fn syn_reset(reset: bool, a: bool) -> bool {
        if reset { false } else { a }
    }

    #[inline(never)]
    fn reg_seq_example(reset: bool, d: bool) -> bool {
        if reset { false } else { d }
    }

    #[inline(never)]
    fn flif_flop(reset: bool, d: bool) -> bool {
        if reset { false } else { d }
    }

    #[inline(never)]
    fn d_ff(d: bool) -> (bool, bool) {
        (d, !d)
    }

    #[inline(never)]
    fn which_clock(x: bool, d: bool) -> bool {
        if x { false } else { d }
    }

    holds!(
        dff_async_reset,
        dff_sync_reset,
        tff_async_reset,
        tff_sync_reset,
        asyn_reset,
        syn_reset,
        reg_seq_example,
        flif_flop,
        d_ff,
        which_clock
        => [Verilog]
    );
};

/// `asicworld/code_tidbits_blocking.v`, `blocking`, and
/// `asicworld/code_tidbits_nonblocking.v`, `nonblocking`: two registers
/// written `b = a; c = b;` with blocking assignments, so `c` takes `a` in one
/// edge, and `b <= a; c <= b;` with nonblocking ones, so `c` takes the value
/// of `b` before the edge. Yosys synthesizes each module and the netlist
/// simulates as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn blocking(a: bool) -> (bool, bool) {
        let b = a;
        let c = b;
        (b, c)
    }

    #[inline(never)]
    fn nonblocking(a: bool, b: bool) -> (bool, bool) {
        (a, b)
    }

    holds!(blocking, nonblocking => [Verilog]);
};

/// `asicworld/code_hdl_models_d_ff_gates.v`, `d_ff_gates`, and
/// `asicworld/code_hdl_models_d_latch_gates.v`, `d_latch_gates`: a
/// master-slave flip-flop and a latch built from `nand` and `not`
/// primitives, whose cross-coupled pairs `q`, `q_bar` and `dn`, `q_bar_n`
/// form combinational loops. The body takes the values of the loops before
/// the evaluation and answers one pass of the gates in the order of the
/// source. Yosys synthesizes each module and the netlist simulates as the
/// source does: each design holds.
const _: () = {
    #[inline(never)]
    fn d_ff_gates(
        d: bool,
        clk: bool,
        (q_bar_n, q_bar): (bool, bool),
    ) -> (bool, bool, bool) {
        let n1 = !d;
        let n2 = !(d & clk);
        let n3 = !(n1 & clk);
        let dn = !(q_bar_n & n2);
        let q_bar_n = !(dn & n3);
        let cn = !clk;
        let n4 = !dn;
        let n5 = !(dn & cn);
        let n6 = !(n4 & cn);
        let q = !(q_bar & n5);
        let q_bar = !(q & n6);
        (q_bar_n, q, q_bar)
    }

    #[inline(never)]
    fn d_latch_gates(d: bool, clk: bool, q_bar: bool) -> (bool, bool) {
        let n1 = !d;
        let n2 = !(d & clk);
        let n3 = !(n1 & clk);
        let q = !(q_bar & n2);
        let q_bar = !(q & n3);
        (q, q_bar)
    }

    holds!(d_ff_gates, d_latch_gates => [Verilog]);
};

/// The counters of the asic-world examples:
/// `asicworld/code_hdl_models_up_counter.v`, `up_counter`,
/// `asicworld/code_hdl_models_up_counter_load.v`, `up_counter_load`,
/// `asicworld/code_hdl_models_up_down_counter.v`, `up_down_counter`, 8 bits
/// cleared on `reset` and counted under `enable`, loaded with `data` under
/// `load`, and counted up or down by `up_down`;
/// `asicworld/code_verilog_tutorial_counter.v`, `counter`, and
/// `asicworld/code_verilog_tutorial_first_counter.v`, `first_counter`, 4 bits
/// cleared on `reset == 1'b1` and counted under `enable == 1'b1`, the second
/// in the named block `COUNTER`; `asicworld/code_hdl_models_one_hot_cnt.v`,
/// `one_hot_cnt`, which rotates `8'b0000_0001` left;
/// `asicworld/code_hdl_models_gray_counter.v`, `gray_counter`, which counts 8
/// bits and answers their Gray code; and
/// `asicworld/code_hdl_models_GrayCounter.v`, `GrayCounter`, which counts
/// `BinaryCount` of `COUNTER_WIDTH` (4) bits from 1 after `Clear_in` and
/// clocks its Gray code into `GrayCount_out`. Yosys synthesizes each module
/// and the netlist simulates as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn up_counter(enable: bool, reset: bool, out: u8) -> u8 {
        if reset {
            0
        } else if enable {
            out.wrapping_add(1)
        } else {
            out
        }
    }

    #[inline(never)]
    fn up_counter_load(
        data: u8,
        load: bool,
        enable: bool,
        reset: bool,
        out: u8,
    ) -> u8 {
        if reset {
            0
        } else if load {
            data
        } else if enable {
            out.wrapping_add(1)
        } else {
            out
        }
    }

    #[inline(never)]
    fn up_down_counter(up_down: bool, reset: bool, out: u8) -> u8 {
        if reset {
            0
        } else if up_down {
            out.wrapping_add(1)
        } else {
            out.wrapping_sub(1)
        }
    }

    #[inline(never)]
    fn counter(reset: bool, enable: bool, count: u8) -> u8 {
        if reset {
            0
        } else if enable {
            count.wrapping_add(1) & 0xF
        } else {
            count
        }
    }

    #[inline(never)]
    fn first_counter(reset: bool, enable: bool, counter_out: u8) -> u8 {
        if reset {
            0b0000
        } else if enable {
            counter_out.wrapping_add(1) & 0xF
        } else {
            counter_out
        }
    }

    #[inline(never)]
    fn one_hot_cnt(enable: bool, reset: bool, out: u8) -> u8 {
        if reset {
            0b0000_0001
        } else if enable {
            out << 1 | out >> 7
        } else {
            out
        }
    }

    #[inline(never)]
    fn gray_counter(enable: bool, rst: bool, count: u8) -> (u8, u8) {
        let next = if rst {
            0
        } else if enable {
            count.wrapping_add(1)
        } else {
            count
        };
        (next, count ^ count >> 1)
    }

    holds!(
        up_counter,
        up_counter_load,
        up_down_counter,
        counter,
        first_counter,
        one_hot_cnt,
        gray_counter
        => [Verilog]
    );
};

/// `asicworld/code_hdl_models_GrayCounter.v`, `GrayCounter`, under its own
/// block, since its name reads `gray_counter` as the module of
/// `code_hdl_models_gray_counter.v` does: `BinaryCount` of `COUNTER_WIDTH`
/// (4) bits takes `{COUNTER_WIDTH{1'b 0}} + 1` on `Clear_in`, the sum of a
/// 32-bit `1` cut to 4 bits, and `GrayCount_out` takes `{BinaryCount[3],
/// BinaryCount[2:0] ^ BinaryCount[3:1]}` of the value before the edge under
/// `Enable_in`. Yosys synthesizes the module and the netlist simulates as the
/// source does: the design holds.
const _: () = {
    const COUNTER_WIDTH: u32 = 4;

    #[inline(never)]
    fn gray_counter(
        enable_in: bool,
        clear_in: bool,
        binary_count: u8,
        gray_count_out: u8,
    ) -> (u8, u8) {
        let ones = (1_u8 << COUNTER_WIDTH) - 1;
        if clear_in {
            (0_u8.wrapping_add(1) & ones, 0)
        } else if enable_in {
            let top = binary_count >> (COUNTER_WIDTH - 1) & 1;
            let low = (binary_count ^ binary_count >> 1) & (ones >> 1);
            (
                binary_count.wrapping_add(1) & ones,
                top << (COUNTER_WIDTH - 1) | low,
            )
        } else {
            (binary_count, gray_count_out)
        }
    }

    holds!(gray_counter => [Verilog]);
};

/// The shift registers of the asic-world examples:
/// `asicworld/code_hdl_models_lfsr.v`, `lfsr`, shifts the feedback `!(out[7]
/// ^ out[3])` into the 8-bit `out`; `asicworld/code_hdl_models_lfsr_updown.v`,
/// `lfsr_updown`, shifts `~(^(count & 8'b01100011))` in from the top or
/// `~(^(count & 8'b10110001))` in from the bottom by `up_down`, with
/// `overflow` comparing `count` with `{7'b0, 1'b1}` or `{1'b1, 7'b0}`;
/// `asicworld/code_hdl_models_serial_crc.v`, `serial_crc_ccitt`, shifts
/// `data_in ^ lfsr[15]` into bits 0, 5 and 12 of the 16-bit CRC; and
/// `asicworld/code_hdl_models_parallel_crc.v`, `parallel_crc_ccitt`, takes
/// `next_crc`, whose twelve low bits the source writes from `data_in` and
/// `crc_reg` and whose four top bits stay undriven, reading zero. Each CRC
/// starts at `16'hFFFF` on `reset` and on `init`. Yosys synthesizes each
/// module and the netlist simulates as the source does: each design holds.
const _: () = {
    #[inline(always)]
    fn bit(value: u16, index: u32) -> u16 {
        value >> index & 1
    }

    #[inline(never)]
    fn lfsr(enable: bool, reset: bool, out: u8) -> u8 {
        let linear_feedback = (out >> 7 ^ out >> 3) & 1 == 0;
        if reset {
            0
        } else if enable {
            out << 1 | u8::from(linear_feedback)
        } else {
            out
        }
    }

    #[inline(never)]
    fn lfsr_updown(
        reset: bool,
        enable: bool,
        up_down: bool,
        count: u8,
    ) -> (u8, bool) {
        let overflow = if up_down {
            count == 0b0000_0001
        } else {
            count == 0b1000_0000
        };
        let next = if reset {
            0
        } else if enable {
            if up_down {
                u8::from((count & 0b0110_0011).count_ones() % 2 == 0) << 7
                    | count >> 1
            } else {
                count << 1
                    | u8::from((count & 0b1011_0001).count_ones() % 2 == 0)
            }
        } else {
            count
        };
        (next, overflow)
    }

    #[inline(never)]
    fn serial_crc_ccitt(
        reset: bool,
        enable: bool,
        init: bool,
        data_in: bool,
        lfsr: u16,
    ) -> (u16, u16) {
        let next = if reset {
            0xFFFF
        } else if enable {
            if init {
                0xFFFF
            } else {
                let feedback = u16::from(data_in) ^ bit(lfsr, 15);
                let shifted = lfsr << 1 & !(1 | 1 << 5 | 1 << 12);
                shifted
                    | feedback
                    | (bit(lfsr, 4) ^ feedback) << 5
                    | (bit(lfsr, 11) ^ feedback) << 12
            }
        } else {
            lfsr
        };
        (next, lfsr)
    }

    #[inline(never)]
    fn parallel_crc_ccitt(
        reset: bool,
        enable: bool,
        init: bool,
        data_in: u8,
        crc_reg: u16,
    ) -> (u16, u16) {
        let d = u16::from(data_in);
        let c = crc_reg;
        let next_crc = (bit(d, 7) ^ bit(d, 0) ^ bit(c, 4) ^ bit(c, 11))
            | (bit(d, 1) ^ bit(c, 5)) << 1
            | (bit(d, 2) ^ bit(c, 6)) << 2
            | (bit(d, 3) ^ bit(c, 7)) << 3
            | (bit(d, 4) ^ bit(c, 8)) << 4
            | (bit(d, 7)
                ^ bit(d, 5)
                ^ bit(d, 0)
                ^ bit(c, 4)
                ^ bit(c, 9)
                ^ bit(c, 11))
                << 5
            | (bit(d, 6) ^ bit(d, 1) ^ bit(c, 5) ^ bit(c, 10)) << 6
            | (bit(d, 7) ^ bit(d, 2) ^ bit(c, 6) ^ bit(c, 11)) << 7
            | (bit(d, 3) ^ bit(c, 0) ^ bit(c, 7)) << 8
            | (bit(d, 4) ^ bit(c, 1) ^ bit(c, 8)) << 9
            | (bit(d, 5) ^ bit(c, 2) ^ bit(c, 9)) << 10
            | (bit(d, 6) ^ bit(c, 3) ^ bit(c, 10)) << 11;
        let next = if reset {
            0xFFFF
        } else if enable {
            if init { 0xFFFF } else { next_crc }
        } else {
            crc_reg
        };
        (next, crc_reg)
    }

    holds!(lfsr, lfsr_updown, serial_crc_ccitt, parallel_crc_ccitt => [Verilog]);
};

/// The clock dividers of the asic-world examples:
/// `asicworld/code_hdl_models_clk_div.v`, `clk_div`, toggles `clk_out`
/// under `enable` and clears it on `reset`; and
/// `asicworld/code_hdl_models_clk_div_45.v`, `clk_div_45`, counts
/// `counter1` with `toggle1` on `posedge clk_in` and `counter2` with `toggle2`
/// on `negedge clk_in`, each 4 bits wrapping at 3 or 4 by the toggles, and
/// answers `(counter1 < 3 && counter2 < 3) & enable`. A cycle of `clk_in`
/// reads as both edges, the rising one first; the rising process reads
/// `toggle2` before the falling edge writes it. Yosys synthesizes each module
/// and the netlist simulates as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn clk_div(reset: bool, enable: bool, clk_out: bool) -> bool {
        if reset {
            false
        } else if enable {
            !clk_out
        } else {
            clk_out
        }
    }

    #[inline(never)]
    fn clk_div_45(
        enable: bool,
        (counter1, toggle1): (u8, bool),
        (counter2, toggle2): (u8, bool),
    ) -> ((u8, bool), (u8, bool), bool) {
        let clk_out = (counter1 < 3 && counter2 < 3) & enable;
        let rising = if !enable {
            (0b0, false)
        } else if counter1 == 3 && toggle2 || !toggle1 && counter1 == 4 {
            (0b0, !toggle1)
        } else {
            (counter1.wrapping_add(1) & 0xF, toggle1)
        };
        let falling = if !enable {
            (0b0, false)
        } else if counter2 == 3 && !toggle2 || toggle2 && counter2 == 4 {
            (0b0, !toggle2)
        } else {
            (counter2.wrapping_add(1) & 0xF, toggle2)
        };
        (rising, falling, clk_out)
    }

    holds!(clk_div, clk_div_45 => [Verilog]);
};

/// The register-level tutorial examples of zero ports:
/// `asicworld/code_verilog_tutorial_always_example.v`, `always_example`,
/// `asicworld/code_verilog_tutorial_if_else.v`, `if_else`,
/// `asicworld/code_verilog_tutorial_parallel_if.v`, `parallel_if`, and
/// `asicworld/code_verilog_tutorial_simple_if.v`, `simple_if`, whose
/// registers and wires nothing drives, so every control input reads zero:
/// `data` keeps its value, `dff` takes `din`, `counter` clears on `reset ==
/// 1'b0`, its later `if` overriding the earlier under both enables, and the
/// latch `latch` keeps its value; and
/// `asicworld/code_verilog_tutorial_explicit.v`, `explicit`, which connects
/// `dff` by name, `q_bar` left open, and whose `dff` clears on `rst`, sets on
/// `pre` and answers `q_bar = ~q`. Yosys synthesizes each module and the
/// netlist simulates as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn always_example(data: bool) -> bool {
        let (reset, enable, q_in) = (false, false, false);
        if reset {
            false
        } else if enable {
            q_in
        } else {
            data
        }
    }

    #[inline(never)]
    fn if_else() -> bool {
        let (din, reset) = (false, false);
        if reset { false } else { din }
    }

    #[inline(never)]
    fn parallel_if(counter: u8) -> u8 {
        let (reset, enable, up_en, down_en) = (false, false, false, false);
        if !reset {
            return 0b0000;
        }
        let mut next = counter;
        if enable && up_en {
            next = counter.wrapping_add(1) & 0xF;
        }
        if enable && down_en {
            next = counter.wrapping_sub(1) & 0xF;
        }
        next
    }

    #[inline(never)]
    fn simple_if(latch: bool) -> bool {
        let (enable, din) = (false, false);
        if enable { din } else { latch }
    }

    #[inline(never)]
    fn dff(d: bool, rst: bool, pre: bool, q: bool) -> (bool, bool) {
        let q_bar = !q;
        let next = if rst {
            false
        } else if pre {
            true
        } else {
            d
        };
        (next, q_bar)
    }

    #[inline(never)]
    fn explicit(q: bool) -> bool {
        let (d, rst, pre) = (false, false, false);
        let (next, _) = dff(d, rst, pre, q);
        next
    }

    holds!(
        always_example,
        if_else,
        parallel_if,
        simple_if,
        dff,
        explicit
        => [Verilog]
    );
};

/// `asicworld/code_specman_switch_fabric.v`, `switch_fabric` and `switch`:
/// six instances of `switch`, each clocking `data_in` and an
/// acknowledgement under `data_in_valid` and clearing both on `reset`;
/// `data_in_valid3` to `data_in_valid5` and `data_out_ack3` to
/// `data_out_ack5` are 8 bits wide, so the instances read their low bit and
/// answer an acknowledgement extended with zeros. Yosys synthesizes the
/// modules and the netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn switch(reset: bool, data_in: u8, data_in_valid: bool) -> (u8, bool) {
        if reset {
            (0, false)
        } else if data_in_valid {
            (data_in, true)
        } else {
            (0, false)
        }
    }

    #[inline(never)]
    fn switch_fabric(
        reset: bool,
        data_in: [u8; 6],
        [valid0, valid1, valid2]: [bool; 3],
        [valid3, valid4, valid5]: [u8; 3],
    ) -> ([u8; 6], [bool; 3], [u8; 3]) {
        let (out0, ack0) = switch(reset, data_in[0], valid0);
        let (out1, ack1) = switch(reset, data_in[1], valid1);
        let (out2, ack2) = switch(reset, data_in[2], valid2);
        let (out3, ack3) = switch(reset, data_in[3], valid3 & 1 != 0);
        let (out4, ack4) = switch(reset, data_in[4], valid4 & 1 != 0);
        let (out5, ack5) = switch(reset, data_in[5], valid5 & 1 != 0);
        (
            [out0, out1, out2, out3, out4, out5],
            [ack0, ack1, ack2],
            [u8::from(ack3), u8::from(ack4), u8::from(ack5)],
        )
    }

    holds!(switch, switch_fabric => [Verilog]);
};

/// `asicworld/code_hdl_models_cam.v`, `cam`: a priority encoder over the
/// `DEPTH` (`1 << ADDR_WIDTH`, 256) bits of `cam_data_in`, a loop of 256
/// iterations that keeps the first index whose bit holds, clocked into
/// `cam_hit_out` and the 8-bit `cam_addr_out` under `cam_enable` and cleared
/// otherwise. The 256-bit input reads as four 64-bit words. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    const ADDR_WIDTH: u32 = 8;
    const DEPTH: u32 = 1 << ADDR_WIDTH;

    #[inline(never)]
    fn cam(cam_enable: bool, cam_data_in: [u64; 4]) -> (bool, u8) {
        let mut cam_addr_combo = 0_u8;
        let mut found_match = false;
        let mut cam_hit_combo = false;
        let mut i = 0_u32;
        while i < DEPTH {
            let word = cam_data_in[(i / 64) as usize];
            if word >> (i % 64) & 1 != 0 && !found_match {
                found_match = true;
                cam_hit_combo = true;
                cam_addr_combo = i as u8;
            }
            i = i.wrapping_add(1);
        }
        if cam_enable {
            (cam_hit_combo, cam_addr_combo)
        } else {
            (false, 0)
        }
    }

    holds!(cam => [Verilog]);
};

/// `asicworld/code_hdl_models_arbiter.v`, `arbiter`: a round-robin arbiter
/// of four requests, the grants `lgnt0` to `lgnt3` taking the sums of
/// products of the source from the requests, the mask `lmask1`, `lmask0` and
/// `lcomreq`, the mask loading the encoded grant `lgnt` under `lasmask`, and
/// `lasmask` and `ledge` stepping on `beg`; `rst` clears the grants and the
/// mask. `asicworld/code_hdl_models_arbiter_tb.v` drives it. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn arbiter(
        rst: bool,
        [req3, req2, req1, req0]: [bool; 4],
        [lgnt0, lgnt1, lgnt2, lgnt3]: [bool; 4],
        (lasmask, ledge): (bool, bool),
        (lmask1, lmask0): (bool, bool),
    ) -> ([bool; 4], (bool, bool), (bool, bool)) {
        let lcomreq =
            (req3 & lgnt3) | (req2 & lgnt2) | (req1 & lgnt1) | (req0 & lgnt0);
        let beg = (req3 | req2 | req1 | req0) & !lcomreq;
        let lgnt = (lgnt3 | lgnt2, lgnt3 | lgnt1);
        let grants = if rst {
            [false; 4]
        } else {
            let g0 =
                (!lcomreq & !lmask1 & !lmask0 & !req3 & !req2 & !req1 & req0)
                    | (!lcomreq & !lmask1 & lmask0 & !req3 & !req2 & req0)
                    | (!lcomreq & lmask1 & !lmask0 & !req3 & req0)
                    | (!lcomreq & lmask1 & lmask0 & req0)
                    | (lcomreq & lgnt0);
            let g1 = (!lcomreq & !lmask1 & !lmask0 & req1)
                | (!lcomreq & !lmask1 & lmask0 & !req3 & !req2 & req1 & !req0)
                | (!lcomreq & lmask1 & !lmask0 & !req3 & req1 & !req0)
                | (!lcomreq & lmask1 & lmask0 & req1 & !req0)
                | (lcomreq & lgnt1);
            let g2 = (!lcomreq & !lmask1 & !lmask0 & req2 & !req1)
                | (!lcomreq & !lmask1 & lmask0 & req2)
                | (!lcomreq & lmask1 & !lmask0 & !req3 & req2 & !req1 & !req0)
                | (!lcomreq & lmask1 & lmask0 & req2 & !req1 & !req0)
                | (lcomreq & lgnt2);
            let g3 = (!lcomreq & !lmask1 & !lmask0 & req3 & !req2 & !req1)
                | (!lcomreq & !lmask1 & lmask0 & req3 & !req2)
                | (!lcomreq & lmask1 & !lmask0 & req3)
                | (!lcomreq & lmask1 & lmask0 & req3 & !req2 & !req1 & !req0)
                | (lcomreq & lgnt3);
            [g0, g1, g2, g3]
        };
        let edges = (
            beg & !ledge & !lasmask,
            (beg & !ledge & lasmask) | (beg & ledge & !lasmask),
        );
        let mask = if rst {
            (false, false)
        } else if lasmask {
            lgnt
        } else {
            (lmask1, lmask0)
        };
        (grants, edges, mask)
    }

    holds!(arbiter => [Verilog]);
};

/// `asicworld/code_hdl_models_uart.v`, `uart`: the receiver, clocked on
/// `rxclk`, samples `rx_in` through `rx_d1` and `rx_d2`, starts on a low
/// `rx_d2`, counts `rx_sample_cnt` to 7 and `rx_cnt` to 9, writes
/// `rx_reg[rx_cnt - 1]` for the counts 1 to 8, and flags `rx_frame_err` and
/// `rx_over_run`; the transmitter, clocked on `txclk`, loads `tx_data` under
/// `ld_tx_data` while `tx_empty` holds and shifts `tx_reg[tx_cnt - 1]` out
/// between a start bit and a stop bit; `reset` sets both asynchronously. The
/// two processes write disjoint registers, so a step reads one edge of each
/// clock. Yosys synthesizes the module and the netlist simulates as the
/// source does: the design holds.
const _: () = {
    #[inline(never)]
    fn uart(
        reset: bool,
        (ld_tx_data, tx_data, tx_enable): (bool, u8, bool),
        (uld_rx_data, rx_enable, rx_in): (bool, bool, bool),
        (rx_reg, rx_data, rx_sample_cnt, rx_cnt): (u8, u8, u8, u8),
        [rx_frame_err, rx_over_run, rx_empty, rx_d1, rx_d2, rx_busy]: [bool; 6],
        (tx_reg, tx_empty, tx_over_run, tx_out, tx_cnt): (
            u8,
            bool,
            bool,
            bool,
            u8,
        ),
    ) -> ((u8, u8, u8, u8), [bool; 6], (u8, bool, bool, bool, u8)) {
        if reset {
            return (
                (0, 0, 0, 0),
                [false, false, true, true, true, false],
                (0, true, false, true, 0),
            );
        }
        let mut n_rx_reg = rx_reg;
        let mut n_rx_data = rx_data;
        let mut n_rx_sample_cnt = rx_sample_cnt;
        let mut n_rx_cnt = rx_cnt;
        let mut n_rx_frame_err = rx_frame_err;
        let mut n_rx_over_run = rx_over_run;
        let mut n_rx_empty = rx_empty;
        let mut n_rx_busy = rx_busy;
        let n_rx_d1 = rx_in;
        let n_rx_d2 = rx_d1;
        if uld_rx_data {
            n_rx_data = rx_reg;
            n_rx_empty = true;
        }
        if rx_enable {
            if !rx_busy && !rx_d2 {
                n_rx_busy = true;
                n_rx_sample_cnt = 1;
                n_rx_cnt = 0;
            }
            if rx_busy {
                n_rx_sample_cnt = rx_sample_cnt.wrapping_add(1) & 0xF;
                if rx_sample_cnt == 7 {
                    if rx_d2 && rx_cnt == 0 {
                        n_rx_busy = false;
                    } else {
                        n_rx_cnt = rx_cnt.wrapping_add(1) & 0xF;
                        if rx_cnt > 0 && rx_cnt < 9 {
                            let index = u32::from(rx_cnt.wrapping_sub(1));
                            let place = 1_u8.checked_shl(index).unwrap_or(0);
                            n_rx_reg = n_rx_reg & !place
                                | if rx_d2 { place } else { 0 };
                        }
                        if rx_cnt == 9 {
                            n_rx_busy = false;
                            if !rx_d2 {
                                n_rx_frame_err = true;
                            } else {
                                n_rx_empty = false;
                                n_rx_frame_err = false;
                                n_rx_over_run = !rx_empty;
                            }
                        }
                    }
                }
            }
        }
        if !rx_enable {
            n_rx_busy = false;
        }
        let mut n_tx_reg = tx_reg;
        let mut n_tx_empty = tx_empty;
        let mut n_tx_over_run = tx_over_run;
        let mut n_tx_out = tx_out;
        let mut n_tx_cnt = tx_cnt;
        if ld_tx_data {
            if !tx_empty {
                n_tx_over_run = false;
            } else {
                n_tx_reg = tx_data;
                n_tx_empty = false;
            }
        }
        if tx_enable && !tx_empty {
            n_tx_cnt = tx_cnt.wrapping_add(1) & 0xF;
            if tx_cnt == 0 {
                n_tx_out = false;
            }
            if tx_cnt > 0 && tx_cnt < 9 {
                let index = u32::from(tx_cnt.wrapping_sub(1));
                n_tx_out = tx_reg.checked_shr(index).unwrap_or(0) & 1 != 0;
            }
            if tx_cnt == 9 {
                n_tx_out = true;
                n_tx_cnt = 0;
                n_tx_empty = true;
            }
        }
        if !tx_enable {
            n_tx_cnt = 0;
        }
        (
            (n_rx_reg, n_rx_data, n_rx_sample_cnt, n_rx_cnt),
            [
                n_rx_frame_err,
                n_rx_over_run,
                n_rx_empty,
                n_rx_d1,
                n_rx_d2,
                n_rx_busy,
            ],
            (n_tx_reg, n_tx_empty, n_tx_over_run, n_tx_out, n_tx_cnt),
        )
    }

    holds!(uart => [Verilog]);
};

/// `simple/aes_kexp128.v:2`, `aes_key_expand_128`: the memory `w` of four
/// 4-bit words, each loaded from its nibble of `key` under `kld` or else
/// from the parity of the words before it, every read taking the value
/// before the edge, and the outputs `wo_0` to `wo_3` reading the words.
/// Yosys synthesizes the module and the netlist simulates as the source
/// does: the design holds.
const _: () = {
    #[inline(never)]
    fn aes_key_expand_128(
        kld: bool,
        key: u16,
        w: [u8; 4],
    ) -> ([u8; 4], [u8; 4]) {
        let wo = [w[0], w[1], w[2], w[3]];
        let next = [
            if kld { (key >> 12) as u8 & 0xF } else { w[0] },
            if kld {
                (key >> 8) as u8 & 0xF
            } else {
                w[0] ^ w[1]
            },
            if kld {
                (key >> 4) as u8 & 0xF
            } else {
                w[0] ^ w[1] ^ w[2]
            },
            if kld {
                key as u8 & 0xF
            } else {
                w[0] ^ w[1] ^ w[2] ^ w[3]
            },
        ];
        (next, wo)
    }

    holds!(aes_key_expand_128 => [Verilog]);
};

/// `proc/bug_1268.ys` (`bug_1268.v`, YosysHQ/yosys issue 1268): `gold`
/// writes `dout <= 0` in the `else` of `if (1'b0)` and `dout <= din` under
/// `ctrl` within `if (1'b1)`, and `gate` writes the same two assignments
/// with the second outside that block; `proc`, `equiv_make gold gate equiv`,
/// `equiv_induct` and `equiv_status -assert` prove the two modules equal:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn gold(ctrl: bool, din: bool) -> bool {
        let mut dout = false;
        if ctrl {
            dout = din;
        }
        dout
    }

    #[inline(never)]
    fn gate(ctrl: bool, din: bool) -> bool {
        let mut dout = false;
        if ctrl {
            dout = din;
        }
        dout
    }

    #[inline(never)]
    fn bug_1268(ctrl: bool, din: bool) {
        asserted(gold(ctrl, din) == gate(ctrl, din));
    }

    holds!(bug_1268 => [Verilog]);
};

/// `proc/bug2619.ys` (YosysHQ/yosys issue 2619), the design `top`: one
/// process on `posedge CLK, posedge R` writes `Q1 <= 0` and then, under
/// `!R`, `Q1 <= D1` and `Q2 <= D2`, so `Q1` takes the asynchronous reset and
/// `Q2` keeps its value while `R` holds; `proc` and `opt` build one `$adff`
/// and one `$dffe` (`select -assert-count 1 t:$adff`, `1 t:$dffe`): the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(d1: bool, d2: bool, r: bool, q2: bool) -> (bool, bool) {
        let mut q1 = false;
        let mut next_q2 = q2;
        if !r {
            q1 = d1;
            next_q2 = d2;
        }
        (q1, next_q2)
    }

    holds!(top => [Verilog]);
};

/// `proc/bug2656.ys` (YosysHQ/yosys issue 2656), the design `top`: `q1 <=
/// d1` under `if (clk)` on `posedge clk`, and `q2 <= d2` under `else if
/// (clk)` beside the asynchronous reset `rst`, the clock reading high at its
/// own rising edge; `proc` and `opt` build one `$dff` from `clk` and `d1`
/// into `q1` and one `$adff` from `clk`, `rst` and `d2` into `q2`, the
/// `select -assert-count 1` checks over the connections of each: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(rst: bool, d1: bool, d2: bool) -> (bool, bool) {
        let clk = true;
        let q1 = if clk { d1 } else { false };
        let q2 = if rst { false } else { d2 };
        (q1, q2)
    }

    holds!(top => [Verilog]);
};

/// `proc/bug2962.ys` (YosysHQ/yosys issue 2962), the RTLIL design `top`:
/// the process assigns `nq = a`, then `nq[1:0] = b`, then `nq[3] = 1'0`
/// under `en`, and updates the 4-bit `q` from `nq` on `posedge clk`; `proc`
/// and `check -assert` find zero problems: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, en: bool) -> u8 {
        let mut nq = a & 0xF;
        nq = nq & !0b11 | b & 0b11;
        if en {
            nq &= !0b1000;
        }
        nq
    }

    holds!(top => [Verilog]);
};

/// `proc/bug4712.ys` (YosysHQ/yosys issue 4712), the RTLIL design `top`: one
/// process with `sync high \rst` updating `a` from `a_r` and `b` from
/// itself, and `sync posedge \clk` updating `a` from `a_n` and `b` from
/// `b_n`; `proc_dff` and `proc_clean` build one `$aldff` for `a` and one
/// `$dff` for `b` and leave zero processes (`select -assert-none p:*`): the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(rst: bool, a_r: bool, a_n: bool, b_n: bool) -> (bool, bool) {
        let a = if rst { a_r } else { a_n };
        (a, b_n)
    }

    holds!(top => [Verilog]);
};

/// `proc/bug6243.ys` (YosysHQ/yosys issue 6243), the design `top`: the wire
/// `a = s ? a : d` drives itself through a `$mux`, and a latch writes `q =
/// a` under `en`. `proc` ends the design (`Found logic loop through $mux
/// cell`, `logger -expect error`). The source retains the self-referential
/// assignment and latch: the design breaks.
const _: () = {
    #[inline(never)]
    fn top(en: bool, s: bool, d: bool, q: bool) -> bool {
        ended();
        let a = if s { false } else { d };
        if en { a } else { q }
    }

    breaks!(top => [Verilog]);
};

/// `verilog/past_signedness.ys`, its first design `top`: the signed 4-bit
/// register `value`, initially `-1` and constant, and `ready`,
/// initially 0 and then 1, asserting under `ready` that `$past(value) ==
/// -1`, a comparison of two signed operands; `read_verilog -formal`, `prep`,
/// `async2sync` and `sim -n 3 -clock clk` run three clocks with the
/// assertion holding: the design holds.
const _: () = {
    #[inline(never)]
    fn top(ready: bool) -> bool {
        let value = 0xF_u8;
        let past = value;
        if ready {
            asserted(((past << 4).cast_signed() >> 4) == -1);
        }
        true
    }

    holds!(top => [Verilog]);
};

/// `verilog/past_signedness.ys`, its second design `top`: the same
/// registers, asserting under `ready` that `$past(value + 4'b0000) == 15`,
/// whose unsigned operand `4'b0000` reads the sum unsigned; `sim -n 3 -clock
/// clk` runs three clocks with the assertion holding: the design holds.
const _: () = {
    #[inline(never)]
    fn top(ready: bool) -> bool {
        let value = 0xF_u8;
        let past = value.wrapping_add(0b0000) & 0xF;
        if ready {
            asserted(past == 15);
        }
        true
    }

    holds!(top => [Verilog]);
};

/// `verilog/issue4402.ys` (YosysHQ/yosys issue 4402), the design `top`: the
/// register `reg1` takes `$signed(wire0 <= 0) ? $unsigned(-var3) :
/// (^~$signed(var2))` on `posedge clk`, with the one-bit `signed` input
/// `wire0` reading `-1` where it holds 1, and `var2` and `var3` initially 0;
/// `proc` and `write_verilog` keep `input signed wire0` (`! grep -q`): the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(wire0: bool, reg1: bool) -> (bool, bool) {
        let var2 = false;
        let var3 = false;
        let wire0 = if wire0 { -1_i8 } else { 0 };
        let next = if wire0 <= 0 {
            u8::from(var3).wrapping_neg() & 1 != 0
        } else {
            !var2
        };
        (next, reg1)
    }

    holds!(top => [Verilog]);
};

/// `various/bug1531.ys`, the designs `top` and `gold`: on `posedge clk`, `top`
/// runs `for (i = 1'b0; i < 2'b01; i = i + 2'b01) y <= w || i[1:1]` over the
/// 2-bit `i`, once, so `y <= w`, and `gold` clocks `y <= w` beside `i =
/// 2'h0`; `y` starts at `1'b0` in both. `synth` maps `top`, and `miter -equiv
/// -make_assert -make_outputs` with `sat -seq 10 -verify -prove-asserts`
/// proves the two equal: the design holds.
const _: () = {
    #[inline(never)]
    fn top(w: bool, y: bool) -> bool {
        let mut y = y;
        let mut i = 0_u8;
        while i < 0b01 {
            y = w || (i >> 1) & 1 != 0;
            i = i.wrapping_add(0b01) & 0b11;
        }
        y
    }

    #[inline(never)]
    fn gold(w: bool) -> bool {
        w
    }

    #[inline(never)]
    fn miter(w: [bool; 10]) {
        let mut gold_y = false;
        let mut gate_y = false;
        let mut step = 0;
        while step < 10 {
            asserted(gold_y == gate_y);
            gold_y = gold(w[step]);
            gate_y = top(w[step], gate_y);
            step = step.wrapping_add(1);
        }
    }

    holds!(top, gold, miter => [Verilog]);
};

/// `various/synth_latch_warning.ys`, the designs `top`: the latch `if (en) q =
/// d` of `always @*`, which `synth_ice40 -latches warn` maps with the warning
/// `Latch inferred for signal` and `-latches info` without it, one `SB_LUT4`
/// each, and the latch of `always_latch if (en) q = d`, which `synth_ice40`
/// maps without a warning: each design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, en: bool, q: bool) -> bool {
        if en { d } else { q }
    }

    #[inline(never)]
    fn always_latch(d: bool, en: bool, q: bool) -> bool {
        if en { d } else { q }
    }

    holds!(top, always_latch => [Verilog]);
};

/// `various/synth_latch_warning.ys`, the latch `if (en) q = d` of `always @*`
/// under `synth_ice40` and its default `-latches error`, which ends it
/// (`Latch inferred for signal`), a failure of the option of the script:
/// the design takes the verdict of the flow of the Verilog lane, where it
/// holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, en: bool, q: bool) -> bool {
        if en { d } else { q }
    }

    holds!(top => [Verilog]);
};

/// `various/svalways.sh`, its two designs `top` that `proc` reads: `p <= d`
/// in `always_ff @(posedge clk)`, `q = ~d` in `always_comb` and `if (en) r =
/// d` in `always_latch`; and the memory write `if (we) regs[addr] = data` of
/// the 16 words of 32 bits in `always_latch`, whose `mem2reg` temporaries
/// carry no latch check: each design holds.
const _: () = {
    #[inline(never)]
    fn top(en: bool, d: bool, r: bool) -> (bool, bool, bool) {
        (d, !d, if en { d } else { r })
    }

    #[inline(never)]
    fn regs(addr: u8, we: bool, data: u32, regs: [u32; 16]) -> [u32; 16] {
        let mut next = regs;
        if we {
            next[usize::from(addr & 0xF)] = data;
        }
        next
    }

    holds!(top, regs => [Verilog]);
};

/// `various/svalways.sh`, its four designs `top` that Yosys ends: `always_comb
/// @(d) q = ~d` (`syntax error, unexpected '@'`), the latch `if (en) q = d` of
/// `always_comb` (`Latch inferred for signal \top.\q from always_comb
/// process`), `always_latch q = !d` without a latch (`No latch inferred for
/// signal \top.\q from always_latch process`) and `always_ff @(*) q = !d`
/// (`Found non edge/level sensitive event in always_ff process`), each
/// construct retaining its original process and event kinds: each design
/// breaks.
const _: () = {
    #[inline(never)]
    fn comb_event(d: bool) -> bool {
        ended();
        !d
    }

    #[inline(never)]
    fn comb_latch(en: bool, d: bool, q: bool) -> bool {
        if en {
            d
        } else {
            ended();
            q
        }
    }

    #[inline(never)]
    fn latch_without(d: bool) -> bool {
        ended();
        !d
    }

    #[inline(never)]
    fn ff_star(d: bool) -> bool {
        ended();
        !d
    }

    breaks!(comb_event, comb_latch, latch_without, ff_star => [Verilog]);
};

/// `various/reg_wire_error.ys`, the design `test` of
/// `various/reg_wire_error.sv` under `read_verilog -sv`: `o_reg`, initially
/// 0, toggles on `posedge i_clk` beside the instance `sm_inst` of `sub_mod`,
/// which drives it with `1'b1`, the two drivers resolving; `l_reg` and the
/// `logic` `o_wire` take `!o_reg`; `o_mw = mw1[i]`, `o_mr = mr1[i]` and `o_ml
/// = ml1[i]` read the arrays whose element 1 holds `1'b1` (`mw1`, `ml1`) or
/// nothing (`mr1`). `read_verilog` reads it: the design holds.
const _: () = {
    #[inline(never)]
    fn sub_mod(i_in: bool) -> bool {
        i_in
    }

    #[inline(never)]
    fn test(i: bool, o_reg: bool) -> (bool, bool, bool, bool, bool, bool) {
        let o_reg = resolve(o_reg, sub_mod(true));
        let o_wire = !o_reg;
        let mw1 = [false, true];
        let mr1 = [false, false];
        let ml1 = [false, true];
        let index = usize::from(i);
        (!o_reg, o_reg, o_wire, mr1[index], mw1[index], ml1[index])
    }

    #[inline(always)]
    fn resolve(a: bool, b: bool) -> bool {
        a & b
    }

    holds!(sub_mod, test => [Verilog]);
};

/// `various/async.sh` over `various/async.v`, the design `uut`: `q0` clears
/// under `r` on `posedge clk` and otherwise takes `d` where `e` holds, `q1`
/// does the same with `posedge r` asynchronous, and `q2` clears on `negedge
/// r` and otherwise takes `d` where `e` stays low; `q = {q2, q1, q0}`.
/// `synth`, `prep`, `prep; async2sync` and `prep; clk2fflogic` each write a
/// netlist that Icarus Verilog runs beside the source over 10000 random steps
/// (`PASS`): the design holds.
const _: () = {
    #[inline(never)]
    fn uut(d: bool, r: bool, e: bool, q: u8) -> u8 {
        let (q0, q1, q2) = (q & 1 != 0, q & 0b10 != 0, q & 0b100 != 0);
        let q0 = if r {
            false
        } else if e {
            d
        } else {
            q0
        };
        let q1 = if r {
            false
        } else if e {
            d
        } else {
            q1
        };
        let q2 = if !r {
            false
        } else if !e {
            d
        } else {
            q2
        };
        (u8::from(q2) << 2) | (u8::from(q1) << 1) | u8::from(q0)
    }

    holds!(uut => [Verilog]);
};
