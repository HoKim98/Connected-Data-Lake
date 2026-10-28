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
//!
//! A latch reads as one evaluation of its level-sensitive process: the body
//! takes the value the latch holds, as it takes a register, and answers the
//! value the process leaves, the held value on the paths that leave it
//! unwritten. An asynchronous reset, set or load reads as one more input the
//! step reads before the clock, and a combinational assertion over a
//! register reads the value the step answers. A latch an `always_comb`
//! process infers, and a latch under `proc -latches error`, end the design
//! at `proc` wherever the process stands, so the latch reads as [`ended`] at
//! the start of the process.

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
        let mut i = 0;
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
/// signal"`): the design breaks.
const _: () = {
    #[inline(never)]
    fn top(g: bool, rn: bool, d: bool, q: bool) -> bool {
        ended();
        if !rn {
            false
        } else if g {
            d
        } else {
            q
        }
    }

    breaks!(top => [Verilog]);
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
