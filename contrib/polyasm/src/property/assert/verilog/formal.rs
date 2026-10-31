//! Formal properties: the immediate and concurrent assertions, the
//! assumptions, the miters and the bounded and inductive proofs of `sat`,
//! `sva` and `smv`, each design a run of the rows the machine spells for its
//! clock edges, with [`asserted`] standing at each check.
//!
//! The family gathers, below `tests`:
//!
//! - `sat/asserts.ys`: `test` of `sat/asserts.v`.
//! - `sat/asserts_seq.ys`: `test_001` to `test_005` of `sat/asserts_seq.v`.
//! - `sat/bug2595.ys`: `top`.
//! - `sat/clk2fflogic.ys`: `top`.
//! - `sat/counters.ys` and `sat/counters-repeat.ys`: `counter1` and `counter2`
//!   of `sat/counters.v` and `sat/counters-repeat.v`, and their miter.
//! - `sat/dff.ys`: `top`.
//! - `sat/expose_dff.ys`: `test1` to `test4` of `sat/expose_dff.v`, and the
//!   miters `miter12` and `miter34`.
//! - `sat/fminit_noexpand.ys`: `thing`.
//! - `sat/fminit_seq_width.ys`: `counter`.
//! - `sat/initval.ys`: `test` of `sat/initval.v` and `top`.
//! - `sat/share.ys`: `test_1`, `test_2` and `test_3` of `sat/share.v`.
//! - `sat/sizebits.ys`: `functions01` of `sat/sizebits.sv`.
//! - `sat/splice.ys`: `test` of `sat/splice.v`.
//! - `sva/runtest.sh` over `sva/basic00.sv` to `sva/basic05.sv` (with
//!   `sva/basic04.vhd` and `sva/basic05.vhd`), `sva/counter.sv`,
//!   `sva/extnets.sv`, `sva/nested_clk_else.sv`, `sva/sva_not.sv`,
//!   `sva/sva_range.sv`, `sva/sva_throughout.sv`,
//!   `sva/sva_value_change_changed.sv`, `sva/sva_value_change_changed_wide.sv`
//!   and `sva/sva_value_change_rose.sv`: each design `top` once as written and
//!   once under the macro `FAIL` (`_fail`).
//! - `sva/sva_value_change_sim.ys`: `top` of `sva/sva_value_change_sim.sv`.
//! - `verilog/sva-in-case-expr.ys`: `test`.
//! - `smv/run-test.sh` and `smv/run-single.sh`: the shape of the cells
//!   `test_cell -muxdiv -w temp/test all` writes, every cell type but `$alu`,
//!   `$fa`, `$lcu`, `$lut`, `$macc_v2` and `$shiftx`.
//! - `various/equiv_assume.ys`, `various/equiv_make_make_assert.ys`,
//!   `various/equiv_opt_multiclock.ys`, `various/equiv_opt_undef.ys`: every
//!   design and pair of each script.
//! - `various/abstract_init.ys`, `various/abstract_initstates.ys`,
//!   `various/abstract_state.ys`, `various/abstract_value.ys`,
//!   `various/cutpoint_blackbox.ys`, `various/cutpoint_whole.ys`,
//!   `various/chformal_check.ys`, `various/chformal_coverenable.ys`,
//!   `various/formalff_declockgate.ys`: every design of each script.
//! - `various/clk2fflogic_effects.sh` (`various/clk2fflogic_effects.sv`):
//!   `top`.
//! - `various/btor_allconst.ys`, `various/btor_allseq.ys`,
//!   `various/btor_check_cells.ys`, `various/btor_equiv_cells.ys`,
//!   `various/btor_fair_cells.ys`, `various/btor_live_cells.ys`,
//!   `various/btor_zero_width.ys`, `various/smt2_check_cells.ys`,
//!   `various/smt2_equiv_cells.ys`, `various/smt2_fair_cells.ys`,
//!   `various/smt2_live_cells.ys`, `various/aiger_dff.ys`, `various/xaiger.ys`,
//!   `various/aiger2.ys`: the designs each formal backend writes or ends.
//! - `various/lcov.ys` (`various/lcov.v`), `various/setundef.ys`
//!   (`various/setundef.sv`), `various/setundef_selection.ys`
//!   (`various/setundef_selection_undriven.v`,
//!   `various/setundef_selection_ff.il`): every design of each script.
//! - `verific/chformal.ys`, `verific/clocking.ys`: `top`, `test`;
//!   `verific/sva_no_continue_on_err.ys`, `verific/sva_continue_on_err.ys`,
//!   `verific/sva_continue_on_err_explosion.ys`: `top`.
//!
//! `sat/grom.ys` and `sat/sim_counter.ys` check simulations and stand in
//! `simulation`.
//!
//! A proof reads as the run of the design from the step the script fixes,
//! the body taking for each input an array of one value per step and, for a
//! register without an initial value, its value at the first step as an
//! argument:
//!
//! - `sat -seq N -prove-asserts` checks the immediate assertions of the steps
//!   `1` to `N`, so the body runs `N` steps from the initial values. An
//!   assertion inside a clocked process checks the values before the edge.
//! - `sat -tempinduct` proves the assertions at every step after the steps
//!   `-seq` fixes (`-set-at 1 rst 1` resets at step 1), so the body runs from
//!   that state over the steps the design takes to reach each state it reaches
//!   from there. A miter of two designs whose registers `expose -shared` lays
//!   side by side reads as its induction step: one edge of both designs from
//!   one shared state, with [`asserted`] on the equality of the next state and
//!   the outputs.
//! - `miter -equiv` with `sat -verify -prove trigger 0` and `equiv_opt -assert`
//!   prove a design against its own mapping, so the body spells the design; a
//!   miter of two designs of the source reads as [`asserted`] on the equality
//!   of their outputs for the same inputs.
//! - `sva/runtest.sh` writes an SBY job of `mode bmc` and `depth 10` that reads
//!   the design through Verific and expects `pass`, and a second job under the
//!   macro `FAIL` that expects `fail`. The body runs the 10 steps of the job. A
//!   concurrent assertion checks each attempt at the step where its sequence
//!   ends: `p |-> q` checks `q` at the step of `p`, `p |=> q` at the step
//!   after, `##n` moves `n` steps, `[*n]` repeats over `n` steps, `b throughout
//!   s` checks `b` at each step of `s`, `c until d` checks `c` at each step
//!   until the step of `d`, and `not s` ends at the step where `s` matches.
//!   `disable iff (r)` drops each attempt during which `r` holds. An assumption
//!   ends the run at the first step where it fails (`return`), before the
//!   assertions of that step. `$past(x, n)` reads the value of `x` `n` steps
//!   before, and an argument of the body at the first steps; `$stable`,
//!   `$changed`, `$rose` and `$fell` compare with the value before the run, `x`
//!   in the import of Verific (`OPER_SVA_STABLE` and `PRIM_SVA_ROSE` hold an
//!   initial `x`), so `$changed` of a defined value and `$rose` of a 1 hold at
//!   the first step.
//! - `test_cell` draws each width of a cell from 1 to 8 bits (a shift amount
//!   from 1 to 6 bits) and the signedness of its operands at random, and the
//!   job of `smv/run-single.sh` proves the cell against its `synth` netlist
//!   through `miter -equiv`, `write_smv` and `NuSMV -bmc` (`invariant ... is
//!   true`). Each cell reads once at the widest widths it draws, unsigned, and
//!   once signed where the signedness changes its answer at those widths
//!   (`_signed`); `-muxdiv` answers 0 for a division by zero. A coarse cell
//!   reads under its own name without `$` (`$add` reads `add`, `$mod` reads
//!   `r#mod`) and a gate cell under `gate_` and its name in lower case
//!   (`$_AOI3_` reads `gate_aoi3`).
//!
//! Each check of the scripts and of the SBY jobs written as is passes and
//! each job under `FAIL` fails, so each design holds and each `_fail` design
//! breaks, with the verdict each block states.

use super::*;

/// `sat/asserts.ys`, the design `test` of `sat/asserts.v`: the 3-bit
/// register `state` returns to 0 under `rst` or at 3, and otherwise asserts
/// `state < 3` and counts up; the property `y !== 1'b1` reads its bit 2 as
/// `y`. `hierarchy; proc; opt; async2sync` and `sat -verify -seq 1 -set-at 1
/// rst 1 -tempinduct -prove-asserts` prove both assertions from the reset at
/// step 1 (`Induction step proven: SUCCESS!`): the design holds.
const _: () = {
    #[inline(never)]
    fn test(rst: [bool; 4]) -> bool {
        let mut state = 0_u8;
        let mut step = 0_usize;
        while step < 4 {
            let y = state & 0b100 != 0;
            asserted(!y);
            if rst[step] || state == 3 {
                state = 0;
            } else {
                asserted(state < 3);
                state = state.wrapping_add(1) & 0b111;
            }
            step = step.wrapping_add(1);
        }
        state & 0b100 != 0
    }

    holds!(test => [Verilog]);
};

/// `sat/asserts_seq.ys`, the designs of `sat/asserts_seq.v`: on each edge
/// `a_old <= a` and `b <= !a`, and the clocked process asserts `a_old != b`
/// over the values before the edge. `test_001` starts from `a_old = 0` and
/// `b = 1`; `test_002` from `b = 0` (`<-- this will fail`); `test_003` leaves
/// `b` without an initial value; `test_004` asserts `a_old == b`; `test_005`
/// starts from `a_old = 1` and `b = 0` (`inverted, no problem`). `sat
/// -verify -prove-asserts -tempinduct -seq 1` and `sat -verify -prove-asserts
/// -seq 2` prove `test_001` and `test_005`, and `sat -falsify` finds the
/// failing step of `test_002`, `test_003` and `test_004`: `test_001` and
/// `test_005` hold, and `test_002`, `test_003` and `test_004` break.
const _: () = {
    #[inline(always)]
    fn run(a: [bool; 2], a_old: bool, b: bool, equal: bool) -> (bool, bool) {
        let mut a_old = a_old;
        let mut b = b;
        let mut step = 0_usize;
        while step < 2 {
            if equal {
                asserted(a_old == b);
            } else {
                asserted(a_old != b);
            }
            a_old = a[step];
            b = !a[step];
            step = step.wrapping_add(1);
        }
        (a_old, b)
    }

    #[inline(never)]
    fn test_001(a: [bool; 2]) -> (bool, bool) {
        run(a, false, true, false)
    }

    #[inline(never)]
    fn test_002(a: [bool; 2]) -> (bool, bool) {
        run(a, false, false, false)
    }

    #[inline(never)]
    fn test_003(a: [bool; 2], b: bool) -> (bool, bool) {
        run(a, false, b, false)
    }

    #[inline(never)]
    fn test_004(a: [bool; 2]) -> (bool, bool) {
        run(a, false, true, true)
    }

    #[inline(never)]
    fn test_005(a: [bool; 2]) -> (bool, bool) {
        run(a, true, false, false)
    }

    holds!(test_001, test_005 => [Verilog]);
    breaks!(test_002, test_003, test_004 => [Verilog]);
};

/// `sat/bug2595.ys`, the RTLIL design `top`: the `$pmux` cell `my_pmux` of
/// `S_WIDTH 2` and `WIDTH 1` over the ports `S` (port 1), `B` (port 2) and
/// `A` (port 3) answers `B[0]` for `S = 01`, `B[1]` for `S = 10`, `A` for
/// `S = 00` and `x`, zero, for `S = 11`; `assertpmux` adds its assertion and
/// runs through: the design holds.
const _: () = {
    #[inline(never)]
    fn top(s: u8, b: u8, a: bool) -> bool {
        let s = s & 0b11;
        let b = b & 0b11;
        match s {
            0b00 => a,
            0b01 => b & 0b01 != 0,
            0b10 => b & 0b10 != 0,
            _ => false,
        }
    }

    holds!(top => [Verilog]);
};

/// `sat/clk2fflogic.ys`, the design `top`: the 18 bits of `q` take `d` on
/// the rising edge of `clk` (`q[0]` to `q[3]`, `q[8]` to `q[11]`, `q[16]`) or
/// on its falling edge (`q[4]` to `q[7]`, `q[12]` to `q[15]`, `q[17]`), with
/// an asynchronous set by `s` or `!s` (`q[0]`, `q[1]`, `q[4]`, `q[5]`), an
/// asynchronous reset by `r` or `!r` (`q[2]`, `q[3]`, `q[6]`, `q[7]`), and
/// both (`q[8]`, `q[12]`, and the `$dffsr` cells `ppn`, `pnp`, `pnn`, `npn`,
/// `nnp`, `nnn` of each `CLR_POLARITY` and `SET_POLARITY`, the reset first).
/// `proc` leaves 8 `$adff`, 8 `$dffsr` and 2 `$dff`, `simplemap` one gate cell
/// of each polarity, and `clk2fflogic`, `miter -equiv` and `sat -verify
/// -prove-asserts -set-init-undef -seq 10` prove the map: the design holds.
/// The body reads one rising and one falling edge with `s` and `r` held.
const _: () = {
    #[inline(never)]
    fn top(d: bool, s: bool, r: bool) -> u32 {
        let set = s || d;
        let set_n = !s || d;
        let bits = [
            set,
            set_n,
            !r && d,
            r && d,
            set,
            set_n,
            !r && d,
            r && d,
            !r && set,
            r && set,
            !r && set_n,
            r && set_n,
            !r && set,
            r && set,
            !r && set_n,
            r && set_n,
            d,
            d,
        ];
        let mut q = 0_u32;
        let mut index = 0_usize;
        while index < 18 {
            q |= u32::from(bits[index]).wrapping_shl(index as u32);
            index = index.wrapping_add(1);
        }
        q
    }

    holds!(top => [Verilog]);
};

/// `sat/counters.ys` and `sat/counters-repeat.ys` (coverage for repeat loops
/// outside of constant functions), the designs `counter1`, a 32-bit `count`
/// that `rst` clears and each edge counts up, and `counter2`, which writes
/// each bit `count[i] <= !rst & (count[i] ^ carry)` and carries `carry =
/// count[i] & carry` over the 32 bits through `for (i = 0; i < 32; i =
/// i+1)` and through `repeat (32)`; both answer `ping = &count`. `expose
/// -shared counter1 counter2`, `miter -equiv -make_assert -make_outputs` and
/// `sat -verify -prove-asserts -tempinduct -set-at 1 in_rst 1 -seq 1` prove
/// the two counters equal: each design holds.
const _: () = {
    #[inline(always)]
    fn counter1(rst: bool, count: u32) -> (u32, bool) {
        let next = if rst { 0 } else { count.wrapping_add(1) };
        (next, count == u32::MAX)
    }

    #[inline(always)]
    fn counter2(rst: bool, count: u32) -> (u32, bool) {
        let mut next = count;
        let mut carry = true;
        let mut i = 0_u32;
        while i < 32 {
            let bit = count.wrapping_shr(i) & 1 != 0;
            let value = !rst & (bit ^ carry);
            next = (next & !1_u32.wrapping_shl(i))
                | u32::from(value).wrapping_shl(i);
            carry = bit & carry;
            i = i.wrapping_add(1);
        }
        (next, count == u32::MAX)
    }

    #[inline(always)]
    fn counter2_repeat(rst: bool, count: u32) -> (u32, bool) {
        let mut next = count;
        let mut carry = true;
        let mut i = 0_u32;
        let mut repeat = 0_u32;
        while repeat < 32 {
            let bit = count.wrapping_shr(i) & 1 != 0;
            let value = !rst & (bit ^ carry);
            next = (next & !1_u32.wrapping_shl(i))
                | u32::from(value).wrapping_shl(i);
            carry = bit & carry;
            i = i.wrapping_add(1);
            repeat = repeat.wrapping_add(1);
        }
        (next, count == u32::MAX)
    }

    #[inline(never)]
    fn counters(rst: bool, count: u32) -> bool {
        let (next1, ping1) = counter1(rst, count);
        let (next2, ping2) = counter2(rst, count);
        asserted(next1 == next2 && ping1 == ping2);
        ping1
    }

    #[inline(never)]
    fn counters_repeat(rst: bool, count: u32) -> bool {
        let (next1, ping1) = counter1(rst, count);
        let (next2, ping2) = counter2_repeat(rst, count);
        asserted(next1 == next2 && ping1 == ping2);
        ping1
    }

    holds!(counters, counters_repeat => [Verilog]);
};

/// `sat/dff.ys` (all sync-only DFFs have usable SAT models), the design
/// `top`: `ff0` a `$dff` of `D`, `ff1` a `$dffe` enabled by `E`, `ff2` a
/// `$sdff` that `R` resets to 0, `ff3` a `$sdffe` whose reset acts without
/// the enable, and `ff4` a `$sdffce` whose reset acts under the enable.
/// `equiv_opt -assert simplemap` proves the map: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, r: bool, e: bool, q: u8) -> u8 {
        let q1 = if e { d } else { q & 0b00010 != 0 };
        let q2 = !r && d;
        let q3 = if r {
            false
        } else if e {
            d
        } else {
            q & 0b01000 != 0
        };
        let q4 = if e { !r && d } else { q & 0b10000 != 0 };
        u8::from(d)
            | u8::from(q1) << 1
            | u8::from(q2) << 2
            | u8::from(q3) << 3
            | u8::from(q4) << 4
    }

    holds!(top => [Verilog]);
};

/// `sat/expose_dff.ys`, the designs of `sat/expose_dff.v`: `test1` clocks
/// `y <= a`, `test2` clocks `y[1:0]` and `y[3:2]` on `negedge clk_n` of
/// `clk_n = !clk`; `test3` resets `y <= 12` on `posedge rst` and clocks `y <=
/// |a`, `test4` resets on `negedge rst_n` of `rst_n = !rst` and clocks `y <= a
/// != 0`. `expose -shared -evert-dff`, `miter -equiv` and `sat -verify -prove
/// trigger 0` prove `miter12` and `miter34`: the design holds.
const _: () = {
    #[inline(always)]
    fn test1(a: u8) -> u8 {
        a & 0xF
    }

    #[inline(always)]
    fn test2(a: u8) -> u8 {
        (a & 0b0011) | (a & 0b1100)
    }

    #[inline(always)]
    fn test3(rst: bool, a: u8) -> u8 {
        if rst { 12 } else { u8::from(a & 0xF != 0) }
    }

    #[inline(always)]
    fn test4(rst: bool, a: u8) -> u8 {
        let rst_n = !rst;
        if !rst_n { 12 } else { u8::from(a & 0xF != 0) }
    }

    #[inline(never)]
    fn miter12(a: u8) {
        asserted(test1(a) == test2(a));
    }

    #[inline(never)]
    fn miter34(rst: bool, a: u8) {
        asserted(test3(rst, a) == test4(rst, a));
    }

    holds!(miter12, miter34 => [Verilog]);
};

/// `sat/fminit_noexpand.ys`, the design `thing`: `out = in` over 3 bits;
/// `fminit -set out 1'b1` adds one `$eq` of `A_WIDTH=1` (`select
/// -assert-count 1 t:$eq r:A_WIDTH=1 %i`): the design holds.
const _: () = {
    #[inline(never)]
    fn thing(r#in: u8) -> u8 {
        r#in & 0b111
    }

    holds!(thing => [Verilog]);
};

/// `sat/fminit_seq_width.ys`, the design `counter` under `read_verilog -sv
/// -formal`: the 2-bit `ctr` clears under the 3-bit `rst` and otherwise
/// counts up, and `is_full = (ctr == 2'b11)`; `prep -top counter` and
/// `fminit -seq rst 0,1,2'b11,2'sb11,rst_val` fit each value of the sequence
/// to the width of `rst`: the design holds.
const _: () = {
    #[inline(never)]
    fn counter(rst: u8, rst_val: u8, ctr: u8) -> (u8, bool) {
        let _ = rst_val;
        let ctr = ctr & 0b11;
        let next = if rst & 0b111 != 0 {
            0
        } else {
            ctr.wrapping_add(1) & 0b11
        };
        (next, ctr == 0b11)
    }

    holds!(counter => [Verilog]);
};

/// `sat/initval.ys`: the design `test` of `sat/initval.v`, whose `foo`
/// (initially 0) takes `bar[1:0]` through `always @*` and `bar[3:2]` on each
/// edge, beside `last_bar <= bar` (initially 0) and `asdf` (initially
/// `4'b1xxx`, `asdf[3]` clocked and `asdf[2:0] = 3'b111`), asserting `foo ==
/// {last_bar[3:2], bar[1:0]}`; `proc; async2sync;;` and `sat -seq 10
/// -prove-asserts` prove it over 10 steps. The design `top` of `read_verilog
/// -icells` connects `o[1] = o[0]` to the `$_DFF_P_` of `o[0]` under `init =
/// 2'bx0`, and `sat -seq 1` solves its step: each design holds.
const _: () = {
    #[inline(never)]
    fn test(bar: [u8; 10]) -> (u8, u8) {
        let mut foo_high = 0_u8;
        let mut last_bar = 0_u8;
        let mut asdf_high = 0b1000_u8;
        let mut foo = 0_u8;
        let mut step = 0_usize;
        while step < 10 {
            let value = bar[step] & 0xF;
            foo = foo_high | (value & 0b0011);
            asserted(foo == (last_bar & 0b1100) | (value & 0b0011));
            foo_high = value & 0b1100;
            last_bar = value;
            asdf_high = value & 0b1000;
            step = step.wrapping_add(1);
        }
        (foo, asdf_high | 0b0111)
    }

    #[inline(never)]
    fn top(i: bool) -> (bool, u8) {
        let o0 = false;
        let o = u8::from(o0) << 1 | u8::from(o0);
        (i, o)
    }

    holds!(test, top => [Verilog]);
};

/// `sat/share.ys`, the designs of `sat/share.v`: `test_1` selects `t1 = s ?
/// a*b : 0` and `t2 = !s ? b*c : 0` and crosses them under `x`; `test_2`
/// writes `y <= 'bx` and then, under `s`, `b / c` or `c / b` by `a * b > 8`
/// and, under `!s`, `a / b` or `b / a` by `b * c > 8`, each product compared at
/// the 32 bits of `8`; `test_3` writes `b / c`, `c / b`, `a / b` and `b / a`
/// into `y0` to `y3` over the ranges of the 4-bit `s`. `share` leaves one
/// `$mul` in `test_1`, one `$mul` and one `$div` in `test_2` and one `$div`
/// in `test_3`, and `miter -equiv -flatten -make_outputs -make_outcmp` and
/// `sat -verify -prove trigger 0` prove each against its copy `gold_1` to
/// `gold_3`: each design holds.
const _: () = {
    #[inline(never)]
    fn test_1(a: u8, b: u8, c: u8, s: bool, x: bool) -> (u8, u8) {
        let t1 = if s { a.wrapping_mul(b) } else { 0 };
        let t2 = if !s { b.wrapping_mul(c) } else { 0 };
        let y1 = if x { t2 } else { t1 };
        let y2 = if x { t1 } else { t2 };
        (y1, y2)
    }

    #[inline(never)]
    fn test_2(s: bool, a: u8, b: u8, c: u8) -> u8 {
        if s {
            if u32::from(a).wrapping_mul(u32::from(b)) > 8 {
                b.checked_div(c).unwrap_or(0)
            } else {
                c.checked_div(b).unwrap_or(0)
            }
        } else if u32::from(b).wrapping_mul(u32::from(c)) > 8 {
            a.checked_div(b).unwrap_or(0)
        } else {
            b.checked_div(a).unwrap_or(0)
        }
    }

    #[inline(never)]
    fn test_3(s: u8, a: u8, b: u8, c: u8) -> [u8; 4] {
        let s = u32::from(s & 0xF);
        let mut y = [0_u8; 4];
        if s < 3 {
            y[0] = b.checked_div(c).unwrap_or(0);
        }
        if 3 <= s && s < 6 {
            y[1] = c.checked_div(b).unwrap_or(0);
        }
        if 6 <= s && s < 9 {
            y[2] = a.checked_div(b).unwrap_or(0);
        }
        if 9 <= s && s < 12 {
            y[3] = b.checked_div(a).unwrap_or(0);
        }
        y
    }

    holds!(test_1, test_2, test_3 => [Verilog]);
};

/// `sat/sizebits.ys`, the design `functions01` of `sat/sizebits.sv`: the
/// array query functions over `wire t`, `wire [5:2] x`, `{3{x}}`, `wire [3:0]
/// y [2:7]` and `wire [3:0] z [7:2][2:9]`, each dimension counted from the
/// first unpacked one, compared in `assert property`: `$dimensions`,
/// `$unpacked_dimensions`, `$size`, `$bits`, `$high`, `$low`, `$left`,
/// `$right` and `$increment`, of the whole array, of `y[2]`, `z[3]` and
/// `z[3][3]`, and of a dimension `1`, `(1+1)`, `2` or `3`. `prep;
/// async2sync; sat -verify -prove-asserts` proves each: the design holds.
const _: () = {
    const T: [(i32, i32); 1] = [(0, 0)];
    const X: [(i32, i32); 1] = [(5, 2)];
    const XXX: [(i32, i32); 1] = [(11, 0)];
    const Y: [(i32, i32); 2] = [(2, 7), (3, 0)];
    const Y2: [(i32, i32); 1] = [(3, 0)];
    const Z: [(i32, i32); 3] = [(7, 2), (2, 9), (3, 0)];
    const Z3: [(i32, i32); 2] = [(2, 9), (3, 0)];
    const Z33: [(i32, i32); 1] = [(3, 0)];

    #[inline(always)]
    fn size(range: (i32, i32)) -> i32 {
        (range.0 - range.1).abs() + 1
    }

    #[inline(always)]
    fn high(range: (i32, i32)) -> i32 {
        if range.0 > range.1 { range.0 } else { range.1 }
    }

    #[inline(always)]
    fn low(range: (i32, i32)) -> i32 {
        if range.0 < range.1 { range.0 } else { range.1 }
    }

    #[inline(always)]
    fn increment(range: (i32, i32)) -> i32 {
        if range.0 >= range.1 { 1 } else { -1 }
    }

    #[inline(always)]
    fn bits(ranges: &[(i32, i32)]) -> i32 {
        let mut product = 1_i32;
        let mut index = 0_usize;
        while index < ranges.len() {
            product = product.wrapping_mul(size(ranges[index]));
            index = index.wrapping_add(1);
        }
        product
    }

    #[inline(never)]
    fn functions01() {
        asserted(T.len() == 1);
        asserted(X.len() == 1);
        asserted(XXX.len() == 1);
        asserted(Y.len() == 2);
        asserted(Y2.len() == 1);
        asserted(Z.len() == 3);
        asserted(Z3.len() == 2);
        asserted(Z33.len() == 1);

        asserted(T.len() - 1 == 0);
        asserted(X.len() - 1 == 0);
        asserted(XXX.len() - 1 == 0);
        asserted(Y.len() - 1 == 1);
        asserted(Y2.len() - 1 == 0);
        asserted(Z.len() - 1 == 2);
        asserted(Z3.len() - 1 == 1);
        asserted(Z33.len() - 1 == 0);

        asserted(size(T[0]) == 1);
        asserted(size(X[0]) == 4);
        asserted(size(XXX[0]) == 3 * 4);
        asserted(size(Y[0]) == 6);
        asserted(size(Y[1 - 1]) == 6);
        asserted(size(Y[(1 + 1) - 1]) == 4);
        asserted(size(Y2[1 - 1]) == 4);

        asserted(size(Z[0]) == 6);
        asserted(size(Z[1 - 1]) == 6);
        asserted(size(Z[2 - 1]) == 8);
        asserted(size(Z[3 - 1]) == 4);
        asserted(size(Z3[1 - 1]) == 8);
        asserted(size(Z33[1 - 1]) == 4);

        asserted(bits(&T) == 1);
        asserted(bits(&X) == 4);
        asserted(bits(&Y) == 4 * 6);
        asserted(bits(&Z) == 4 * 6 * 8);

        asserted(high(X[0]) == 5);
        asserted(high(Y[0]) == 7);
        asserted(high(Y[1 - 1]) == 7);
        asserted(high(Y[(1 + 1) - 1]) == 3);

        asserted(high(Z[0]) == 7);
        asserted(high(Z[1 - 1]) == 7);
        asserted(high(Z[2 - 1]) == 9);
        asserted(high(Z[3 - 1]) == 3);
        asserted(high(Z3[0]) == 9);
        asserted(high(Z33[0]) == 3);
        asserted(high(Z3[2 - 1]) == 3);

        asserted(low(X[0]) == 2);
        asserted(low(Y[0]) == 2);
        asserted(low(Y[1 - 1]) == 2);
        asserted(low(Y[(1 + 1) - 1]) == 0);

        asserted(low(Z[0]) == 2);
        asserted(low(Z[1 - 1]) == 2);
        asserted(low(Z[2 - 1]) == 2);
        asserted(low(Z[3 - 1]) == 0);
        asserted(low(Z3[0]) == 2);
        asserted(low(Z33[0]) == 0);
        asserted(low(Z3[2 - 1]) == 0);

        asserted(X[0].0 == 5);
        asserted(Y[0].0 == 2);
        asserted(Y[1 - 1].0 == 2);
        asserted(Y[(1 + 1) - 1].0 == 3);

        asserted(Z[0].0 == 7);
        asserted(Z[1 - 1].0 == 7);
        asserted(Z[2 - 1].0 == 2);
        asserted(Z[3 - 1].0 == 3);
        asserted(Z3[0].0 == 2);
        asserted(Z33[0].0 == 3);
        asserted(Z3[2 - 1].0 == 3);

        asserted(X[0].1 == 2);
        asserted(Y[0].1 == 7);
        asserted(Y[1 - 1].1 == 7);
        asserted(Y[(1 + 1) - 1].1 == 0);

        asserted(Z[0].1 == 2);
        asserted(Z[1 - 1].1 == 2);
        asserted(Z[2 - 1].1 == 9);
        asserted(Z[3 - 1].1 == 0);
        asserted(Z3[0].1 == 9);
        asserted(Z33[0].1 == 0);
        asserted(Z3[2 - 1].1 == 0);

        asserted(increment(X[0]) == 1);
        asserted(increment(Y[0]) == -1);
        asserted(increment(Y[1 - 1]) == -1);
        asserted(increment(Y[(1 + 1) - 1]) == 1);

        asserted(increment(Z[0]) == 1);
        asserted(increment(Z[1 - 1]) == 1);
        asserted(increment(Z[2 - 1]) == -1);
        asserted(increment(Z[3 - 1]) == 1);
        asserted(increment(Z3[0]) == -1);
        asserted(increment(Z33[0]) == 1);
        asserted(increment(Z3[2 - 1]) == 1);
    }

    pending!(functions01 => [Verilog]);
};

/// `sat/splice.ys`, the design `test` of `sat/splice.v`: the bytes of `a`
/// and `b` add byte by byte into `t = {th, tl}`, `k = t ^ 16'hcd`, and `y`
/// swaps the bytes of `k`. `splice`, `miter -equiv -make_assert
/// -make_outputs` and `sat -verify -prove-asserts` prove the rewrite against
/// the copy `gold`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u16, b: u16) -> u16 {
        let [al, ah] = a.to_le_bytes();
        let [bl, bh] = b.to_le_bytes();
        let th = ah.wrapping_add(bh);
        let tl = al.wrapping_add(bl);
        let t = u16::from_le_bytes([tl, th]);
        let k = t ^ 0xcd;
        k.rotate_left(8)
    }

    holds!(test => [Verilog]);
};

/// `sva/basic00.sv`, the design `top`: `consequent <= reset ? 0 :
/// antecedent` on each edge, and `test_assert: assert property (@(posedge
/// clk) disable iff (reset) antecedent |=> consequent)`, which the next step
/// meets; under `FAIL` the assertion reads `antecedent |-> consequent`, which
/// the step of `antecedent` checks against the value of the edge before.
/// `sva/runtest.sh` runs both SBY jobs of `mode bmc` and `depth 10`: `basic00`
/// holds and `basic00_fail` breaks.
const _: () = {
    #[inline(never)]
    fn basic00(
        reset: [bool; 10],
        antecedent: [bool; 10],
        consequent: bool,
    ) -> bool {
        let mut consequent = consequent;
        let mut pending = false;
        let mut step = 0_usize;
        while step < 10 {
            if pending && !reset[step] {
                asserted(consequent);
            }
            pending = antecedent[step] && !reset[step];
            consequent = if reset[step] { false } else { antecedent[step] };
            step = step.wrapping_add(1);
        }
        consequent
    }

    #[inline(never)]
    fn basic00_fail(
        reset: [bool; 10],
        antecedent: [bool; 10],
        consequent: bool,
    ) -> bool {
        let mut consequent = consequent;
        let mut step = 0_usize;
        while step < 10 {
            if antecedent[step] && !reset[step] {
                asserted(consequent);
            }
            consequent = if reset[step] { false } else { antecedent[step] };
            step = step.wrapping_add(1);
        }
        consequent
    }

    holds!(basic00 => [Verilog]);
    breaks!(basic00_fail => [Verilog]);
};

/// `sva/basic01.sv`, `sva/basic02.sv`, `sva/basic04.sv` with
/// `sva/basic04.vhd` and `sva/basic05.sv` with `sva/basic05.vhd`: the
/// registers `read <= !ctrl`, `write <= ctrl` and `ready <= write`, each
/// initially 0, in `top` itself (`basic01`), in `top` with the properties in
/// the module `top_properties` that `bind top top_properties properties_inst
/// (.*)` places (`basic02`), in the VHDL entity `top` with that bound module
/// (`basic04`), and in the VHDL entity `demo` that `top` instances as `uut`
/// and reads through `uut.read`, `uut.write` and `uut.ready` (`basic05`); the
/// entities answer `x <= read xor write xor ready`. `a_rw: assert property
/// (@(posedge clock) !(read && write))` and `a_wr: assert property (write
/// |=> ready)` hold; under `FAIL` `a_wr` reads `write |-> ready`, which the
/// step after the first `ctrl` fails. `sva/runtest.sh` runs both SBY jobs of
/// each: `basic01`, `basic02`, `basic04` and `basic05` hold, and
/// `basic01_fail`, `basic02_fail`, `basic04_fail` and `basic05_fail` break.
const _: () = {
    #[inline(always)]
    fn run(ctrl: [bool; 10], fail: bool) -> bool {
        let mut read = false;
        let mut write = false;
        let mut ready = false;
        let mut pending = false;
        let mut step = 0_usize;
        while step < 10 {
            asserted(!(read && write));
            if fail {
                if write {
                    asserted(ready);
                }
            } else if pending {
                asserted(ready);
            }
            pending = write;
            ready = write;
            write = ctrl[step];
            read = !ctrl[step];
            step = step.wrapping_add(1);
        }
        read ^ write ^ ready
    }

    #[inline(never)]
    fn basic01(ctrl: [bool; 10]) {
        run(ctrl, false);
    }

    #[inline(never)]
    fn basic01_fail(ctrl: [bool; 10]) {
        run(ctrl, true);
    }

    #[inline(never)]
    fn basic02(ctrl: [bool; 10]) {
        run(ctrl, false);
    }

    #[inline(never)]
    fn basic02_fail(ctrl: [bool; 10]) {
        run(ctrl, true);
    }

    #[inline(never)]
    fn basic04(ctrl: [bool; 10]) -> bool {
        run(ctrl, false)
    }

    #[inline(never)]
    fn basic04_fail(ctrl: [bool; 10]) -> bool {
        run(ctrl, true)
    }

    #[inline(never)]
    fn basic05(ctrl: [bool; 10]) {
        run(ctrl, false);
    }

    #[inline(never)]
    fn basic05_fail(ctrl: [bool; 10]) {
        run(ctrl, true);
    }

    holds!(basic01, basic02, basic04, basic05 => [Verilog]);
    breaks!(
        basic01_fail, basic02_fail, basic04_fail, basic05_fail
        => [Verilog]
    );
};

/// `sva/basic03.sv`, the design `top`: `Q <= QA` under `selA` and then `Q <=
/// QB` under `selB` on each edge, with `check_selA: assert property (selA |=>
/// Q == $past(QA))` and `check_selB: assert property (selB |=> Q ==
/// $past(QB))`, and `assume_not_11: assume property (!(selA & selB))`, which
/// `FAIL` leaves out, so `selB` overrides `QA`. `sva/runtest.sh` runs both SBY
/// jobs: `basic03` holds and `basic03_fail` breaks.
const _: () = {
    #[inline(always)]
    fn run(
        sel_a: [bool; 10],
        sel_b: [bool; 10],
        qa: [bool; 10],
        qb: [bool; 10],
        q: bool,
        fail: bool,
    ) -> bool {
        let mut q = q;
        let mut step = 0_usize;
        while step < 10 {
            if !fail && sel_a[step] && sel_b[step] {
                return q;
            }
            if step >= 1 {
                let before = step.wrapping_sub(1);
                if sel_a[before] {
                    asserted(q == qa[before]);
                }
                if sel_b[before] {
                    asserted(q == qb[before]);
                }
            }
            if sel_a[step] {
                q = qa[step];
            }
            if sel_b[step] {
                q = qb[step];
            }
            step = step.wrapping_add(1);
        }
        q
    }

    #[inline(never)]
    fn basic03(
        sel_a: [bool; 10],
        sel_b: [bool; 10],
        qa: [bool; 10],
        qb: [bool; 10],
        q: bool,
    ) -> bool {
        run(sel_a, sel_b, qa, qb, q, false)
    }

    #[inline(never)]
    fn basic03_fail(
        sel_a: [bool; 10],
        sel_b: [bool; 10],
        qa: [bool; 10],
        qb: [bool; 10],
        q: bool,
    ) -> bool {
        run(sel_a, sel_b, qa, qb, q, true)
    }

    holds!(basic03 => [Verilog]);
    breaks!(basic03_fail => [Verilog]);
};

/// `sva/counter.sv`, the design `top`: the 8-bit `cnt` clears under `reset`,
/// counts up under `up` and down under `down`, under `default clocking
/// @(posedge clk)` and `default disable iff (reset)`, with the assertions `up
/// |=> cnt == $past(cnt) + 8'd 1`, `up [*2] |=> cnt == $past(cnt, 2) + 8'd
/// 2`, `up ##1 up |=> cnt == $past(cnt, 2) + 8'd 2`, `up ##1 down |=> cnt ==
/// $past(cnt, 2)`, `down |=> cnt == $past(cnt) - 8'd 1`, and the property
/// `down_n(n)`, `down [*n] |=> cnt == $past(cnt, n) - n`, for `8'd 3` and
/// `8'd 5`, beside `assume property (down |-> !up)`, which `FAIL` leaves
/// out, so `up` overrides `down`. `sva/runtest.sh` runs both SBY jobs:
/// `counter` holds and `counter_fail` breaks.
const _: () = {
    #[inline(always)]
    fn quiet(reset: &[bool; 10], from: usize, to: usize) -> bool {
        let mut index = from;
        while index <= to {
            if reset[index] {
                return false;
            }
            index = index.wrapping_add(1);
        }
        true
    }

    #[inline(always)]
    fn downs(down: &[bool; 10], from: usize, to: usize) -> bool {
        let mut index = from;
        while index <= to {
            if !down[index] {
                return false;
            }
            index = index.wrapping_add(1);
        }
        true
    }

    #[inline(always)]
    fn run(
        reset: [bool; 10],
        up: [bool; 10],
        down: [bool; 10],
        cnt: u8,
        fail: bool,
    ) -> u8 {
        let mut cnts = [0_u8; 11];
        cnts[0] = cnt;
        let mut t = 0_usize;
        while t < 10 {
            if !fail && down[t] && up[t] {
                return cnts[t];
            }
            if t >= 1 && quiet(&reset, t.wrapping_sub(1), t) {
                let one = t.wrapping_sub(1);
                if up[one] {
                    asserted(cnts[t] == cnts[one].wrapping_add(1));
                }
                if down[one] {
                    asserted(cnts[t] == cnts[one].wrapping_sub(1));
                }
            }
            if t >= 2 && quiet(&reset, t.wrapping_sub(2), t) {
                let two = t.wrapping_sub(2);
                let one = t.wrapping_sub(1);
                if up[two] && up[one] {
                    asserted(cnts[t] == cnts[two].wrapping_add(2));
                    asserted(cnts[t] == cnts[two].wrapping_add(2));
                }
                if up[two] && down[one] {
                    asserted(cnts[t] == cnts[two]);
                }
            }
            if t >= 3
                && quiet(&reset, t.wrapping_sub(3), t)
                && downs(&down, t.wrapping_sub(3), t.wrapping_sub(1))
            {
                asserted(cnts[t] == cnts[t.wrapping_sub(3)].wrapping_sub(3));
            }
            if t >= 5
                && quiet(&reset, t.wrapping_sub(5), t)
                && downs(&down, t.wrapping_sub(5), t.wrapping_sub(1))
            {
                asserted(cnts[t] == cnts[t.wrapping_sub(5)].wrapping_sub(5));
            }
            cnts[t.wrapping_add(1)] = if reset[t] {
                0
            } else if up[t] {
                cnts[t].wrapping_add(1)
            } else if down[t] {
                cnts[t].wrapping_sub(1)
            } else {
                cnts[t]
            };
            t = t.wrapping_add(1);
        }
        cnts[10]
    }

    #[inline(never)]
    fn counter(
        reset: [bool; 10],
        up: [bool; 10],
        down: [bool; 10],
        cnt: u8,
    ) -> u8 {
        run(reset, up, down, cnt, false)
    }

    #[inline(never)]
    fn counter_fail(
        reset: [bool; 10],
        up: [bool; 10],
        down: [bool; 10],
        cnt: u8,
    ) -> u8 {
        run(reset, up, down, cnt, true)
    }

    pending!(counter => [Verilog]);
    breaks!(counter_fail => [Verilog]);
};

/// `sva/extnets.sv`, the design `top`: the instances `A` and `B` connect
/// through hierarchical names, `A.i = i`, `B.x = !i` (`B.x = i` under
/// `FAIL`), `A.y = !B.y`, `B.y = B.x` and `o = B.o = A.y`, so `o = i`, and
/// `always @* assert(o == i)`; under `FAIL` `o = !i`. `sva/runtest.sh` runs
/// both SBY jobs: `extnets` holds and `extnets_fail` breaks.
const _: () = {
    #[inline(never)]
    fn extnets(i: bool) -> bool {
        let a_i = i;
        let b_x = !a_i;
        let b_y = b_x;
        let a_y = !b_y;
        let o = a_y;
        asserted(o == i);
        o
    }

    #[inline(never)]
    fn extnets_fail(i: bool) -> bool {
        let a_i = i;
        let b_x = a_i;
        let b_y = b_x;
        let a_y = !b_y;
        let o = a_y;
        asserted(o == i);
        o
    }

    holds!(extnets => [Verilog]);
    breaks!(extnets_fail => [Verilog]);
};

/// `sva/nested_clk_else.sv`, the design `top`: the clocked process `if (a);
/// else assume property (@(posedge clk) b)`, beside `assume property
/// (@(posedge clk) !a)`, which `FAIL` leaves out, and `assert property
/// (@(posedge clk) b)`. `sva/runtest.sh` runs both SBY jobs:
/// `nested_clk_else` holds and `nested_clk_else_fail` breaks.
const _: () = {
    #[inline(never)]
    fn nested_clk_else(a: bool, b: bool) {
        if !a && !b {
            return;
        }
        if a {
            return;
        }
        asserted(b);
    }

    #[inline(never)]
    fn nested_clk_else_fail(a: bool, b: bool) {
        if !a && !b {
            return;
        }
        asserted(b);
    }

    holds!(nested_clk_else => [Verilog]);
    breaks!(nested_clk_else_fail => [Verilog]);
};

/// `sva/sva_not.sv`, the design `top`: the 3-bit `cnt` and `pong`, without
/// initial values, clear under `reset`; otherwise `cnt <= cnt - |cnt`, `pong
/// <= cnt == 1`, and `ping` loads `cnt <= 4 + cfg`. `assert property
/// (@(posedge clk) disable iff (reset) not (ping ##1 !pong [*maxdelay]))`, of
/// `maxdelay = 8`, holds beside `assume property (@(posedge clk) not (cnt &&
/// ping))`, which `FAIL` leaves out, so a second `ping` reloads `cnt` before
/// `pong`. `sva/runtest.sh` runs both SBY jobs: `sva_not` holds and
/// `sva_not_fail` breaks.
const _: () = {
    const MAXDELAY: usize = 8;

    #[inline(always)]
    fn run(
        reset: [bool; 10],
        ping: [bool; 10],
        cfg: [u8; 10],
        state: (u8, bool),
        fail: bool,
    ) -> bool {
        let (mut cnt, mut pong) = (state.0 & 0b111, state.1);
        let mut pongs = [false; 10];
        let mut t = 0_usize;
        while t < 10 {
            if !fail && cnt != 0 && ping[t] {
                return pong;
            }
            pongs[t] = pong;
            if t >= MAXDELAY {
                let start = t.wrapping_sub(MAXDELAY);
                let mut matched = ping[start];
                let mut index = start;
                while index <= t {
                    if reset[index] {
                        matched = false;
                    }
                    if index > start && pongs[index] {
                        matched = false;
                    }
                    index = index.wrapping_add(1);
                }
                asserted(!matched);
            }
            if reset[t] {
                cnt = 0;
                pong = false;
            } else {
                let next = cnt.wrapping_sub(u8::from(cnt != 0));
                pong = cnt == 1;
                cnt = if ping[t] {
                    4_u8.wrapping_add(cfg[t] & 0b11) & 0b111
                } else {
                    next
                };
            }
            t = t.wrapping_add(1);
        }
        pong
    }

    #[inline(never)]
    fn sva_not(
        reset: [bool; 10],
        ping: [bool; 10],
        cfg: [u8; 10],
        state: (u8, bool),
    ) -> bool {
        run(reset, ping, cfg, state, false)
    }

    #[inline(never)]
    fn sva_not_fail(
        reset: [bool; 10],
        ping: [bool; 10],
        cfg: [u8; 10],
        state: (u8, bool),
    ) -> bool {
        run(reset, ping, cfg, state, true)
    }

    holds!(sva_not => [Verilog]);
    breaks!(sva_not_fail => [Verilog]);
};

/// `sva/sva_range.sv`, the design `top`: `assert property (a ##[*] b |=> c
/// until d)` under `default clocking @(posedge clk)`, beside `assume property
/// (b |=> ##5 d)` and `assume property (b || (c && !d) |=> c)`, which `FAIL`
/// leaves out. `sva/runtest.sh` runs both SBY jobs: `sva_range` holds and
/// `sva_range_fail` breaks.
const _: () = {
    #[inline(always)]
    fn run(
        a: [bool; 10],
        b: [bool; 10],
        c: [bool; 10],
        d: [bool; 10],
        fail: bool,
    ) {
        let mut seen_a = false;
        let mut active = false;
        let mut t = 0_usize;
        while t < 10 {
            if !fail {
                if t >= 6 && b[t.wrapping_sub(6)] && !d[t] {
                    return;
                }
                if t >= 1 {
                    let one = t.wrapping_sub(1);
                    if (b[one] || (c[one] && !d[one])) && !c[t] {
                        return;
                    }
                }
            }
            if active && !d[t] {
                asserted(c[t]);
            }
            seen_a = seen_a || a[t];
            active = (active && !d[t]) || (b[t] && seen_a);
            t = t.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn sva_range(a: [bool; 10], b: [bool; 10], c: [bool; 10], d: [bool; 10]) {
        run(a, b, c, d, false);
    }

    #[inline(never)]
    fn sva_range_fail(
        a: [bool; 10],
        b: [bool; 10],
        c: [bool; 10],
        d: [bool; 10],
    ) {
        run(a, b, c, d, true);
    }

    holds!(sva_range => [Verilog]);
    breaks!(sva_range_fail => [Verilog]);
};

/// `sva/sva_throughout.sv`, the design `top`: `assert property (a |=> b
/// throughout (c ##1 d))`, beside `assume property (a |=> b && c)` and `assume
/// property (b && c |=> b && d)`, which `FAIL` leaves out. `sva/runtest.sh`
/// runs both SBY jobs: `sva_throughout` holds and `sva_throughout_fail`
/// breaks.
const _: () = {
    #[inline(always)]
    fn run(
        a: [bool; 10],
        b: [bool; 10],
        c: [bool; 10],
        d: [bool; 10],
        fail: bool,
    ) {
        let mut t = 0_usize;
        while t < 10 {
            if !fail && t >= 1 {
                let one = t.wrapping_sub(1);
                if a[one] && !(b[t] && c[t]) {
                    return;
                }
                if b[one] && c[one] && !(b[t] && d[t]) {
                    return;
                }
            }
            if t >= 1 && a[t.wrapping_sub(1)] {
                asserted(b[t] && c[t]);
            }
            if t >= 2 && a[t.wrapping_sub(2)] {
                asserted(b[t] && d[t]);
            }
            t = t.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn sva_throughout(
        a: [bool; 10],
        b: [bool; 10],
        c: [bool; 10],
        d: [bool; 10],
    ) {
        run(a, b, c, d, false);
    }

    #[inline(never)]
    fn sva_throughout_fail(
        a: [bool; 10],
        b: [bool; 10],
        c: [bool; 10],
        d: [bool; 10],
    ) {
        run(a, b, c, d, true);
    }

    holds!(sva_throughout => [Verilog]);
    breaks!(sva_throughout_fail => [Verilog]);
};

/// `sva/sva_value_change_changed.sv`, the design `top`: `assert property
/// ($changed(b))`, beside `assume property (b !== x ##1 $changed(b))` over
/// `wire x = 'x`, which `FAIL` leaves out; `$changed(b)` holds at the first
/// step against the initial `x`. `sva/runtest.sh` runs both SBY jobs:
/// `sva_value_change_changed` holds and `sva_value_change_changed_fail`
/// breaks.
const _: () = {
    #[inline(always)]
    fn run(a: [bool; 10], b: [bool; 10], fail: bool) {
        let _ = a;
        let mut t = 0_usize;
        while t < 10 {
            let changed = t == 0 || b[t] != b[t.wrapping_sub(1)];
            if !fail && !changed {
                return;
            }
            asserted(changed);
            t = t.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn sva_value_change_changed(a: [bool; 10], b: [bool; 10]) {
        run(a, b, false);
    }

    #[inline(never)]
    fn sva_value_change_changed_fail(a: [bool; 10], b: [bool; 10]) {
        run(a, b, true);
    }

    holds!(sva_value_change_changed => [Verilog]);
    breaks!(sva_value_change_changed_fail => [Verilog]);
};

/// `sva/sva_value_change_changed_wide.sv`, the design `top`: over the 3-bit
/// `a` and `b`, `assert property ($changed(a))` and `assert property
/// ($changed(b) == ($changed(b[0]) || $changed(b[1]) || $changed(b[2])))`,
/// beside `assume property (a !== 'x ##1 $changed(a))`, which `FAIL` leaves
/// out. `sva/runtest.sh` runs both SBY jobs: `sva_value_change_changed_wide`
/// holds and `sva_value_change_changed_wide_fail` breaks.
const _: () = {
    #[inline(always)]
    fn run(a: [u8; 10], b: [u8; 10], fail: bool) {
        let mut t = 0_usize;
        while t < 10 {
            let first = t == 0;
            let before = if first { t } else { t.wrapping_sub(1) };
            let changed_a = first || (a[t] ^ a[before]) & 0b111 != 0;
            let changed_b = first || (b[t] ^ b[before]) & 0b111 != 0;
            let changed_b0 = first || (b[t] ^ b[before]) & 0b001 != 0;
            let changed_b1 = first || (b[t] ^ b[before]) & 0b010 != 0;
            let changed_b2 = first || (b[t] ^ b[before]) & 0b100 != 0;
            if !fail && !changed_a {
                return;
            }
            asserted(changed_a);
            asserted(changed_b == (changed_b0 || changed_b1 || changed_b2));
            t = t.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn sva_value_change_changed_wide(a: [u8; 10], b: [u8; 10]) {
        run(a, b, false);
    }

    #[inline(never)]
    fn sva_value_change_changed_wide_fail(a: [u8; 10], b: [u8; 10]) {
        run(a, b, true);
    }

    holds!(sva_value_change_changed_wide => [Verilog]);
    breaks!(sva_value_change_changed_wide_fail => [Verilog]);
};

/// `sva/sva_value_change_rose.sv`, the design `top`: `a_copy = a`, `assert
/// property ($rose(a) |-> b)`, beside `assume property ($rose(a_copy) |->
/// b)`, which `FAIL` leaves out; `$rose(a)` holds at the first step where `a`
/// is 1 against the initial `x`. `sva/runtest.sh` runs both SBY jobs:
/// `sva_value_change_rose` holds and `sva_value_change_rose_fail` breaks.
const _: () = {
    #[inline(always)]
    fn run(a: [bool; 10], b: [bool; 10], fail: bool) {
        let mut t = 0_usize;
        while t < 10 {
            let a_copy = a[t];
            let first = t == 0;
            let rose = a[t] && (first || !a[t.wrapping_sub(1)]);
            let rose_copy = a_copy && (first || !a[t.wrapping_sub(1)]);
            if !fail && rose_copy && !b[t] {
                return;
            }
            if rose {
                asserted(b[t]);
            }
            t = t.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn sva_value_change_rose(a: [bool; 10], b: [bool; 10]) {
        run(a, b, false);
    }

    #[inline(never)]
    fn sva_value_change_rose_fail(a: [bool; 10], b: [bool; 10]) {
        run(a, b, true);
    }

    holds!(sva_value_change_rose => [Verilog]);
    breaks!(sva_value_change_rose_fail => [Verilog]);
};

/// `sva/sva_value_change_sim.ys`, the design `top` of
/// `sva/sva_value_change_sim.sv`: the registers `a = 0`, `b = 1`, `c`
/// without an initial value, `wide_a = 3'b10x` and `wide_b = 'x` change
/// over the steps of `counter`, from 0 to 5 and back to 0, and the steps 0,
/// 2 and 4 assert `$fell`, `$rose` and `$stable` of each against its value
/// at the edge before, `x` before the first edge: at step 0 `$fell(a)`,
/// `$rose(b)`, `$stable(c)` of an `x` against an `x`, `!$stable(wide_a)` and
/// `$stable(wide_b)`; at step 2 `$fell(a)`, `$stable(b)`, `!$stable(c)` of an
/// `x` against a 1, `!$stable(wide_a)` and `!$stable(wide_b)` of `3'bxx0`
/// against `3'bxxx`; at step 4 `$stable(a)`, `$rose(b)`, `!$stable(c)` of an
/// `x` against a 0, `$stable(wide_a)` and `$stable(wide_b)`. Each value reads
/// as its ones and its `x` bits. `read -sv`, `hierarchy -top top` and `sim
/// -clock clk` run the 20 clocks of `sim` under `-e "Assert .* failed."`
/// with every assertion holding: the design holds.
const _: () = {
    const X1: (u8, u8) = (0, 0b1);
    const ZERO: (u8, u8) = (0, 0);
    const ONE: (u8, u8) = (1, 0);
    const X3: (u8, u8) = (0, 0b111);

    #[inline(always)]
    fn fell(value: (u8, u8), before: (u8, u8)) -> bool {
        value == ZERO && before != ZERO
    }

    #[inline(always)]
    fn rose(value: (u8, u8), before: (u8, u8)) -> bool {
        value == ONE && before != ONE
    }

    #[inline(always)]
    fn stable(value: (u8, u8), before: (u8, u8)) -> bool {
        value == before
    }

    #[inline(never)]
    fn top() -> u8 {
        let mut counter = 0_u8;
        let mut now = (ZERO, ONE, X1, (0b100_u8, 0b001_u8), X3);
        let mut before = (X1, X1, X1, X3, X3);
        let mut step = 0_u32;
        while step < 20 {
            let (a, b, c, wide_a, wide_b) = now;
            let (pa, pb, pc, pwa, pwb) = before;
            let mut next = now;
            let mut next_counter = counter.wrapping_add(1);
            match counter {
                0 => {
                    asserted(fell(a, pa) && !rose(a, pa) && !stable(a, pa));
                    asserted(!fell(b, pb) && rose(b, pb) && !stable(b, pb));
                    asserted(!fell(c, pc) && !rose(c, pc) && stable(c, pc));
                    asserted(!stable(wide_a, pwa));
                    asserted(stable(wide_b, pwb));
                    next.0 = ONE;
                    next.1 = ONE;
                    next.2 = ONE;
                }
                1 => {
                    next.0 = ZERO;
                    next.1 = ONE;
                    next.2 = X1;
                    next.3 = (0b101, 0);
                    next.4 = (0, 0b110);
                }
                2 => {
                    asserted(fell(a, pa) && !rose(a, pa) && !stable(a, pa));
                    asserted(!fell(b, pb) && !rose(b, pb) && stable(b, pb));
                    asserted(!fell(c, pc) && !rose(c, pc) && !stable(c, pc));
                    asserted(!stable(wide_a, pwa));
                    asserted(!stable(wide_b, pwb));
                    next.0 = ZERO;
                    next.1 = ZERO;
                    next.2 = ZERO;
                }
                3 => {
                    next.0 = ZERO;
                    next.1 = ONE;
                    next.2 = X1;
                }
                4 => {
                    asserted(!fell(a, pa) && !rose(a, pa) && stable(a, pa));
                    asserted(!fell(b, pb) && rose(b, pb) && !stable(b, pb));
                    asserted(!fell(c, pc) && !rose(c, pc) && !stable(c, pc));
                    asserted(stable(wide_a, pwa));
                    asserted(stable(wide_b, pwb));
                    next = (X1, X1, X1, X3, X3);
                }
                5 => {
                    next = (ZERO, ONE, X1, (0b100, 0b001), X3);
                    next_counter = 0;
                }
                _ => {}
            }
            before = now;
            now = next;
            counter = next_counter;
            step = step.wrapping_add(1);
        }
        counter
    }

    pending!(top => [Verilog]);
};

/// `verilog/sva-in-case-expr.ys`, the design `test`: the `always_comb`
/// process `case (A)` meets the item `TEST`, of `localparam TEST = 1`, with
/// `assert(1)`; `read_verilog -sv` reads it: the design holds.
const _: () = {
    const TEST: bool = true;

    #[inline(never)]
    fn test(a: bool) {
        if a == TEST {
            asserted(true);
        }
    }

    holds!(test => [Verilog]);
};

/// `smv/run-test.sh` and `smv/run-single.sh`, the coarse cells of the
/// bitwise, reduction, logic and selection groups that `test_cell -muxdiv -w
/// temp/test all` writes as the module `gold` of the cell `UUT`, at the
/// widest widths it draws: `A`, `B` and `Y` of 8 bits; `$bmux` of an `A` of
/// 128 bits over a 4-bit `S`, `$demux` of a `Y` of 512 bits over a 6-bit `S`,
/// `$slice` of a 7-bit `Y` at `OFFSET` 0, `$concat` of a 16-bit `Y`, and
/// `$sop` of `WIDTH` 8 and `DEPTH` 8 whose `TABLE` holds, for the term `i`
/// and the input `j`, the negative literal, the positive literal or neither
/// by `(i + j) % 3`. `synth`, `miter -equiv`, `write_smv` and `NuSMV -bmc`
/// prove each cell: each design holds.
const _: () = {
    #[inline(never)]
    fn not(a: u8) -> u8 {
        !a
    }

    #[inline(never)]
    fn pos(a: u8) -> u8 {
        a
    }

    #[inline(never)]
    fn neg(a: u8) -> u8 {
        a.wrapping_neg()
    }

    #[inline(never)]
    fn and(a: u8, b: u8) -> u8 {
        a & b
    }

    #[inline(never)]
    fn or(a: u8, b: u8) -> u8 {
        a | b
    }

    #[inline(never)]
    fn xor(a: u8, b: u8) -> u8 {
        a ^ b
    }

    #[inline(never)]
    fn xnor(a: u8, b: u8) -> u8 {
        !(a ^ b)
    }

    #[inline(never)]
    fn reduce_and(a: u8) -> u8 {
        u8::from(a == u8::MAX)
    }

    #[inline(never)]
    fn reduce_or(a: u8) -> u8 {
        u8::from(a != 0)
    }

    #[inline(never)]
    fn reduce_xor(a: u8) -> u8 {
        (a.count_ones() & 1) as u8
    }

    #[inline(never)]
    fn reduce_xnor(a: u8) -> u8 {
        (!a.count_ones() & 1) as u8
    }

    #[inline(never)]
    fn reduce_bool(a: u8) -> u8 {
        u8::from(a != 0)
    }

    #[inline(never)]
    fn logic_not(a: u8) -> u8 {
        u8::from(a == 0)
    }

    #[inline(never)]
    fn logic_and(a: u8, b: u8) -> u8 {
        u8::from(a != 0 && b != 0)
    }

    #[inline(never)]
    fn logic_or(a: u8, b: u8) -> u8 {
        u8::from(a != 0 || b != 0)
    }

    #[inline(never)]
    fn mux(a: u8, b: u8, s: bool) -> u8 {
        if s { b } else { a }
    }

    #[inline(never)]
    fn bmux(a: u128, s: u8) -> u8 {
        (a.wrapping_shr(u32::from(s & 0xF).wrapping_mul(8)) & 0xFF) as u8
    }

    #[inline(never)]
    fn demux(a: u8, s: u8) -> [u64; 8] {
        let s = usize::from(s & 0x3F);
        let mut y = [0_u64; 8];
        y[s / 8] = u64::from(a).wrapping_shl((s % 8).wrapping_mul(8) as u32);
        y
    }

    #[inline(never)]
    fn bwmux(a: u8, b: u8, s: u8) -> u8 {
        (a & !s) | (b & s)
    }

    #[inline(never)]
    fn slice(a: u8) -> u8 {
        a & 0x7F
    }

    #[inline(never)]
    fn concat(a: u8, b: u8) -> u16 {
        u16::from(b) << 8 | u16::from(a)
    }

    #[inline(never)]
    fn sop(a: u8) -> bool {
        let mut y = false;
        let mut i = 0_u32;
        while i < 8 {
            let mut matched = true;
            let mut j = 0_u32;
            while j < 8 {
                let bit = a.wrapping_shr(j) & 1 != 0;
                match i.wrapping_add(j) % 3 {
                    0 => matched &= !bit,
                    1 => matched &= bit,
                    _ => {}
                }
                j = j.wrapping_add(1);
            }
            y |= matched;
            i = i.wrapping_add(1);
        }
        y
    }

    holds!(
        not, pos, neg, and, or, xor, xnor, reduce_and, reduce_or, reduce_xor,
        reduce_xnor, reduce_bool, logic_not, logic_and, logic_or, mux, bmux,
        demux, bwmux, slice, concat, sop
        => [Verilog]
    );
};

/// `smv/run-test.sh` and `smv/run-single.sh`, the coarse cells of the shift,
/// comparison and arithmetic groups at the widest widths `test_cell` draws,
/// `A`, `B` and `Y` of 8 bits and the shift amount `B` of 6 bits: each cell
/// unsigned, and `$sshr` of a signed `A`, `$shift` of a signed `B` (a
/// negative amount shifts left), and the comparisons, `$div`, `$mod`,
/// `$divfloor` and `$modfloor` of a signed `A` and `B` (`_signed`). `$div`
/// truncates toward zero and `$mod` takes the sign of `A`, `$divfloor` rounds
/// toward minus infinity and `$modfloor` takes the sign of `B`, each at 8
/// bits, and `-muxdiv` answers 0 for `B = 0`. `synth`, `miter -equiv`,
/// `write_smv` and `NuSMV -bmc` prove each cell: each design holds.
const _: () = {
    #[inline(always)]
    fn signed(value: u8) -> i8 {
        value.cast_signed()
    }

    #[inline(never)]
    fn shl(a: u8, b: u8) -> u8 {
        a.checked_shl(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shr(a: u8, b: u8) -> u8 {
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn sshl(a: u8, b: u8) -> u8 {
        a.checked_shl(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn sshr(a: u8, b: u8) -> u8 {
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn sshr_signed(a: u8, b: u8) -> u8 {
        let amount = u32::from(b & 0x3F);
        let amount = if amount > 7 { 7 } else { amount };
        (signed(a) >> amount).cast_unsigned()
    }

    #[inline(never)]
    fn shift(a: u8, b: u8) -> u8 {
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shift_signed(a: u8, b: u8) -> u8 {
        let amount = signed((b & 0x3F) << 2) >> 2;
        if amount < 0 {
            a.checked_shl(u32::from(amount.unsigned_abs())).unwrap_or(0)
        } else {
            a.checked_shr(amount.cast_unsigned().into()).unwrap_or(0)
        }
    }

    #[inline(never)]
    fn lt(a: u8, b: u8) -> u8 {
        u8::from(a < b)
    }

    #[inline(never)]
    fn le(a: u8, b: u8) -> u8 {
        u8::from(a <= b)
    }

    #[inline(never)]
    fn eq(a: u8, b: u8) -> u8 {
        u8::from(a == b)
    }

    #[inline(never)]
    fn ne(a: u8, b: u8) -> u8 {
        u8::from(a != b)
    }

    #[inline(never)]
    fn ge(a: u8, b: u8) -> u8 {
        u8::from(a >= b)
    }

    #[inline(never)]
    fn gt(a: u8, b: u8) -> u8 {
        u8::from(a > b)
    }

    #[inline(never)]
    fn lt_signed(a: u8, b: u8) -> u8 {
        u8::from(signed(a) < signed(b))
    }

    #[inline(never)]
    fn le_signed(a: u8, b: u8) -> u8 {
        u8::from(signed(a) <= signed(b))
    }

    #[inline(never)]
    fn ge_signed(a: u8, b: u8) -> u8 {
        u8::from(signed(a) >= signed(b))
    }

    #[inline(never)]
    fn gt_signed(a: u8, b: u8) -> u8 {
        u8::from(signed(a) > signed(b))
    }

    #[inline(never)]
    fn add(a: u8, b: u8) -> u8 {
        a.wrapping_add(b)
    }

    #[inline(never)]
    fn sub(a: u8, b: u8) -> u8 {
        a.wrapping_sub(b)
    }

    #[inline(never)]
    fn mul(a: u8, b: u8) -> u8 {
        a.wrapping_mul(b)
    }

    #[inline(never)]
    fn div(a: u8, b: u8) -> u8 {
        a.checked_div(b).unwrap_or(0)
    }

    #[inline(never)]
    fn r#mod(a: u8, b: u8) -> u8 {
        a.checked_rem(b).unwrap_or(0)
    }

    #[inline(never)]
    fn divfloor(a: u8, b: u8) -> u8 {
        a.checked_div(b).unwrap_or(0)
    }

    #[inline(never)]
    fn modfloor(a: u8, b: u8) -> u8 {
        a.checked_rem(b).unwrap_or(0)
    }

    #[inline(never)]
    fn div_signed(a: u8, b: u8) -> u8 {
        if b == 0 {
            0
        } else {
            signed(a).wrapping_div(signed(b)).cast_unsigned()
        }
    }

    #[inline(never)]
    fn mod_signed(a: u8, b: u8) -> u8 {
        if b == 0 {
            0
        } else {
            signed(a).wrapping_rem(signed(b)).cast_unsigned()
        }
    }

    #[inline(never)]
    fn divfloor_signed(a: u8, b: u8) -> u8 {
        if b == 0 {
            return 0;
        }
        let (a, b) = (signed(a), signed(b));
        let quotient = a.wrapping_div(b);
        let floor = if a.wrapping_rem(b) != 0 && (a < 0) != (b < 0) {
            quotient.wrapping_sub(1)
        } else {
            quotient
        };
        floor.cast_unsigned()
    }

    #[inline(never)]
    fn modfloor_signed(a: u8, b: u8) -> u8 {
        if b == 0 {
            return 0;
        }
        let (a, b) = (signed(a), signed(b));
        let remainder = a.wrapping_rem(b);
        let floor = if remainder != 0 && (remainder < 0) != (b < 0) {
            remainder.wrapping_add(b)
        } else {
            remainder
        };
        floor.cast_unsigned()
    }

    holds!(
        shl, shr, sshl, sshr, sshr_signed, shift, shift_signed, lt, le, eq, ne,
        ge, gt, lt_signed, le_signed, ge_signed, gt_signed, add, sub, mul, div,
        r#mod, divfloor, modfloor, div_signed, mod_signed, divfloor_signed,
        modfloor_signed
        => [Verilog]
    );
};

/// `smv/run-test.sh` and `smv/run-single.sh`, the gate cells `test_cell`
/// writes, each port of one bit: `$_BUF_`, `$_NOT_`, `$_AND_`, `$_NAND_`,
/// `$_OR_`, `$_NOR_`, `$_XOR_`, `$_XNOR_`, `$_ANDNOT_` (`A & !B`), `$_ORNOT_`
/// (`A | !B`), `$_MUX_` and `$_NMUX_` over `S`, `$_AOI3_` (`!((A & B) | C)`),
/// `$_OAI3_` (`!((A | B) & C)`), `$_AOI4_` (`!((A & B) | (C & D))`) and
/// `$_OAI4_` (`!((A | B) & (C | D))`). `synth`, `miter -equiv`, `write_smv`
/// and `NuSMV -bmc` prove each cell: each design holds.
const _: () = {
    #[inline(never)]
    fn gate_buf(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn gate_not(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn gate_and(a: bool, b: bool) -> bool {
        a & b
    }

    #[inline(never)]
    fn gate_nand(a: bool, b: bool) -> bool {
        !(a & b)
    }

    #[inline(never)]
    fn gate_or(a: bool, b: bool) -> bool {
        a | b
    }

    #[inline(never)]
    fn gate_nor(a: bool, b: bool) -> bool {
        !(a | b)
    }

    #[inline(never)]
    fn gate_xor(a: bool, b: bool) -> bool {
        a ^ b
    }

    #[inline(never)]
    fn gate_xnor(a: bool, b: bool) -> bool {
        !(a ^ b)
    }

    #[inline(never)]
    fn gate_andnot(a: bool, b: bool) -> bool {
        a & !b
    }

    #[inline(never)]
    fn gate_ornot(a: bool, b: bool) -> bool {
        a | !b
    }

    #[inline(never)]
    fn gate_mux(a: bool, b: bool, s: bool) -> bool {
        if s { b } else { a }
    }

    #[inline(never)]
    fn gate_nmux(a: bool, b: bool, s: bool) -> bool {
        !(if s { b } else { a })
    }

    #[inline(never)]
    fn gate_aoi3(a: bool, b: bool, c: bool) -> bool {
        !((a & b) | c)
    }

    #[inline(never)]
    fn gate_oai3(a: bool, b: bool, c: bool) -> bool {
        !((a | b) & c)
    }

    #[inline(never)]
    fn gate_aoi4(a: bool, b: bool, c: bool, d: bool) -> bool {
        !((a & b) | (c & d))
    }

    #[inline(never)]
    fn gate_oai4(a: bool, b: bool, c: bool, d: bool) -> bool {
        !((a | b) & (c | d))
    }

    holds!(
        gate_buf, gate_not, gate_and, gate_nand, gate_or, gate_nor, gate_xor,
        gate_xnor, gate_andnot, gate_ornot, gate_mux, gate_nmux, gate_aoi3,
        gate_oai3, gate_aoi4, gate_oai4
        => [Verilog]
    );
};

/// `various/equiv_assume.ys`, the first pair: `gold` answers `Q = '0`, and
/// `gate` answers `Q = D` under `assume property (D == '0)`. `chformal
/// -lower`, `async2sync`, `equiv_make -make_assert` with `sat -set-assumes
/// -prove-asserts -verify`, and `equiv_simple -set-assumes` and
/// `equiv_induct -set-assumes` with `equiv_status -assert`, prove the two
/// equal under the assumption: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(d: bool) -> bool {
        let _ = d;
        false
    }

    #[inline(never)]
    fn gate(d: bool) -> bool {
        d
    }

    #[inline(never)]
    fn equiv(d: bool) {
        if d {
            return;
        }
        asserted(gold(d) == gate(d));
    }

    holds!(gold, gate, equiv => [Verilog]);
};

/// `various/equiv_assume.ys`, the pair through cells: `gold` answers the
/// 2-bit `Q = !D`, the logical negation extended with a zero, and `gate`
/// answers `Q = G` of `G = ~D` under `assume property (D == 2'b11)`. The
/// three proofs under the assumption pass: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(d: u8) -> u8 {
        u8::from(d & 0b11 == 0)
    }

    #[inline(never)]
    fn gate(d: u8) -> u8 {
        !d & 0b11
    }

    #[inline(never)]
    fn equiv(d: u8) {
        if d & 0b11 != 0b11 {
            return;
        }
        asserted(gold(d) == gate(d));
    }

    holds!(gold, gate, equiv => [Verilog]);
};

/// `various/equiv_assume.ys`, the pair through registers: `gold` answers `Q =
/// '0`, and `gate` assigns `Dreg <= D` in `always @(clk)`, a process `proc`
/// reads without an edge, so `Dreg = D`, and answers `Q = ~Dreg` under
/// `assume property (Dreg == 2'b11)`. The three proofs under the assumption
/// pass: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(d: u8) -> u8 {
        let _ = d;
        0
    }

    #[inline(never)]
    fn gate(d: u8) -> u8 {
        let dreg = d & 0b11;
        !dreg & 0b11
    }

    #[inline(never)]
    fn equiv(d: u8) {
        let dreg = d & 0b11;
        if dreg != 0b11 {
            return;
        }
        asserted(gold(d) == gate(d));
    }

    holds!(gold, gate, equiv => [Verilog]);
};

/// `various/equiv_assume.ys`, the pair whose assumption ends up after the
/// equivalence: `gold` answers `Q = !D` and `gate` answers `Q = G` of `G =
/// ~D` under `assume property (G == 2'b00)`. `equiv_make` merges `G` with the
/// `Q` of the `$equiv`, which carries the value of `gold`, so the assumption
/// reads `!D == 2'b00`; `sat -set-assumes -prove-asserts` finds `model found:
/// FAIL!` and `equiv_simple` and `equiv_induct` leave 2 unproven `$equiv`
/// cells, as the script expects: the design breaks.
const _: () = {
    #[inline(never)]
    fn gold(d: u8) -> u8 {
        u8::from(d & 0b11 == 0)
    }

    #[inline(never)]
    fn gate(d: u8) -> u8 {
        !d & 0b11
    }

    #[inline(never)]
    fn equiv(d: u8) {
        let merged = gold(d);
        if merged != 0 {
            return;
        }
        asserted(merged == gate(d));
    }

    holds!(gold, gate => [Verilog]);
    breaks!(equiv => [Verilog]);
};

/// `various/equiv_make_make_assert.ys`, the designs `gold` and `gate`: `gold`
/// answers `c = a + b_neg` of `b_neg = -b`, and `gate` of `b_neg = ~b + 1`,
/// over 8 bits. `equiv_make -make_assert gold gate miter` adds two `$assert`
/// and no `$equiv`, and `sat -prove-asserts -verify` proves them: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn gold(a: u8, b: u8) -> u8 {
        let b_neg = b.wrapping_neg();
        a.wrapping_add(b_neg)
    }

    #[inline(never)]
    fn gate(a: u8, b: u8) -> u8 {
        let b_neg = (!b).wrapping_add(1);
        a.wrapping_add(b_neg)
    }

    #[inline(never)]
    fn miter(a: u8, b: u8) {
        asserted(b.wrapping_neg() == (!b).wrapping_add(1));
        asserted(gold(a, b) == gate(a, b));
    }

    holds!(gold, gate, miter => [Verilog]);
};

/// `various/equiv_opt_multiclock.ys`, the design `top`: on `posedge clk,
/// posedge pre`, `q <= 1'b1` under `pre` and `q <= d` otherwise. `prep` and
/// `equiv_opt -assert -multiclock -map +/simcells.v synth` prove the
/// synthesis: the design holds.
const _: () = {
    #[inline(never)]
    fn top(pre: bool, d: bool) -> bool {
        if pre { true } else { d }
    }

    holds!(top => [Verilog]);
};

/// `various/equiv_opt_undef.ys`, the RTLIL design `top`: the `$mux` `$x`
/// answers `$a = EN ? D : Q`, the `$ff` `$y` of the global clock answers `$b`
/// from `$a`, and the `$and` `$z` answers `Q = $b & 1'x`, zero.
/// `equiv_opt -assert -undef ls` proves the design against itself: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, en: bool, b: bool) -> (bool, bool) {
        let q = b & false;
        let a = if en { d } else { q };
        (a, q)
    }

    holds!(top => [Verilog]);
};

/// `various/abstract_init.ys`, its six designs `foo`: on `posedge CLK` the
/// register `Q` toggles, `Q <= ~Q`, from its initial value `1'b1`, as one
/// bit with `QQQ = Q`, as two bits (`[1:0]`) with `QQQ = Q` cut to its bit 0,
/// as two bits downto read twice and as two bits upto (`[0:1]`) read twice.
/// `proc`, `opt_expr` and `opt_dff` keep the `init`, and `abstract -init`
/// over `w:QQQ`, `-slice 0`, `-slice 0:1` and `-rtlilslice 0` turn the
/// selected bits of it to `x` (`a:init=2'b0x`, `a:init=2'bx1`) with `check
/// -assert` passing: each design holds.
const _: () = {
    #[inline(never)]
    fn foo(q: bool) -> (bool, bool) {
        (!q, q)
    }

    #[inline(never)]
    fn foo_wide(q: u8) -> (u8, bool) {
        (!q & 0b11, q & 1 != 0)
    }

    #[inline(never)]
    fn foo_downto(q: u8) -> u8 {
        !q & 0b11
    }

    #[inline(never)]
    fn foo_upto(q: u8) -> u8 {
        !q & 0b11
    }

    holds!(foo, foo_wide, foo_downto, foo_upto => [Verilog]);
};

/// `various/abstract_initstates.ys`, the design `half_clock`: on `posedge
/// CLK`, `Q <= ~Q`, initially 0. `sat -set-init-undef -enable_undef -seq 5`
/// finds a run with `Q = 0` at step 1 (`-verify`) and none with `Q = 0` at two
/// steps in a row (`-falsify`); `abstract -state -initstates 1` and
/// `-initstates 2` free `Q` over the first steps, and the runs with `Q = 0` at
/// steps 1 and 2 (and 3) appear: the design holds.
const _: () = {
    #[inline(never)]
    fn half_clock(magic: bool, q: bool) -> bool {
        let _ = magic;
        !q
    }

    #[inline(never)]
    fn run(q: bool) {
        let mut q = q;
        let mut zero_twice = false;
        let mut step = 0_u32;
        while step < 4 {
            let next = half_clock(false, q);
            zero_twice |= !q && !next;
            q = next;
            step = step.wrapping_add(1);
        }
        asserted(!zero_twice);
    }

    holds!(half_clock, run => [Verilog]);
};

/// `various/abstract_state.ys`, its designs: `half_clock` toggles `Q <= ~Q`;
/// `wide_flop_no_q` clocks the 3-bit `QQQ <= DDD`; `wide_flop` clocks `QQQ <=
/// DDD` and answers `Q = QQQ[0]`; `half_clock_en` toggles `Q` where `E`
/// holds; `top` instances `half_clock` and `half_clock_en` with `magic` at
/// `1'b0`. `abstract -state -enablen magic` (and `-enable magic`) puts a
/// `$mux` of an `$anyseq` before each selected flip-flop input, an empty
/// selection abstracts nothing, a `$dffe` turns into a `$dff`, and with the
/// abstraction off `equiv_make top_gold top_gate`, `equiv_induct` and
/// `equiv_status -assert` prove `top` against its copy: each design holds.
const _: () = {
    #[inline(never)]
    fn half_clock(magic: bool, q: bool) -> bool {
        let _ = magic;
        !q
    }

    #[inline(never)]
    fn wide_flop_no_q(ddd: u8, magic: bool) -> u8 {
        let _ = magic;
        ddd & 0b111
    }

    #[inline(never)]
    fn wide_flop(ddd: u8, magic: bool, qqq: u8) -> (u8, bool) {
        let _ = magic;
        (ddd & 0b111, qqq & 1 != 0)
    }

    #[inline(never)]
    fn half_clock_en(e: bool, magic: bool, q: bool) -> bool {
        let _ = magic;
        if e { !q } else { q }
    }

    #[inline(never)]
    fn top(e: bool, q: bool, q_en: bool) -> (bool, bool) {
        (half_clock(false, q), half_clock_en(e, false, q_en))
    }

    holds!(half_clock, wide_flop_no_q, wide_flop, half_clock_en, top => [Verilog]);
};

/// `various/abstract_value.ys`, its designs: `split_output` answers the 2-bit
/// `Y = A + B` with `W = Y[0]`, `split_output_no_w` answers `Y = A + B`, and
/// `split_input` answers `Y = A + B` with `W = A[0]`. `abstract -value
/// -enable magic` over `w:W`, `-slice 0 w:Y`, every wire but `magic` (three
/// `$mux`) and every cell (one `$mux`) puts a `$mux` of an `$anyseq` on the
/// selected bits, with `check -assert` passing: each design holds.
const _: () = {
    #[inline(never)]
    fn split_output(a: u8, b: u8, magic: bool) -> u8 {
        let _ = magic;
        let y = a.wrapping_add(b) & 0b11;
        let _w = y & 1 != 0;
        y
    }

    #[inline(never)]
    fn split_output_no_w(a: u8, b: u8, magic: bool) -> u8 {
        let _ = magic;
        a.wrapping_add(b) & 0b11
    }

    #[inline(never)]
    fn split_input(a: u8, b: u8, magic: bool) -> u8 {
        let _ = magic;
        let _w = a & 1 != 0;
        a.wrapping_add(b) & 0b11
    }

    holds!(split_output, split_output_no_w, split_input => [Verilog]);
};

/// `various/cutpoint_blackbox.ys`, the first design `top`: the `(* blackbox
/// *)` instances `bb1` and `bb2` of `bb` (`SOME_PARAM` 1 and 2) answer `c` and
/// `d`, arguments of the body, the `(* whitebox *)` instance `wb1` answers `e
/// = a ^ b`, and `some_inst` of `some_mod` answers `o = c & (d | e)`.
/// `cutpoint -blackbox` turns the three boxes into three `$anyseq` with three
/// `$scopeinfo` of `TYPE=blackbox`, `-noscopeinfo` leaves the `$scopeinfo`
/// out, `cutpoint =A:*box %C` selects the same cells, and the RTLIL `bb` of
/// `inout` ports in place of `bb` passes `check -assert`: the design holds.
const _: () = {
    #[inline(never)]
    fn wb(a: bool, b: bool) -> bool {
        a ^ b
    }

    #[inline(never)]
    fn some_mod(a: bool, b: bool, c: bool) -> bool {
        a & (b | c)
    }

    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> bool {
        let e = wb(a, b);
        some_mod(c, d, e)
    }

    holds!(wb, some_mod, top => [Verilog]);
};

/// `various/cutpoint_blackbox.ys`, the second design `top`, concatenated
/// signals between `inout` ports: `bb1` and `bb2`, the RTLIL `bb` of 2-bit
/// `inout` ports, drive `c` and `d`, arguments of the body; `wb1` takes the
/// bit 0 of the 2-bit `a` and `b` and answers `e[0] = a[0] ^ b[0]`, `e[1]`
/// left undriven, zero; `some_inst` takes the bit 0 of `c`, `d` and `e` and
/// answers `o[0]`, `o[1]` left undriven. `cutpoint -blackbox` and `check
/// -assert` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, d: u8) -> u8 {
        let e = (a ^ b) & 1;
        (c & (d | e)) & 1
    }

    holds!(top => [Verilog]);
};

/// `various/cutpoint_whole.ys`, the design `top`: the `(* blackbox *)`
/// instance `bb1` of the empty `bb` answers `c`, `sub_inst` of `sub_mod`
/// answers `e` through its own `bb2`, both arguments of the body, `d` stays
/// undriven, zero, and `some_inst` answers `o = c & (d | e)`. `cutpoint
/// sub_mod/bb2`, `cutpoint top/c`, `cutpoint sub_mod/o` and `cutpoint
/// sub_mod` each log the cut the script expects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(c: bool, e: bool) -> bool {
        let d = false;
        c & (d | e)
    }

    holds!(top => [Verilog]);
};

/// `various/chformal_check.ys`, the design `top`: on `posedge clk`, `a_q <=
/// a` and `en_q <= en`, and the clocked check `if (en_q) assert(a_q)`. `prep`
/// leaves one `$check` of `FLAVOR=assert`; `chformal -assert2assume`,
/// `-assume2assert` and `-assert2cover` change its flavor, `chformal
/// -assert2assume -assert2cover` ends with `Cannot use both`, and the two
/// flows of `chformal -assert2assume`, `async2sync`, `chformal -lower` and
/// `chformal -assume -early` in either order give the same design (`miter
/// -equiv` with `sat -verify -prove-asserts -tempinduct`); the check reads as
/// the assumption both flows make of it, which ends the run: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, en: bool, (a_q, en_q): (bool, bool)) -> (bool, bool) {
        let _ = (a_q, en_q);
        (a, en)
    }

    #[inline(never)]
    fn miter(inputs: [(bool, bool); 4]) {
        let mut gold = (false, false);
        let mut gate = (false, false);
        let mut step = 0;
        while step < 4 {
            if gold.1 && !gold.0 {
                return;
            }
            asserted(gold == gate);
            gold = top(inputs[step].0, inputs[step].1, gold);
            gate = top(inputs[step].0, inputs[step].1, gate);
            step = step.wrapping_add(1);
        }
    }

    holds!(top, miter => [Verilog]);
};

/// `various/chformal_coverenable.ys`, the design `top`: `if (a) c0: assert
/// (b == c)`, `if (!a) c1: assert (b != c)`, `if (b) c2: assume (c)` and `if
/// (c) c3: cover (d)` in `always @*`. `chformal -cover -coverenable`,
/// `-assert -coverenable` and `-assume -coverenable` add a cover of the
/// enable of each check (5 `$cover`), and `expose -evert` lays out the enables
/// `c0_EN` to `c3_EN`; the flows with `async2sync` first and last give the
/// same design (`miter -equiv` with `sat -verify -prove-asserts -tempinduct`):
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> (bool, bool, bool, bool) {
        let _ = d;
        (a, !a, b, c)
    }

    holds!(top => [Verilog]);
};

/// `various/formalff_declockgate.ys`, the design
/// `peepopt_formal_clockgateff_0`: the latch `en_latched <= ena_i | enb_i`
/// while `clk_i` stays low gates `clk_o = en_latched & clk_i`; on `posedge
/// clk_o`, `d_0_o <= d_0_i`, `d_1_o <= d_1_i` where `enc_i` holds, the 2-bit
/// `counter` counts up, the 1-bit memory `mem [4]` adds 1 at `counter` and
/// `d_2_o <= mem[counter] + 1`, every register initially 0. `prep -auto-top`
/// and `opt_dff` leave one `$dlatch`, `formalff -declockgate` removes it, and
/// `clk2fflogic -nopeepopt`, `miter -equiv -make_assert -make_outcmp`,
/// `memory_map -formal` and `sat -prove-asserts -seq 16 -verify` prove the
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_formal_clockgateff_0(
        (clk_i, ena_i, enb_i, enc_i): (bool, bool, bool, bool),
        (d_0_i, d_1_i): (bool, bool),
        (en_latched, clk_o_before): (bool, bool),
        (d_0_o, d_1_o, d_2_o): (bool, bool, bool),
        mem: [bool; 4],
        counter: u8,
    ) -> ((bool, bool), (bool, bool, bool), [bool; 4], u8) {
        let en_latched = if !clk_i { ena_i | enb_i } else { en_latched };
        let clk_o = en_latched & clk_i;
        let mut outputs = (d_0_o, d_1_o, d_2_o);
        let mut memory = mem;
        let mut next_counter = counter & 0b11;
        if clk_o && !clk_o_before {
            let index = usize::from(counter & 0b11);
            outputs.0 = d_0_i;
            if enc_i {
                outputs.1 = d_1_i;
            }
            next_counter = counter.wrapping_add(1) & 0b11;
            memory[index] = !mem[index];
            outputs.2 = !mem[index];
        }
        ((en_latched, clk_o), outputs, memory, next_counter)
    }

    holds!(peepopt_formal_clockgateff_0 => [Verilog]);
};

/// `various/clk2fflogic_effects.sh` over `various/clk2fflogic_effects.sv`,
/// the design `top`: the global clock `gclk` toggles `clk`, and on `posedge
/// clk` the 6-bit `counter` counts up from 0 while the blocking `eff_3_trg =
/// 32'b10101010101010101010101010101010 >> counter` and the nonblocking
/// `eff_3_en` and `eff_3_a` follow their 32-bit patterns; on `posedge
/// eff_3_trg` where `eff_3_en` holds, `eff3: assert(eff_3_a)` checks the
/// values of the edge before. Each `$display` reads as nothing. `sim -q -n
/// 32`, `clk2fflogic` with `sim` and Icarus Verilog log the same effects, the
/// assertion failing at `counter` 3 and 11 (`logger -nowarn ^Assertion`):
/// the design breaks.
const _: () = {
    const EFF_3_TRG: u32 = 0b10101010101010101010101010101010;
    const EFF_3_EN: u32 = 0b11101110010001001110111001000100;
    const EFF_3_A: u32 = 0b11111010111110100101000001010000;

    #[inline(never)]
    fn top() {
        let mut counter = 0_u32;
        let mut eff_3_trg = false;
        let mut eff_3_en = false;
        let mut eff_3_a = false;
        while counter < 16 {
            let trg = EFF_3_TRG.checked_shr(counter).unwrap_or(0) & 1 != 0;
            if trg && !eff_3_trg && eff_3_en {
                asserted(eff_3_a);
            }
            eff_3_trg = trg;
            eff_3_en = EFF_3_EN.checked_shr(counter).unwrap_or(0) & 1 != 0;
            eff_3_a = EFF_3_A.checked_shr(counter).unwrap_or(0) & 1 != 0;
            counter = counter.wrapping_add(1) & 0x3F;
        }
    }

    breaks!(top => [Verilog]);
};

/// `various/btor_allconst.ys` and `various/btor_allseq.ys`, the design `top`:
/// on `posedge clk`, `ack <= req`, and `assert(ack & test)` over the register
/// `test` of `(* allconst *)` and of `(* allseq *)`. `write_btor` ends each
/// with `Unsupported cell type $allconst` and `$allseq`, the construct
/// standing as [`ended`] at its place: each design breaks.
const _: () = {
    #[inline(never)]
    fn allconst(req: bool, ack: bool) -> bool {
        let test = ended() & 1 != 0;
        asserted(ack & test);
        req
    }

    #[inline(never)]
    fn allseq(req: bool, ack: bool) -> bool {
        let test = ended() & 1 != 0;
        asserted(ack & test);
        req
    }

    breaks!(allconst, allseq => [Verilog]);
};

/// `various/btor_check_cells.ys` and `various/smt2_check_cells.ys`, the
/// design `counter`: the 4-bit `count` clears under `rst` and otherwise
/// counts up, and `assert property (count != 4'd15)` stands as a `$check`
/// that `chformal -lower` has left alone. `write_btor` and `write_smt2` end
/// with `Unsupported cell type $check ... before write_btor` (`write_smt2`):
/// each design breaks.
const _: () = {
    #[inline(never)]
    fn counter(rst: bool, count: u8) -> u8 {
        ended();
        if rst { 0 } else { count.wrapping_add(1) & 0xF }
    }

    #[inline(never)]
    fn counter_smt2(rst: bool, count: u8) -> u8 {
        ended();
        if rst { 0 } else { count.wrapping_add(1) & 0xF }
    }

    breaks!(counter, counter_smt2 => [Verilog]);
};

/// `various/btor_equiv_cells.ys` and `various/smt2_equiv_cells.ys`, the
/// designs `gold` and `gate`, each `ack <= req` on `posedge clk`, and their
/// `equiv_make gold gate equiv`: `write_btor` and `write_smt2` end the
/// `$equiv` cells with `Unsupported cell type $equiv`: the design breaks.
const _: () = {
    #[inline(never)]
    fn gold(req: bool) -> bool {
        req
    }

    #[inline(never)]
    fn gate(req: bool) -> bool {
        req
    }

    #[inline(never)]
    fn equiv(req: bool) -> bool {
        let merged = gold(req) == gate(req);
        ended();
        merged
    }

    holds!(gold, gate => [Verilog]);
    breaks!(equiv => [Verilog]);
};

/// `various/btor_fair_cells.ys`, `various/btor_live_cells.ys`,
/// `various/smt2_fair_cells.ys` and `various/smt2_live_cells.ys`, the design
/// `top`: on `posedge clk`, `ack <= req`, beside `assume property
/// (s_eventually ack)` (a `$fair`) and `assert property (s_eventually ack)` (a
/// `$live`). `write_btor` and `write_smt2` end each with `Unsupported cell
/// type $fair` and `$live`: each design breaks.
const _: () = {
    #[inline(never)]
    fn fair(req: bool) -> bool {
        ended();
        req
    }

    #[inline(never)]
    fn live(req: bool) -> bool {
        ended();
        req
    }

    breaks!(fair, live => [Verilog]);
};

/// `various/btor_zero_width.ys`, the design `top` under `read_verilog -sv
/// -nomem2reg`: the one-entry memory `mem [0:0]` of 8 bits, whose address
/// takes zero bits, takes `d` on `posedge clk` where `en` holds, and `q =
/// mem[0]`. `memory -nomap` leaves one `$mem_v2` and `memory_map` one `$eq` of
/// `A_WIDTH=0`, and `write_btor` writes neither `bitvec 0` nor `-1`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(en: bool, d: u8, mem: [u8; 1]) -> ([u8; 1], u8) {
        let mut next = mem;
        if en {
            next[0] = d;
        }
        (next, mem[0])
    }

    holds!(top => [Verilog]);
};

/// `various/aiger_dff.ys`, the design `top` under `read_verilog -icells`: the
/// `$_DFF_N_` `dffn` takes `d` on the falling edge of `clk` and answers `q`.
/// `write_aiger -zinit -ywmap` writes a map that names `negedge`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, q: bool) -> (bool, bool) {
        (d, q)
    }

    holds!(top => [Verilog]);
};

/// `various/xaiger.ys`, the design `top`: the instance `bb` of the module
/// `bb` (`p = 1`), which `blackbox bb` empties, connects no port, and the
/// output `c` stays undriven, zero. `hierarchy` and `write_xaiger` run
/// through: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        let _ = (a, b);
        false
    }

    holds!(top => [Verilog]);
};

/// `various/aiger2.ys`, the first design `test` under `read_verilog -icells`:
/// one instance of each fine-grained gate cell, `$_BUF_`, `$_NOT_`, `$_AND_`,
/// `$_NAND_`, `$_OR_`, `$_NOR_`, `$_XOR_`, `$_XNOR_`, `$_ANDNOT_`,
/// `$_ORNOT_`, `$_MUX_`, `$_NMUX_`, `$_AOI3_`, `$_OAI3_`, `$_AOI4_` and
/// `$_OAI4_`, its ports exposed (`expose -input`, `expose`). `write_aiger2`,
/// `read_aiger -module_name test`, which leaves `$_AND_` and `$_NOT_` alone,
/// and `miter -equiv -make_outcmp` with `sat -verify -prove trigger 0` prove
/// the round trip: the design holds.
const _: () = {
    #[inline(never)]
    fn test(
        ay: [bool; 2],
        aby: [(bool, bool); 8],
        saby: [(bool, bool, bool); 2],
        abcy: [(bool, bool, bool); 2],
        abcdy: [(bool, bool, bool, bool); 2],
    ) -> ([bool; 2], [bool; 8], [bool; 2], [bool; 2], [bool; 2]) {
        let unary = [ay[0], !ay[1]];
        let (and, nand, or, nor) = (aby[0], aby[1], aby[2], aby[3]);
        let (xor, xnor, andnot, ornot) = (aby[4], aby[5], aby[6], aby[7]);
        let binary = [
            and.0 & and.1,
            !(nand.0 & nand.1),
            or.0 | or.1,
            !(nor.0 | nor.1),
            xor.0 ^ xor.1,
            !(xor_n(xnor)),
            andnot.0 & !andnot.1,
            ornot.0 | !ornot.1,
        ];
        let (mux, nmux) = (saby[0], saby[1]);
        let select = [
            if mux.2 { mux.1 } else { mux.0 },
            !(if nmux.2 { nmux.1 } else { nmux.0 }),
        ];
        let (aoi3, oai3) = (abcy[0], abcy[1]);
        let three =
            [!((aoi3.0 & aoi3.1) | aoi3.2), !((oai3.0 | oai3.1) & oai3.2)];
        let (aoi4, oai4) = (abcdy[0], abcdy[1]);
        let four = [
            !((aoi4.0 & aoi4.1) | (aoi4.2 & aoi4.3)),
            !((oai4.0 | oai4.1) & (oai4.2 | oai4.3)),
        ];
        (unary, binary, select, three, four)
    }

    #[inline(always)]
    fn xor_n((a, b): (bool, bool)) -> bool {
        a ^ b
    }

    holds!(test => [Verilog]);
};

/// `various/aiger2.ys`, the second design `test`: for each operator a pair
/// of expressions over unsigned and over signed operands of the widths the
/// macros `BIOP`, `UNOP` and `UNOP_REDUCE` give (`and` 3, 4 into 5, `or` 4, 3
/// into 2, `xor` and `xnor` 3, 3 into 3, `logic_and` 4, 3 into 1,
/// `logic_or` 3, 3 into 2, the comparisons 3, 3 into 1, `not` and the
/// reductions of 3 bits), the 4-bit `mux_y = mux_s ? mux_b : mux_a`, the
/// `$fa` and the `$bwmux` of `WIDTH 2`. Each pair stands as one body under
/// the name of its macro argument. `splitnets -ports`, `write_aiger2`,
/// `read_aiger` and the miter prove the round trip: the design holds.
const _: () = {
    #[inline(always)]
    fn ext(value: u8, width: u32, signed: bool) -> u64 {
        if signed {
            sext(u64::from(value), width)
        } else {
            low(u64::from(value), width)
        }
    }

    #[inline(always)]
    fn bitwise(
        a: u8,
        b: u8,
        widths: (u32, u32, u32),
        signed: bool,
        op: fn(u64, u64) -> u64,
    ) -> u8 {
        low(
            op(ext(a, widths.0, signed), ext(b, widths.1, signed)),
            widths.2,
        ) as u8
    }

    #[inline(never)]
    fn and(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        (
            bitwise(a1, b1, (3, 4, 5), false, |a, b| a & b),
            bitwise(a2, b2, (3, 4, 5), true, |a, b| a & b),
        )
    }

    #[inline(never)]
    fn or(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        (
            bitwise(a1, b1, (4, 3, 2), false, |a, b| a | b),
            bitwise(a2, b2, (4, 3, 2), true, |a, b| a | b),
        )
    }

    #[inline(never)]
    fn xor(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        (
            bitwise(a1, b1, (3, 3, 3), false, |a, b| a ^ b),
            bitwise(a2, b2, (3, 3, 3), true, |a, b| a ^ b),
        )
    }

    #[inline(never)]
    fn xnor(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        (
            bitwise(a1, b1, (3, 3, 3), false, |a, b| !(a ^ b)),
            bitwise(a2, b2, (3, 3, 3), true, |a, b| !(a ^ b)),
        )
    }

    #[inline(never)]
    fn logic_and(a1: u8, b1: u8, a2: u8, b2: u8) -> (bool, bool) {
        (
            low(u64::from(a1), 4) != 0 && low(u64::from(b1), 3) != 0,
            low(u64::from(a2), 4) != 0 && low(u64::from(b2), 3) != 0,
        )
    }

    #[inline(never)]
    fn logic_or(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        (
            u8::from(low(u64::from(a1), 3) != 0 || low(u64::from(b1), 3) != 0),
            u8::from(low(u64::from(a2), 3) != 0 || low(u64::from(b2), 3) != 0),
        )
    }

    #[inline(always)]
    fn compare(
        a1: u8,
        b1: u8,
        a2: u8,
        b2: u8,
        op: fn(i64, i64) -> bool,
    ) -> (bool, bool) {
        let unsigned = op(
            ext(a1, 3, false).cast_signed(),
            ext(b1, 3, false).cast_signed(),
        );
        let signed = op(
            ext(a2, 3, true).cast_signed(),
            ext(b2, 3, true).cast_signed(),
        );
        (unsigned, signed)
    }

    #[inline(never)]
    fn eq(a1: u8, b1: u8, a2: u8, b2: u8) -> (bool, bool) {
        compare(a1, b1, a2, b2, |a, b| a == b)
    }

    #[inline(never)]
    fn ne(a1: u8, b1: u8, a2: u8, b2: u8) -> (bool, bool) {
        compare(a1, b1, a2, b2, |a, b| a != b)
    }

    #[inline(never)]
    fn lt(a1: u8, b1: u8, a2: u8, b2: u8) -> (bool, bool) {
        compare(a1, b1, a2, b2, |a, b| a < b)
    }

    #[inline(never)]
    fn le(a1: u8, b1: u8, a2: u8, b2: u8) -> (bool, bool) {
        compare(a1, b1, a2, b2, |a, b| a <= b)
    }

    #[inline(never)]
    fn gt(a1: u8, b1: u8, a2: u8, b2: u8) -> (bool, bool) {
        compare(a1, b1, a2, b2, |a, b| a > b)
    }

    #[inline(never)]
    fn ge(a1: u8, b1: u8, a2: u8, b2: u8) -> (bool, bool) {
        compare(a1, b1, a2, b2, |a, b| a >= b)
    }

    #[inline(never)]
    fn not(a1: u8, a2: u8) -> (u8, u8) {
        (!a1 & 0b111, !a2 & 0b111)
    }

    #[inline(never)]
    fn logic_not(a1: u8, a2: u8) -> (bool, bool) {
        (a1 & 0b111 == 0, a2 & 0b111 == 0)
    }

    #[inline(never)]
    fn reduce_and(a1: u8, a2: u8) -> (bool, bool) {
        (a1 & 0b111 == 0b111, a2 & 0b111 == 0b111)
    }

    #[inline(never)]
    fn reduce_or(a1: u8, a2: u8) -> (bool, bool) {
        (a1 & 0b111 != 0, a2 & 0b111 != 0)
    }

    #[inline(never)]
    fn reduce_xor(a1: u8, a2: u8) -> (bool, bool) {
        (
            (a1 & 0b111).count_ones() & 1 != 0,
            (a2 & 0b111).count_ones() & 1 != 0,
        )
    }

    #[inline(never)]
    fn reduce_xnor(a1: u8, a2: u8) -> (bool, bool) {
        (
            (a1 & 0b111).count_ones() & 1 == 0,
            (a2 & 0b111).count_ones() & 1 == 0,
        )
    }

    #[inline(never)]
    fn mux(mux_a: u8, mux_b: u8, mux_s: u8) -> u8 {
        if mux_s & 0xF != 0 {
            mux_b & 0xF
        } else {
            mux_a & 0xF
        }
    }

    #[inline(never)]
    fn fa(fa_a: u8, fa_b: u8, fa_c: u8) -> (u8, u8) {
        let t1 = fa_a ^ fa_b;
        let t2 = fa_a & fa_b;
        let t3 = fa_c & t1;
        ((t2 | t3) & 0b11, (t1 ^ fa_c) & 0b11)
    }

    #[inline(never)]
    fn bwmux(bwmux_a: u8, bwmux_b: u8, bwmux_s: u8) -> u8 {
        ((bwmux_a & !bwmux_s) | (bwmux_b & bwmux_s)) & 0b11
    }

    holds!(
        logic_and,
        logic_or,
        not,
        logic_not,
        reduce_and,
        reduce_or,
        reduce_xor,
        reduce_xnor,
        mux,
        fa,
        bwmux,
        => [Verilog]
    );
    pending!(and, or, xor, xnor, eq, ne, lt, le, gt, ge => [Verilog]);
};

/// `various/aiger2.ys`, the third design `test`: `submodule2` answers `y1 =
/// ~a`, `submodule1` answers `y1 = a + 1` and `y2 = a + 2`, all over 3 bits,
/// and `test` chains `s1` (`m1 = ~a`), `s2` (`y1 = m1 + 1`, `m2 = m1 + 2`) and
/// `s3` (`y2 = ~m2`). `flatten`, `techmap submodule1`, `write_aiger2
/// -flatten`, `read_aiger` and the miter prove the round trip: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn submodule1(a: u8) -> (u8, u8) {
        (a.wrapping_add(1) & 0b111, a.wrapping_add(2) & 0b111)
    }

    #[inline(never)]
    fn submodule2(a: u8) -> u8 {
        !a & 0b111
    }

    #[inline(never)]
    fn test(a: u8) -> (u8, u8) {
        let m1 = submodule2(a);
        let (y1, m2) = submodule1(m1);
        (y1, submodule2(m2))
    }

    holds!(submodule1, submodule2, test => [Verilog]);
};

/// `various/aiger2.ys`, the fourth design `test`: the `$pmux` of `S_WIDTH 2`
/// and `WIDTH 2` answers `pmux_a` for `pmux_s = 2'b00`, the low two bits of
/// `pmux_b` for `2'b01`, its high two bits for `2'b10`, and `x`, zero, where
/// both select bits hold. `write_aiger2`, `read_aiger`, `equiv_make`,
/// `equiv_induct -undef` and `equiv_status -assert` prove the round trip:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn test(pmux_a: u8, pmux_b: u8, pmux_s: u8) -> u8 {
        match pmux_s & 0b11 {
            0b00 => pmux_a & 0b11,
            0b01 => pmux_b & 0b11,
            0b10 => (pmux_b >> 2) & 0b11,
            _ => 0,
        }
    }

    holds!(test => [Verilog]);
};

/// `various/aiger2.ys`, the fifth design `top`: `sm2` answers the 2-bit `y =
/// a + 1`; `sm1` answers `y[2:1]` through `sm2` over `a[1:0]` and `y[0] =
/// !a[2]`; `top` answers `y[2:0]` through `sm1` over `a[2:0]` and `y[4:3]`
/// through `sm2` over `a[4:3]`. `prep -top top`, `techmap t:$add`,
/// `write_aiger2 -flatten`, `read_aiger -module_name gate` and the miter
/// prove the round trip: the design holds.
const _: () = {
    #[inline(never)]
    fn sm2(a: u8) -> u8 {
        a.wrapping_add(1) & 0b11
    }

    #[inline(never)]
    fn sm1(a: u8) -> u8 {
        (sm2(a & 0b11) << 1) | u8::from(a & 0b100 == 0)
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        (sm2((a >> 3) & 0b11) << 3) | sm1(a & 0b111)
    }

    holds!(sm2, sm1, top => [Verilog]);
};

/// `various/aiger2.ys`, the sixth design `test`: the pairs of the shifts and
/// products of `BIOP` (`shl` 3, 6 into 6, `shr` 6, 6 into 3, `sshl` 3, 6 into
/// 6, `sshr` 6, 6 into 3, `eqx` and `nex` 3, 4 into 1, `mul` 3, 4 into 6,
/// `mul_trunc` 4, 4 into 3), each pair once over unsigned and once over signed
/// operands, and the `$shift` cells `shift1` (`A_WIDTH 6`, `B_WIDTH 4`,
/// `Y_WIDTH 3`), `shift2` (signed `A` of 3 bits, `Y_WIDTH 6`), `shift3`
/// (signed `B` of 7 bits) and `shift4` (both signed). The round trip through
/// `write_aiger2` and `read_aiger` and the miter pass: the design holds.
const _: () = {
    #[inline(always)]
    fn ext(value: u8, width: u32, signed: bool) -> u64 {
        if signed {
            sext(u64::from(value), width)
        } else {
            low(u64::from(value), width)
        }
    }

    #[inline(always)]
    fn left(value: u64, amount: u64) -> u64 {
        value.checked_shl(amount as u32).unwrap_or(0)
    }

    #[inline(always)]
    fn right(value: u64, amount: u64) -> u64 {
        value.checked_shr(amount as u32).unwrap_or(0)
    }

    #[inline(always)]
    fn shift(a: u64, b: u8, b_width: u32, b_signed: bool, width: u32) -> u64 {
        let amount = ext(b, b_width, b_signed).cast_signed();
        let shifted = if amount < 0 {
            left(a, low(amount.wrapping_neg().cast_unsigned(), b_width))
        } else {
            right(low(a, width), amount.cast_unsigned())
        };
        low(shifted, width)
    }

    #[inline(never)]
    fn shl(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        let y1 = low(left(ext(a1, 3, false), low(u64::from(b1), 6)), 6);
        let y2 = low(left(ext(a2, 3, true), low(u64::from(b2), 6)), 6);
        (y1 as u8, y2 as u8)
    }

    #[inline(never)]
    fn shr(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        let y1 = low(right(ext(a1, 6, false), low(u64::from(b1), 6)), 3);
        let y2 = low(right(low(ext(a2, 6, true), 6), low(u64::from(b2), 6)), 3);
        (y1 as u8, y2 as u8)
    }

    #[inline(never)]
    fn sshl(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        let y1 = low(left(ext(a1, 3, false), low(u64::from(b1), 6)), 6);
        let y2 = low(left(ext(a2, 3, true), low(u64::from(b2), 6)), 6);
        (y1 as u8, y2 as u8)
    }

    #[inline(never)]
    fn sshr(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        let y1 = low(right(ext(a1, 6, false), low(u64::from(b1), 6)), 3);
        let amount = low(u64::from(b2), 6);
        let amount = if amount > 63 { 63 } else { amount as u32 };
        let y2 = low(
            ext(a2, 6, true)
                .cast_signed()
                .wrapping_shr(amount)
                .cast_unsigned(),
            3,
        );
        (y1 as u8, y2 as u8)
    }

    #[inline(never)]
    fn eqx(a1: u8, b1: u8, a2: u8, b2: u8) -> (bool, bool) {
        (
            ext(a1, 3, false) == ext(b1, 4, false),
            ext(a2, 3, true) == ext(b2, 4, true),
        )
    }

    #[inline(never)]
    fn nex(a1: u8, b1: u8, a2: u8, b2: u8) -> (bool, bool) {
        (
            ext(a1, 3, false) != ext(b1, 4, false),
            ext(a2, 3, true) != ext(b2, 4, true),
        )
    }

    #[inline(never)]
    fn mul(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        let y1 = low(ext(a1, 3, false).wrapping_mul(ext(b1, 4, false)), 6);
        let y2 = low(ext(a2, 3, true).wrapping_mul(ext(b2, 4, true)), 6);
        (y1 as u8, y2 as u8)
    }

    #[inline(never)]
    fn mul_trunc(a1: u8, b1: u8, a2: u8, b2: u8) -> (u8, u8) {
        let y1 = low(ext(a1, 4, false).wrapping_mul(ext(b1, 4, false)), 3);
        let y2 = low(ext(a2, 4, true).wrapping_mul(ext(b2, 4, true)), 3);
        (y1 as u8, y2 as u8)
    }

    #[inline(never)]
    fn shift1(shift1_a: u8, shift1_b: u8) -> u8 {
        low(shift(ext(shift1_a, 6, false), shift1_b, 4, false, 6), 3) as u8
    }

    #[inline(never)]
    fn shift2(shift2_a: u8, shift2_b: u8) -> u8 {
        shift(low(ext(shift2_a, 3, true), 6), shift2_b, 4, false, 6) as u8
    }

    #[inline(never)]
    fn shift3(shift3_a: u8, shift3_b: u8) -> u8 {
        low(shift(ext(shift3_a, 6, false), shift3_b, 7, true, 6), 3) as u8
    }

    #[inline(never)]
    fn shift4(shift4_a: u8, shift4_b: u8) -> u8 {
        shift(low(ext(shift4_a, 3, true), 6), shift4_b, 7, true, 6) as u8
    }

    holds!(
        shl, shr, sshl, sshr, eqx, nex, mul, mul_trunc, shift1, shift2, shift3,
        shift4 => [Verilog]
    );
};

/// `various/aiger2.ys`, the seventh design `test`: the `$shiftx` cells
/// `shiftx1` (`A_WIDTH 6`, signed `B` of 7 bits, `Y_WIDTH 3`) and `shiftx2`
/// (unsigned `B` of 3 bits), each answering `A[B +: 3]` with every bit
/// outside `A` read `x`, zero. The round trip with `equiv_induct -undef` and
/// `equiv_status -assert` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn shiftx1(shiftx1_a: u8, shiftx1_b: u8) -> u8 {
        let a = u64::from(shiftx1_a & 0x3F);
        let amount = sext(u64::from(shiftx1_b), 7).cast_signed();
        let shifted = if amount < 0 {
            a.checked_shl(amount.unsigned_abs() as u32).unwrap_or(0)
        } else {
            a.checked_shr(amount as u32).unwrap_or(0)
        };
        (shifted & 0b111) as u8
    }

    #[inline(never)]
    fn shiftx2(shiftx2_a: u8, shiftx2_b: u8) -> u8 {
        let a = shiftx2_a & 0x3F;
        (a.checked_shr(u32::from(shiftx2_b & 0b111)).unwrap_or(0)) & 0b111
    }

    holds!(shiftx1, shiftx2 => [Verilog]);
};

/// `various/lcov.ys`, the design `top` of `various/lcov.v` under
/// `read_verilog -formal`: `ab_sum = a + b`, the cones `cone1_1 = ab_sum ^
/// {4{c[1:0]}}`, `cone1_2 = (a & b) | {4{c[3:2]}}`, `cone2_1 = (ab_sum << 1) |
/// (a >> 2)` and `cone2_2 = (b ^ {4{c[2:0]}}) & 8'hAA` over 8 bits; on
/// `posedge clk or posedge rst`, `reg1` and `reg2` reset to `8'h00` and
/// `8'hFF` and otherwise, where `en` holds, take `cone1_1 + cone1_2` and
/// `cone1_2 - cone1_1`, and `reg3` resets to `8'h0F` and otherwise takes
/// `cone2_1 ^ cone2_2 ^ reg1[7:0]`; `out1 = cone1_3 | (reg1 ^ 8'hA5)` of
/// `cone1_3 = reg1 & ~a[0]` and `out2 = cone2_3 & (reg3 | 8'h5A)` of `cone2_3
/// = reg3 | (reg2 ^ 8'h55)`. `chformal -lower` and `linecoverage -lcov` write
/// the lines of the cone of the `$assert` of `out1 == 8'h42` and of the
/// outputs, which `lcov.gold` holds; the script proves no assertion, so the
/// check reads as nothing: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        rst: bool,
        (a, b, c): (u8, u8, u8),
        en: bool,
        (reg1, reg2, reg3): (u8, u8, u8),
    ) -> ((u8, u8, u8), u8, u8) {
        let c = c & 0xF;
        let ab_sum = a.wrapping_add(b);
        let c10 = c & 0b11;
        let cone1_1 = ab_sum ^ (c10 << 6 | c10 << 4 | c10 << 2 | c10);
        let c32 = (c >> 2) & 0b11;
        let cone1_2 = (a & b) | (c32 << 6 | c32 << 4 | c32 << 2 | c32);
        let (next1, next2) = if rst {
            (0x00, 0xFF)
        } else if en {
            (cone1_1.wrapping_add(cone1_2), cone1_2.wrapping_sub(cone1_1))
        } else {
            (reg1, reg2)
        };
        let cone2_1 = (ab_sum << 1) | (a >> 2);
        let c20 = u16::from(c & 0b111);
        let replicated = (c20 << 9 | c20 << 6 | c20 << 3 | c20) as u8;
        let cone2_2 = (b ^ replicated) & 0xAA;
        let next3 = if rst { 0x0F } else { cone2_1 ^ cone2_2 ^ reg1 };
        let cone1_3 = reg1 & !(a & 1);
        let cone2_3 = reg3 | (reg2 ^ 0x55);
        let out1 = cone1_3 | (reg1 ^ 0xA5);
        let out2 = cone2_3 & (reg3 | 0x5A);
        ((next1, next2, next3), out1, out2)
    }

    holds!(top => [Verilog]);
};

/// `various/setundef.ys`, the design `top` of `various/setundef.sv`: the
/// instance `foo` of `a = 2'b0x` answers `o = a`, and `always_comb assert(o
/// == 2'b00)`. `setundef -zero -params` turns `a` into `2'b00`, and
/// `hierarchy`, `flatten`, `proc`, `async2sync` and `sat -seq 5
/// -prove-asserts` prove the assertion: the design holds.
const _: () = {
    const A: u8 = 0b00;

    #[inline(never)]
    fn foo() -> u8 {
        A
    }

    #[inline(never)]
    fn top() -> u8 {
        let o = foo();
        asserted(o == 0b00);
        o
    }

    holds!(foo, top => [Verilog]);
};

/// `various/setundef_selection.ys`, the design `test`, no port: `a = 1'bx`
/// and `b = 1'bx`. `setundef -zero w:a` turns `a` alone into `0`, so `sat
/// -prove a 0` passes; `b` keeps its `x` bit, which `sat -enable_undef -prove
/// b 0` reads, and the proof fails as `-falsify` expects: `test_a` holds and
/// `test_b` breaks.
const _: () = {
    #[inline(never)]
    fn test_a() {
        let a = false;
        asserted(!a);
    }

    #[inline(never)]
    fn test_b() {
        let (ones, unknown) = (false, true);
        asserted(!ones && !unknown);
    }

    holds!(test_a => [Verilog]);
    breaks!(test_b => [Verilog]);
};

/// `various/setundef_selection.ys`, the design `test` of
/// `various/setundef_selection_undriven.v`, no port: the undriven wires `a`
/// and `b`. `setundef -undriven -zero w:b` drives `b` with `0`, so `sat
/// -prove b 0` passes; `a` stays undriven, a free value, and `sat
/// -enable_undef -prove a 0` fails as `-falsify` expects: `test_undriven_b`
/// holds and `test_undriven_a` breaks.
const _: () = {
    #[inline(never)]
    fn test_undriven_b() {
        let b = false;
        asserted(!b);
    }

    #[inline(never)]
    fn test_undriven_a(a: bool) {
        asserted(!a);
    }

    holds!(test_undriven_b => [Verilog]);
    breaks!(test_undriven_a => [Verilog]);
};

/// `various/setundef_selection.ys`, the RTLIL design `test` of
/// `various/setundef_selection_ff.il`, read twice: the `$dff` cells `myff_a`
/// and `myff_b` each clock their own output back, `a <= a` and `b <= b`.
/// `setundef -init -zero c:myff_a` and `setundef -init -zero w:a` give `a`
/// alone an `init`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool, b: bool) -> (bool, bool, bool, bool) {
        (a, b, a, b)
    }

    holds!(test => [Verilog]);
};

/// `verific/chformal.ys`, the design `top` read through `verific -formal`:
/// on `posedge clk`, `a_q <= a` and `en_q <= en` from `'0`, and the clocked
/// check `if (en_q) assert(a_q)`. `prep` leaves one `$assert`; `chformal
/// -assert2assume`, `-assume2assert` and `-assert2cover` change its flavor
/// (one `$assume`, `$assert`, `$cover`), `async2sync` and `chformal -lower`
/// keep one `$assert`, and the two flows of `chformal -assert2assume`,
/// `async2sync`, `chformal -lower` and `chformal -assume -early` in either
/// order, with `expose -evert` over the assumptions, give the same design
/// (`miter -equiv -flatten -make_assert` with `sat -verify -prove-asserts
/// -tempinduct`); the check reads as the assumption both flows make of it,
/// which ends the run: the design holds.
const _: () = {
    #[inline(always)]
    fn top(a: bool, en: bool) -> (bool, bool) {
        (a, en)
    }

    #[inline(never)]
    fn chformal(inputs: [(bool, bool); 4]) {
        let mut gold = (false, false);
        let mut gate = (false, false);
        let mut step = 0;
        while step < 4 {
            if gold.1 && !gold.0 {
                return;
            }
            asserted(gold == gate);
            gold = top(inputs[step].0, inputs[step].1);
            gate = top(inputs[step].0, inputs[step].1);
            step += 1;
        }
    }

    holds!(chformal => [Verilog]);
};

/// `verific/clocking.ys`, the design `test` read through `read -sv`: the
/// immediate `assert(foo)` of `always @(*)`. `verific -import test` and
/// `prep` leave one `$assert` (`select -assert-count 1 t:$assert`); the
/// script counts the cell alone, so the assertion stands as a cell the run
/// leaves unchecked: the design holds.
const _: () = {
    #[inline(never)]
    fn clocking(foo: bool) {
        let _ = foo;
    }

    holds!(clocking => [Verilog]);
};

/// `verific/sva_no_continue_on_err.ys`, the design `top`: `prop_unsupported:
/// assert property (@(posedge clk) a ##1 @(posedge b) ##1 a)` clocks its
/// sequence by `clk` and by `b`. `verific -import top` ends with `Mixed
/// clocking is currently not supported` (`logger -expect error`): the design
/// breaks.
const _: () = {
    #[inline(never)]
    fn sva_no_continue_on_err(a: bool, b: bool) {
        let _ = (a, b);
        ended();
    }

    breaks!(sva_no_continue_on_err => [Verilog]);
};

/// `verific/sva_continue_on_err.ys`, the design `top`: `prop_supported`
/// (`a ##1 b |=> b`), `prop_unsupported1` (`a ##1 b #=# b`),
/// `prop_unsupported2` (`a ##1 @(posedge b) ##1 a`) and `prop_unsupported3`
/// (the sequence `local_var_seq`, which assigns its local `v`). `verific
/// -import -sva-continue-on-err top` warns for each of the three and marks
/// their `$assert` cells `unsupported_sva` (four `$assert`, three marked),
/// and `hierarchy -smtcheck -top top` ends with `uses unsupported SVA
/// constructs.` (`logger -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn sva_continue_on_err(a: bool, b: bool) {
        let _ = (a, b);
        ended();
    }

    breaks!(sva_continue_on_err => [Verilog]);
};

/// `verific/sva_continue_on_err_explosion.ys`, the design `top`:
/// `prop_supported1` (`a ##1 b |=> b`), `prop_exploding`, the conjunction of
/// `(a [*7] ##1 b) [*11]`, `(a [*11] ##1 b) [*7]`, `(a [*13] ##1 b) [*5]`
/// and `(a [*5] ##1 b) [*13]`, and `prop_supported2` (`a [*5] ##1 b |=> b`).
/// `verific -import -sva-continue-on-err top` warns `Stopping to prevent
/// exponential design size explosion.` and marks the `$assert` of
/// `prop_exploding` `unsupported_sva` (three `$assert`), and `hierarchy
/// -smtcheck -top top` ends with `uses unsupported SVA constructs.` (`logger
/// -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn sva_continue_on_err_explosion(a: bool, b: bool) {
        let _ = (a, b);
        ended();
    }

    breaks!(sva_continue_on_err_explosion => [Verilog]);
};
