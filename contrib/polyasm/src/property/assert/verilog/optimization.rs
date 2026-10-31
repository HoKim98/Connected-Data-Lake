//! Optimizations: the netlist rewrites of `opt` and its passes (`opt_expr`,
//! `opt_clean`, `opt_merge`, `opt_muxtree`, `opt_reduce`, `opt_dff`,
//! `opt_share`, `opt_lut`, `opt_mem`, `opt_balance_tree`, `opt -hier`), of
//! `peepopt`, `share` and `wreduce`, each design the rows the machine spells
//! for the netlist before the rewrite, which the rewrite keeps.
//!
//! The family gathers, below `tests`:
//!
//! - `opt/opt_lut.ys`, `opt/opt_lut_elim.ys`, `opt/opt_lut_port.ys`,
//!   `opt/opt_lut_ins.ys`: the `$lut` designs of `opt/opt_lut.v`,
//!   `opt/opt_lut_elim.il`, `opt/opt_lut_port.il` and the script.
//! - `opt/opt_expr.ys`, `opt/opt_expr_alu.ys`, `opt/opt_expr_and.ys`,
//!   `opt/opt_expr_or.ys`, `opt/opt_expr_xor.ys`, `opt/opt_expr_xnor.ys`,
//!   `opt/opt_expr_cmp.ys`, `opt/opt_expr_combined_assign.ys`,
//!   `opt/opt_expr_consumex.ys`, `opt/opt_expr_constconn.ys`,
//!   `opt/opt_expr_divmod_pow2_narrow.ys`, `opt/opt_expr_more.ys`,
//!   `opt/opt_expr_mux_undef.ys`, `opt/opt_expr_shift.ys`,
//!   `opt/opt_expr_shr_int_max.ys`, `opt/opt_expr_sub_not.ys`,
//!   `opt/opt_pow.ys`, `opt/pow_assoc.ys`: every design of each script
//!   (`opt/opt_expr_cmp.v`, `opt/opt_expr_constconn.v`).
//! - `opt/opt_clean_buf_z.ys`, `opt/opt_clean_init.ys`,
//!   `opt/opt_clean_init_const.ys`, `opt/opt_clean_mem.ys`,
//!   `opt/opt_clean_standalone_wires.ys`: their designs.
//! - `opt/opt_merge_basic.ys`, `opt/opt_merge_init.ys`,
//!   `opt/opt_merge_keep.ys`, `opt/opt_merge_properties.ys`: every design of
//!   each script.
//! - `opt/opt_muxtree_port_reconverge.ys`, `opt/opt_reduce_andor.ys`,
//!   `opt/opt_reduce_bmux.ys`, `opt/opt_reduce_demux.ys`,
//!   `opt/opt_reduce_pmux.ys`: every design of each script.
//! - `opt/opt_dff_arst.ys`, `opt/opt_dff_clk.ys`, `opt/opt_dff_const.ys`,
//!   `opt/opt_dff_const_nosat.ys`, `opt/opt_dff_dffmux.ys`,
//!   `opt/opt_dff_en.ys`, `opt/opt_dff_eqbits.ys`, `opt/opt_dff_gate_en.ys`,
//!   `opt/opt_dff_mux.ys`, `opt/opt_dff_qd.ys`, `opt/opt_dff_sat_const.ys`,
//!   `opt/opt_dff_sat_effort.ys`, `opt/opt_dff-simplify.ys`,
//!   `opt/opt_dff_sr.ys`, `opt/opt_dff_srst.ys`, `opt/opt_rmdff.ys`,
//!   `opt/opt_rmdff_sat.ys`: every design of each script
//!   (`opt/opt_dff_eqbits_small.sv`, `opt/opt_dff_eqbits_large.sv`,
//!   `opt/opt_dff-simplify.il`, `opt/opt_rmdff.v`, `opt/opt_rmdff_sat.v`).
//! - `opt/opt_share_add_sub.ys`, `opt/opt_share_cat.ys`,
//!   `opt/opt_share_cat_multiuser.ys`, `opt/opt_share_diff_port_widths.ys`,
//!   `opt/opt_share_extend.ys`, `opt/opt_share_large_pmux_cat.ys`,
//!   `opt/opt_share_large_pmux_cat_multipart.ys`,
//!   `opt/opt_share_large_pmux_multipart.ys`,
//!   `opt/opt_share_large_pmux_part.ys`, `opt/opt_share_mux_tree.ys`,
//!   `opt/opt_share_bug2334.ys`, `opt/opt_share_bug2335.ys`,
//!   `opt/opt_share_bug2336.ys`, `opt/opt_share_bug2538.ys`,
//!   `opt/share_sat_effort.ys`: their designs (`opt/opt_share_*.v`).
//! - `opt/opt_mem_feedback.ys`, `opt/opt_mem_priority.ys`,
//!   `opt/memory_bmux2rom.ys`, `opt/memory_dff_trans.ys`,
//!   `opt/memory_map_offset.ys`: every design of each script.
//! - `opt/opt_balance_tree.ys`: its 32 designs `top`.
//! - `opt/opt_hier.tcl`: `top` of `opt/opt_hier_simple1.v`,
//!   `opt/opt_hier_simple2.v`, `opt/opt_hier_unconnected.v` and
//!   `opt/opt_hier_test1.v`.
//! - `opt/bug1525.ys`, `opt/bug1758.ys`, `opt/bug1793.ys`, `opt/bug1854.ys`,
//!   `opt/bug2010.ys`, `opt/bug2221.ys`, `opt/bug2311.ys`, `opt/bug2318.ys`,
//!   `opt/bug2623.ys`, `opt/bug2765.ys`, `opt/bug2766.ys`, `opt/bug2824.ys`,
//!   `opt/bug2920.ys`, `opt/bug3047.ys`, `opt/bug3117.ys`, `opt/bug3848.ys`,
//!   `opt/bug3867.ys`, `opt/bug4413.ys`, `opt/bug4610.ys`, `opt/bug5164.ys`,
//!   `opt/bug5398.ys`, `opt/bug6089.ys`: every design of each script.
//! - `various/wreduce.ys` and `various/wreduce2.ys`: their designs.
//! - `various/optbarriers.ys`, `various/bufnorm_opt_clean.ys`,
//!   `various/peepopt.ys`, `various/peepopt_formal.ys`, `various/muxcover.ys`,
//!   `various/muxcover_index.ys`, `various/muxcover_loop.ys`,
//!   `various/muxpack_wide_y.ys`, `various/pmgen_reduce.ys`,
//!   `various/celledges_shift.ys`, `various/shregmap.ys`
//!   (`various/shregmap.v`), `various/deminout_unused.ys`,
//!   `various/const_shift_empty_arg.ys`: every design of each script.
//! - `various/dynamic_part_select.ys`: the nine pairs of
//!   `various/dynamic_part_select/*.v`, each design beside its `_gate` twin.
//! - `various/bug1496.ys`, `various/bug2014.ys`, `various/bug3515.ys`
//!   (`various/bug3515.v`), `various/bug3879.ys`: every design of each script.
//! - `various/barrier_opaque.ys`, `various/barrier_flatten_prep.ys`,
//!   `various/barrier_backends.ys`: every design of each script.
//!
//! A script that reads several designs under one name stands as one block
//! per design, in the order of the script.
//!
//! Each script checks the rewrite of its pass against the design before it
//! (`equiv_opt -assert`, `equiv_make` with `equiv_induct` and `equiv_status
//! -assert`, `miter -equiv` with `sat -verify`) or the cells and wires it
//! leaves (`select -assert-count`, `select -assert-none`), and every check
//! passes: each design holds, except where a block states the error Yosys
//! ends with. A cell of RTLIL reads as the operation `simlib.v` gives it: a
//! `$lut` of `WIDTH` `n` answers the bit of its `LUT` parameter that the
//! value of `A` indexes, the parameter written from its highest bit. The
//! output of a cell whose module the design leaves out (a blackbox, a cell
//! type Yosys leaves unknown) reads as an argument of the body, the value
//! that cell answers, and a `cover` statement reads as nothing.

use super::*;

/// `opt/opt_lut.ys`, the design `top` of `opt/opt_lut.v`: `o1 = (s ? 0 : a +
/// b)` over 9 bits, `o2 = (s ? a : a - b)`, `o3 = (s ? 4'b1111 : d + c)` and
/// `o4 = (s ? d : c - d)` over 3 bits, each cut to its output. `equiv_opt -map
/// +/ice40/cells_sim.v -assert synth_ice40` proves the map: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16, b: u16, c: u8, d: u8, s: bool) -> (u16, u8, u8, u8) {
        let o1 = if s { 0 } else { a.wrapping_add(b) & 0x1FF };
        let o2 = (if s { a } else { a.wrapping_sub(b) } & 0b111) as u8;
        let o3 = if s {
            0b1111 & 0b111
        } else {
            d.wrapping_add(c) & 0b111
        };
        let o4 = if s {
            d & 0b111
        } else {
            c.wrapping_sub(d) & 0b111
        };
        (o1, o2, o3, o4)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_lut_elim.ys`, the RTLIL design `test` of `opt/opt_lut_elim.il`:
/// two `$lut` cells of `WIDTH 4` over `A = { \i 3'000 }`, so `A` takes 0 or
/// 8; `LUT 16'0110100110010110` answers 0 and 1 there, `o1 = i`, and `LUT
/// 16'0110100010010110` answers 0 and 0, `o2 = 0`. `opt_lut` removes both
/// cells (`select -assert-count 0 t:$lut`): the design holds.
const _: () = {
    const LUT1: u16 = 0b0110100110010110;
    const LUT2: u16 = 0b0110100010010110;

    #[inline(never)]
    fn test(i: bool) -> (bool, bool) {
        let a = u32::from(i) << 3;
        (LUT1.wrapping_shr(a) & 1 != 0, LUT2.wrapping_shr(a) & 1 != 0)
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_lut_port.ys`, the RTLIL design `$1` of `opt/opt_lut_port.il`:
/// the `$lut` `_4_` of `LUT 4'0001` over `A = { 3'000 \_2_ }` answers `o =
/// !_2_`, and the `$lut` `_3_` of `LUT 16'0011000000000011` over `A = { \_0_
/// [3] \o 2'00 }` answers `_1_`; the ports read in the order `o` (1), `_0_`
/// (2), `_2_` (3), `_1_` (4). `opt_lut` keeps both cells (`select -assert-count
/// 2 t:$lut`): the design holds.
const _: () = {
    const LUT3: u16 = 0b0011000000000011;
    const LUT4: u16 = 0b0001;

    #[inline(never)]
    fn _1(_0_: u8, _2_: bool) -> (bool, bool) {
        let o = LUT4.wrapping_shr(u32::from(_2_)) & 1 != 0;
        let a = u32::from(_0_ >> 3 & 1) << 3 | u32::from(o) << 2;
        let _1_ = LUT3.wrapping_shr(a) & 1 != 0;
        (o, _1_)
    }

    holds!(_1 => [Verilog]);
};

/// `opt/opt_expr_cmp.ys`, the design `top` of `opt/opt_expr_cmp.v`: the 32
/// comparisons of the 4-bit `a` with the constants at either end of its range
/// and past it, `4'b0000`, `4'b1111`, `4'b0100`, `5'b10000` and `5'b10100`,
/// unsigned, and with `4'sb0000` through `$signed(a)` (`o2_1` to `o2_4`).
/// `equiv_opt -assert opt_expr -fine` proves the rewrite, which leaves no
/// `$gt`, `$ge`, `$lt` or `$le`: the design holds.
const _: () = {
    #[inline(always)]
    fn lt(lhs: i8, rhs: i8) -> bool {
        lhs < rhs
    }

    #[inline(never)]
    fn top(a: u8) -> [bool; 32] {
        let raw = a & 0xF;
        let a = raw.cast_signed();
        let s = ((raw << 4).cast_signed()) >> 4;
        [
            lt(a, 0b0000),
            !lt(a, 0b0000),
            lt(0b1111, a),
            !lt(0b1111, a),
            lt(a, 0b0000),
            !lt(a, 0b0000),
            lt(0b1111, a),
            !lt(0b1111, a),
            lt(s, 0),
            !lt(s, 0),
            lt(s, 0),
            !lt(s, 0),
            lt(a, 0b0100),
            !lt(a, 0b0100),
            lt(a, 0b0100),
            !lt(a, 0b0100),
            lt(a, 0b10000),
            !lt(0b10000, a),
            lt(0b10000, a),
            !lt(a, 0b10000),
            lt(a, 0b10000),
            !lt(0b10000, a),
            lt(0b10000, a),
            !lt(a, 0b10000),
            lt(a, 0b10100),
            !lt(0b10100, a),
            lt(0b10100, a),
            !lt(a, 0b10100),
            lt(a, 0b10100),
            !lt(0b10100, a),
            lt(0b10100, a),
            !lt(a, 0b10100),
        ]
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_rmdff_sat.ys`, the design `top` of `opt/opt_rmdff_sat.v`: the
/// 8-bit `cnt`, initially 0, counts up below 20 and returns to 0, so its
/// bits 5 to 7 stay 0. `prep -flatten`, `opt_dff -sat -nosdff` and
/// `simplemap` leave 5 flip-flops (`select -assert-count 5 t:$_DFF_P_`): the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(cnt: u8) -> u8 {
        if cnt < 20 { cnt.wrapping_add(1) } else { 0 }
    }

    holds!(top => [Verilog]);
};

/// `opt/bug2824.ys`, the design `top`: the `$pmux` of `WIDTH 1` and `S_WIDTH
/// 2` over `S = {I, 1'b0}`, `A = 1'b0` and `B = {I, 1'b0}` answers `B[1] = I`
/// for `I = 1` and `A = 0` for `I = 0`. `equiv_opt -assert opt_muxtree`
/// proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> bool {
        let s = u8::from(i) << 1;
        let b = u8::from(i) << 1;
        match s {
            0 => false,
            0b01 => b & 0b01 != 0,
            0b10 => b & 0b10 != 0,
            _ => false,
        }
    }

    holds!(top => [Verilog]);
};

/// `opt/bug3867.ys`, the design `test`: `o = (i >= 0)` of the signed 5-bit
/// `i` against the signed `0`, zero-extended into the 6 bits of `o`.
/// `equiv_opt -assert opt_expr -fine` proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn test(i: u8) -> u8 {
        u8::from(((i << 3).cast_signed() >> 3) >= 0)
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_constconn.ys`, the design `top` of
/// `opt/opt_expr_constconn.v`: `B = A + C` over the 8-bit wire `C = 3`;
/// `equiv_opt -assert opt_expr` proves the rewrite, which feeds the `$add`
/// the constant in place of `C`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> u8 {
        let c = 3_u8;
        a.wrapping_add(c)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_hier.tcl` over `opt/opt_hier_simple1.v`: `top` instances `m`,
/// which answers `y1 = a` and `y2 = a`, with its outputs crossed in the port
/// list of `top`. `opt -hier`, `flatten`, `equiv_make`, `equiv_induct` and
/// `equiv_status -assert` prove the rewrite against the flattened design:
/// the design holds.
const _: () = {
    #[inline(always)]
    fn m(a: bool) -> (bool, bool) {
        (a, a)
    }

    #[inline(never)]
    fn top(a: bool) -> (bool, bool) {
        let (y1, y2) = m(a);
        (y2, y1)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_hier.tcl` over `opt/opt_hier_simple2.v`: `top` instances `m`, `y
/// = i + 1` over 4 bits, with `.i(4)`, so `y = 5`. `opt -hier` and the
/// equivalence against the flattened design prove the rewrite: the design
/// holds.
const _: () = {
    #[inline(always)]
    fn m(i: u8) -> u8 {
        i.wrapping_add(1) & 0xF
    }

    #[inline(never)]
    fn top() -> u8 {
        m(4)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_hier.tcl` over `opt/opt_hier_unconnected.v`: `top` instances
/// `sub`, `y = a` and `z = a`, with `b` and `z` unconnected. `opt -hier` and
/// the equivalence against the flattened design prove the rewrite: the
/// design holds.
const _: () = {
    #[inline(always)]
    fn sub(a: bool, b: bool) -> (bool, bool) {
        let _ = b;
        (a, a)
    }

    #[inline(never)]
    fn top(x: bool) -> bool {
        let (y, _z) = sub(x, false);
        y
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_hier.tcl` over `opt/opt_hier_test1.v`: `top` instances `m` three
/// times with `a = 0`, `a = 15` and `a = {1'b1, j, j, 1'b0}`, each tying
/// `a[1]` to `a[2]`, so `y[0] = a[1] != a[2]` answers 0, `x = a[0] ^ a[3]`,
/// and the `(* blackbox *)` instance `bb1` drives `y[1]`, its value an
/// argument; `z` reduces each `y` with `&` and answers 0. `opt -hier` removes
/// `bb1` (`select -assert-none a:should_get_optimized_out`) and the
/// equivalence against the flattened design proves the rewrite: the design
/// holds.
const _: () = {
    #[inline(always)]
    fn m(a: u8, bb1_y: bool) -> (u8, bool) {
        let y0 = (a >> 1 & 1) != (a >> 2 & 1);
        let x = (a & 1) ^ (a >> 3 & 1) != 0;
        (u8::from(y0) | u8::from(bb1_y) << 1, x)
    }

    #[inline(never)]
    fn top(j: bool, bb1_y: [bool; 3]) -> (bool, u8) {
        let j = u8::from(j);
        let (y1, x0) = m(0, bb1_y[0]);
        let (y2, x1) = m(15, bb1_y[1]);
        let (y3, x2) = m(0b1000 | j << 2 | j << 1, bb1_y[2]);
        let z = (y1 == 0b11) ^ (y2 == 0b11) ^ (y3 == 0b11);
        (z, u8::from(x0) | u8::from(x1) << 1 | u8::from(x2) << 2)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_clean_init_const.ys`, the RTLIL design `top`: the wire `w` of
/// `init 1'0` connected to `1'0`; `opt_clean` runs through: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> bool {
        let w = false;
        w
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_expr_shr_int_max.ys`, the design `uut_00034`: `y = b >> ~31'b0`
/// shifts the signed 31-bit `b` by `INT_MAX`, which answers 0 in the 12 bits
/// of `y`; `opt_expr` folds it (with UBSAN `halt_on_error`): the design
/// holds.
const _: () = {
    #[inline(never)]
    fn uut_00034(b: u32) -> u16 {
        let amount = !0_u32 & 0x7FFF_FFFF;
        (low(u64::from(b), 31).checked_shr(amount).unwrap_or(0) & 0xFFF) as u16
    }

    holds!(uut_00034 => [Verilog]);
};

/// `opt/bug2010.ys`, the design `test`: `dout = n + 4'sd 4` of the signed
/// 2-bit `n` at 4 bits. `equiv_opt -assert opt -fine` proves the rewrite: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn test(n: u8) -> u8 {
        (sext(u64::from(n), 2).wrapping_add(4) & 0xF) as u8
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_clean_standalone_wires.ys`, the RTLIL design `test`: `wire_f`
/// connected to `wire_a`, which nothing drives; `opt_clean` removes both
/// wires (`select -assert-count 0 */*`): the design holds.
const _: () = {
    #[inline(never)]
    fn test() -> bool {
        let wire_a = false;
        let wire_f = wire_a;
        wire_f
    }

    holds!(test => [Verilog]);
};

/// `opt/bug2318.ys`, the design `t`: `P = A * B` over 8 bits, `SP` its signed
/// copy, `SB` the signed 4-bit `B`, and `Y = SP / SB` at 8 bits cut to the
/// signed 4 bits of `Y`, a division by zero answering `x`, zero. `equiv_opt
/// -assert peepopt` proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn t(a: u8, b: u8) -> u8 {
        let p = u16::from(a & 0xF).wrapping_mul(u16::from(b & 0xF)) as u8;
        let sp = p.cast_signed();
        let sb = ((b << 4).cast_signed()) >> 4;
        if sb == 0 {
            0
        } else {
            sp.wrapping_div(sb).cast_unsigned() & 0xF
        }
    }

    holds!(t => [Verilog]);
};

/// `opt/bug3047.ys`, the design `test`: `Y = A^B^C^D^A`; `techmap` and
/// `equiv_opt -assert extract_reduce` prove the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool, b: bool, c: bool, d: bool) -> bool {
        a ^ b ^ c ^ d ^ a
    }

    holds!(test => [Verilog]);
};

/// `opt/bug1525.ys`, the design `top`: `O = S ? (A1 & B) : (A2 & B)`;
/// `simplemap`, `opt_share` and `dump` run through: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a1: bool, a2: bool, b: bool, s: bool) -> bool {
        if s { a1 & b } else { a2 & b }
    }

    holds!(top => [Verilog]);
};

/// `opt/bug2311.ys`, the design `top`: the `$_XNOR_` of `A` with itself, 1.
/// `equiv_opt -assert opt_expr` proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> bool {
        !(a ^ a)
    }

    holds!(top => [Verilog]);
};

/// `opt/bug2623.ys`, the RTLIL design `top`: the output `a` of the cell
/// `\abc` of the unknown type `\abc`, whose port `b` meets the zero-width
/// wire `$dummy`; `opt_clean` runs through: the design holds.
const _: () = {
    #[inline(never)]
    fn top(abc_a: bool) -> bool {
        abc_a
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_expr_divmod_pow2_narrow.ys` (YosysHQ/yosys issue 6253), the
/// design `test`: `y1 = a % 4'sd4` and `y2 = a / 4'sd4` of the signed 1-bit
/// `a` at the signed 4 bits of `y1`, `-1 % 4 = -1` and `-1 / 4 = 0`, and `y3
/// = b % 8` of the signed 2-bit `b` against the signed integer `8`.
/// `equiv_opt -assert opt_expr` proves the rewrite, which leaves no `$div`
/// or `$mod`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool, b: u8) -> (u8, u8, u8) {
        let a = if a { -1_i32 } else { 0 };
        let b = i32::from(((b << 6).cast_signed()) >> 6);
        let y1 = (a.wrapping_rem(4) & 0xF) as u8;
        let y2 = (a.wrapping_div(4) & 0xF) as u8;
        let y3 = (b.wrapping_rem(8) & 0xFF) as u8;
        (y1, y2, y3)
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_reduce_andor.ys`, the design `reduce_const`: `o = |zero` of
/// `4'b0000` and `a = &ones` of `4'b1111`. `equiv_opt -assert opt_reduce`
/// proves the rewrite, which leaves no cell of `A_WIDTH=0`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn reduce_const() -> (bool, bool) {
        let zero = 0b0000_u8;
        let ones = 0b1111_u8;
        (zero != 0, ones == 0b1111)
    }

    holds!(reduce_const => [Verilog]);
};

/// `opt/bug4413.ys`, the design `top`: `shift2 = shift - 1'b1` over 2 bits,
/// 3 for `shift = 0` and 0 for `shift = 1`, and `out = data >> shift2`, the
/// low bit of the 5-bit `data` shifted. `equiv_opt -assert peepopt` proves
/// the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(shift: bool, data: u8) -> bool {
        let shift2 = u8::from(shift).wrapping_sub(1) & 0b11;
        (data & 0x1F).wrapping_shr(u32::from(shift2)) & 1 != 0
    }

    holds!(top => [Verilog]);
};

/// `opt/bug4610.ys`, the RTLIL design `top`: a `$reduce_or` of `A_WIDTH 0`
/// over `{ }` answers 0. `equiv_opt -assert opt_demorgan` proves the
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> bool {
        let a = 0_u8;
        a != 0
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_properties.ys`, the design `top`: the `always_comb`
/// process holds `label1: cover(0)` and `label2: cover(0)`; `proc`,
/// `chformal -lower`, `clean` and `opt_merge` keep both `$cover` cells
/// (`select -assert-count 2 t:$cover`): the design holds.
const _: () = {
    #[inline(never)]
    fn top() {}

    holds!(top => [Verilog]);
};

/// `opt/bug2221.ys`, the design `test`: `y = aa * bb` of `aa = {a, 4'h0}` and
/// `bb = {b, 4'h0}` over 6 bits, whose product leaves the 6 bits at zero.
/// `equiv_opt -assert opt_expr` proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8) -> u8 {
        let aa = (a & 0b11) << 4;
        let bb = (b & 0b11) << 4;
        aa.wrapping_mul(bb) & 0x3F
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_clean_buf_z.ys`, the RTLIL design `top`: the `$buf` of `WIDTH 3`
/// drives `y` from `{ 1'z \a }`; `opt_clean` removes it, leaving `y[2]`
/// undriven (`select -assert-none t:$buf`), and `sat -verify -prove y[1:0]
/// a` proves the low bits: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> u8 {
        let y = a & 0b11;
        asserted(y & 0b11 == a & 0b11);
        y
    }

    holds!(top => [Verilog]);
};

/// `opt/bug1854.ys`, the design `top`: the 16 words of 2 bits of `mem`,
/// `mem[0]` to `mem[3]` initially `2'b00` to `2'b11` and the rest without an
/// initial value, and `dout <= mem[addr]` into the 1 bit of `dout`. `prep
/// -rdff` merges the register into the read port (`select -assert-none
/// t:$dff`): the design holds.
const _: () = {
    const MEM: [u8; 16] =
        [0b00, 0b01, 0b10, 0b11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    #[inline(never)]
    fn top(addr: u8) -> bool {
        MEM[usize::from(addr & 0xF)] & 1 != 0
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_share_add_sub.ys`, the design `opt_share_test` of
/// `opt/opt_share_add_sub.v`: `res = {sel ? a + b : a - b}` over 16 bits.
/// `alumacc`, `opt`, `opt_share` and `opt_clean` merge the two operators into
/// one `$alu` (`select -assert-count 1`), and `miter -equiv -flatten
/// -ignore_gold_x` with `sat -set-def-inputs -verify -prove trigger 0` proves
/// the rewrite against the copy: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_share_test(a: u16, b: u16, sel: bool) -> u16 {
        if sel {
            a.wrapping_add(b)
        } else {
            a.wrapping_sub(b)
        }
    }

    holds!(opt_share_test => [Verilog]);
};

/// `opt/opt_share_bug2334.ys`, the design `t`: `t = A + C` and `Y = S ? A +
/// B : {4{t[0]}}` over 4 bits. `equiv_opt -assert opt_share` proves the
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn t(a: u8, b: u8, c: u8, s: bool) -> u8 {
        let t = a.wrapping_add(c) & 0xF;
        if s {
            a.wrapping_add(b) & 0xF
        } else if t & 1 != 0 {
            0xF
        } else {
            0
        }
    }

    holds!(t => [Verilog]);
};

/// `opt/opt_share_cat_multiuser.ys`, the design `opt_share_test` of
/// `opt/opt_share_cat_multiuser.v`: `add_res = a+b`, `sub_res = a-b`, `cat1 =
/// {add_res, c+d}` and `cat2 = {sub_res, c-d}`, and the 48-bit `res =
/// {cat1, add_res}` for `sel = 0` and `{cat2, add_res}` for `sel = 1`. The
/// passes leave 3 `$alu` and the miter proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_share_test(a: u16, b: u16, c: u16, d: u16, sel: bool) -> u64 {
        let add_res = a.wrapping_add(b);
        let sub_res = a.wrapping_sub(b);
        let cat1 = u32::from(add_res) << 16 | u32::from(c.wrapping_add(d));
        let cat2 = u32::from(sub_res) << 16 | u32::from(c.wrapping_sub(d));
        let cat = if sel { cat2 } else { cat1 };
        u64::from(cat) << 16 | u64::from(add_res)
    }

    holds!(opt_share_test => [Verilog]);
};

/// `opt/opt_share_cat.ys`, the design `opt_share_test` of
/// `opt/opt_share_cat.v`: `cat1 = {a+b, c+d}` and `cat2 = {a-b, c-d}`, each a
/// `reg` with a declaration value Yosys reads as its driver, and the 64-bit
/// `res = {b, sel ? cat1 : cat2, a}`. The passes leave 2 `$alu` and the miter
/// proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_share_test(a: u16, b: u16, c: u16, d: u16, sel: bool) -> u64 {
        let cat1 =
            u32::from(a.wrapping_add(b)) << 16 | u32::from(c.wrapping_add(d));
        let cat2 =
            u32::from(a.wrapping_sub(b)) << 16 | u32::from(c.wrapping_sub(d));
        let cat = if sel { cat1 } else { cat2 };
        u64::from(b) << 48 | u64::from(cat) << 16 | u64::from(a)
    }

    holds!(opt_share_test => [Verilog]);
};

/// `opt/opt_share_diff_port_widths.ys`, the design `opt_share_test` of
/// `opt/opt_share_diff_port_widths.v`: `res` takes `add0_res[10:0]` of `a+b`,
/// `add1_res[10:0]` of `a+c`, `a - b`, and `32'bx`, zero, by the 2-bit `sel`.
/// The passes leave 2 `$alu` and the miter proves the rewrite: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn opt_share_test(a: u16, b: u16, c: u16, sel: u8) -> u16 {
        let add0_res = a.wrapping_add(b);
        let add1_res = a.wrapping_add(c);
        match sel & 0b11 {
            0 => add0_res & 0x7FF,
            1 => add1_res & 0x7FF,
            2 => a.wrapping_sub(b),
            _ => 0,
        }
    }

    holds!(opt_share_test => [Verilog]);
};

/// `opt/opt_share_extend.ys`, the design `opt_share_test` of
/// `opt/opt_share_extend.v`: the signed 16-bit `res` takes `a + b`, `a - b`
/// and `a + c` of the signed 8-bit `a`, 11-bit `b` and 16-bit `c`, each
/// extended with its sign, and `16'bx`, zero, by `sel`. The passes leave one
/// `$alu` and the miter proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_share_test(a: u8, b: u16, c: u16, sel: u8) -> u16 {
        let a = sext(u64::from(a), 8);
        let b = sext(u64::from(b), 11);
        let c = sext(u64::from(c), 16);
        let res = match sel & 0b11 {
            0 => a.wrapping_add(b),
            1 => a.wrapping_sub(b),
            2 => a.wrapping_add(c),
            _ => 0,
        };
        low(res, 16) as u16
    }

    holds!(opt_share_test => [Verilog]);
};

/// `opt/opt_share_large_pmux_cat.ys`, the design `opt_share_test` of
/// `opt/opt_share_large_pmux_cat.v`: the 32-bit `res` takes `{a + b, a}`,
/// `{a - b, b}`, `{a + c, c}`, `{a - c, a}`, `{b, b}`, `{c, c}` and
/// `32'bx`, zero, by the 3-bit `sel`. The passes leave one `$alu` and the
/// miter proves the rewrite: the design holds.
const _: () = {
    #[inline(always)]
    fn cat(high: u16, low: u16) -> u32 {
        u32::from(high) << 16 | u32::from(low)
    }

    #[inline(never)]
    fn opt_share_test(a: u16, b: u16, c: u16, sel: u8) -> u32 {
        match sel & 0b111 {
            0 => cat(a.wrapping_add(b), a),
            1 => cat(a.wrapping_sub(b), b),
            2 => cat(a.wrapping_add(c), c),
            3 => cat(a.wrapping_sub(c), a),
            4 => cat(b, b),
            5 => cat(c, c),
            _ => 0,
        }
    }

    holds!(opt_share_test => [Verilog]);
};

/// `opt/opt_share_large_pmux_multipart.ys`, the design `opt_share_test` of
/// `opt/opt_share_large_pmux_multipart.v`: the 16-bit `res` takes `a + d`, `a
/// - b`, `b`, `b - c`, `b - a`, `c`, `a - c` and `16'bx`, zero, by `sel`.
/// The passes leave 2 `$alu` and the miter proves the rewrite: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn opt_share_test(a: u16, b: u16, c: u16, d: u16, sel: u8) -> u16 {
        match sel & 0b111 {
            0 => a.wrapping_add(d),
            1 => a.wrapping_sub(b),
            2 => b,
            3 => b.wrapping_sub(c),
            4 => b.wrapping_sub(a),
            5 => c,
            6 => a.wrapping_sub(c),
            _ => 0,
        }
    }

    holds!(opt_share_test => [Verilog]);
};

/// `opt/opt_share_large_pmux_part.ys`, the design `opt_share_test` of
/// `opt/opt_share_large_pmux_part.v`: the 16-bit `res` takes `a + b`, `a -
/// b`, `a + c`, `a - c`, `b`, `c` and `16'bx`, zero, by `sel`. The passes
/// leave one `$alu` and the miter proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_share_test(a: u16, b: u16, c: u16, sel: u8) -> u16 {
        match sel & 0b111 {
            0 => a.wrapping_add(b),
            1 => a.wrapping_sub(b),
            2 => a.wrapping_add(c),
            3 => a.wrapping_sub(c),
            4 => b,
            5 => c,
            _ => 0,
        }
    }

    holds!(opt_share_test => [Verilog]);
};

/// `opt/opt_share_mux_tree.ys`, the design `opt_share_test` of
/// `opt/opt_share_mux_tree.v`: the 16-bit `res` takes `a + b`, `a - b`, `a +
/// c` and `16'bx`, zero, by the 2-bit `sel`. The passes leave one `$alu`
/// and the miter proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_share_test(a: u16, b: u16, c: u16, sel: u8) -> u16 {
        match sel & 0b11 {
            0 => a.wrapping_add(b),
            1 => a.wrapping_sub(b),
            2 => a.wrapping_add(c),
            _ => 0,
        }
    }

    holds!(opt_share_test => [Verilog]);
};

/// `opt/opt_share_bug2336.ys`, the design `top`: `tb = A + B`, `tc = A + C`
/// and `O = S ? tb[3:1] : tc[3:1]`. `equiv_opt -assert opt_share` proves the
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, s: bool) -> u8 {
        let tb = a.wrapping_add(b) & 0xF;
        let tc = a.wrapping_add(c) & 0xF;
        if s { tb >> 1 } else { tc >> 1 }
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_share_large_pmux_cat_multipart.ys`, the design `opt_share_test`
/// of `opt/opt_share_large_pmux_cat_multipart.v`: `add0_res = a+d` and the
/// 32-bit `res` taking `{add0_res, a}`, `{a - b, add0_res[7], 15'b0}`, `{b-a,
/// b}`, `{d, b - c}`, `{d, b - a}`, `{c, d}`, `{a - c, b-d}` and `32'bx`,
/// zero, by `sel`. The passes leave 4 `$alu` and the miter proves the
/// rewrite: the design holds.
const _: () = {
    #[inline(always)]
    fn cat(high: u16, low: u16) -> u32 {
        u32::from(high) << 16 | u32::from(low)
    }

    #[inline(never)]
    fn opt_share_test(a: u16, b: u16, c: u16, d: u16, sel: u8) -> u32 {
        let add0_res = a.wrapping_add(d);
        match sel & 0b111 {
            0 => cat(add0_res, a),
            1 => cat(a.wrapping_sub(b), (add0_res >> 7 & 1) << 15),
            2 => cat(b.wrapping_sub(a), b),
            3 => cat(d, b.wrapping_sub(c)),
            4 => cat(d, b.wrapping_sub(a)),
            5 => cat(c, d),
            6 => cat(a.wrapping_sub(c), b.wrapping_sub(d)),
            _ => 0,
        }
    }

    holds!(opt_share_test => [Verilog]);
};

/// `opt/opt_share_bug2538.ys`, the design `top`: `A1 = A + 1`, `A2 = A + 2`
/// and `Y = S ? A1[3:2] : A2[3:2]`. `proc`, `alumacc` and `equiv_opt -assert
/// opt_share` prove the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, s: bool) -> u8 {
        let a1 = a.wrapping_add(1) & 0xF;
        let a2 = a.wrapping_add(2) & 0xF;
        if s { a1 >> 2 } else { a2 >> 2 }
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_share_bug2335.ys`, the design `top`: `D = A + B`, `X = S ? D : A +
/// C`, and `Y` taking `A` for `T = 2'b01`, `B` for `2'b10` and `D`
/// otherwise. `proc` and `equiv_opt -assert opt_share` prove the rewrite: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, s: bool, t: u8) -> (u8, u8) {
        let d = a.wrapping_add(b) & 0xF;
        let x = if s { d } else { a.wrapping_add(c) & 0xF };
        let y = match t & 0b11 {
            0b01 => a & 0xF,
            0b10 => b & 0xF,
            _ => d,
        };
        (x, y)
    }

    holds!(top => [Verilog]);
};

/// `opt/bug1758.ys`, the design `gold` under `read_verilog -noopt`: `o =
/// 1'bx | i`, the `x` reading zero. `opt_expr` folds the copies `coarse` and
/// `fine` into connections (`select -assert-none c:*`), and `miter -equiv`
/// with `sat -verify -prove-asserts`, and with `-ignore_gold_x` and
/// `-enable_undef` against `gold`, prove the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(i: bool) -> bool {
        let x = false;
        x | i
    }

    holds!(gold => [Verilog]);
};

/// `opt/bug6089.ys` (YosysHQ/yosys issue 6089), the design `top`: `out_1 =
/// 2'd0` and then `case ('d1 & in_2)` over the 32 bits of `'d1`, which
/// meets `2'd0` with `2'd0` and `2'd1` with `in_2`. `proc` and `equiv_opt
/// -assert synth` prove the map: the design holds.
const _: () = {
    #[inline(never)]
    fn top(in_2: u8) -> u8 {
        let in_2 = in_2 & 0b11;
        match 1_u32 & u32::from(in_2) {
            0 => 0,
            1 => in_2,
            2 => 1,
            3 => 3,
            _ => 0,
        }
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_clean_init.ys`, the design `top`: the 2-bit `Q`, initially 0,
/// clocks `Q <= D`, and `O = Q[1]`. `synth` removes `Q[0]`, `check -assert
/// -initdrv` passes and the one `init` left reads `2'b0x`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, q: u8) -> (u8, bool) {
        (d & 0b11, q & 0b10 != 0)
    }

    holds!(top => [Verilog]);
};

/// `opt/bug5398.ys`, the designs `tag_2x4`, `x = !W0_clk`, and `top`, which
/// instances it with both clocks on `clock` and answers `flag = x ^ clock`,
/// 1. `opt_hier`, `flatten` and `sat -verify -prove flag 1` prove it: the
/// design holds.
const _: () = {
    #[inline(always)]
    fn tag_2x4(r0_clk: bool, w0_clk: bool) -> bool {
        let _ = r0_clk;
        !w0_clk
    }

    #[inline(never)]
    fn top(clock: bool) -> (bool, bool) {
        let x = tag_2x4(clock, clock);
        let flag = x ^ clock;
        asserted(flag);
        (x, flag)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_lut_ins.ys`, the RTLIL design `top`: the `$lut` of `WIDTH 4` and
/// `LUT 16'1111110011000000` over `A`. `equiv_opt -assert opt_lut_ins` proves
/// the rewrite, which leaves one `$lut` of `WIDTH=3`: the design holds.
const _: () = {
    const LUT: u16 = 0b1111110011000000;

    #[inline(never)]
    fn top(a: u8) -> bool {
        LUT.wrapping_shr(u32::from(a & 0xF)) & 1 != 0
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_const_nosat.ys`, the design `top`: `qc` and `qw`, initially
/// 0, clock `qc <= 1'b0` and `qw <= ~(~qw | ~en)`; under `opt_dff.sat_effort
/// 1` and `logger -werror "solver effort budget"`, `equiv_opt -undef -assert
/// -multiclock opt_dff` folds `qc` and keeps `qw` (`select -assert-count 1
/// t:$dff`), and `opt_dff -sat` under the effort 0 folds both: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(en: bool, qw: bool) -> (bool, bool) {
        (false, !(!qw | !en))
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_bmux2rom.ys`, the RTLIL design `top`: the `$bmux` of `WIDTH 5`
/// and `S_WIDTH 4` over the 80-bit constant `A`, `Y = A[S*5 +: 5]`.
/// `memory_bmux2rom` turns it into a ROM read (`select -assert-count 1
/// t:$memrd_v2`), and `memory_map` and `opt_dff` map it: the design holds.
const _: () = {
    const A: u128 = 0b10110100011101110001110010001110101010111000110011111111111110100000110100111000;

    #[inline(never)]
    fn top(s: u8) -> u8 {
        (A.wrapping_shr(u32::from(s & 0xF).wrapping_mul(5)) & 0x1F) as u8
    }

    holds!(top => [Verilog]);
};

/// `opt/bug3848.ys`, its first design `test`: the `$_ANDNOT_` gates `f = a &
/// !b` and `g = b & !a` under the `$_MUX_` `y = s ? g : f`. `equiv_opt
/// -assert opt_share` proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool, b: bool, s: bool) -> bool {
        let f = a & !b;
        let g = b & !a;
        if s { g } else { f }
    }

    holds!(test => [Verilog]);
};

/// `opt/bug3848.ys`, its second design `test`: the `$_ORNOT_` gates `f = a |
/// !b` and `g = b | !a` under the `$_MUX_` `y = s ? g : f`. `equiv_opt
/// -assert opt_share` proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool, b: bool, s: bool) -> bool {
        let f = a | !b;
        let g = b | !a;
        if s { g } else { f }
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_rmdff.ys`, the design `opt_rmdff_test` of `opt/opt_rmdff.v`: 29
/// enabled flip-flops on `C` (`$dffe` of each polarity, `$_DFFE_PP_` and
/// `$_DFFE_NN_`) whose enable never acts (`remove*`), acts on `x` (`EN
/// is don't care`, `x` reading zero), always acts (`keep*`) or follows `E`,
/// on a constant clock, of an undriven `D`, of a constant `D` beside an
/// initial value, and of `D = Q`; `Q[22]` stands undriven. `opt_dff` removes
/// every `remove*` cell, keeps 7 or more `keep*` cells and drops the enable of
/// `noenable23`, and `clk2fflogic`, `miter -equiv -ignore_gold_x` and `sat
/// -verify -prove-asserts -enable_undef -set-init-undef -seq 10` prove the
/// rewrite: the design holds. The body reads one rising and one falling edge
/// of `C` with `D` and `E` held.
const _: () = {
    #[inline(never)]
    fn opt_rmdff_test(d: bool, e: bool, q: u32) -> u32 {
        let bit = |index: u32| q.wrapping_shr(index) & 1 != 0;
        let next = [
            bit(0),
            bit(1),
            bit(2),
            d,
            d,
            bit(5),
            d,
            if !e { d } else { bit(7) },
            bit(8),
            bit(9),
            bit(10),
            d,
            d,
            bit(13),
            bit(14),
            d,
            d,
            d,
            bit(18),
            bit(19),
            if e { false } else { bit(20) },
            if e { false } else { bit(21) },
            false,
            false,
            false,
            bit(25),
            bit(26),
            bit(27),
            bit(28),
            bit(29),
        ];
        let mut out = 0_u32;
        let mut index = 0_usize;
        while index < 30 {
            out |= u32::from(next[index]).wrapping_shl(index as u32);
            index = index.wrapping_add(1);
        }
        out
    }

    pending!(opt_rmdff_test => [Verilog]);
};

/// `opt/pow_assoc.ys`: `**` is right-associative, so the design `top` answers
/// `unparen = 2**3**2 = 2**(3**2) = 512`, `right = 2**(3**2) = 512` and `left
/// = (2**3)**2 = 64` over 16 bits; `prep`, `opt -full`, `equiv_make` against
/// the constants `16'd512`, `16'd512` and `16'd64`, `equiv_simple`,
/// `equiv_induct` and `equiv_status -assert` prove it: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> (u16, u16, u16) {
        let unparen = 2_u32.wrapping_pow(3_u32.wrapping_pow(2)) as u16;
        let right = 2_u32.wrapping_pow(3_u32.wrapping_pow(2)) as u16;
        let left = 2_u32.wrapping_pow(3).wrapping_pow(2) as u16;
        asserted(unparen == 512 && right == 512 && left == 64);
        (unparen, right, left)
    }

    pending!(top => [Verilog]);
};

/// `opt/bug2765.ys`, the design `top`: the 16 words of 16 bits of `mem`, the
/// asynchronous read `rd = mem[ra]`, and a clocked loop `for (i = 0; i < 2; i
/// = i + 1)` that writes `mem[wa] <= wd` where `x = i == 1`. `proc` and `opt`
/// leave 2 `$memwr_v2` and `opt_mem` merges them into one: the design holds.
const _: () = {
    #[inline(never)]
    fn top(wa: u8, wd: u16, ra: u8, mem: &mut [u16; 16]) -> u16 {
        let rd = mem[usize::from(ra & 0xF)];
        let mut i = 0_u32;
        while i < 2 {
            let x = i == 1;
            if x {
                mem[usize::from(wa & 0xF)] = wd;
            }
            i = i.wrapping_add(1);
        }
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/bug3117.ys`, the design `test`: the 256 bytes of `mem`, the
/// asynchronous read `rd = mem[ra]`, and the clocked writes of the two bytes
/// of `wd1` at `{wa1, 1'b0}` and `{wa1, 1'b1}` under `we1` and of `wd2` at
/// `wa2` otherwise. `proc`, `opt` and `memory_share` merge the write ports
/// into one (`select -assert-count 1 t:$memwr_v2`): the design holds.
const _: () = {
    #[inline(never)]
    fn test(
        wa: (u8, u8),
        ra: u8,
        we1: bool,
        we2: bool,
        wd: (u16, u16),
        mem: &mut [u8; 256],
    ) -> u8 {
        let _ = we2;
        let rd = mem[usize::from(ra)];
        let (address, data) = if we1 { (wa.0, wd.0) } else { (wa.1, wd.1) };
        let base = usize::from(address & 0x7F) << 1;
        let [low, high] = data.to_le_bytes();
        mem[base] = low;
        mem[base | 1] = high;
        rd
    }

    holds!(test => [Verilog]);
};

/// `opt/bug2920.ys`, the RTLIL design `mod`: the `$dff` cells `$ff1`, `$ff2`
/// and `$ff3` clock the constant 0 into `$q1` and `$q2`, each initially
/// `2'00`, and `q` gathers their bits. `opt_clean`, `opt_merge`, `opt_dff`
/// and `opt_clean` run through: the design holds.
const _: () = {
    #[inline(never)]
    fn r#mod(q: u8) -> (u8, u8) {
        (0, q & 0xF)
    }

    holds!(r#mod => [Verilog]);
};

/// `opt/opt_expr_consumex.ys`, the design `top`: `tmp = a & 1'b0` and `o =
/// tmp | 1'bx`, so `o` holds `x`. `opt_expr`, `opt_expr -keepdc` and the same
/// after `simplemap` fold both gates, and `sat -verify -enable_undef -prove
/// o 1'bx` proves `o` an `x` each time: the design holds. `o` reads as its
/// ones and its `x` bits.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> (bool, bool) {
        let _ = b;
        let tmp = a & false;
        let o = (tmp, true);
        asserted(o == (false, true));
        o
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_clean_mem.ys`, the design `top`: the 8 bytes of `mem`, the
/// clocked write `mem[wa] <= wd`, the reads `rd1 = mem[ra1]` and `rd2 =
/// mem[ra2]` into wires no port reads, and `initial mem[8'h12] = 8'h34`
/// past the 8 words, each address past the words reading and writing
/// nothing. `opt_clean` removes the memory, and keeps one read port where
/// `expose top/rd1` makes `rd1` a port and both where `rd2` joins it: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(wa: u8, ra1: u8, ra2: u8, wd: u8, mem: &mut [u8; 8]) -> (u8, u8) {
        let (wa, ra1, ra2) =
            (usize::from(wa), usize::from(ra1), usize::from(ra2));
        let rd1 = if ra1 < 8 { mem[ra1] } else { 0 };
        let rd2 = if ra2 < 8 { mem[ra2] } else { 0 };
        if wa < 8 {
            mem[wa] = wd;
        }
        (rd1, rd2)
    }

    holds!(top => [Verilog]);
};

/// The value of each bit of `value` under a clear mask `clr` and a set mask
/// `set`, the clear first: the next value of a `$dffsr`, `$dffsre` or
/// `$dlatchsr` cell whose controls hold.
#[inline(always)]
fn set_clear(value: u128, set: u128, clr: u128) -> u128 {
    (value | set) & !clr
}

/// `opt/opt_dff_clk.ys` (never-toggling CLK removal), the design `top`: the
/// 2-bit cells `ff0` to `ff8` (`$dff`, `$dffe`, `$adff`, `$adffe`, `$sdff`,
/// `$sdffe`, `$sdffce`, `$dffsr`, `$dffsre`) on the constant clocks `1'b0`,
/// `1'b1` and `1'bx`, which never toggle, so each keeps `Q` but for its
/// asynchronous reset to `2'h2` (`ff2`, `ff3`) and its asynchronous `CLR`
/// and active-low `SET` (`ff7`, `ff8`), `Q` initially `18'h15555`.
/// `equiv_opt -undef -assert -multiclock opt_dff -keepdc` proves the rewrite
/// into 2 `$dlatch` and 2 `$sr` cells, and into 4 `$_DLATCH_?_` and 4
/// `$_SR_??_` after `simplemap`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        en: bool,
        d: u8,
        srst: bool,
        arst: bool,
        clr: u8,
        set: u8,
        q: u32,
    ) -> u32 {
        let _ = (en, d, srst);
        let field = |index: u32| u128::from(q.wrapping_shr(index) & 0b11);
        let reset = |index: u32| if arst { 0b10 } else { field(index) };
        let clr = u128::from(clr & 0b11);
        let set = u128::from(!set & 0b11);
        let next = [
            field(0),
            field(2),
            reset(4),
            reset(6),
            field(8),
            field(10),
            field(12),
            set_clear(field(14), set, clr),
            set_clear(field(16), set, clr),
        ];
        let mut out = 0_u32;
        let mut index = 0_usize;
        while index < 9 {
            out |= (next[index] as u32)
                .wrapping_shl((index as u32).wrapping_mul(2));
            index = index.wrapping_add(1);
        }
        out
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_dff_const.ys` (replace FFs with a const), the design `top`: the
/// cells `ff0` to `ff11` (`$dff`, `$dffe`, `$adff`, `$adffe`, `$sdff`,
/// `$sdffe`, `$sdffce`, `$dffsr`, `$dffsre`, `$dlatch`, `$adlatch`,
/// `$dlatchsr`) of the constant `D` `4'hc` and `8'hcc`, the reset value
/// `8'hf0`, and the `SET` and `CLR` masks `{SET, 4'hf}`, `{4'h0, CLR}`,
/// `{SET, 4'h0}` and `{4'hf, CLR}`, `Q` initially `84'haaaaaaaaaaaaaaaaaaaaa`;
/// each bit where the constant meets the initial value stays. `equiv_opt
/// -undef -assert -multiclock opt_dff` proves the rewrite, which narrows each
/// cell to the bits that change (`WIDTH=2` and `WIDTH=6`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        en: bool,
        srst: bool,
        arst: bool,
        clr: u8,
        set: u8,
        q: u128,
    ) -> u128 {
        let field = |offset: u32, width: u32| {
            q.wrapping_shr(offset)
                & u128::MAX.wrapping_shr(128_u32.wrapping_sub(width))
        };
        let clr = u128::from(clr & 0xF);
        let set = u128::from(set & 0xF);
        let ff0 = 0xc;
        let ff1 = if en { 0xc } else { field(4, 4) };
        let ff2 = if arst { 0xf0 } else { 0xcc };
        let ff3 = if arst {
            0xf0
        } else if !en {
            0xcc
        } else {
            field(16, 8)
        };
        let ff4 = if srst { 0xf0 } else { 0xcc };
        let ff5 = if srst {
            0xf0
        } else if en {
            0xcc
        } else {
            field(32, 8)
        };
        let ff6 = if en {
            if srst { 0xf0 } else { 0xcc }
        } else {
            field(40, 8)
        };
        let ff7 = set_clear(0xcc, !(set << 4 | 0xf) & 0xFF, clr);
        let ff8_value = if !en { 0xcc } else { field(56, 8) };
        let ff8 = set_clear(ff8_value, set << 4, !(0xf0 | clr) & 0xFF);
        let ff9 = if en { 0xc } else { field(64, 4) };
        let ff10 = if arst {
            0xf0
        } else if !en {
            0xcc
        } else {
            field(68, 8)
        };
        let ff11_value = if !en { 0xcc } else { field(76, 8) };
        let ff11 = set_clear(ff11_value, set << 4, clr);
        ff0 | ff1 << 4
            | ff2 << 8
            | ff3 << 16
            | ff4 << 24
            | ff5 << 32
            | ff6 << 40
            | ff7 << 48
            | ff8 << 56
            | ff9 << 64
            | ff10 << 68
            | ff11 << 76
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_dff_qd.ys` (the `Q = D` case), the design `top`: the 2-bit cells
/// `ff0` to `ff8` on `CLK` whose `D` is their own `Q`, so each keeps `Q` but
/// for its reset to `2'h2` (`ff2` to `ff6`, `ff6` under `EN`) and its
/// asynchronous `CLR` and active-low `SET` (`ff7`, `ff8`), `Q` initially
/// `24'h555555`. `equiv_opt -undef -assert -multiclock opt_dff -keepdc`
/// proves the rewrite, which leaves one `$and`, 3 `$dffe`, 2 `$dlatch` and 2
/// `$sr` cells, and 2 `$_AND_`, 6 `$_DFFE_??_`, 4 `$_DLATCH_?_` and 4
/// `$_SR_??_` after `simplemap`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(en: bool, srst: bool, arst: bool, clr: u8, set: u8, q: u32) -> u32 {
        let field = |index: u32| u128::from(q.wrapping_shr(index) & 0b11);
        let clr = u128::from(clr & 0b11);
        let set = u128::from(!set & 0b11);
        let next = [
            field(0),
            field(2),
            if arst { 0b10 } else { field(4) },
            if arst { 0b10 } else { field(6) },
            if srst { 0b10 } else { field(8) },
            if srst { 0b10 } else { field(10) },
            if en && srst { 0b10 } else { field(12) },
            set_clear(field(14), set, clr),
            set_clear(field(16), set, clr),
        ];
        let mut out = 0_u32;
        let mut index = 0_usize;
        while index < 9 {
            out |= (next[index] as u32)
                .wrapping_shl((index as u32).wrapping_mul(2));
            index = index.wrapping_add(1);
        }
        out
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_reduce_pmux.ys`, its first RTLIL design `top`: the `$pmux` of
/// `WIDTH 4` and `S_WIDTH 2` over `A`, and `B = { \C \A }`, so `S = 01`
/// selects `A`, `S = 10` selects `C` and `S = 11` answers `x`, zero.
/// `equiv_opt -assert opt_reduce` proves the rewrite into one `$mux`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, c: u8, s: u8) -> u8 {
        match s & 0b11 {
            0b00 | 0b01 => a & 0xF,
            0b10 => c & 0xF,
            _ => 0,
        }
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_reduce_pmux.ys`, its second RTLIL design `top`: the `$pmux` of
/// `WIDTH 4` and `S_WIDTH 2` over `A` and `B = { \A \A }`, `A` for every `S`
/// with at most one bit and `x`, zero, for `S = 11`. `equiv_opt -assert
/// opt_reduce` proves the rewrite, which leaves no `$pmux` and no `$mux`:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, s: u8) -> u8 {
        match s & 0b11 {
            0b11 => 0,
            _ => a & 0xF,
        }
    }

    holds!(top => [Verilog]);
};

/// `opt/share_sat_effort.ys`, the design `test_case`: `s1 = d < 4'd5`, `s2 =
/// d > 4'd10`, `y = s1 ? a*b : 8'd0` and `z = s2 ? a*c : 8'd0`, whose
/// selects exclude each other. `share` merges the products into one `$mul`;
/// under `share.sat_effort 1` it warns `solver effort budget for module
/// test_case is exhausted` and keeps 2, and under 0 merges them; `miter
/// -equiv` and `sat -verify -prove trigger 0` prove both rewrites: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn test_case(a: u8, b: u8, c: u8, d: u8) -> (u8, u8) {
        let (a, b, c, d) = (a & 0xF, b & 0xF, c & 0xF, d & 0xF);
        let s1 = d < 5;
        let s2 = d > 10;
        let y = if s1 { a.wrapping_mul(b) } else { 0 };
        let z = if s2 { a.wrapping_mul(c) } else { 0 };
        (y, z)
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_muxtree_port_reconverge.ys`, the RTLIL design `top`: the `$mux`
/// `y = b ? a : 0`, and the `full_case` `$pmux` of `A = 1'x` whose two
/// selects `!a` and `a` both take `y`, so `out = y`. `opt_muxtree`,
/// `opt_reduce` and `opt_expr` keep the path from `a` to `out` (`select
/// -assert-any o:out %ci* i:a %i`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        let y = if b { a } else { false };
        let n_a = !a;
        let s = a;
        let select = u8::from(n_a) << 1 | u8::from(s);
        match select {
            0b01 => y,
            0b10 => y,
            _ => false,
        }
    }

    holds!(top => [Verilog]);
};

/// `opt/bug5164.ys`, its first RTLIL design `module137`: the `$dff` cells
/// `dffa`, `qa <= qb`, and `dffb`, `qb <= 1'x`, the `x` reading zero.
/// `equiv_opt -assert opt_dff -sat` proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn module137(qa: bool, qb: bool) -> (bool, bool, bool) {
        (qb, false, qa)
    }

    holds!(module137 => [Verilog]);
};

/// `opt/bug5164.ys`, its second RTLIL design `module137`: the output
/// `$2\reg204[8:0]` takes a `$mux` of `x` inputs over an `x` select, zero;
/// `reg204`, initially 0, clocks it, and the 15-bit `dffout` clocks `{ 9'x
/// \reg204 [8:3] }`. `equiv_opt -assert opt_dff -sat` proves the rewrite:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn module137(reg204: u16) -> (u16, u16, u16) {
        let out = 0_u16;
        let dffout = reg204 >> 3 & 0x3F;
        (dffout, out, out)
    }

    holds!(module137 => [Verilog]);
};

/// `opt/opt_merge_keep.ys`, its first design `top`: the `$_DFF_P_` cells
/// `ffo` (`(* keep *)`) and `ffp` clock `i` into `o` and `p`; `opt_merge`
/// merges them into the kept one (`select -assert-count 1 t:$_DFF_P_`): the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> (bool, bool) {
        (i, i)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_keep.ys`, its second design `top`: the same cells with
/// `(* keep *)` on `ffp`; `opt_merge` merges them into the kept one: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> (bool, bool) {
        (i, i)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_keep.ys`, its third design `top`: the same cells, both
/// `(* keep *)`; `opt_merge` keeps both (`select -assert-count 2
/// t:$_DFF_P_`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> (bool, bool) {
        (i, i)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_sat_effort.ys`, the design `test_case`: `y0` to `y3`,
/// initially 0, clock `(a > 4'd10) & (a < 4'd3)`, `(b > 4'd12) & (b <
/// 4'd5)`, `(a > 4'd9) & (a < 4'd2)` and `(b > 4'd11) & (b < 4'd4)`, each
/// 0. `opt_dff -sat` folds all 4 flip-flops; under `opt_dff.sat_effort 1` it
/// warns `solver effort budget for module test_case is exhausted` and keeps
/// 4, and over the cone of `y0` under 0 it keeps 3; `equiv_make`,
/// `equiv_induct` and `equiv_status -assert` prove both rewrites: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test_case(a: u8, b: u8) -> [bool; 4] {
        let (a, b) = (a & 0xF, b & 0xF);
        [
            (a > 10) & (a < 3),
            (b > 12) & (b < 5),
            (a > 9) & (a < 2),
            (b > 11) & (b < 4),
        ]
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_dff_gate_en.ys` (AND/OR feedback gates merged into EN), its first
/// design `top`: each bit of `q` clocks a `$and`, `$or`, `$_AND_` or `$_OR_`
/// of itself with `x` (with `y` for `q[7:6]`), through `$dff` (`q[7:0]`),
/// the `$sdffe` of the active-low `ce` and the reset to 1 under `srst`
/// (`q[8]`) and the `$dffe` of `ce` (`q[9]`), `q` initially `10'b1010101010`.
/// `equiv_opt -assert -multiclock opt_dff` proves the rewrite, which leaves
/// no gate: the design holds.
const _: () = {
    #[inline(never)]
    fn top(srst: bool, ce: bool, x: bool, y: u8, q: u16) -> u16 {
        let x = u16::from(x);
        let y = u16::from(y & 0b11);
        let d = (q & x)
            | (x & q >> 1 & 1) << 1
            | ((q >> 2 & 1) | x) << 2
            | (x | q >> 3 & 1) << 3
            | (q >> 4 & 1 & x) << 4
            | (x | q >> 5 & 1) << 5
            | (q >> 6 & 0b11 & y) << 6;
        let d8 = q >> 8 & 1 & x;
        let d9 = q >> 9 & 1 | x;
        let q8 = if srst {
            1
        } else if !ce {
            d8
        } else {
            q >> 8 & 1
        };
        let q9 = if ce { d9 } else { q >> 9 & 1 };
        (d & 0xFF) | q8 << 8 | q9 << 9
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_gate_en.ys`, its second design `top` (not merged): `d = q &
/// x` feeds both the `$dff` of `q` and the output `o`, so `opt_dff` keeps
/// the `$dff` (`select -assert-count 1 t:$dff`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: bool, q: bool) -> (bool, bool, bool) {
        let d = q & x;
        (d, q, d)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_gate_en.ys`, its third design `top` (mixed widths): the
/// `$and` of the 2-bit `q` with the 1-bit `x`, zero-extended, feeds the
/// `$dff` of `q`, initially `2'b11`. `equiv_opt -assert opt_dff` proves the
/// rewrite into one `$dff` and one `$dffe`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: bool, q: u8) -> (u8, u8) {
        let q = q & 0b11;
        (q & u8::from(x), q)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_gate_en.ys`, its fourth design `top`: the uninitialized `q
/// <= q & ~en` folds to a constant, and `proc`, `opt_dff` and `opt_clean`
/// leave no cell (`select -assert-none t:*`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(en: bool, q: bool) -> (bool, bool) {
        (q & !en, q)
    }

    holds!(top => [Verilog]);
};

/// The `$and` of two values of one bit each read as their ones and their `x`
/// bits: 0 where either is 0, 1 where both are 1, and `x` elsewhere.
#[inline(always)]
fn and4(a: (u8, u8), b: (u8, u8)) -> (u8, u8) {
    let zero_a = !a.0 & !a.1;
    let zero_b = !b.0 & !b.1;
    let ones = a.0 & !a.1 & b.0 & !b.1;
    (ones, !(zero_a | zero_b) & !ones)
}

/// The `$or` of two values of one bit each read as their ones and their `x`
/// bits: 1 where either is 1, 0 where both are 0, and `x` elsewhere.
#[inline(always)]
fn or4(a: (u8, u8), b: (u8, u8)) -> (u8, u8) {
    let ones = (a.0 & !a.1) | (b.0 & !b.1);
    let zeros = !a.0 & !a.1 & !b.0 & !b.1;
    (ones, !(ones | zeros))
}

/// `opt/opt_expr_and.ys`, its first design `gold` under `read_verilog
/// -noopt`: `o = 1'bx & i`, 0 for `i = 0` and `x` for `i = 1`. `opt_expr`
/// folds the copies `coarse` and `fine`, `opt_expr -keepdc` keeps one cell,
/// and the miters under `-enable_undef` prove each rewrite: the design holds.
/// Each value reads as its ones and its `x` bits.
const _: () = {
    #[inline(never)]
    fn gold(i: bool) -> (u8, u8) {
        let o = and4((0, 1), (u8::from(i), 0));
        (o.0 & 1, o.1 & 1)
    }

    holds!(gold => [Verilog]);
};

/// `opt/opt_expr_and.ys`, its second design `gold`: `o = {1'bx, 1'b0, 1'b0,
/// 1'b1, 1'bx, 1'b1, i} & {7{i}}` over 7 bits. `opt_expr -fine` and the
/// rest fold or keep the cell, and the miters under `-enable_undef` prove
/// each rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(i: bool) -> (u8, u8) {
        let i = u8::from(i);
        let a = (0b0001010 | i, 0b1000100);
        let b = (if i != 0 { 0x7F } else { 0 }, 0);
        let o = and4(a, b);
        (o.0 & 0x7F, o.1 & 0x7F)
    }

    holds!(gold => [Verilog]);
};

/// `opt/opt_expr_or.ys`, its first design `gold` under `read_verilog
/// -noopt`: `o = 1'bx | i`, `x` for `i = 0` and 1 for `i = 1`. `opt_expr`
/// folds the copies `coarse` and `fine`, `opt_expr -keepdc` keeps one cell,
/// and the miters under `-enable_undef` prove each rewrite: the design holds.
/// Each value reads as its ones and its `x` bits.
const _: () = {
    #[inline(never)]
    fn gold(i: bool) -> (u8, u8) {
        let o = or4((0, 1), (u8::from(i), 0));
        (o.0 & 1, o.1 & 1)
    }

    holds!(gold => [Verilog]);
};

/// `opt/opt_expr_or.ys`, its second design `gold`: `o = {1'bx, 1'b0, 1'b0,
/// 1'b1, 1'bx, 1'b1, i} | {7{i}}` over 7 bits. `opt_expr -fine` and the rest
/// fold or keep the cell, and the miters under `-enable_undef` prove each
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(i: bool) -> (u8, u8) {
        let i = u8::from(i);
        let a = (0b0001010 | i, 0b1000100);
        let b = (if i != 0 { 0x7F } else { 0 }, 0);
        let o = or4(a, b);
        (o.0 & 0x7F, o.1 & 0x7F)
    }

    holds!(gold => [Verilog]);
};

/// `opt/opt_dff_mux.ys` (CE and SRST matching), the design `top`: the 2-bit
/// cells `ff0` to `ff8` (`$dff`, `$dffe`, `$adff`, `$adffe`, `$sdff`,
/// `$sdffe`, `$sdffce`, `$dffsr`, `$dffsre`) each of `D = NS ? 2'h2 : NE ?
/// D[..] : Q[..]`, a reset to `2'h2` and an enable folded into the data.
/// `equiv_opt -undef -assert -multiclock opt_dff -keepdc`, and the same with
/// `-nodffe -nosdff`, `-nodffe` and `-nosdff`, prove each rewrite with the
/// cell counts each states: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        sel: (bool, bool),
        en: bool,
        d: u32,
        srst: bool,
        arst: bool,
        sr: (u8, u8),
        q: u32,
    ) -> u32 {
        let (ne, ns) = sel;
        let field = |value: u32, index: u32| {
            u128::from(value.wrapping_shr(index) & 0b11)
        };
        let data = |index: u32| {
            if ns {
                0b10
            } else if ne {
                field(d, index)
            } else {
                field(q, index)
            }
        };
        let clr = u128::from(sr.0 & 0b11);
        let set = u128::from(!sr.1 & 0b11);
        let next = [
            data(0),
            if en { data(2) } else { field(q, 2) },
            if arst { 0b10 } else { data(4) },
            if arst {
                0b10
            } else if !en {
                data(6)
            } else {
                field(q, 6)
            },
            if srst { 0b10 } else { data(8) },
            if srst {
                0b10
            } else if en {
                data(10)
            } else {
                field(q, 10)
            },
            if en {
                if srst { 0b10 } else { data(12) }
            } else {
                field(q, 12)
            },
            set_clear(data(14), set, clr),
            set_clear(if !en { data(16) } else { field(q, 16) }, set, clr),
        ];
        let mut out = 0_u32;
        let mut index = 0_usize;
        while index < 9 {
            out |= (next[index] as u32)
                .wrapping_shl((index as u32).wrapping_mul(2));
            index = index.wrapping_add(1);
        }
        out
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_expr_combined_assign.ys`, the designs `opt_expr_or_test`,
/// `opt_expr_add_test`, `opt_expr_xor_test`, `opt_expr_sub_test` and
/// `opt_expr_and_test`: the 9-bit `a` takes `8'b0` (`8'b11111111` for `&=`)
/// and then `a |= i; a |= j`, `+=`, `^=`, `-=` and `&=` of the 4-bit `i` and
/// the 8-bit `j`, and `o = a`. `proc` and `equiv_opt -assert opt_expr -fine`
/// prove each rewrite, which narrows the cell to the widths each states
/// (`$or`, `$xor` and `$and` of 4 bits, `$add` and `$sub` of 9, 8 and 9
/// bits): each design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_or_test(i: u8, j: u8) -> u16 {
        let mut a = 0_u16;
        a |= u16::from(i & 0xF);
        a |= u16::from(j);
        a & 0x1FF
    }

    #[inline(never)]
    fn opt_expr_add_test(i: u8, j: u8) -> u16 {
        let mut a = 0_u16;
        a = a.wrapping_add(u16::from(i & 0xF));
        a = a.wrapping_add(u16::from(j));
        a & 0x1FF
    }

    #[inline(never)]
    fn opt_expr_xor_test(i: u8, j: u8) -> u16 {
        let mut a = 0_u16;
        a ^= u16::from(i & 0xF);
        a ^= u16::from(j);
        a & 0x1FF
    }

    #[inline(never)]
    fn opt_expr_sub_test(i: u8, j: u8) -> u16 {
        let mut a = 0_u16;
        a = a.wrapping_sub(u16::from(i & 0xF));
        a = a.wrapping_sub(u16::from(j));
        a & 0x1FF
    }

    #[inline(never)]
    fn opt_expr_and_test(i: u8, j: u8) -> u16 {
        let mut a = 0b11111111_u16;
        a &= u16::from(i & 0xF);
        a &= u16::from(j);
        a & 0x1FF
    }

    holds!(
        opt_expr_or_test,
        opt_expr_add_test,
        opt_expr_xor_test,
        opt_expr_sub_test,
        opt_expr_and_test
        => [Verilog]
    );
};

/// `opt/opt_dff_eqbits.ys`, the small design `test_case` of
/// `opt/opt_dff_eqbits_small.sv`: `a`, `b`, `c` and `d` clear under the
/// active-low `rst_n` and otherwise take `c & in_val`, `d & in_val`, `b |
/// in_val` and `a | in_val`, and the outputs read them. `techmap`, `opt_dff
/// -sat`, `synth`, `opt_dff -sat` and `opt_clean -purge` leave 2
/// `$_SDFF_PN0_`, and `equiv_make`, `equiv_induct` and `equiv_status -assert`
/// prove `opt_dff -sat`: the design holds.
const _: () = {
    #[inline(never)]
    fn test_case(
        rst_n: bool,
        in_val: bool,
        regs: (bool, bool, bool, bool),
    ) -> ((bool, bool, bool, bool), (bool, bool, bool, bool)) {
        let (a, b, c, d) = regs;
        let next = if !rst_n {
            (false, false, false, false)
        } else {
            (c & in_val, d & in_val, b | in_val, a | in_val)
        };
        (next, regs)
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_dff_eqbits.ys`, the large design `test_case` of
/// `opt/opt_dff_eqbits_large.sv`: a one-stage pipeline of 16 words of 13
/// bits `state_array`, whose words all take the same value (0 under the
/// active-low `rst_n`, `next_state_val` under `state_we`), the input buffer
/// `ch0_in_buf` with its valid bit, the output buffer `ch1_out_buf` of 16
/// words with its valid bit, and `stg1_vld`; the outputs `chan_0_rdy`, the
/// 208 bits of `chan_1_data`, `chan_1_vld` and `idle`. The passes leave 6
/// `$_SDFFE_PN0P_` and the induction proves `opt_dff -sat`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test_case(
        rst_n: bool,
        chan_0_data: u8,
        chan_0_vld: bool,
        chan_1_rdy: bool,
        arrays: ([u16; 16], [u16; 16]),
        regs: (u8, bool, bool, bool),
    ) -> (
        ([u16; 16], [u16; 16]),
        (u8, bool, bool, bool),
        (bool, [u64; 4], bool, bool),
    ) {
        let (state_array, ch1_out_buf) = arrays;
        let (ch0_in_buf, ch0_in_buf_vld, ch1_out_buf_vld, stg1_vld) = regs;
        let chan_0_data = chan_0_data & 0xF;
        let ch1_not_vld = !ch1_out_buf_vld;
        let ch0_sel_data = if ch0_in_buf_vld {
            ch0_in_buf
        } else {
            chan_0_data
        };
        let ch0_is_vld = chan_0_vld | ch0_in_buf_vld;
        let ch1_vld_we = chan_1_rdy | ch1_not_vld;
        let ch1_data_we = ch0_is_vld & ch1_vld_we;
        let stg0_vld_out = ch0_is_vld & ch1_data_we;
        let ch0_buf_ready = !ch0_in_buf_vld;
        let ch0_pipe_stall = !stg0_vld_out;
        let sel1 = ch0_is_vld & (ch0_sel_data & 1 != 0);
        let sel0 = ch0_is_vld & (ch0_sel_data & 1 == 0);
        let ch0_buf_data_we = chan_0_vld & ch0_buf_ready & ch0_pipe_stall;
        let ch0_buf_vld_rst = ch0_in_buf_vld & stg0_vld_out;
        let stg0_idle = !ch0_is_vld;
        let stg1_idle = !stg1_vld;
        let ch0_is_inactive = !(chan_0_vld & ch0_buf_ready);
        let ch1_is_inactive = !(ch1_out_buf_vld & chan_1_rdy);
        let state_we = stg0_vld_out & (ch0_sel_data & 1 != 0)
            | stg0_vld_out & (ch0_sel_data & 1 == 0);
        let ch0_buf_vld_we = ch0_buf_data_we | ch0_buf_vld_rst;
        let stg1_vld_we = stg0_vld_out | stg1_vld;
        let pipe_idle =
            stg0_idle & stg1_idle & ch0_is_inactive & ch1_is_inactive;

        let mut next_state = [0_u16; 16];
        let mut next_out = [0_u16; 16];
        let mut index = 0_usize;
        while index < 16 {
            let next_state_val = state_array[index]
                & if sel0 { 0x1FFF } else { 0 }
                | 0x1FFF & if sel1 { 0x1FFF } else { 0 };
            next_state[index] = if !rst_n {
                0
            } else if state_we {
                next_state_val
            } else {
                state_array[index]
            };
            next_out[index] = if !rst_n {
                0
            } else if ch1_data_we {
                state_array[index]
            } else {
                ch1_out_buf[index]
            };
            index = index.wrapping_add(1);
        }
        let next_regs = if !rst_n {
            (0, false, false, false)
        } else {
            (
                if ch0_buf_data_we {
                    chan_0_data
                } else {
                    ch0_in_buf
                },
                if ch0_buf_vld_we {
                    ch0_buf_ready
                } else {
                    ch0_in_buf_vld
                },
                if ch1_vld_we {
                    ch0_is_vld
                } else {
                    ch1_out_buf_vld
                },
                if stg1_vld_we { stg0_vld_out } else { stg1_vld },
            )
        };

        let mut chan_1_data = [0_u64; 4];
        let mut word = 0_usize;
        while word < 16 {
            let offset = word.wrapping_mul(13);
            let value = u64::from(ch1_out_buf[word] & 0x1FFF);
            chan_1_data[offset / 64] |=
                value.wrapping_shl((offset % 64) as u32);
            if offset % 64 > 51 {
                chan_1_data[offset / 64 + 1] |= value
                    .wrapping_shr(64_u32.wrapping_sub((offset % 64) as u32));
            }
            word = word.wrapping_add(1);
        }
        (
            (next_state, next_out),
            next_regs,
            (ch0_buf_ready, chan_1_data, ch1_out_buf_vld, pipe_idle),
        )
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_dff_eqbits.ys` (keepdc exclusivity), the design `test_case`: `a`
/// and `b`, initially 0, clock `d` and `d | 1'bx`, the `x` reading zero.
/// `proc`, `techmap`, `opt_dff -sat` and `opt_clean -purge` merge them into one
/// `$_DFF_P_`: the design holds. The same design under `opt_dff -sat -keepdc`
/// ends with `The -sat and -keepdc options are mutually exclusive.` (`logger
/// -expect error`), an error of the options of the pass.
const _: () = {
    #[inline(never)]
    fn test_case(d: bool, a: bool, b: bool) -> ((bool, bool), (bool, bool)) {
        let x = false;
        ((d, d | x), (a, b))
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_pow.ys` (default power of two), the RTLIL design `top`: `b = 2 **
/// (a + 2)` over 32 bits of the 15-bit `a`; `opt_expr` turns the `$pow` into
/// a `$shl`, and `equiv_make` against `ref`, `b = 1 << (a+2)`, with
/// `equiv_induct` and `equiv_status -assert` proves it: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16) -> u32 {
        let exponent = u32::from(a & 0x7FFF).wrapping_add(2);
        let b = 2_u32.wrapping_pow(exponent);
        let r#ref = 1_u32.checked_shl(exponent).unwrap_or(0);
        asserted(b == r#ref);
        b
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_pow.ys` (other power of 2 value), the design `top`: `b =
/// 128**(a+2)`; `opt_expr` turns the `$pow` into a `$shl` and a `$mul`, and
/// the equivalence against `ref`, `b = 1 << (7 * (a+2))`, proves it: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16) -> u32 {
        let exponent = u32::from(a & 0x7FFF).wrapping_add(2);
        let b = 128_u32.wrapping_pow(exponent);
        let r#ref =
            1_u32.checked_shl(7_u32.wrapping_mul(exponent)).unwrap_or(0);
        asserted(b == r#ref);
        b
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_reduce_demux.ys`, its first RTLIL design `top`: the `$demux` of
/// `WIDTH 6` and `S_WIDTH 2` over `{ \A [3] \A [1] 1'0 \A [2:0] }` places the
/// field at `S` of the 24-bit `Y`. `equiv_opt -assert opt_reduce -fine`
/// proves the rewrite into a `$demux` of `WIDTH=4`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, s: u8) -> u32 {
        let field = u32::from(a >> 3 & 1) << 5
            | u32::from(a >> 1 & 1) << 4
            | u32::from(a & 0b111);
        field.wrapping_shl(u32::from(s & 0b11).wrapping_mul(6))
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_reduce_demux.ys`, its second RTLIL design `top`: the `$demux` of
/// `A = 6'000000` answers 0 for every `S`; `opt_reduce -fine` removes it: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(s: u8) -> u32 {
        0_u32.wrapping_shl(u32::from(s & 0b11).wrapping_mul(6))
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_reduce_demux.ys`, its third RTLIL design `top`: the `$demux` of
/// `WIDTH 5` and `S_WIDTH 5` over the select `{ \S [0] \S [1] 1'1 \S [0] 1'0
/// }` places `A` in the 160 bits of `Y`. `opt_reduce -fine` narrows the
/// select to `S_WIDTH=2`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, s: u8) -> [u64; 3] {
        let s0 = u32::from(s & 1);
        let s1 = u32::from(s >> 1 & 1);
        let select = s0 << 4 | s1 << 3 | 1 << 2 | s0 << 1;
        let offset = select.wrapping_mul(5);
        let mut y = [0_u64; 3];
        let value = u64::from(a & 0x1F);
        let word = (offset / 64) as usize;
        y[word] = value.wrapping_shl(offset % 64);
        if offset % 64 > 59 && word < 2 {
            y[word + 1] = value.wrapping_shr(64_u32.wrapping_sub(offset % 64));
        }
        y
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_reduce_demux.ys`, its fourth RTLIL design `top`: the `$demux` of
/// `WIDTH 5` over the constant select `2'10` places `A` at bit 10 of the
/// 20-bit `Y`; `opt_reduce -fine` removes it: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> u32 {
        u32::from(a & 0x1F) << (0b10 * 5)
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_map_offset.ys`: the design `top` of the 16-bit memory
/// `mem[3:9]`, its 7 words at the addresses 3 to 9, with the clocked write
/// `mem[wa] <= wd` under `en` and the read `rd = mem[ra]`, an address past the
/// words reading `x`, zero; `memory_map` maps it into the design `gate`, and
/// the design `gold` spells the 7 registers `\mem[3]` to `\mem[9]` with one
/// write and one read each. `equiv_make gold gate equiv`, `equiv_induct
/// -undef` and `equiv_status -assert` prove the two equal: the design holds.
const _: () = {
    #[inline(always)]
    fn gate(ra: u8, wa: u8, wd: u16, en: bool, mem: &mut [u16; 7]) -> u16 {
        let ra = usize::from(ra & 0xF);
        let rd = if (3..=9).contains(&ra) {
            mem[ra - 3]
        } else {
            0
        };
        let wa = usize::from(wa & 0xF);
        if en && (3..=9).contains(&wa) {
            mem[wa - 3] = wd;
        }
        rd
    }

    #[inline(always)]
    fn gold(ra: u8, wa: u8, wd: u16, en: bool, mem: &mut [u16; 7]) -> u16 {
        let (ra, wa) = (ra & 0xF, wa & 0xF);
        let mut rd = 0_u16;
        let mut address = 3_u8;
        while address <= 9 {
            if ra == address {
                rd = mem[usize::from(address - 3)];
            }
            address = address.wrapping_add(1);
        }
        let mut address = 3_u8;
        while address <= 9 {
            if en && wa == address {
                mem[usize::from(address - 3)] = wd;
            }
            address = address.wrapping_add(1);
        }
        rd
    }

    #[inline(never)]
    fn equiv(ra: u8, wa: u8, wd: u16, en: bool, mem: [u16; 7]) -> u16 {
        let mut gate_mem = mem;
        let mut gold_mem = mem;
        let gate_rd = gate(ra, wa, wd, en, &mut gate_mem);
        let gold_rd = gold(ra, wa, wd, en, &mut gold_mem);
        asserted(gate_rd == gold_rd && gate_mem == gold_mem);
        gold_rd
    }

    pending!(equiv => [Verilog]);
};

/// `opt/opt_expr_sub_not.ys` (rewrite `(2^k-1)-x` into `~x` where `x` stays
/// below `2^k`), its first design `test`: the `$sub` `y = 4'hf - b` over 4
/// bits. `equiv_opt -assert opt_expr -fine` proves the rewrite into one
/// `$not`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(b: u8) -> u8 {
        0xF_u8.wrapping_sub(b & 0xF) & 0xF
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_sub_not.ys`, its second design `test`: `y = 4'd3 - b` of the
/// 2-bit `b` over 4 bits; `equiv_opt -assert opt_expr -fine` proves the
/// rewrite into one `$not`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(b: u8) -> u8 {
        3_u8.wrapping_sub(b & 0b11) & 0xF
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_sub_not.ys`, its third design `test`: `y = 4'b1011 - b`,
/// whose constant has a 0 bit, so `opt_expr -fine` leaves no `$not` and
/// `equiv_opt -assert` proves it: the design holds.
const _: () = {
    #[inline(never)]
    fn test(b: u8) -> u8 {
        0b1011_u8.wrapping_sub(b & 0xF) & 0xF
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_sub_not.ys`, its fourth design `test`: `y = 2'b11 - b` of
/// the 4-bit `b` at the 4 bits of `y`, so `opt_expr -fine` leaves no `$not`
/// and `equiv_opt -assert` proves it: the design holds.
const _: () = {
    #[inline(never)]
    fn test(b: u8) -> u8 {
        0b11_u8.wrapping_sub(b & 0xF) & 0xF
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_sub_not.ys`, its fifth design `test`: `out = data[sel]` of
/// the ascending `data [0:3]`, whose `data[0]` stands at the top; `equiv_opt
/// -assert opt -full` proves the rewrite, which leaves no `$sub`, `$add` or
/// `$alu`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(sel: u8, data: u8) -> bool {
        (data & 0xF).wrapping_shr(3_u32.wrapping_sub(u32::from(sel & 0b11))) & 1
            != 0
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_sub_not.ys`, its sixth design `test`: `out = data[sel]` of
/// the ascending `data [0:1]`; `equiv_opt -assert opt -full` proves the
/// rewrite, which leaves no `$sub`, `$add` or `$alu`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(sel: bool, data: u8) -> bool {
        (data & 0b11).wrapping_shr(1_u32.wrapping_sub(u32::from(sel))) & 1 != 0
    }

    holds!(test => [Verilog]);
};

/// `opt/bug2766.ys`, case 1, the design `top`: the 16 words of 4 bits of
/// `mem`, initially `mem[i] = i`, the read `rd = mem[ra]`, and the clocked
/// write `mem[wa] <= {4{sel ? wd : mem[wa][0]}}`, which feeds the word back.
/// `memory_map` with and without `opt_mem_feedback` and `equiv_opt -assert
/// -run prepare: :` prove the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(sel: bool, ra: u8, wa: u8, wd: bool, mem: &mut [u8; 16]) -> u8 {
        let rd = mem[usize::from(ra & 0xF)] & 0xF;
        let wa = usize::from(wa & 0xF);
        let bit = if sel { wd } else { mem[wa] & 1 != 0 };
        mem[wa] = if bit { 0xF } else { 0 };
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/bug2766.ys`, case 2, the design `top`: the 16 bits of `mem`,
/// initially `mem[i] = ^i`, the read `rd = mem[ra]`, and the clocked write
/// `mem[wa] <= tc` of `ta = s1 ? wd : mem[wa]`, `tb = s2 ? wd : ta` and `tc =
/// s3 ? tb : ta`. `memory_map` with and without `opt_mem_feedback` and
/// `equiv_opt -assert -run prepare: :` prove the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        s: (bool, bool, bool),
        ra: u8,
        wa: u8,
        wd: bool,
        mem: &mut [bool; 16],
    ) -> bool {
        let (s1, s2, s3) = s;
        let rd = mem[usize::from(ra & 0xF)];
        let wa = usize::from(wa & 0xF);
        let ta = if s1 { wd } else { mem[wa] };
        let tb = if s2 { wd } else { ta };
        let tc = if s3 { tb } else { ta };
        mem[wa] = tc;
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_arst.ys` (always-active ARST removal), its first design
/// `top`: the 2-bit `$adff`, `$adffe` and `$adlatch` cells `ff0` to `ff2`
/// whose reset to `2'h2` always acts (`ARST` tied to its active level) and
/// `ff3` to `ff5` whose `ARST` is `1'bx`, which reads zero, inactive for the
/// active-high `ff3` and `ff5` and active for the active-low `ff4`.
/// `equiv_opt -undef -assert -multiclock opt_dff`, with and without
/// `-keepdc` and after `simplemap`, proves each rewrite with the cell counts
/// it states: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, arst: bool, en: bool, q: u16) -> u16 {
        let _ = arst;
        let d = u16::from(d & 0b11);
        let ff5 = if en { d } else { q >> 10 & 0b11 };
        0b10 | 0b10 << 2 | 0b10 << 4 | d << 6 | 0b10 << 8 | ff5 << 10
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_arst.ys` (never-active ARST removal), its second design
/// `top`: the 2-bit `$adff`, `$adffe` and `$adlatch` cells `ff0` to `ff2`
/// whose reset stays inactive (`ARST` tied to its inactive level). `equiv_opt
/// -undef -assert -multiclock opt_dff` proves the rewrite into one `$dff`,
/// one `$dffe` and one `$dlatch`, and into 2 `$_DFF_P_`, 2 `$_DFFE_PP_` and 2
/// `$_DLATCH_P_` after `simplemap`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, arst: bool, en: bool, q: u8) -> u8 {
        let _ = arst;
        let d = d & 0b11;
        let ff1 = if en { d } else { q >> 2 & 0b11 };
        let ff2 = if en { d } else { q >> 4 & 0b11 };
        d | ff1 << 2 | ff2 << 4
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_srst.ys` (always-active SRST removal), its first design
/// `top`: the 2-bit `$sdff`, `$sdffe` and `$sdffce` cells `ff0` to `ff2`
/// whose reset to `2'h2` always acts and `ff3` to `ff5` whose `SRST` is
/// `1'bx`, which reads zero, inactive for the active-high `ff3` and active
/// for the active-low `ff4` and `ff5`, `Q` initially `12'h555`; the `$sdffce`
/// cells reset under `EN` alone. `equiv_opt -undef -assert -multiclock
/// opt_dff`, with and without `-keepdc` and after `simplemap`, proves each
/// rewrite with the cell counts it states: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, srst: bool, en: bool, q: u16) -> u16 {
        let _ = srst;
        let d = u16::from(d & 0b11);
        let ff2 = if en { 0b10 } else { q >> 4 & 0b11 };
        let ff5 = if en { 0b10 } else { q >> 10 & 0b11 };
        0b10 | 0b10 << 2 | ff2 << 4 | d << 6 | 0b10 << 8 | ff5 << 10
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_srst.ys` (never-active SRST removal), its second design
/// `top`: the 2-bit `$sdff`, `$sdffe` and `$sdffce` cells `ff0` to `ff2`
/// whose reset stays inactive. `equiv_opt -undef -assert -multiclock opt_dff`
/// proves the rewrite into one `$dff` and 2 `$dffe`, and into 2 `$_DFF_P_`
/// and 4 `$_DFFE_PP_` after `simplemap`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, srst: bool, en: bool, q: u8) -> u8 {
        let _ = srst;
        let d = d & 0b11;
        let ff1 = if en { d } else { q >> 2 & 0b11 };
        let ff2 = if en { d } else { q >> 4 & 0b11 };
        d | ff1 << 2 | ff2 << 4
    }

    holds!(top => [Verilog]);
};

/// The bits `offset` to `offset + width - 1` of the value the words of
/// `value` hold, the lowest word first, for a `width` up to 64.
#[inline(always)]
fn bits(value: &[u64], offset: u32, width: u32) -> u64 {
    let word = (offset / 64) as usize;
    let shift = offset % 64;
    let mut field = value[word].wrapping_shr(shift);
    if shift != 0 && word + 1 < value.len() {
        field |= value[word + 1].wrapping_shl(64_u32.wrapping_sub(shift));
    }
    low(field, width)
}

/// `opt/opt_reduce_bmux.ys`, its first RTLIL design `top`: the `$bmux` of
/// `WIDTH 6` and `S_WIDTH 2` over the 24 bits `{ \A [11:10] \A [3:2] \A [10:9]
/// \A [7] \A [7] \A [8] \A [2] \A [7:6] \A [5] \A [5] \A [3:2] \A [5:4] \A [1]
/// \A [1] \A [3:0] }`, `Y = A[S*6 +: 6]`. `equiv_opt -assert opt_reduce
/// -fine` proves the rewrite into a `$bmux` of `WIDTH=4`: the design holds.
const _: () = {
    const SEGMENTS: [(u32, u32); 15] = [
        (11, 10),
        (3, 2),
        (10, 9),
        (7, 7),
        (7, 7),
        (8, 8),
        (2, 2),
        (7, 6),
        (5, 5),
        (5, 5),
        (3, 2),
        (5, 4),
        (1, 1),
        (1, 1),
        (3, 0),
    ];

    #[inline(never)]
    fn top(a: u16, s: u8) -> u8 {
        let mut bus = 0_u32;
        let mut index = 0_usize;
        while index < SEGMENTS.len() {
            let (high, low_bit) = SEGMENTS[index];
            let width = high - low_bit + 1;
            let field = u32::from(a).wrapping_shr(low_bit) & ((1 << width) - 1);
            bus = bus.wrapping_shl(width) | field;
            index = index.wrapping_add(1);
        }
        (bus.wrapping_shr(u32::from(s & 0b11).wrapping_mul(6)) & 0x3F) as u8
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_reduce_bmux.ys`, its second RTLIL design `top`: the `$bmux` over
/// `{ \A [5:0] \A [5:0] \A [5:0] \A [5:0] }` answers `A` for every `S`;
/// `opt_reduce -fine` removes it: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, s: u8) -> u8 {
        let a = u32::from(a & 0x3F);
        let bus = a << 18 | a << 12 | a << 6 | a;
        (bus.wrapping_shr(u32::from(s & 0b11).wrapping_mul(6)) & 0x3F) as u8
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_reduce_bmux.ys`, its third RTLIL design `top`: the `$bmux` of
/// `WIDTH 5` and `S_WIDTH 5` over the 160-bit `A` and the select `{ \S [1]
/// 1'1 \S [0] \S [1] 1'0 }`; `opt_reduce -fine` narrows the select to
/// `S_WIDTH=2`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: [u64; 3], s: u8) -> u8 {
        let s0 = u32::from(s & 1);
        let s1 = u32::from(s >> 1 & 1);
        let select = s1 << 4 | 1 << 3 | s0 << 2 | s1 << 1;
        bits(&a, select.wrapping_mul(5), 5) as u8
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_reduce_bmux.ys`, its fourth RTLIL design `top`: the `$bmux` of
/// `WIDTH 5` and `S_WIDTH 1` over the 10-bit `A`; `opt_reduce -fine` turns it
/// into one `$mux`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16, s: bool) -> u8 {
        (a.wrapping_shr(u32::from(s).wrapping_mul(5)) & 0x1F) as u8
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_reduce_bmux.ys`, its fifth RTLIL design `top`: the `$bmux` of
/// `WIDTH 5` and `S_WIDTH 0` answers `A`; `opt_reduce -fine` removes it: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> u8 {
        a & 0x1F
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_init.ys`, its first design `top`: the `$dff` cells `ffo`
/// and `ffp` clock `i` into `o`, of `init = 1'b0`, and `p`; `opt_merge`
/// merges them, keeping the initial value (`select -assert-count 1
/// a:init=1'0`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> (bool, bool) {
        (i, i)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_init.ys`, its second design `top`: the `$dff` cells `ff1`
/// and `ff0` clock `i` into the bits of `o`, of `init = 2'b11`; `opt_merge`
/// merges them, keeping one bit of the initial value: the design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> u8 {
        if i { 0b11 } else { 0b00 }
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_init.ys`, its third design `top`: `o` of `init = 1'b0` and
/// `p` without one; `opt_merge` keeps both cells: the design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> (bool, bool) {
        (i, i)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_init.ys`, its fourth design `top`: the first design under
/// `opt_merge -keepdc`, which merges the cells: the design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> (bool, bool) {
        (i, i)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_init.ys`, its fifth design `top`: `o` and `p` without an
/// initial value under `opt_merge -keepdc`, which keeps both cells: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> (bool, bool) {
        (i, i)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_dffmux.ys`, the designs `opt_dffmuxext_unsigned`, `o <= i`
/// of the 2-bit `i` into the 4-bit `o` under `ce`, and
/// `opt_dffmuxext_signed`, the same of a signed `i`, extended with its sign;
/// `proc` and `equiv_opt -assert opt` prove each rewrite, which narrows the
/// `$dffe` to `WIDTH=2`: each design holds.
const _: () = {
    #[inline(never)]
    fn opt_dffmuxext_unsigned(ce: bool, i: u8, o: u8) -> u8 {
        if ce { i & 0b11 } else { o & 0xF }
    }

    #[inline(never)]
    fn opt_dffmuxext_signed(ce: bool, i: u8, o: u8) -> u8 {
        if ce {
            (((i << 6).cast_signed() >> 6).cast_unsigned()) & 0xF
        } else {
            o & 0xF
        }
    }

    holds!(opt_dffmuxext_unsigned, opt_dffmuxext_signed => [Verilog]);
};

/// `opt/opt_dff_dffmux.ys`, the designs `opt_dffmuxext_const` and
/// `opt_dffmuxext_const_init`: `o <= {1'b0, i[1], 2'b1x, i[0], 1'bz}` under
/// `ce`, the `x` and `z` bits reading zero, `o` initially `6'b0x00x1` in the
/// second; `proc` and `equiv_opt -assert opt` prove each rewrite, which
/// narrows the `$dffe` to `WIDTH=2` and `WIDTH=4`: each design holds.
const _: () = {
    #[inline(always)]
    fn data(i: u8) -> u8 {
        (i >> 1 & 1) << 4 | 1 << 3 | (i & 1) << 1
    }

    #[inline(never)]
    fn opt_dffmuxext_const(ce: bool, i: u8, o: u8) -> u8 {
        if ce { data(i) } else { o & 0x3F }
    }

    #[inline(never)]
    fn opt_dffmuxext_const_init(ce: bool, i: u8, o: u8) -> u8 {
        if ce { data(i) } else { o & 0x3F }
    }

    holds!(opt_dffmuxext_const, opt_dffmuxext_const_init => [Verilog]);
};

/// `opt/opt_dff_dffmux.ys`, the designs `opt_dffmuxext_unsigned_rst`, `o <=
/// 0` under `rst` and else `o <= i` under `ce`; `opt_dffmuxext_signed_rst`,
/// `o <= i` of the signed `i` under `ce` and then `o <= 4'b1111` under
/// `!rstn`; and `opt_dffmuxext_signed_rst_init`, the same with `initial o <=
/// 4'b0010`. `equiv_opt -assert opt` proves the first two, and `opt`,
/// `wreduce`, `miter -equiv` and `sat -tempinduct -verify -prove-asserts`
/// prove the third; each narrows the `$sdffe` to `WIDTH=2` or `WIDTH=3`:
/// each design holds.
const _: () = {
    #[inline(always)]
    fn signed_rst(ce: bool, rstn: bool, i: u8, o: u8) -> u8 {
        let mut next = o & 0xF;
        if ce {
            next = (((i << 6).cast_signed() >> 6).cast_unsigned()) & 0xF;
        }
        if !rstn {
            next = 0b1111;
        }
        next
    }

    #[inline(never)]
    fn opt_dffmuxext_unsigned_rst(ce: bool, rst: bool, i: u8, o: u8) -> u8 {
        if rst {
            0
        } else if ce {
            i & 0b11
        } else {
            o & 0xF
        }
    }

    #[inline(never)]
    fn opt_dffmuxext_signed_rst(ce: bool, rstn: bool, i: u8, o: u8) -> u8 {
        signed_rst(ce, rstn, i, o)
    }

    #[inline(never)]
    fn opt_dffmuxext_signed_rst_init(ce: bool, rstn: bool, i: u8, o: u8) -> u8 {
        signed_rst(ce, rstn, i, o)
    }

    holds!(
        opt_dffmuxext_unsigned_rst,
        opt_dffmuxext_signed_rst,
        opt_dffmuxext_signed_rst_init
        => [Verilog]
    );
};

/// The `$xor` of two values read as their ones and their `x` bits: `x`
/// where either is `x`, and the exclusive or elsewhere.
#[inline(always)]
fn xor4(a: (u8, u8), b: (u8, u8)) -> (u8, u8) {
    let x = a.1 | b.1;
    ((a.0 ^ b.0) & !x, x)
}

/// `opt/opt_expr_xnor.ys`, its first design `gold` under `read_verilog
/// -noopt`: `o = 1'bx ~^ i`, `x` for every `i`. `opt_expr` folds the copies,
/// `opt_expr -keepdc` keeps one cell, and the miters under `-enable_undef`
/// prove each rewrite: the design holds. Each value reads as its ones and
/// its `x` bits.
const _: () = {
    #[inline(never)]
    fn gold(i: bool) -> (u8, u8) {
        let o = xor4((0, 1), (u8::from(i), 0));
        (!o.0 & !o.1 & 1, o.1 & 1)
    }

    holds!(gold => [Verilog]);
};

/// `opt/opt_expr_xnor.ys`, its second design `gold`: `o = {1'bx, 1'b0, 1'b0,
/// 1'b1, 1'bx, 1'b1, i} ~^ {7{i}}` over 7 bits; `opt_expr -fine` and the rest
/// fold or keep the cell, and the miters under `-enable_undef` prove each
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(i: bool) -> (u8, u8) {
        let i = u8::from(i);
        let o = xor4(
            (0b0001010 | i, 0b1000100),
            (if i != 0 { 0x7F } else { 0 }, 0),
        );
        (!o.0 & !o.1 & 0x7F, o.1 & 0x7F)
    }

    holds!(gold => [Verilog]);
};

/// `opt/opt_expr_xnor.ys`, its third design `gold` (single-bit `$xnor`
/// extension): over 2 bits `o = i ~^ i`, 3, `p = 1'b0 ~^ i` and `q = 1'b1 ~^
/// i`, each 1-bit operand zero-extended, so the top bit answers 1. The passes
/// fold or keep the cells and the miters prove each rewrite: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn gold(i: bool) -> (u8, u8, u8) {
        let i = u8::from(i);
        let o = !(i ^ i) & 0b11;
        let p = !(0 ^ i) & 0b11;
        let q = !(1 ^ i) & 0b11;
        (o, p, q)
    }

    holds!(gold => [Verilog]);
};

/// `opt/opt_expr_xor.ys`, its first design `top`: `y[0] = a^1'b0`, `y[1] =
/// 1'b1^a`, `y[2] = a~^1'b0` and `y[3] = 1'b1^~a`. `equiv_opt -assert
/// opt_expr` proves the rewrite into 2 `$not`, and into 2 `$_NOT_` after
/// `simplemap`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> u8 {
        let y0 = a ^ false;
        let y1 = true ^ a;
        let y2 = !(a ^ false);
        let y3 = !(true ^ a);
        u8::from(y0) | u8::from(y1) << 1 | u8::from(y2) << 2 | u8::from(y3) << 3
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_expr_xor.ys`, its second design `top`: the `$_XNOR_` cells `u0`
/// of `a` and `1'b0` and `u1` of `1'b1` and `a`; `equiv_opt -assert opt_expr`
/// proves the rewrite into one `$_NOT_`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> u8 {
        let y0 = !(a ^ false);
        let y1 = !(true ^ a);
        u8::from(y0) | u8::from(y1) << 1
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_expr_xor.ys`, its third design `top`: over 2 bits `w = a^1'b0`, `x
/// = a^1'b1`, `y = a~^1'b0` and `z = a~^1'b1`, each 1-bit operand
/// zero-extended; `equiv_opt -assert opt_expr` proves the rewrite: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> (u8, u8, u8, u8) {
        let a = u8::from(a);
        let w = a ^ 0b00;
        let x = a ^ 0b01;
        let y = !(a ^ 0b00) & 0b11;
        let z = !(a ^ 0b01) & 0b11;
        (w, x, y, z)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_expr_xor.ys`, its fourth design `gold` under `read_verilog
/// -noopt`: `o = 1'bx ^ i`, `x` for every `i`; the passes fold or keep the
/// cell, and the miters under `-enable_undef` prove each rewrite: the design
/// holds. Each value reads as its ones and its `x` bits.
const _: () = {
    #[inline(never)]
    fn gold(i: bool) -> (u8, u8) {
        let o = xor4((0, 1), (u8::from(i), 0));
        (o.0 & 1, o.1 & 1)
    }

    holds!(gold => [Verilog]);
};

/// `opt/opt_expr_xor.ys`, its fifth design `gold`: `o = {1'bx, 1'b0, 1'b0,
/// 1'b1, 1'bx, 1'b1, i} ^ {7{i}}` over 7 bits; the passes fold or keep the
/// cell (3 `$_XOR_` under `-keepdc` after `simplemap`), and the miters under
/// `-enable_undef` prove each rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(i: bool) -> (u8, u8) {
        let i = u8::from(i);
        let o = xor4(
            (0b0001010 | i, 0b1000100),
            (if i != 0 { 0x7F } else { 0 }, 0),
        );
        (o.0 & 0x7F, o.1 & 0x7F)
    }

    holds!(gold => [Verilog]);
};

/// `opt/opt_dff_en.ys` (always-active EN removal), its first design `top`:
/// the 2-bit cells `ff0` to `ff5` (`$dffe`, `$adffe`, `$sdffe`, `$sdffce`,
/// `$dffsre`, `$dlatch`) whose enable always acts, each taking `D` under its
/// reset to `2'h2` or its asynchronous `CLR` and active-low `SET`; `ff6` and
/// `ff7` drive `Q[13:12]` and `Q[15:14]`, past the 12 bits of `Q`.
/// `equiv_opt -undef -assert -multiclock opt_dff` proves the rewrite without
/// `ff6` and `ff7`, and `opt_dff` removes every enable (1 `$dff`, 2 `$sdff`,
/// 1 `$adff`, 1 `$dffsr`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, srst: bool, arst: bool, clr: u8, set: u8) -> u16 {
        let d = u16::from(d & 0b11);
        let ff1 = if arst { 0b10 } else { d };
        let ff2 = if srst { 0b10 } else { d };
        let ff3 = if srst { 0b10 } else { d };
        let ff4 = set_clear(
            u128::from(d),
            u128::from(!set & 0b11),
            u128::from(clr & 0b11),
        ) as u16;
        d | ff1 << 2 | ff2 << 4 | ff3 << 6 | ff4 << 8 | d << 10
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_dff_en.ys` (never-active EN removal), its second design `top`:
/// the 2-bit cells `ff0` to `ff7` whose enable never acts, each keeping `Q`
/// but for the reset of `$adffe`, `$sdffe` and `$adlatch` and the `CLR` and
/// `SET` of `$dffsre` and `$dlatchsr`, and `ff8` to `ff15` whose `EN` is
/// `1'bx`, which reads zero, inactive for the active-high enables and active
/// for the active-low ones, `Q` initially `32'h55555555`. `equiv_opt -undef
/// -assert -multiclock opt_dff`, with and without `-keepdc` and after
/// `simplemap`, proves each rewrite with the cell counts it states: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, srst: bool, arst: bool, clr: u8, set: u8, q: u32) -> u32 {
        let d = u128::from(d & 0b11);
        let field = |index: u32| u128::from(q.wrapping_shr(index) & 0b11);
        let clr = u128::from(clr & 0b11);
        let set = u128::from(!set & 0b11);
        let next = [
            field(0),
            if arst { 0b10 } else { field(2) },
            if srst { 0b10 } else { field(4) },
            field(6),
            set_clear(field(8), set, clr),
            field(10),
            if arst { 0b10 } else { field(12) },
            set_clear(field(14), set, clr),
            field(16),
            if arst { 0b10 } else { d },
            if srst { 0b10 } else { field(20) },
            field(22),
            set_clear(d, set, clr),
            field(26),
            if arst { 0b10 } else { d },
            set_clear(d, set, clr),
        ];
        let mut out = 0_u32;
        let mut index = 0_usize;
        while index < 16 {
            out |= (next[index] as u32)
                .wrapping_shl((index as u32).wrapping_mul(2));
            index = index.wrapping_add(1);
        }
        out
    }

    pending!(top => [Verilog]);
};

/// `opt/bug1793.ys` (`rmports` removes output ports driven inside and unused
/// by every instance, YosysHQ/yosys issue 1793), its first design `top`:
/// `sub` answers `x = a` and `y = ~a`, and `top` connects `x` to `o`, leaving
/// `z` and `y` open. `rmports` removes `y` and `z` from `sub`, and
/// `hierarchy -check` passes: the design holds.
const _: () = {
    #[inline(always)]
    fn sub(a: bool, z: bool) -> (bool, bool) {
        let _ = z;
        (a, !a)
    }

    #[inline(never)]
    fn top(a: bool) -> bool {
        let (x, _y) = sub(a, false);
        x
    }

    holds!(top => [Verilog]);
};

/// `opt/bug1793.ys`, its second design `top` (an output stays where any
/// instance reads it): `s1` connects `x` to `o` and `s2` connects `y` to `p`;
/// `rmports` keeps both outputs of `sub`: the design holds.
const _: () = {
    #[inline(always)]
    fn sub(a: bool) -> (bool, bool) {
        (a, !a)
    }

    #[inline(never)]
    fn top(a: bool) -> (bool, bool) {
        let (o, _) = sub(a);
        let (_, p) = sub(a);
        (o, p)
    }

    holds!(top => [Verilog]);
};

/// `opt/bug1793.ys`, its third design `top` (a cell not yet derived names its
/// ports `$1`, `$2`, ...): `sub` answers `xs = as & bs` and `ys = as ^ cs`,
/// and the instance `s(a, t, b)` connects `as`, `xs` and `bs` by position,
/// leaving `ys` and `cs` open, the open input reading zero; `o = t ^ a`.
/// `rmports` keeps both outputs of `sub`: the design holds.
const _: () = {
    #[inline(always)]
    fn sub(r#as: bool, bs: bool, cs: bool) -> (bool, bool) {
        (r#as & bs, r#as ^ cs)
    }

    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        let (t, _) = sub(a, b, false);
        t ^ a
    }

    holds!(top => [Verilog]);
};

/// `opt/bug1793.ys`, its fourth design `top` (a box parent): `mid` instances
/// `sub` and connects `y` to the hidden wire `dead`, `mid` a `whitebox`, and
/// `top` instances `mid`; `rmports` leaves `sub` one output: the design
/// holds.
const _: () = {
    #[inline(always)]
    fn sub(a: bool) -> (bool, bool) {
        (a, !a)
    }

    #[inline(always)]
    fn mid(a: bool) -> bool {
        let (x, _dead) = sub(a);
        x
    }

    #[inline(never)]
    fn top(a: bool) -> bool {
        mid(a)
    }

    holds!(top => [Verilog]);
};

/// `opt/bug1793.ys`, its fifth design: `use1` and `use2` each instance `sub`
/// and read `x` alone, and no module holds the `top` attribute; `rmports`
/// keeps both outputs, `rmports -purge` keeps `x`, and after `delete use2`
/// and `hierarchy -top use1` `rmports` keeps `x`: the design holds.
const _: () = {
    #[inline(always)]
    fn sub(a: bool) -> (bool, bool) {
        (a, !a)
    }

    #[inline(never)]
    fn use1(a: bool) -> bool {
        sub(a).0
    }

    #[inline(never)]
    fn use2(a: bool) -> bool {
        sub(a).0
    }

    holds!(use1, use2 => [Verilog]);
};

/// `opt/bug1793.ys`, its sixth design `TOP` (repro): `sub` answers `ys = as &
/// bs` over 4 bits, and `TOP` connects `{NC, tmp}` to it, `y = tmp`, the low 3
/// bits; `delete w:NC`, `splitnets -ports`, `rmports` and `clean -purge`
/// leave the port counts the script states: the design holds.
const _: () = {
    #[inline(always)]
    fn sub(r#as: u8, bs: u8) -> u8 {
        r#as & bs & 0xF
    }

    #[inline(never)]
    fn top(a: u8, b: u8) -> u8 {
        let ys = sub(a, b);
        let tmp = ys & 0b111;
        tmp
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_basic.ys`, its first design `top` (the most basic case,
/// binary): `X = A + B` and `Y = A + B`; `equiv_opt -assert opt_merge` merges
/// the two `$add` into one: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> (u8, u8) {
        (a.wrapping_add(b), a.wrapping_add(b))
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_basic.ys`, its second design `top` (a different input): `X =
/// A + B` and `Y = A + C`; `opt_merge` keeps both `$add`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8) -> (u8, u8) {
        (a.wrapping_add(b), a.wrapping_add(c))
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_basic.ys`, its third design `top` (unary): `X = ^A` and `Y =
/// ^A`; `opt_merge` merges the two `$reduce_xor`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> (bool, bool) {
        (a.count_ones() & 1 != 0, a.count_ones() & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_basic.ys`, its fourth design `top` (unary inputs sorted): the
/// `$reduce_xor` cells `one` of `{A, B}` and `other` of `{B, A}`; `equiv_opt
/// -assert opt_merge` merges them: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> (bool, bool) {
        let one = u16::from(a) << 8 | u16::from(b);
        let other = u16::from(b) << 8 | u16::from(a);
        (one.count_ones() & 1 != 0, other.count_ones() & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_basic.ys`, its fifth design `top` (unary unified where
/// valid): the `$reduce_or` cells of `{A, B, B}` and `{A, A, B}`; `equiv_opt
/// -assert opt_merge` merges them: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> (bool, bool) {
        let one = u32::from(a) << 16 | u32::from(b) << 8 | u32::from(b);
        let other = u32::from(a) << 16 | u32::from(a) << 8 | u32::from(b);
        (one != 0, other != 0)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_basic.ys`, its sixth design `top` (unary kept where unifying
/// changes the answer): the `$reduce_xor` cells of `{A, B, B}` and `{A, A, B}`;
/// `equiv_opt -assert opt_merge` keeps both: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> (bool, bool) {
        let one = u32::from(a) << 16 | u32::from(b) << 8 | u32::from(b);
        let other = u32::from(a) << 16 | u32::from(a) << 8 | u32::from(b);
        (one.count_ones() & 1 != 0, other.count_ones() & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_basic.ys`, its seventh design `top` (the general case of
/// the inputs of a cell, accepted): `X = A > B` and `Y = A > B`; `equiv_opt
/// -assert opt_merge` merges the two `$gt`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> (bool, bool) {
        (a > b, a > b)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_merge_basic.ys`, its eighth design `top` (the general case of the
/// inputs of a cell, rejected): `X = A > B` and `Y = A > C`; `opt_merge` keeps
/// both `$gt`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8) -> (bool, bool) {
        (a > b, a > c)
    }

    holds!(top => [Verilog]);
};

/// The `$alu` of 4 bits: `B` inverted under `BI`, `Y = A + B + CI`, `X = A ^
/// B` and `CO` the carry out of each bit.
#[inline(always)]
fn alu4(a: u8, b: u8, bi: bool, ci: bool) -> (u8, u8, u8) {
    let a = a & 0xF;
    let b = if bi { !b & 0xF } else { b & 0xF };
    let mut carry = u8::from(ci);
    let mut y = 0_u8;
    let mut co = 0_u8;
    let mut bit = 0_u32;
    while bit < 4 {
        let sum = (a >> bit & 1) + (b >> bit & 1) + carry;
        y |= (sum & 1) << bit;
        carry = sum >> 1;
        co |= carry << bit;
        bit = bit.wrapping_add(1);
    }
    (y, a ^ b, co)
}

/// `opt/opt_expr_alu.ys`, its first design `test`: `y = {a,1'b0} + 1'b1` over 2
/// bits; `alumacc` and `equiv_opt -assert opt_expr -fine` prove the rewrite
/// into one `$pos`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool) -> u8 {
        (u8::from(a) << 1).wrapping_add(1) & 0b11
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_alu.ys`, its second design `test`: `y = {a,1'b1} + 1'b1`,
/// which `alumacc` keeps as one `$alu`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool) -> u8 {
        (u8::from(a) << 1 | 1).wrapping_add(1) & 0b11
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_alu.ys`, its third design `test`: `y = {a,1'b1} - 1'b1`;
/// `equiv_opt -assert opt_expr -fine` proves the rewrite into one `$pos`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool) -> u8 {
        (u8::from(a) << 1 | 1).wrapping_sub(1) & 0b11
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_alu.ys`, its fourth design `test`: `y = {a,3'b101} - 1'b1`
/// over 4 bits; `equiv_opt -assert opt_expr -fine` proves the rewrite into one
/// `$pos`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool) -> u8 {
        (u8::from(a) << 3 | 0b101).wrapping_sub(1) & 0xF
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_alu.ys`, its fifth design `test`: the same under `alumacc`;
/// `equiv_opt -assert opt_expr -fine` proves the rewrite into one `$not`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool) -> u8 {
        (u8::from(a) << 3 | 0b101).wrapping_sub(1) & 0xF
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_alu.ys`, its sixth design `test`: `y = -{a[1], 2'b10, a[0]}`
/// over 4 bits; `alumacc` and `equiv_opt -assert opt -fine` prove the rewrite
/// into one `$alu` of `Y_WIDTH=3` and one `$not`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8) -> u8 {
        let value = (a >> 1 & 1) << 3 | 0b10 << 1 | (a & 1);
        value.wrapping_neg() & 0xF
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_alu.ys`, its seventh design `test`: `y = {a[3:2], 1'b1,
/// a[1:0]} + {b[2], 2'b11, b[1:0]}` over 6 bits; `equiv_opt -assert opt -fine`
/// proves the rewrite into two `$alu` of `Y_WIDTH=2` and `Y_WIDTH=3`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8) -> u8 {
        let lhs = (a >> 2 & 0b11) << 3 | 1 << 2 | (a & 0b11);
        let rhs = (b >> 2 & 1) << 4 | 0b11 << 2 | (b & 0b11);
        lhs.wrapping_add(rhs) & 0x3F
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_alu.ys`, its eighth design `test`: `y = {a[3:2], 1'b0, a[1:0]}
/// + {b[3:2], 1'b0, b[1:0]}` over 6 bits; `equiv_opt -assert opt -fine` proves
/// the rewrite into two `$alu` of `Y_WIDTH=3`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8) -> u8 {
        let lhs = (a >> 2 & 0b11) << 3 | (a & 0b11);
        let rhs = (b >> 2 & 0b11) << 3 | (b & 0b11);
        lhs.wrapping_add(rhs) & 0x3F
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_alu.ys`, its ninth design `test`: the `$alu` of `A = a`, `B =
/// 4'h0`, `BI` and `CI` 0; `equiv_opt -assert opt` removes it: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8) -> (u8, u8, u8) {
        alu4(a, 0x0, false, false)
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_alu.ys`, its tenth design `test`: the `$alu` of `A = a`, `B =
/// 4'h0`, `BI` and `CI` 1; `equiv_opt -assert opt` removes it: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8) -> (u8, u8, u8) {
        alu4(a, 0x0, true, true)
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_alu.ys`, its eleventh design `test`: the `$alu` of `A = 4'h0`,
/// `B = a`, `BI` and `CI` 0; `equiv_opt -assert opt` removes it: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8) -> (u8, u8, u8) {
        alu4(0x0, a, false, false)
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its first design `test`: `y = a * 0` over 8 bits;
/// `equiv_opt -assert opt_expr -fine` replaces the `$mul` with zero: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool) -> u8 {
        u8::from(a).wrapping_mul(0)
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its second design `test` (`opt.opt_expr.mul_shift`):
/// `y = a * 8` and `z = 8 * a` over 16 bits; `equiv_opt -assert opt_expr -fine`
/// replaces each `$mul` with a shift by a constant, leaving no `$shl`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8) -> (u16, u16) {
        (
            u16::from(a).wrapping_mul(8),
            8_u16.wrapping_mul(u16::from(a)),
        )
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its third design `test`: `y = a / 4`; `equiv_opt
/// -assert opt_expr -fine` replaces the `$div` with a shift: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8) -> u8 {
        a / 4
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its fourth design `test`: `y = a / 0`, `x`, zero;
/// `opt_expr -fine` replaces it with the constant `x` and leaves no cell: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8) -> u8 {
        a.checked_div(0).unwrap_or(0)
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its fifth design `test`: `y = s ? 1'b1 : 1'b0`;
/// `equiv_opt -assert opt_expr -fine -mux_bool` connects `s`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(s: bool) -> bool {
        if s { true } else { false }
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its sixth design `test`: `y = s ? 1'b0 : 1'b1`;
/// `equiv_opt -assert opt_expr -fine -mux_bool` turns the `$mux` into one
/// `$not`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(s: bool) -> bool {
        if s { false } else { true }
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its seventh design `test`: `y = (a == b)` over 4
/// bits; `equiv_opt -assert opt_expr -fine` keeps one `$eq`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8) -> bool {
        a & 0xF == b & 0xF
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its eighth design `test` (`opt.opt_expr.eqneq.*`)
/// under `read_verilog -noopt`: `y1 = 2'b01 == 2'b10`, `y2 = 2'b01 != 2'b10`,
/// `y3 = 2'b01 !== 2'b10` and `y4 = 2'b01 === 2'b10`; `equiv_opt -assert
/// opt_expr` folds each into a constant: the design holds.
const _: () = {
    #[inline(never)]
    fn test() -> (bool, bool, bool, bool) {
        (0b01 == 0b10, 0b01 != 0b10, 0b01 != 0b10, 0b01 == 0b10)
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its ninth design `test`
/// (`opt.opt_expr.invert.double`): `not_a = ~a` and `y = ~not_a`; `equiv_opt
/// -assert opt_expr` and `opt_clean -purge` remove both `$not`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool) -> bool {
        let not_a = !a;
        !not_a
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its tenth design `test`
/// (`opt.opt_expr.reduce_xnor_not`): `y = ~^a` of one bit; `equiv_opt -assert
/// opt_expr -full` turns it into one `$not`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: bool) -> bool {
        !a
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its eleventh design `test`
/// (`opt.opt_expr.mod_mask`): `y = a % 8`; `equiv_opt -assert opt_expr -full`
/// replaces the `$mod` with a slice, leaving no `$and`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8) -> u8 {
        a % 8
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_expr_more.ys`, its twelfth design `test`
/// (`opt.opt_expr.eqneq.empty`): `y1 = 7'b1 == 7'b1` over 8 bits; `equiv_opt
/// -assert opt_expr -full` folds the `$eq`: the design holds.
const _: () = {
    #[inline(never)]
    fn test() -> u8 {
        u8::from(0b1 == 0b1)
    }

    holds!(test => [Verilog]);
};

/// `opt/opt_mem_feedback.ys` (the good case: a proper feedback port), its
/// first design `top`: the 16 words of 16 bits of `mem`, the read `rd =
/// mem[ra]`, and under `en` the clocked write `mem[wa] <= {mem[wa][15:8], s ?
/// wd[7:0] : mem[wa][7:0]}`. `opt_mem_feedback` leaves one `$memrd_v2`, and
/// `memory_map` and `equiv_opt -assert -run prepare: :` prove the rewrite: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(
        en: bool,
        s: bool,
        ra: u8,
        wa: u8,
        wd: u16,
        mem: &mut [u16; 16],
    ) -> u16 {
        let rd = mem[usize::from(ra & 0xF)];
        let wa = usize::from(wa & 0xF);
        if en {
            let old = mem[wa];
            let low = if s { wd & 0xFF } else { old & 0xFF };
            mem[wa] = old & 0xFF00 | low;
        }
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_mem_feedback.ys` (a bad case: the read port serves more), its
/// second design `top`: `rd = mem[wa]`, and under `en` the clocked write
/// `mem[wa] <= {s ? rd : wd[15:8], s ? wd[7:0] : rd}`, whose two members each
/// stand at the 16 bits of `rd`, so the 16-bit word keeps the second, `s ?
/// wd[7:0] : rd`. `opt_mem_feedback` keeps the `$memrd`, and the equivalence
/// proves the map: the design holds.
const _: () = {
    #[inline(never)]
    fn top(en: bool, s: bool, wa: u8, wd: u16, mem: &mut [u16; 16]) -> u16 {
        let wa = usize::from(wa & 0xF);
        let rd = mem[wa];
        if en {
            let high = if s { rd } else { wd >> 8 };
            let low = if s { wd & 0xFF } else { rd };
            let concatenation = u32::from(high) << 16 | u32::from(low);
            mem[wa] = concatenation as u16;
        }
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_mem_feedback.ys` (a bad case: another reader of the mux), its
/// third design `top`: `rd = s ? wd : mem[wa]` and under `en` the clocked
/// write `mem[wa] <= rd`. `opt_mem_feedback` keeps the `$memrd`, and the
/// equivalence proves the map: the design holds.
const _: () = {
    #[inline(never)]
    fn top(en: bool, s: bool, wa: u8, wd: u16, mem: &mut [u16; 16]) -> u16 {
        let wa = usize::from(wa & 0xF);
        let rd = if s { wd } else { mem[wa] };
        if en {
            mem[wa] = rd;
        }
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_mem_feedback.ys` (a tricky case: a feedback path whose priority
/// stays), its fourth design `top`: the clocked writes `mem[wa1] <= sel ? wd1
/// : mem[wa1]` and then `mem[wa2] <= mem[wa2]`, the second winning where the
/// addresses meet, and the read `rd = mem[ra]`. `opt_mem_feedback` leaves
/// one `$memrd_v2`, and the equivalence proves the map: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        sel: bool,
        wa1: u8,
        wa2: u8,
        wd1: u16,
        ra: u8,
        mem: &mut [u16; 16],
    ) -> u16 {
        let rd = mem[usize::from(ra & 0xF)];
        let (wa1, wa2) = (usize::from(wa1 & 0xF), usize::from(wa2 & 0xF));
        let old1 = mem[wa1];
        let old2 = mem[wa2];
        mem[wa1] = if sel { wd1 } else { old1 };
        mem[wa2] = old2;
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_expr_shift.ys` (edge cases of signed ports, mixed widths and shift
/// amounts past the width), its first design `top`: the 20 outputs of 8 bits
/// shift the unsigned `in_u` and the signed `in_s` of 4 bits by 20 through
/// `<<`, `>>`, `<<<`, `>>>` and `in[shamt +: 8]` of `shamt = 20`, into
/// unsigned and signed outputs. Every shift past the width answers 0 but
/// `in_s >>> 20`, which extends `in_s` with its sign into the 8 bits and
/// answers its sign in every bit, and the part select past `in` reads `x`,
/// zero. `equiv_opt opt_expr` folds every shift: the design holds.
const _: () = {
    #[inline(never)]
    fn top(in_u: u8, in_s: u8) -> [u8; 20] {
        let shamt = 20_u32;
        let u = u64::from(in_u & 0xF);
        let s = sext(u64::from(in_s), 4);
        let shl =
            |value: u64| low(value.checked_shl(shamt).unwrap_or(0), 8) as u8;
        let shr =
            |value: u64| low(value, 8).checked_shr(shamt).unwrap_or(0) as u8;
        let sshr = low((s.cast_signed() >> 63).cast_unsigned(), 8) as u8;
        let shiftx =
            |value: u64| low(value, 4).checked_shr(shamt).unwrap_or(0) as u8;
        [
            shl(u),
            shl(u),
            shl(s),
            shl(s),
            shr(u),
            shr(u),
            shr(s),
            shr(s),
            shl(u),
            shl(u),
            shl(s),
            shl(s),
            shr(u),
            shr(u),
            sshr,
            sshr,
            shiftx(u),
            shiftx(u),
            shiftx(s),
            shiftx(s),
        ]
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_expr_shift.ys`, its second design `top`: the unsigned 4-bit `in`
/// shifted by `36'hfffffffff` through `<<`, `>>`, `<<<` and `>>>`, each 0,
/// and `in[36'hfffffffff +: 8]`, `x`, zero, and by the signed `shamt =
/// 36'hfffffffff`, whose shifts read the amount unsigned and answer 0 and
/// whose part select `in[shamt +: 8]` starts at bit `-1`, so `shiftx_s`
/// holds `in` from its bit 1. `equiv_opt opt_expr` folds every shift: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(r#in: u8) -> [u8; 10] {
        let value = u64::from(r#in & 0xF);
        let amount = 0xF_FFFF_FFFF_u64;
        let shl = low(value.checked_shl(amount as u32).unwrap_or(0), 8) as u8;
        let shifted = if amount >= 64 { 0 } else { shl };
        let shiftx_s = low(value << 1, 8) as u8;
        [
            shifted, shifted, shifted, shifted, 0, shifted, shifted, shifted,
            shifted, shiftx_s,
        ]
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_expr_shift.ys`, its third design `top`: the 4-bit `in` shifted
/// by `33'h0ffffffff` through `<<`, `>>`, `<<<` and `>>>`, each 0.
/// `equiv_opt -assert opt_expr` folds every shift: the design holds.
const _: () = {
    #[inline(never)]
    fn top(r#in: u8) -> [u8; 4] {
        let value = u64::from(r#in & 0xF);
        let amount = 0x0_FFFF_FFFF_u64;
        let shl = if amount >= 8 {
            0
        } else {
            low(value << amount, 8) as u8
        };
        let shr = if amount >= 8 {
            0
        } else {
            (value >> amount) as u8
        };
        [shl, shr, shl, shr]
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_expr_shift.ys`, its fourth design `top`: the 4-bit `in` shifted
/// by `32'hffffffff`, each shift 0 and `in[32'hffffffff +: 8]` `x`, zero, and
/// by the signed `shamt = 32'hffffffff`, whose shifts answer 0 and whose part
/// select starts at bit `-1`, so `shiftx_s` holds `in` from its bit 1.
/// `equiv_opt opt_expr` folds every shift: the design holds.
const _: () = {
    #[inline(never)]
    fn top(r#in: u8) -> [u8; 10] {
        let value = u64::from(r#in & 0xF);
        let amount = 0xFFFF_FFFF_u64;
        let shifted = if amount >= 8 {
            0
        } else {
            low(value << amount, 8) as u8
        };
        let shiftx_s = low(value << 1, 8) as u8;
        [
            shifted, shifted, shifted, shifted, 0, shifted, shifted, shifted,
            shifted, shiftx_s,
        ]
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_mem_priority.ys` (a bad case: independent write ports), its first
/// design `top`: the 16 words of 4 bits of `mem`, the read `rd = mem[ra]`,
/// and the clocked writes `mem[wa1] <= wd1` under `we1` and then `mem[wa2] <=
/// wd2` under `we2`, the second winning where the addresses meet. `memory
/// -nomap` keeps the priority (`WR_PRIORITY_MASK=4'b0100`): the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(
        wa: (u8, u8),
        ra: u8,
        wd: (u8, u8),
        we: (bool, bool),
        mem: &mut [u8; 16],
    ) -> u8 {
        let rd = mem[usize::from(ra & 0xF)];
        if we.0 {
            mem[usize::from(wa.0 & 0xF)] = wd.0 & 0xF;
        }
        if we.1 {
            mem[usize::from(wa.1 & 0xF)] = wd.1 & 0xF;
        }
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_mem_priority.ys` (a good case: addresses that always differ),
/// its second design `top`: the writes `mem[wa] <= wd1` and `mem[wa ^ 1] <=
/// wd2`; `memory -nomap` drops the priority (`WR_PRIORITY_MASK=4'b0000`): the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(
        wa: u8,
        ra: u8,
        wd: (u8, u8),
        we: (bool, bool),
        mem: &mut [u8; 16],
    ) -> u8 {
        let rd = mem[usize::from(ra & 0xF)];
        if we.0 {
            mem[usize::from(wa & 0xF)] = wd.0 & 0xF;
        }
        if we.1 {
            mem[usize::from((wa ^ 1) & 0xF)] = wd.1 & 0xF;
        }
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_mem_priority.ys` (bad case 2), its third design `top`: the
/// writes `mem[wa] <= wd1` and `mem[wa | 1] <= wd2`, whose addresses meet for
/// an odd `wa`; `memory -nomap` keeps the priority
/// (`WR_PRIORITY_MASK=4'b0100`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        wa: u8,
        ra: u8,
        wd: (u8, u8),
        we: (bool, bool),
        mem: &mut [u8; 16],
    ) -> u8 {
        let rd = mem[usize::from(ra & 0xF)];
        if we.0 {
            mem[usize::from(wa & 0xF)] = wd.0 & 0xF;
        }
        if we.1 {
            mem[usize::from((wa | 1) & 0xF)] = wd.1 & 0xF;
        }
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_mem_priority.ys` (good case 2: disjoint bit enables), its
/// fourth design `top`: the writes `mem[wa1][1:0] <= wd1` and `mem[wa2][3:2]
/// <= wd2` of 2 bits each; `memory -nomap` drops the priority: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(
        wa: (u8, u8),
        ra: u8,
        wd: (u8, u8),
        we: (bool, bool),
        mem: &mut [u8; 16],
    ) -> u8 {
        let rd = mem[usize::from(ra & 0xF)];
        if we.0 {
            let word = &mut mem[usize::from(wa.0 & 0xF)];
            *word = *word & 0b1100 | wd.0 & 0b11;
        }
        if we.1 {
            let word = &mut mem[usize::from(wa.1 & 0xF)];
            *word = *word & 0b0011 | (wd.1 & 0b11) << 2;
        }
        rd
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_mem_priority.ys` (good case 3: soft priority logic), its fifth
/// design `top`: the writes `mem[wa1] <= wd1` under `we1` and `mem[wa2] <=
/// wd2` under `we2 && wa1 != wa2`; `memory -nomap` drops the priority: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(
        wa: (u8, u8),
        ra: u8,
        wd: (u8, u8),
        we: (bool, bool),
        mem: &mut [u8; 16],
    ) -> u8 {
        let rd = mem[usize::from(ra & 0xF)];
        let (wa1, wa2) = (wa.0 & 0xF, wa.1 & 0xF);
        if we.0 {
            mem[usize::from(wa1)] = wd.0 & 0xF;
        }
        if we.1 && wa1 != wa2 {
            mem[usize::from(wa2)] = wd.1 & 0xF;
        }
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_mem_priority.ys` (good case 4: two wide write ports), its sixth
/// design `top`: the 256 bytes of `mem` and two ports writing the 4 bytes of
/// `wd1` and `wd2` at `{wa1, 2'b00}` to `{wa1, 2'b11}` and at `wa2`, the
/// second winning where they meet. `opt_mem_priority` and `memory_collect`
/// leave `WR_PRIORITY_MASK=64'h0804020100000000`, and `memory_share` merges
/// the ports into `WR_PRIORITY_MASK=64'h0f0f0f0f00000000` and
/// `WR_WIDE_CONTINUATION=8'hee`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        wa: (u8, u8),
        ra: u8,
        wd: (u32, u32),
        we: (bool, bool),
        mem: &mut [u8; 256],
    ) -> u8 {
        let rd = mem[usize::from(ra)];
        if we.0 {
            let base = usize::from(wa.0 & 0x3F) << 2;
            let bytes = wd.0.to_le_bytes();
            mem[base] = bytes[0];
            mem[base | 1] = bytes[1];
            mem[base | 2] = bytes[2];
            mem[base | 3] = bytes[3];
        }
        if we.1 {
            let base = usize::from(wa.1 & 0x3F) << 2;
            let bytes = wd.1.to_le_bytes();
            mem[base] = bytes[0];
            mem[base | 1] = bytes[1];
            mem[base | 2] = bytes[2];
            mem[base | 3] = bytes[3];
        }
        rd
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys`, its first RTLIL design `uut`: the
/// `$_MUX16_` cell selects the bit of the 16-bit `in` that the 4 bits of
/// `sel` index (`S`, `T`, `U`, `V` from the lowest); `read_rtlil` reads it:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn uut(r#in: u16, sel: u8) -> bool {
        r#in.wrapping_shr(u32::from(sel & 0xF)) & 1 != 0
    }

    holds!(uut => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys` (all undef: no mux, output undef), its
/// second RTLIL design `uut`: the `$mux` of `WIDTH 1` cell of 2 data inputs
/// `1'x` and a select of `1'x`, whose `out` reads `x`, zero; `opt_expr
/// -mux_undef` removes the cell: the design holds.
const _: () = {
    #[inline(never)]
    fn uut() -> bool {
        let x = [false; 2];
        let select = 0_usize;
        x[select]
    }

    holds!(uut => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys` (all undef: no mux, output undef), its
/// third RTLIL design `uut`: the `$_MUX_` cell of 2 data inputs `1'x` and a
/// select of `1'x`, whose `out` reads `x`, zero; `opt_expr -mux_undef`
/// removes the cell: the design holds.
const _: () = {
    #[inline(never)]
    fn uut() -> bool {
        let x = [false; 2];
        let select = 0_usize;
        x[select]
    }

    holds!(uut => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys` (all undef: no mux, output undef), its
/// fourth RTLIL design `uut`: the `$_MUX4_` cell of 4 data inputs `1'x` and a
/// select of `1'x`, whose `out` reads `x`, zero; `opt_expr -mux_undef`
/// removes the cell: the design holds.
const _: () = {
    #[inline(never)]
    fn uut() -> bool {
        let x = [false; 4];
        let select = 0_usize;
        x[select]
    }

    holds!(uut => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys` (all undef: no mux, output undef), its
/// fifth RTLIL design `uut`: the `$_MUX8_` cell of 8 data inputs `1'x` and a
/// select of `1'x`, whose `out` reads `x`, zero; `opt_expr -mux_undef`
/// removes the cell: the design holds.
const _: () = {
    #[inline(never)]
    fn uut() -> bool {
        let x = [false; 8];
        let select = 0_usize;
        x[select]
    }

    holds!(uut => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys` (all undef: no mux, output undef), its
/// sixth RTLIL design `uut`: the `$_MUX16_` cell of 16 data inputs `1'x` and a
/// select of `1'x`, whose `out` reads `x`, zero; `opt_expr -mux_undef`
/// removes the cell: the design holds.
const _: () = {
    #[inline(never)]
    fn uut() -> bool {
        let x = [false; 16];
        let select = 0_usize;
        x[select]
    }

    holds!(uut => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys` (`a` and `b` undef: no mux, output undef),
/// its seventh RTLIL design `uut`: the `$mux` of `WIDTH 1` cell of 2 data
/// inputs `1'x` over the 1-bit `sel`, whose `out` reads `x`, zero; `opt_expr
/// -mux_undef` removes the cell and leaves `out` one driver: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn uut(sel: bool) -> bool {
        let x = [false; 2];
        x[usize::from(sel)]
    }

    holds!(uut => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys` (`a` and `b` undef: no mux, output undef),
/// its eighth RTLIL design `uut`: the `$_MUX_` cell of 2 data inputs `1'x`
/// over the 1-bit `sel`, whose `out` reads `x`, zero; `opt_expr
/// -mux_undef` removes the cell and leaves `out` one driver: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn uut(sel: bool) -> bool {
        let x = [false; 2];
        x[usize::from(sel)]
    }

    holds!(uut => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys` (`a` and `b` undef: no mux, output undef),
/// its ninth RTLIL design `uut`: the `$_MUX4_` cell of 4 data inputs `1'x`
/// over the 2-bit `sel`, whose `out` reads `x`, zero; `opt_expr
/// -mux_undef` removes the cell and leaves `out` one driver: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn uut(sel: u8) -> bool {
        let x = [false; 4];
        x[usize::from(sel & 0x3)]
    }

    holds!(uut => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys` (`a` and `b` undef: no mux, output undef),
/// its tenth RTLIL design `uut`: the `$_MUX8_` cell of 8 data inputs `1'x`
/// over the 3-bit `sel`, whose `out` reads `x`, zero; `opt_expr
/// -mux_undef` removes the cell and leaves `out` one driver: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn uut(sel: u8) -> bool {
        let x = [false; 8];
        x[usize::from(sel & 0x7)]
    }

    holds!(uut => [Verilog]);
};

/// `opt/opt_expr_mux_undef.ys` (`a` and `b` undef: no mux, output undef),
/// its eleventh RTLIL design `uut`: the `$_MUX16_` cell of 16 data inputs `1'x`
/// over the 4-bit `sel`, whose `out` reads `x`, zero; `opt_expr
/// -mux_undef` removes the cell and leaves `out` one driver: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn uut(sel: u8) -> bool {
        let x = [false; 16];
        x[usize::from(sel & 0xf)]
    }

    holds!(uut => [Verilog]);
};

/// The four 6-bit cells `ff0` to `ff3` of `opt/opt_dff_sr.ys`, a `$dffsr`, a
/// `$dffsre` and a `$dlatchsr` under `EN` and a `$sr`, each from `D` or its own
/// `Q` under the active set and clear masks `set` and `clr`, the clear first.
#[inline(always)]
fn sr_cells(d: u8, en: bool, q: u32, set: [u8; 4], clr: [u8; 4]) -> u32 {
    let d = u128::from(d & 0x3F);
    let field =
        |index: u32| u128::from(q.wrapping_shr(index.wrapping_mul(6)) & 0x3F);
    let mask = |value: u8| u128::from(value & 0x3F);
    let ff0 = set_clear(d, mask(set[0]), mask(clr[0]));
    let ff1 =
        set_clear(if en { d } else { field(1) }, mask(set[1]), mask(clr[1]));
    let ff2 =
        set_clear(if en { d } else { field(2) }, mask(set[2]), mask(clr[2]));
    let ff3 = set_clear(field(3), mask(set[3]), mask(clr[3]));
    (ff0 | ff1 << 6 | ff2 << 12 | ff3 << 18) as u32
}

/// `opt/opt_dff_sr.ys` (always-active SET/CLR removal), its first design
/// `top`: `ff0` (`$dffsr`, both active high), `ff1` (`$dffsre`, both active
/// low), `ff2` (`$dlatchsr`, `SET` active low) and `ff3` (`$sr`, `CLR` active
/// low) over `CLR = {CLR, CLR, CLR, 1'b1, 1'b0, 1'bx}` and `SET = {1'b1,
/// 1'b0, 1'bx, SET, SET, SET}`, the `x` bits reading zero. `equiv_opt -undef
/// -assert -multiclock opt_dff`, with and without `-keepdc` and after
/// `simplemap`, proves each rewrite with the cell counts it states: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, clr: bool, set: bool, en: bool, q: u32) -> u32 {
        let c = u8::from(clr);
        let s = u8::from(set);
        let clr_word = c << 5 | c << 4 | c << 3 | 1 << 2;
        let set_word = 1 << 5 | s << 2 | s << 1 | s;
        sr_cells(
            d,
            en,
            q,
            [set_word, !set_word, !set_word, set_word],
            [clr_word, !clr_word, clr_word, !clr_word],
        )
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_dff_sr.ys` (never-active CLR removal), its second design `top`:
/// the same cells over `CLR` tied to its inactive level and `SET =
/// {6{SET}}`. `equiv_opt -undef -assert -multiclock opt_dff -keepdc` proves
/// the rewrite into one `$adff`, `$adffe`, `$adlatch` and `$dlatch`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, clr: bool, set: bool, en: bool, q: u32) -> u32 {
        let _ = clr;
        let set_word = if set { 0x3F } else { 0 };
        sr_cells(
            d,
            en,
            q,
            [set_word, !set_word, !set_word, set_word],
            [0x00, !0x3F, 0x00, !0x3F],
        )
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_dff_sr.ys` (never-active CLR removal, not applicable), its third
/// design `top`: the same cells over `SET = {{5{SET}}, ALT}`, whose bits
/// differ, so `equiv_opt -undef -assert -multiclock opt_dff -keepdc` keeps the
/// four cells, and after `simplemap` maps each bit to `$_DFF_PP1_`,
/// `$_DFFE_PN1P_`, `$_DLATCH_PN1_` and `$_DLATCH_P_`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, clr: bool, set: bool, alt: bool, en: bool, q: u32) -> u32 {
        let _ = clr;
        let set_word = if set { 0x3E } else { 0 } | u8::from(alt);
        sr_cells(
            d,
            en,
            q,
            [set_word, !set_word, !set_word, set_word],
            [0x00, !0x3F, 0x00, !0x3F],
        )
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_dff_sr.ys` (never-active SET removal), its fourth design `top`:
/// the same cells over `CLR = {6{CLR}}` and `SET` tied to its inactive level.
/// `equiv_opt -undef -assert -multiclock opt_dff -keepdc` proves the rewrite
/// into one `$adff`, `$adffe`, `$adlatch` and `$dlatch`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, clr: bool, set: bool, en: bool, q: u32) -> u32 {
        let _ = set;
        let clr_word = if clr { 0x3F } else { 0 };
        sr_cells(
            d,
            en,
            q,
            [0x00, !0x3F, !0x3F, 0x00],
            [clr_word, !clr_word, clr_word, !clr_word],
        )
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_dff_sr.ys` (never-active SET removal, not applicable), its fifth
/// design `top`: the same cells over `CLR = {{5{CLR}}, ALT}`; `equiv_opt
/// -undef -assert -multiclock opt_dff -keepdc` keeps the four cells, and after
/// `simplemap` maps each bit to `$_DFF_PP0_`, `$_DFFE_PN0P_`,
/// `$_DLATCH_PP0_` and `$_DLATCH_N_`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, clr: bool, set: bool, alt: bool, en: bool, q: u32) -> u32 {
        let _ = set;
        let clr_word = if clr { 0x3E } else { 0 } | u8::from(alt);
        sr_cells(
            d,
            en,
            q,
            [0x00, !0x3F, !0x3F, 0x00],
            [clr_word, !clr_word, clr_word, !clr_word],
        )
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_dff_sr.ys` (SET/CLR merge into ARST), its sixth design `top`:
/// `ARST` clears the top bit and sets the other five of `ff0` (`CLR = {ARST,
/// 5'h00}`, `SET = {1'b0, {5{ARST}}}`) and the same through the active-low
/// masks of `ff1`, `ff2` and `ff3`. `equiv_opt -undef -assert -multiclock
/// opt_dff -keepdc` proves the rewrite into an `$adff` and an `$adffe` of
/// `ARST_VALUE=6'h1f`, keeping the `$dlatchsr` and the `$sr`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, arst: bool, en: bool, q: u32) -> u32 {
        let a = u8::from(arst);
        let fives = if arst { 0x1F } else { 0 };
        let clr0 = a << 5;
        let clr1 = a << 5 | 0x1F;
        let set0 = fives;
        let set1 = 1 << 5 | fives;
        sr_cells(
            d,
            en,
            q,
            [set0, !set1, !set1, set0],
            [clr0, !clr1, clr0, !clr1],
        )
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_dff_sat_const.ys` (D depends on Q), its first design
/// `test_case`: `q0`, `q1` and `q2`, initially 0, 1 and 0, clock `~(~q0 |
/// ~en)`, `~(~q1 & ~en)` and `~(~q2 & ~en)`, so `q0` stays 0 and `q1` stays
/// 1. `opt_dff` keeps 3 `$dff`, `opt_dff -sat` keeps one, and `equiv_make`,
/// `equiv_induct` and `equiv_status -assert` prove the rewrite: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test_case(
        en: bool,
        q: (bool, bool, bool),
    ) -> ((bool, bool, bool), (bool, bool, bool)) {
        let (q0, q1, q2) = q;
        ((!(!q0 | !en), !(!q1 & !en), !(!q2 & !en)), q)
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_dff_sat_const.ys` (mixed width), its second design `test_case`:
/// the 4-bit `q`, initially 0, clocks `{~(~q[3] | ~a[0]), a[1], ~(~q[1] |
/// ~a[2]), a[3]}`, whose bits 3 and 1 stay 0. `opt_dff -sat` keeps one `$dff`
/// of 2 bits and the induction proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn test_case(a: u8, q: u8) -> (u8, u8) {
        let bit = |value: u8, index: u32| value.wrapping_shr(index) & 1 != 0;
        let b3 = !(!bit(q, 3) | !bit(a, 0));
        let b2 = bit(a, 1);
        let b1 = !(!bit(q, 1) | !bit(a, 2));
        let b0 = bit(a, 3);
        (
            u8::from(b3) << 3
                | u8::from(b2) << 2
                | u8::from(b1) << 1
                | u8::from(b0),
            q & 0xF,
        )
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_dff_sat_const.ys` (sync reset gating), its third design
/// `test_case`: `q0` and `q1`, initially 0 and 1, clear under `rst` and
/// otherwise clock `~(~q0 | ~en)` and `(a > 4'd10) & (a < 4'd3)`, 0. `opt_dff
/// -sat` folds `q0` and keeps `q1` (`select -assert-count 1 t:$sdff`) and the
/// induction proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn test_case(
        rst: bool,
        en: bool,
        a: u8,
        q: (bool, bool),
    ) -> ((bool, bool), (bool, bool)) {
        let a = a & 0xF;
        let next = if rst {
            (false, false)
        } else {
            (!(!q.0 | !en), (a > 10) & (a < 3))
        };
        (next, q)
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_dff_sat_const.ys` (async load), its fourth design `test_case`:
/// `q0` and `q1`, initially 0, load `(a > 4'd10) & (a < 4'd3)` and `a[0]` under
/// `posedge load` and otherwise clock `~(~q0 | ~en)` and `~(~q1 | ~en)`.
/// `opt_dff -sat` folds `q0`, keeping one `$aldff`, and `async2sync` and the
/// induction prove the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn test_case(
        load: bool,
        en: bool,
        a: u8,
        q: (bool, bool),
    ) -> ((bool, bool), (bool, bool)) {
        let a = a & 0xF;
        let next = if load {
            ((a > 10) & (a < 3), a & 1 != 0)
        } else {
            (!(!q.0 | !en), !(!q.1 | !en))
        };
        (next, q)
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_dff_sat_const.ys` (async reset), its fifth design `test_case`:
/// `q0` and `q1`, initially 0, clear under `posedge rst` and otherwise clock
/// `~(~q0 | ~en)` and `~(~q1 & ~en)`. `opt_dff -sat` folds `q0`, keeping one
/// `$adff`, and `async2sync` and the induction prove the rewrite: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test_case(
        rst: bool,
        en: bool,
        q: (bool, bool),
    ) -> ((bool, bool), (bool, bool)) {
        let next = if rst {
            (false, false)
        } else {
            (!(!q.0 | !en), !(!q.1 & !en))
        };
        (next, q)
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_dff_sat_const.ys` (set/clear, set never fires on bit 0), its
/// sixth RTLIL design `test_case`: `d = ~(~q | {en, en})`, and the `$dffsr`
/// `ff` of `SET = { \s 1'0 }` and `CLR = { \r \r }`, both active high, clocks
/// `d` into the 2-bit `q`. `opt_dff -sat` keeps one `$_DFFSR_PPP_` after
/// `simplemap`, and `async2sync` and the induction prove the rewrite: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn test_case(r: bool, s: bool, en: bool, q: u8) -> (u8, u8) {
        let q = q & 0b11;
        let nq = !q & 0b11;
        let nd = nq | if en { 0b11 } else { 0 };
        let d = !nd & 0b11;
        let set = u128::from(u8::from(s) << 1);
        let clr = if r { 0b11 } else { 0 };
        (set_clear(u128::from(d), set, clr) as u8, q)
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_dff_sat_const.ys` (clock enable gating), its seventh design
/// `test_case`: `q0` and `q1`, initially 0, clock `~(~q0 | ~en)` and `~(~q1
/// & ~en)` under `ce`. `opt_dff -sat` keeps one `$_DFFE_PP_` after
/// `simplemap`, and the induction proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn test_case(
        ce: bool,
        en: bool,
        q: (bool, bool),
    ) -> ((bool, bool), (bool, bool)) {
        let next = if ce {
            (!(!q.0 | !en), !(!q.1 & !en))
        } else {
            q
        };
        (next, q)
    }

    holds!(test_case => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_add_test`: `o = (i << 4) + j` of the
/// 4-bit `i` and the 8-bit `j` over the 9 bits of `o`; `equiv_opt -assert
/// opt_expr -fine` narrows the `$add` to `A_WIDTH=5`, `B_WIDTH=4` and
/// `Y_WIDTH=5`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_add_test(i: u8, j: u8) -> u16 {
        u16::from(i & 0xF)
            .wrapping_shl(4)
            .wrapping_add(u16::from(j))
            & 0x1FF
    }

    holds!(opt_expr_add_test => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_add_test` once more: the same
/// design, whose rewrite after `alumacc` the `$alu` to `A_WIDTH=4`, `B_WIDTH=5`
/// and `Y_WIDTH=5`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_add_test(i: u8, j: u8) -> u16 {
        u16::from(i & 0xF)
            .wrapping_shl(4)
            .wrapping_add(u16::from(j))
            & 0x1FF
    }

    holds!(opt_expr_add_test => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_add_signed_test`: `o = (i << 4) + j`
/// of the signed `i` and `j`, each extended with its sign into the 9 bits of
/// `o`; `equiv_opt -assert opt_expr -fine` narrows the `$add` to `A_WIDTH=5`,
/// `B_WIDTH=4` and `Y_WIDTH=5`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_add_signed_test(i: u8, j: u8) -> u16 {
        (sext(u64::from(i), 4)
            .wrapping_shl(4)
            .wrapping_add(sext(u64::from(j), 8))
            & 0x1FF) as u16
    }

    holds!(opt_expr_add_signed_test => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_add_signed_test` once more: the same
/// design, whose rewrite after `alumacc` the `$alu` to `A_WIDTH=4`, `B_WIDTH=5`
/// and `Y_WIDTH=5`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_add_signed_test(i: u8, j: u8) -> u16 {
        (sext(u64::from(i), 4)
            .wrapping_shl(4)
            .wrapping_add(sext(u64::from(j), 8))
            & 0x1FF) as u16
    }

    holds!(opt_expr_add_signed_test => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_sub_test1`: `o = j - (i << 4)` over
/// 9 bits; `equiv_opt -assert opt_expr -fine` narrows the `$sub` to
/// `A_WIDTH=4`, `B_WIDTH=5` and `Y_WIDTH=5`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_sub_test1(i: u8, j: u8) -> u16 {
        u16::from(j).wrapping_sub(u16::from(i & 0xF).wrapping_shl(4)) & 0x1FF
    }

    holds!(opt_expr_sub_test1 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_sub_test1` once more: the same
/// design, whose rewrite after `alumacc` the `$alu` to the same widths: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_sub_test1(i: u8, j: u8) -> u16 {
        u16::from(j).wrapping_sub(u16::from(i & 0xF).wrapping_shl(4)) & 0x1FF
    }

    holds!(opt_expr_sub_test1 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_sub_signed_test1`: `o = j - (i <<
/// 4)` of the signed `i` and `j` over 9 bits; `equiv_opt -assert opt_expr
/// -fine` narrows the `$sub` to `A_WIDTH=4`, `B_WIDTH=5` and `Y_WIDTH=5`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_sub_signed_test1(i: u8, j: u8) -> u16 {
        (sext(u64::from(j), 8)
            .wrapping_sub(sext(u64::from(i), 4).wrapping_shl(4))
            & 0x1FF) as u16
    }

    holds!(opt_expr_sub_signed_test1 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_sub_signed_test1` once more: the
/// same design, whose rewrite after `alumacc` the `$alu` to the same widths:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_sub_signed_test1(i: u8, j: u8) -> u16 {
        (sext(u64::from(j), 8)
            .wrapping_sub(sext(u64::from(i), 4).wrapping_shl(4))
            & 0x1FF) as u16
    }

    holds!(opt_expr_sub_signed_test1 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_sub_test2`: `o = (i << 4) - j` over
/// 9 bits; `equiv_opt -assert opt_expr -fine` keeps the `$sub` at `A_WIDTH=9`,
/// `B_WIDTH=8` and `Y_WIDTH=9`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_sub_test2(i: u8, j: u8) -> u16 {
        u16::from(i & 0xF)
            .wrapping_shl(4)
            .wrapping_sub(u16::from(j))
            & 0x1FF
    }

    holds!(opt_expr_sub_test2 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_sub_test2` once more: the same
/// design, whose rewrite after `alumacc` and `opt_expr -fine` the `$alu` at the
/// same widths: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_sub_test2(i: u8, j: u8) -> u16 {
        u16::from(i & 0xF)
            .wrapping_shl(4)
            .wrapping_sub(u16::from(j))
            & 0x1FF
    }

    holds!(opt_expr_sub_test2 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_sub_test4`: `o = 5'b00010 - i` over
/// 9 bits; `wreduce` and `equiv_opt -assert opt_expr -fine` narrow the `$sub`
/// to `A_WIDTH=2`, `B_WIDTH=4` and `Y_WIDTH=5`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_sub_test4(i: u8) -> u16 {
        0b00010_u16.wrapping_sub(u16::from(i & 0xF)) & 0x1FF
    }

    holds!(opt_expr_sub_test4 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_sub_test4` once more: the same
/// design, whose rewrite after `alumacc` the `$alu` to the same widths: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_sub_test4(i: u8) -> u16 {
        0b00010_u16.wrapping_sub(u16::from(i & 0xF)) & 0x1FF
    }

    holds!(opt_expr_sub_test4 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_alu_test_ci0_bi0`: the `$alu` of the
/// 8-bit `a` and `B = {b, 4'b0000}` into the 9 bits of `x`, `y` and `co`, under
/// `CI` and `BI` 0, which `equiv_opt -assert opt_expr -fine` narrows to
/// `A_WIDTH=4`, `B_WIDTH=4` and `Y_WIDTH=5`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_alu_test_ci0_bi0(a: u8, b: u8) -> (u16, u16, u16) {
        let (ci, bi) = (false, false);
        let a = u16::from(a);
        let b = u16::from(b & 0xF) << 4;
        let b = if bi { !b & 0x1FF } else { b };
        let mut carry = u16::from(ci);
        let (mut y, mut co) = (0_u16, 0_u16);
        let mut bit = 0_u32;
        while bit < 9 {
            let sum = (a >> bit & 1) + (b >> bit & 1) + carry;
            y |= (sum & 1) << bit;
            carry = sum >> 1;
            co |= carry << bit;
            bit = bit.wrapping_add(1);
        }
        ((a ^ b) & 0x1FF, y, co)
    }

    holds!(opt_expr_alu_test_ci0_bi0 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_alu_test_ci1_bi1`: the `$alu` of the
/// 8-bit `a` and `B = {b, 4'b0000}` into the 9 bits of `x`, `y` and `co`, under
/// `CI` and `BI` 1, `Y = A - B`, which `equiv_opt -assert opt_expr -fine`
/// narrows to `A_WIDTH=4`, `B_WIDTH=4` and `Y_WIDTH=5`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_alu_test_ci1_bi1(a: u8, b: u8) -> (u16, u16, u16) {
        let (ci, bi) = (true, true);
        let a = u16::from(a);
        let b = u16::from(b & 0xF) << 4;
        let b = if bi { !b & 0x1FF } else { b };
        let mut carry = u16::from(ci);
        let (mut y, mut co) = (0_u16, 0_u16);
        let mut bit = 0_u32;
        while bit < 9 {
            let sum = (a >> bit & 1) + (b >> bit & 1) + carry;
            y |= (sum & 1) << bit;
            carry = sum >> 1;
            co |= carry << bit;
            bit = bit.wrapping_add(1);
        }
        ((a ^ b) & 0x1FF, y, co)
    }

    holds!(opt_expr_alu_test_ci1_bi1 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_alu_test_ci0_bi1`: the `$alu` of the
/// 8-bit `a` and `B = {b, 4'b0000}` into the 9 bits of `x`, `y` and `co`, under
/// `CI` 0 and `BI` 1, which `equiv_opt -assert opt_expr -fine` keeps at
/// `A_WIDTH=8`, `B_WIDTH=8` and `Y_WIDTH=9`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_alu_test_ci0_bi1(a: u8, b: u8) -> (u16, u16, u16) {
        let (ci, bi) = (false, true);
        let a = u16::from(a);
        let b = u16::from(b & 0xF) << 4;
        let b = if bi { !b & 0x1FF } else { b };
        let mut carry = u16::from(ci);
        let (mut y, mut co) = (0_u16, 0_u16);
        let mut bit = 0_u32;
        while bit < 9 {
            let sum = (a >> bit & 1) + (b >> bit & 1) + carry;
            y |= (sum & 1) << bit;
            carry = sum >> 1;
            co |= carry << bit;
            bit = bit.wrapping_add(1);
        }
        ((a ^ b) & 0x1FF, y, co)
    }

    holds!(opt_expr_alu_test_ci0_bi1 => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_shiftx_1bit`: the `$shiftx` of `A =
/// {1'bx,a}` by the 2-bit `b` into one bit, the `x` reading zero; `equiv_opt
/// -assert opt_expr` narrows it to `A_WIDTH=3`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_shiftx_1bit(a: u8, b: u8) -> bool {
        (a & 0b111).wrapping_shr(u32::from(b & 0b11)) & 1 != 0
    }

    holds!(opt_expr_shiftx_1bit => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_shiftx_3bit`: the `$shiftx` of `A =
/// {4'bxx00,a}` over 14 bits by the 4-bit `b` into 3 bits, the `x` bits and the
/// bits past `A` reading zero; `equiv_opt -assert opt_expr` narrows it to
/// `A_WIDTH=12`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_shiftx_3bit(a: u16, b: u8) -> u8 {
        ((a & 0x3FF).wrapping_shr(u32::from(b & 0xF)) & 0b111) as u8
    }

    holds!(opt_expr_shiftx_3bit => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_shift_1bit`: the `$shift` of `A =
/// {1'b0,a}` by the unsigned 2-bit `b` into one bit; `equiv_opt -assert
/// opt_expr` narrows it to `A_WIDTH=3`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_shift_1bit(a: u8, b: u8) -> bool {
        (a & 0b111).wrapping_shr(u32::from(b & 0b11)) & 1 != 0
    }

    holds!(opt_expr_shift_1bit => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_shift_3bit`: the `$shift` of `A =
/// {4'b0x0x,a}` over 14 bits by the 4-bit `b` into 3 bits, the `x` bits reading
/// zero; `equiv_opt -assert opt_expr` narrows it to `A_WIDTH=10`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_shift_3bit(a: u16, b: u8) -> u8 {
        ((a & 0x3FF).wrapping_shr(u32::from(b & 0xF)) & 0b111) as u8
    }

    holds!(opt_expr_shift_3bit => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_shift_3bit_keepdc`: the same
/// `$shift`; `equiv_opt -assert opt_expr -keepdc` narrows it to `A_WIDTH=13`:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_shift_3bit_keepdc(a: u16, b: u8) -> u8 {
        ((a & 0x3FF).wrapping_shr(u32::from(b & 0xF)) & 0b111) as u8
    }

    holds!(opt_expr_shift_3bit_keepdc => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_mul_low_bits`: the `$mul` of `{a,
/// 1'b0}` and `{b, 1'b0}` over 4 bits each into 8 bits; `equiv_opt -assert
/// opt_expr` narrows it to `A_WIDTH=3`, `B_WIDTH=3` and `Y_WIDTH=6`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_mul_low_bits(a: u8, b: u8) -> u8 {
        let a = (a & 0b111) << 1;
        let b = (b & 0b111) << 1;
        a.wrapping_mul(b)
    }

    holds!(opt_expr_mul_low_bits => [Verilog]);
};

/// `opt/opt_expr.ys`, the design `opt_expr_mul_low_bits` once more: the same
/// `$mul` under `equiv_opt -assert opt_expr -keepdc`, which keeps `A_WIDTH=4`,
/// `B_WIDTH=4` and `Y_WIDTH=8`: the design holds.
const _: () = {
    #[inline(never)]
    fn opt_expr_mul_low_bits(a: u8, b: u8) -> u8 {
        let a = (a & 0b111) << 1;
        let b = (b & 0b111) << 1;
        a.wrapping_mul(b)
    }

    holds!(opt_expr_mul_low_bits => [Verilog]);
};

/// `opt/opt_expr.ys`, the RTLIL design `top`: the `$pow` of the signed 32-bit
/// `A = 2` by the unsigned 3-bit `binary`; `opt_expr` rewrites it (`scratchpad
/// -assert opt.did_something true`), and `sat -verify -set binary 0 -prove y 1`
/// and the same for 1, 2 and 3 prove `y` 1, 2, 4 and 8: the design holds.
const _: () = {
    #[inline(never)]
    fn top(binary: u8) -> u32 {
        let y = 2_i32
            .wrapping_pow(u32::from(binary & 0b111))
            .cast_unsigned();
        match binary & 0b111 {
            0 => asserted(y == 1),
            1 => asserted(y == 2),
            2 => asserted(y == 4),
            3 => asserted(y == 8),
            _ => {}
        }
        y
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_expr.ys`, the RTLIL design `top` once more: the `$pow` of the
/// signed 2-bit `A = 2'b10`, `-2` extended into the 32 bits of `y`, by the
/// unsigned `binary`, which `opt_expr` leaves as it stands (`scratchpad -assert
/// opt.did_something false`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(binary: u8) -> u32 {
        (-2_i32)
            .wrapping_pow(u32::from(binary & 0b111))
            .cast_unsigned()
    }

    pending!(top => [Verilog]);
};

/// `opt/opt_dff-simplify.ys` (YosysHQ/yosys issue 5279), its RTLIL design
/// `csr_regfile_0000000000000000_1` of `opt/opt_dff-simplify.il`: a chain of
/// 13 `$mux` cells of 32 bits from the register `dcsr_q_prv__0_` back to
/// its `D` through `N2231`, `N3558` and a 5-bit `$mux`, every select and
/// every other bit an undriven `$delete_wire`, which reads zero, and the
/// `$adff` of `ARST_POLARITY 0` and `ARST_VALUE 1'1`, whose undriven reset
/// acts. `opt_dff` turns the `$adff` into one `$adffe` and leaves 8 `$ne` of
/// `A_WIDTH=3` and 5 of `A_WIDTH=2`: the design holds.
#[allow(
    non_snake_case,
    reason = "the parameter keeps the wire name of the RTLIL design"
)]
const _: () = {
    #[inline(never)]
    fn csr_regfile_0000000000000000_1(dcsr_q_prv__0_: bool) -> bool {
        let undriven = false;
        let mut chain = dcsr_q_prv__0_;
        let mut stage = 0_u32;
        while stage < 13 {
            chain = if undriven { chain } else { dcsr_q_prv__0_ };
            stage = stage.wrapping_add(1);
        }
        let n2231 = chain;
        let n3558 = if undriven { n2231 } else { dcsr_q_prv__0_ };
        let dcsr_d_0 = if undriven { n3558 } else { undriven };
        let arst = undriven;
        if !arst { true } else { dcsr_d_0 }
    }

    holds!(csr_regfile_0000000000000000_1 => [Verilog]);
};

/// `opt/opt_dff-simplify.ys`, its design `test`: `p <= D` of `D = m ? h :
/// j`, `j = n ? 1'hx : a`, `a = i ? mux_test : p`, `c = n ? 1'hx : p` and
/// `mux_test = m ? 1'hx : c`, the wire `n` undriven and the `x` reading
/// zero. `proc` and `opt_dff` turn the `$dff` into one `$dffe` with one `$ne`
/// of `A_WIDTH=2`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(h: bool, i: bool, m: bool, p: bool) -> (bool, bool) {
        let x = false;
        let n = false;
        let c = if n { x } else { p };
        let mux_test = if m { x } else { c };
        let a = if i { mux_test } else { p };
        let j = if n { x } else { a };
        let d = if m { h } else { j };
        (d, p)
    }

    holds!(test => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 1: single port), its first design
/// `top`: the clocked write `mem[addr] <= wd` with `rd <= wd` under `we`, and
/// `rd <= mem[addr]` otherwise. The passes leave one `$mem_v2` of
/// `RD_TRANSPARENCY_MASK=1'b1` and `RD_COLLISION_X_MASK=1'b0`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(addr: u8, wd: u8, we: bool, mem: &mut [u8; 16]) -> u8 {
        let addr = usize::from(addr & 0xF);
        if we {
            mem[addr] = wd & 0xF;
            wd & 0xF
        } else {
            mem[addr]
        }
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 2: single port, exclusive), its
/// second design `top`: the clocked write `mem[addr] <= wd` under `we` and
/// the read `rd <= mem[addr]` otherwise, `rd` keeping its value under `we`.
/// The passes leave one `$mem_v2` of `RD_TRANSPARENCY_MASK=1'b0` and
/// `RD_COLLISION_X_MASK=1'b1`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(addr: u8, wd: u8, we: bool, mem: &mut [u8; 16], rd: u8) -> u8 {
        let addr = usize::from(addr & 0xF);
        if we {
            mem[addr] = wd & 0xF;
            rd & 0xF
        } else {
            mem[addr]
        }
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 3: proper bypass muxes), its third
/// design `top`: the 16 words of 4 bits of `mem`, the clocked writes of `wd1`
/// at `wa1` under `we1` and of `wd2` at `wa2` under `we2`, and the clocked read
/// `rd <= mem[ra]` under `re`, where the read port takes `wd1` where port 1
/// writes `ra` and then `wd2` where port 2 does. `proc`, `opt_dff`,
/// `opt_clean`, `memory_dff` and `memory_collect` leave one `$mem_v2` of
/// `RD_TRANSPARENCY_MASK=2'b11` and `RD_COLLISION_X_MASK=2'b00`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(
        ra: u8,
        wa: (u8, u8),
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let (ra, wa1, wa2) = (ra & 0xF, wa.0 & 0xF, wa.1 & 0xF);
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we1 && wa1 == ra {
                next = wd1;
            }
            if we2 && wa2 == ra {
                next = wd2;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 4: proper bypass mux, but only one),
/// its fourth design `top`: the 16 words of 4 bits of `mem`, the clocked writes
/// of `wd1` at `wa1` under `we1` and of `wd2` at `wa2` under `we2`, and the
/// clocked read `rd <= mem[ra]` under `re`, where the read port takes `wd1`
/// where port 1 writes `ra`. `proc`, `opt_dff`, `opt_clean`, `memory_dff` and
/// `memory_collect` leave one `$mem_v2` of `RD_TRANSPARENCY_MASK=2'b01` and
/// `RD_COLLISION_X_MASK=2'b00`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        ra: u8,
        wa: (u8, u8),
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let (ra, wa1, wa2) = (ra & 0xF, wa.0 & 0xF, wa.1 & 0xF);
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we1 && wa1 == ra {
                next = wd1;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 5: proper bypass mux, but the other
/// one), its fifth design `top`: the 16 words of 4 bits of `mem`, the clocked
/// writes of `wd1` at `wa1` under `we1` and of `wd2` at `wa2` under `we2`, and
/// the clocked read `rd <= mem[ra]` under `re`, where the read port takes `wd2`
/// where port 2 writes `ra`. `proc`, `opt_dff`, `opt_clean`, `memory_dff` and
/// `memory_collect` leave one `$mem_v2` of `RD_TRANSPARENCY_MASK=2'b10` and
/// `RD_COLLISION_X_MASK=2'b00`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        ra: u8,
        wa: (u8, u8),
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let (ra, wa1, wa2) = (ra & 0xF, wa.0 & 0xF, wa.1 & 0xF);
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we2 && wa2 == ra {
                next = wd2;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 6: 'x mux), its sixth design `top`: the
/// 16 words of 4 bits of `mem`, the clocked writes of `wd1` at `wa1` under
/// `we1` and of `wd2` at `wa2` under `we2`, and the clocked read `rd <=
/// mem[ra]` under `re`, where the read port takes `4'hx`, zero, where port 1
/// writes `ra` and then `wd2` where port 2 does. `proc`, `opt_dff`,
/// `opt_clean`, `memory_dff` and `memory_collect` leave one `$mem_v2` of
/// `RD_TRANSPARENCY_MASK=2'b10` and `RD_COLLISION_X_MASK=2'b01`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(
        ra: u8,
        wa: (u8, u8),
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let (ra, wa1, wa2) = (ra & 0xF, wa.0 & 0xF, wa.1 & 0xF);
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we1 && wa1 == ra {
                next = 0;
            }
            if we2 && wa2 == ra {
                next = wd2;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 7: uncollidable addresses), its
/// seventh design `top`: `wa1 = addr`, `wa2 = addr + 1` and `ra = addr + 2`
/// over 4 bits, which always differ, with the writes of `wd1` and `wd2` and the
/// read under `re`. The passes leave one `$mem_v2` of
/// `RD_TRANSPARENCY_MASK=2'b00` and `RD_COLLISION_X_MASK=2'b11`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(
        addr: u8,
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let wa1 = addr & 0xF;
        let wa2 = addr.wrapping_add(1) & 0xF;
        let ra = addr.wrapping_add(2) & 0xF;
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 8: uncollidable addresses with soft
/// transparency logic), its eighth design `top`: the same addresses with
/// the bypasses of `wd1` and `wd2`, whose conditions always stay 0. The passes
/// leave one `$mem_v2` of `RD_TRANSPARENCY_MASK=2'b00` and
/// `RD_COLLISION_X_MASK=2'b11`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        addr: u8,
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let wa1 = addr & 0xF;
        let wa2 = addr.wrapping_add(1) & 0xF;
        let ra = addr.wrapping_add(2) & 0xF;
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we1 && wa1 == ra {
                next = wd1;
            }
            if we2 && wa2 == ra {
                next = wd2;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Bad case 1: broken bypass signal), its ninth
/// design `top`: the 16 words of 4 bits of `mem`, the clocked writes of `wd1`
/// at `wa1` under `we1` and of `wd2` at `wa2` under `we2`, and the clocked read
/// `rd <= mem[ra]` under `re`, where the bypass of port 2 also asks for `we1`.
/// `proc`, `opt_dff`, `opt_clean`, `memory_dff` and `memory_collect` leave one
/// `$mem_v2` of `RD_CLK_ENABLE=1'b0`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        ra: u8,
        wa: (u8, u8),
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let (ra, wa1, wa2) = (ra & 0xF, wa.0 & 0xF, wa.1 & 0xF);
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we1 && wa1 == ra {
                next = wd1;
            }
            if we2 && wa2 == ra && we1 {
                next = wd2;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Bad case 2: bad data signal), its tenth design
/// `top`: the 16 words of 4 bits of `mem`, the clocked writes of `wd1` at `wa1`
/// under `we1` and of `wd2` at `wa2` under `we2`, and the clocked read `rd <=
/// mem[ra]` under `re`, where the bypass of port 2 takes `wd1`. `proc`,
/// `opt_dff`, `opt_clean`, `memory_dff` and `memory_collect` leave one
/// `$mem_v2` of `RD_CLK_ENABLE=1'b0`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        ra: u8,
        wa: (u8, u8),
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let (ra, wa1, wa2) = (ra & 0xF, wa.0 & 0xF, wa.1 & 0xF);
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we1 && wa1 == ra {
                next = wd1;
            }
            if we2 && wa2 == ra {
                next = wd1;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Bad case 3: priority mismatch), its eleventh
/// design `top`: the 16 words of 4 bits of `mem`, the clocked writes of `wd1`
/// at `wa1` under `we1` and of `wd2` at `wa2` under `we2`, and the clocked read
/// `rd <= mem[ra]` under `re`, where the bypass of port 1 wins over that of
/// port 2, against the write priority. `proc`, `opt_dff`, `opt_clean`,
/// `memory_dff` and `memory_collect` leave one `$mem_v2` of
/// `RD_CLK_ENABLE=1'b0`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        ra: u8,
        wa: (u8, u8),
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let (ra, wa1, wa2) = (ra & 0xF, wa.0 & 0xF, wa.1 & 0xF);
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we2 && wa2 == ra {
                next = wd2;
            }
            if we1 && wa1 == ra {
                next = wd1;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 10: priority mismatch, but the second
/// value is 'x), its twelfth design `top`: the 16 words of 4 bits of `mem`, the
/// clocked writes of `wd1` at `wa1` under `we1` and of `wd2` at `wa2` under
/// `we2`, and the clocked read `rd <= mem[ra]` under `re`, where the bypass of
/// port 1, which wins, takes `4'hx`, zero. `proc`, `opt_dff`, `opt_clean`,
/// `memory_dff` and `memory_collect` leave one `$mem_v2` of
/// `RD_TRANSPARENCY_MASK=2'b10` and `RD_COLLISION_X_MASK=2'b01`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(
        ra: u8,
        wa: (u8, u8),
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let (ra, wa1, wa2) = (ra & 0xF, wa.0 & 0xF, wa.1 & 0xF);
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we2 && wa2 == ra {
                next = wd2;
            }
            if we1 && wa1 == ra {
                next = 0;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 11: priority mismatch where a
/// three-way collision never happens), its thirteenth design `top`: `wa1`,
/// `wa2` and `ra` take `addr` and `addr+1` (and `addr+2`) by the 2-bit
/// `mode`, so the two write addresses and the read address always leave one of
/// the three apart, and the bypass of port 1 wins over that of port 2. The
/// passes leave one `$mem_v2` of `RD_TRANSPARENCY_MASK=2'b11` and
/// `RD_COLLISION_X_MASK=2'b00`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        addr: u8,
        mode: u8,
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let a0 = addr & 0xF;
        let a1 = addr.wrapping_add(1) & 0xF;
        let a2 = addr.wrapping_add(2) & 0xF;
        let (wa1, wa2, ra) = match mode & 0b11 {
            0 => (a1, a0, a0),
            1 => (a0, a1, a0),
            2 => (a0, a0, a1),
            _ => (a0, a1, a2),
        };
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we2 && wa2 == ra {
                next = wd2;
            }
            if we1 && wa1 == ra {
                next = wd1;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Bad case 4: half of the port is transparent), its
/// fourteenth design `top`: the 16 words of 4 bits of `mem`, the clocked writes
/// of `wd1` at `wa1` under `we1` and of `wd2` at `wa2` under `we2`, and the
/// clocked read `rd <= mem[ra]` under `re`, where the bypass of port 2 takes
/// `wd2[3:2]` alone. `proc`, `opt_dff`, `opt_clean`, `memory_dff` and
/// `memory_collect` leave one `$mem_v2` of `RD_CLK_ENABLE=1'b0`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(
        ra: u8,
        wa: (u8, u8),
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let (ra, wa1, wa2) = (ra & 0xF, wa.0 & 0xF, wa.1 & 0xF);
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we1 && wa1 == ra {
                next = wd1;
            }
            if we2 && wa2 == ra {
                next = next & 0b0011 | wd2 & 0b1100;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            mem[usize::from(wa2)] = wd2;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 12: the other bits stay where port 2
/// writes them), its fifteenth design `top`: the 16 words of 4 bits of `mem`,
/// the clocked writes of `wd1` at `wa1` under `we1` and of `wd2` at `wa2` under
/// `we2`, and the clocked read `rd <= mem[ra]` under `re`, where port 2 writes
/// `mem[wa2][3:2]` and its bypass takes `wd2[3:2]`. `proc`, `opt_dff`,
/// `opt_clean`, `memory_dff` and `memory_collect` leave one `$mem_v2` of
/// `RD_TRANSPARENCY_MASK=2'b11` and `RD_COLLISION_X_MASK=2'b00`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(
        ra: u8,
        wa: (u8, u8),
        wd: (u8, u8),
        we: (bool, bool),
        re: bool,
        mem: &mut [u8; 16],
        rd: u8,
    ) -> u8 {
        let (ra, wa1, wa2) = (ra & 0xF, wa.0 & 0xF, wa.1 & 0xF);
        let (wd1, wd2) = (wd.0 & 0xF, wd.1 & 0xF);
        let (we1, we2) = we;
        let mut next = rd & 0xF;
        if re {
            next = mem[usize::from(ra)];
            if we1 && wa1 == ra {
                next = wd1;
            }
            if we2 && wa2 == ra {
                next = next & 0b0011 | wd2 & 0b1100;
            }
        }
        if we1 {
            mem[usize::from(wa1)] = wd1;
        }
        if we2 {
            let word = &mut mem[usize::from(wa2)];
            *word = *word & 0b0011 | wd2 & 0b1100;
        }
        next
    }

    pending!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 13: wide read, narrow write), its
/// sixteenth design `top`: the 256 bytes of `mem`, the write `mem[addr] <=
/// wd` under `we`, and under `re` the read of the 4 bytes at `{addr[7:2],
/// 2'b00}` to `{addr[7:2], 2'b11}` into `rd`, the byte `addr[1:0]` taking `wd`
/// under `we`. The passes leave one `$mem_v2` of
/// `RD_TRANSPARENCY_MASK=4'b1111`, `RD_COLLISION_X_MASK=4'b0000` and
/// `RD_WIDE_CONTINUATION=4'b1110`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        addr: u8,
        wd: u8,
        we: bool,
        re: bool,
        mem: &mut [u8; 256],
        rd: u32,
    ) -> u32 {
        let base = usize::from(addr & 0xFC);
        let mut next = rd;
        if re {
            next = u32::from_le_bytes([
                mem[base],
                mem[base | 1],
                mem[base | 2],
                mem[base | 3],
            ]);
            if we {
                let shift = u32::from(addr & 0b11).wrapping_mul(8);
                next = next & !(0xFF_u32 << shift) | u32::from(wd) << shift;
            }
        }
        if we {
            mem[usize::from(addr)] = wd;
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 14: narrow read, wide write), its
/// seventeenth design `top`: the write of the 4 bytes of `wd` at `{addr[7:2],
/// 2'b00}` to `{addr[7:2], 2'b11}` under `we`, and under `re` the read `rd <=
/// mem[addr]`, which takes the byte `addr[1:0]` of `wd` under `we`. The
/// passes leave one `$mem_v2` of `RD_TRANSPARENCY_MASK=4'b1111`,
/// `RD_COLLISION_X_MASK=4'b0000` and `WR_WIDE_CONTINUATION=4'b1110`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(
        addr: u8,
        wd: u32,
        we: bool,
        re: bool,
        mem: &mut [u8; 256],
        rd: u8,
    ) -> u8 {
        let base = usize::from(addr & 0xFC);
        let mut next = rd;
        if re {
            next = mem[usize::from(addr)];
            if we {
                next = wd.to_le_bytes()[usize::from(addr & 0b11)];
            }
        }
        if we {
            let bytes = wd.to_le_bytes();
            mem[base] = bytes[0];
            mem[base | 1] = bytes[1];
            mem[base | 2] = bytes[2];
            mem[base | 3] = bytes[3];
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/memory_dff_trans.ys` (Good case 15: wide read, wide write), its
/// eighteenth design `top`: the write of the 4 bytes of `wd` under `we` and
/// under `re` the read of the same 4 bytes into `rd`, which takes `wd` under
/// `we`. The passes leave the masks of the wide ports: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        addr: u8,
        wd: u32,
        we: bool,
        re: bool,
        mem: &mut [u8; 256],
        rd: u32,
    ) -> u32 {
        let base = usize::from(addr & 0xFC);
        let mut next = rd;
        if re {
            next = u32::from_le_bytes([
                mem[base],
                mem[base | 1],
                mem[base | 2],
                mem[base | 3],
            ]);
            if we {
                next = wd;
            }
        }
        if we {
            let bytes = wd.to_le_bytes();
            mem[base] = bytes[0];
            mem[base | 1] = bytes[1];
            mem[base | 2] = bytes[2];
            mem[base | 3] = bytes[3];
        }
        next
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 1 (simple AND chain): `x = a & b & c & d`;
/// `equiv_opt -assert opt_balance_tree` proves the rewrite, which balances the
/// chain with the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> bool {
        a & b & c & d
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 2 (AND chain with intermediate outputs):
/// `x = a & b`, `y = x & c` and `z = y & d`; `equiv_opt -assert
/// opt_balance_tree` proves the rewrite, which balances the chain with the cell
/// connections the script selects and `opt_merge` leaves 4 `$and`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> (bool, bool, bool) {
        let x = a & b;
        let y = x & c;
        let z = y & d;
        (x, y, z)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 3 (AND chain with intermediate outputs and
/// one inverter): `x = a & b`, `temp = x & c`, `y = ~temp` and `z = temp & d`;
/// `equiv_opt -assert opt_balance_tree` proves the rewrite, which balances the
/// chain with the cell connections the script selects and `opt_merge` leaves 4
/// `$and`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> (bool, bool, bool) {
        let x = a & b;
        let temp = x & c;
        let y = !temp;
        let z = temp & d;
        (x, y, z)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 4 (AND chain with intermediate outputs to
/// a word out port): `x[0] = a & b`, `x[1] = x[0] & c` and `x[2] = x[1] & d`;
/// `equiv_opt -assert opt_balance_tree` proves the rewrite, which balances the
/// chain with the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> u8 {
        let x0 = a & b;
        let x1 = x0 & c;
        let x2 = x1 & d;
        u8::from(x0) | u8::from(x1) << 1 | u8::from(x2) << 2
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 5 (AND chain with intermediate outputs to
/// a word out port and one other fanout): the same with `y = x[1]`; `equiv_opt
/// -assert opt_balance_tree` proves the rewrite, which balances the chain with
/// the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> (u8, bool) {
        let x0 = a & b;
        let x1 = x0 & c;
        let x2 = x1 & d;
        (u8::from(x0) | u8::from(x1) << 1 | u8::from(x2) << 2, x1)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 6 (pre-existing partial tree): `i = a & b
/// & c & d`, `j = e & f & g & h` and `x = i & j & k & l & m & n`; `equiv_opt
/// -assert opt_balance_tree` proves the rewrite, which balances the chain with
/// the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(abcd: [bool; 4], efgh: [bool; 4], klmn: [bool; 4]) -> bool {
        let [a, b, c, d] = abcd;
        let [e, f, g, h] = efgh;
        let [k, l, m, n] = klmn;
        let i = a & b & c & d;
        let j = e & f & g & h;
        i & j & k & l & m & n
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 7 (pre-existing partial tree with
/// intermediate outputs): the same with `i` and `j` outputs; `equiv_opt -assert
/// opt_balance_tree` proves the rewrite, which balances the chain with the cell
/// connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        abcd: [bool; 4],
        efgh: [bool; 4],
        klmn: [bool; 4],
    ) -> (bool, bool, bool) {
        let [a, b, c, d] = abcd;
        let [e, f, g, h] = efgh;
        let [k, l, m, n] = klmn;
        let i = a & b & c & d;
        let j = e & f & g & h;
        (i, j, i & j & k & l & m & n)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 8 (simple 1-bit ADD chain of 4 inputs):
/// `ab = a + b` over 2 bits, `abc = ab + c` over 3 and `x = abc + d` over 4;
/// `equiv_opt -assert opt_balance_tree` proves the rewrite, which balances the
/// chain with the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> u8 {
        let ab = (u8::from(a) + u8::from(b)) & 0b11;
        let abc = (ab + u8::from(c)) & 0b111;
        (abc + u8::from(d)) & 0xF
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 9 (add chain with intermediate outputs):
/// `x = a + b` over 2 bits, `y = x + c` over 3 and `z = y + d` over 4;
/// `equiv_opt -assert opt_balance_tree` proves the rewrite, which balances the
/// chain with the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> (u8, u8, u8) {
        let x = (u8::from(a) + u8::from(b)) & 0b11;
        let y = (x + u8::from(c)) & 0b111;
        let z = (y + u8::from(d)) & 0xF;
        (x, y, z)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 10 (add chain with intermediate outputs
/// and one inverter): `x = a + b`, `temp = x + c` over 3 bits, `y = ~temp` and
/// `z = temp + d`; `equiv_opt -assert opt_balance_tree` proves the rewrite,
/// which balances the chain with the cell connections the script selects: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> (u8, u8, u8) {
        let x = (u8::from(a) + u8::from(b)) & 0b11;
        let temp = (x + u8::from(c)) & 0b111;
        let y = !temp & 0b111;
        let z = (temp + u8::from(d)) & 0xF;
        (x, y, z)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 11 (add chain with intermediate outputs to
/// a word out port): `x[1:0] = a + b`, `x[4:2] = x[1:0] + c` and `x[8:5] =
/// x[4:2]
/// + d` over the 9 bits of `x`; `equiv_opt -assert opt_balance_tree` proves the
/// rewrite, which balances the chain with the cell connections the script
/// selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> u16 {
        let x0 = (u16::from(a) + u16::from(b)) & 0b11;
        let x1 = (x0 + u16::from(c)) & 0b111;
        let x2 = (x1 + u16::from(d)) & 0xF;
        x0 | x1 << 2 | x2 << 5
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 12 (add chain with intermediate outputs to
/// a word out port and one other fanout): the same with `y = x[4]`; `equiv_opt
/// -assert opt_balance_tree` proves the rewrite, which balances the chain with
/// the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> (u16, bool) {
        let x0 = (u16::from(a) + u16::from(b)) & 0b11;
        let x1 = (x0 + u16::from(c)) & 0b111;
        let x2 = (x1 + u16::from(d)) & 0xF;
        let x = x0 | x1 << 2 | x2 << 5;
        (x, x >> 4 & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 13 (mixed signed and unsigned adders of
/// different widths): `x = a + b + c + d + e + f` over the signed 8 bits of
/// `x`, whose unsigned operands take the whole sum unsigned, every operand
/// zero-extended; `equiv_opt -assert opt_balance_tree` proves the rewrite,
/// which balances the chain with the cell connections the script selects: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8) -> u8 {
        (a & 0xF)
            .wrapping_add(b & 0x1F)
            .wrapping_add(c & 0b111)
            .wrapping_add(d & 0xF)
            .wrapping_add(e & 0b11)
            .wrapping_add(f & 0b111)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 14 (adder chain with fanout to a
/// multiplexer): `partial_sum = a + b` over 4 bits, `sum = partial_sum + c + d`
/// over 5 and `mux_out = sel ? partial_sum[2:0] : c`; `equiv_opt -assert
/// opt_balance_tree` proves the rewrite, which balances the chain with the cell
/// connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, d: u8, sel: bool) -> (u8, u8) {
        let (a, b, c, d) = (a & 0b111, b & 0b111, c & 0b111, d & 0b111);
        let partial_sum = (a + b) & 0xF;
        let sum = (partial_sum + c + d) & 0x1F;
        let mux_out = if sel { partial_sum & 0b111 } else { c };
        (sum, mux_out)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 15 (adder chain with fanin from a shift):
/// `shifted_a = a << shift_amt` over 5 bits and `result = shifted_a + b + c`
/// over 6; `equiv_opt -assert opt_balance_tree` proves the rewrite, which
/// balances the chain with the cell connections the script selects: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, shift_amt: u8) -> u8 {
        let shifted_a =
            (a & 0xF).wrapping_shl(u32::from(shift_amt & 0b11)) & 0x1F;
        (shifted_a + (b & 0xF) + (c & 0xF)) & 0x3F
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 16 (bit-split fanout): `sum = a + b + c +
/// d` over 4 bits and its bits `sum[0]`, `sum[2:1]` and `sum[3]`; `equiv_opt
/// -assert opt_balance_tree` proves the rewrite, which balances the chain with
/// the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, d: u8) -> (u8, bool, u8, bool) {
        let sum = ((a & 0b111) + (b & 0b111) + (c & 0b111) + (d & 0b111)) & 0xF;
        (sum, sum & 1 != 0, sum >> 1 & 0b11, sum >> 3 & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 17 (bit-split fanin): the 5-bit `result`
/// sums `{1'b0, data_in[1:0]}`, `{1'b0, data_in[4:2]}`, `{3'b0, data_in[7:6]}`,
/// `{2'b0, a}`, `{2'b0, b}` and `{2'b0, c}`; `equiv_opt -assert
/// opt_balance_tree` proves the rewrite, which balances the chain with the cell
/// connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(data_in: u8, a: u8, b: u8, c: u8) -> u8 {
        let low_bits = data_in & 0b11;
        let mid_bits = data_in >> 2 & 0b111;
        let high_bits = data_in >> 6 & 0b11;
        (low_bits + mid_bits + high_bits + (a & 0b11) + (b & 0b11) + (c & 0b11))
            & 0x1F
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 18 (converge and reconverge, a diamond):
/// `sum1 = a + b` and `sum2 = c + d` over 4 bits, `out1 = sum1 + sum2` and
/// `out2 = sum1 + c` over 5; `equiv_opt -assert opt_balance_tree` proves the
/// rewrite, which balances the chain with the cell connections the script
/// selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, d: u8) -> (u8, u8) {
        let (a, b, c, d) = (a & 0b111, b & 0b111, c & 0b111, d & 0b111);
        let sum1 = (a + b) & 0xF;
        let sum2 = (c + d) & 0xF;
        ((sum1 + sum2) & 0x1F, (sum1 + c) & 0x1F)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 19 (the same input added on several
/// paths): `sum1 = a + b + a` and `sum2 = a + c` over 5 bits and `result = sum1
/// + sum2` over 6; `equiv_opt -assert opt_balance_tree` proves the rewrite,
/// which balances the chain with the cell connections the script selects: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8) -> u8 {
        let (a, b, c) = (a & 0b111, b & 0b111, c & 0b111);
        let sum1 = (a + b + a) & 0x1F;
        let sum2 = (a + c) & 0x1F;
        (sum1 + sum2) & 0x3F
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 20 (a complex scenario): `partial1 = a +
/// c` and `partial2 = d + e + c` over 5 bits, `intermediate = partial1 +
/// partial2` over 6, `main_result = intermediate + b` over the signed 8 bits,
/// which the unsigned `intermediate` takes unsigned, `side_result = sel ?
/// partial1[3:0] : partial2[3:0]` and `overflow = intermediate[5]`; `equiv_opt
/// -assert opt_balance_tree` proves the rewrite, which balances the chain with
/// the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, cde: (u8, u8, u8), sel: bool) -> (u8, u8, bool) {
        let (c, d, e) = (cde.0 & 0b111, cde.1 & 0b111, cde.2 & 0b111);
        let partial1 = ((a & 0xF) + c) & 0x1F;
        let partial2 = (d + e + c) & 0x1F;
        let intermediate = (partial1 + partial2) & 0x3F;
        let main_result = intermediate.wrapping_add(b & 0x1F);
        let side_result = if sel { partial1 & 0xF } else { partial2 & 0xF };
        (main_result, side_result, intermediate >> 5 & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 21 (wide adders of varying widths):
/// `wide_result = wide_a + med_b + small_c + tiny_d + single_e` over 17 bits;
/// `equiv_opt -assert opt_balance_tree` proves the rewrite, which balances the
/// chain with the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        wide_a: u16,
        med_b: u8,
        small_c: u8,
        tiny_d: u8,
        single_e: bool,
    ) -> u32 {
        u32::from(wide_a)
            + u32::from(med_b)
            + u32::from(small_c & 0xF)
            + u32::from(tiny_d & 0b11)
            + u32::from(single_e)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 22 (mixed add and subtract): `sum_part = a
/// + b + c` and `diff_part = d - e + f` over 7 bits and `result = sum_part +
/// diff_part`; `equiv_opt -assert opt_balance_tree` proves the rewrite, which
/// balances the chain with the cell connections the script selects: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(abc: (u8, u8, u8), d: u8, e: u8, f: u8) -> u8 {
        let (a, b, c) = (abc.0 & 0x1F, abc.1 & 0x1F, abc.2 & 0x1F);
        let sum_part = (a + b + c) & 0x7F;
        let diff_part =
            (d & 0x1F).wrapping_sub(e & 0x1F).wrapping_add(f & 0x1F) & 0x7F;
        sum_part.wrapping_add(diff_part) & 0x7F
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 23 (unsigned inputs with a signed
/// intermediate and output): `intermediate1 = $signed(a) + $signed(b)` and
/// `intermediate2 = $signed(c) + $signed(d)` over the signed 5 bits, each 4-bit
/// input read signed, and `result = intermediate1 + intermediate2` over the
/// signed 7 bits; `equiv_opt -assert opt_balance_tree` proves the rewrite,
/// which balances the chain with the cell connections the script selects: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, d: u8) -> u8 {
        let i1 =
            low(sext(u64::from(a), 4).wrapping_add(sext(u64::from(b), 4)), 5);
        let i2 =
            low(sext(u64::from(c), 4).wrapping_add(sext(u64::from(d), 4)), 5);
        low(sext(i1, 5).wrapping_add(sext(i2, 5)), 7) as u8
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 24 (mixed signed and unsigned with
/// negative values): `sum_signed = a + b` of the signed 5-bit inputs and
/// `sum_unsigned = $signed({1'b0, c}) + $signed({1'b0, d})` over the signed 6
/// bits, and `result = sum_signed + sum_unsigned` over the signed 8 bits;
/// `equiv_opt -assert opt_balance_tree` proves the rewrite, which balances the
/// chain with the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, c: u8, d: u8) -> u8 {
        let sum_signed =
            low(sext(u64::from(a), 5).wrapping_add(sext(u64::from(b), 5)), 6);
        let sum_unsigned = low(u64::from(c & 0xF) + u64::from(d & 0xF), 6);
        low(sext(sum_signed, 6).wrapping_add(sext(sum_unsigned, 6)), 8) as u8
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 25 (sign extension across input widths):
/// `result = narrow_a + wide_b + $signed({1'b0, unsigned_c}) + signed_d` over
/// the signed 9 bits, every operand signed and extended with its sign;
/// `equiv_opt -assert opt_balance_tree` proves the rewrite, which balances the
/// chain with the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(narrow_a: u8, wide_b: u8, unsigned_c: u8, signed_d: u8) -> u16 {
        low(
            sext(u64::from(narrow_a), 3)
                .wrapping_add(sext(u64::from(wide_b), 5))
                .wrapping_add(u64::from(unsigned_c & 0xF))
                .wrapping_add(sext(u64::from(signed_d), 4)),
            9,
        ) as u16
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 26 (unsigned overflow against signed
/// extension): `unsigned_result = u_a + u_b + u_c` and `signed_result = s_a +
/// s_b + s_c` over 6 bits, the signed inputs extended with their sign;
/// `equiv_opt -assert opt_balance_tree` proves the rewrite, which balances the
/// chain with the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(u: (u8, u8, u8), s: (u8, u8, u8)) -> (u8, u8) {
        let unsigned_result =
            ((u.0 & 0b111) + (u.1 & 0b111) + (u.2 & 0b111)) & 0x3F;
        let signed_result = low(
            sext(u64::from(s.0), 3)
                .wrapping_add(sext(u64::from(s.1), 3))
                .wrapping_add(sext(u64::from(s.2), 3)),
            6,
        ) as u8;
        (unsigned_result, signed_result)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 27 (signedness with bit selects and
/// concatenations): `sum_full = data_a + data_b` over the signed 9 bits, the
/// part-select sums `sum_high` and `sum_low` over 7 bits, which no output
/// reads, and `result = sum_full + $signed({6'b0, unsigned_offset})` over the
/// signed 10 bits; `equiv_opt -assert opt_balance_tree` proves the rewrite,
/// which balances the chain with the cell connections the script selects: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(data_a: u8, data_b: u8, unsigned_offset: u8) -> u16 {
        let sum_full = low(
            sext(u64::from(data_a), 8).wrapping_add(sext(u64::from(data_b), 8)),
            9,
        );
        let _sum_high = low(u64::from(data_a >> 2) + u64::from(data_b >> 2), 7);
        let _sum_low =
            low(u64::from(data_a & 0x3F) + u64::from(data_b & 0x3F), 7);
        low(
            sext(sum_full, 9).wrapping_add(u64::from(unsigned_offset & 0xF)),
            10,
        ) as u16
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 28 (conditional sign extension):
/// `extended_base` takes `{{1{base_val[4]}}, base_val}` or `{1'b0, base_val}`
/// by `extend_sign`, `offset_sum` sums `$signed({2'b0, pos_offset1})`,
/// `$signed({2'b0, pos_offset2})` and the concatenation
/// `{{2{signed_offset[3]}}, signed_offset}`, which takes the sum unsigned over
/// 7 bits, and `result = extended_base + offset_sum` over the signed 9 bits;
/// `equiv_opt -assert opt_balance_tree` proves the rewrite, which balances the
/// chain with the cell connections the script selects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        base_val: u8,
        pos_offset: (u8, u8),
        signed_offset: u8,
        extend_sign: bool,
    ) -> u16 {
        let base = u64::from(base_val & 0x1F);
        let extended_base = if extend_sign {
            low(sext(base, 5), 6)
        } else {
            base
        };
        let replicated = low(sext(u64::from(signed_offset), 4), 6);
        let offset_sum = low(
            u64::from(pos_offset.0 & 0xF)
                + u64::from(pos_offset.1 & 0xF)
                + replicated,
            7,
        );
        low(sext(extended_base, 6).wrapping_add(sext(offset_sum, 7)), 9) as u16
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 29 (a combinational loop stays): `b = a |
/// b`, one pass over the value of `b` before it; `opt_balance_tree` keeps the
/// one `$or`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        a | b
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 30 (a combinational loop of several cells
/// stays): `w = a | b` and `b = w | c`, one pass over the value of `b` before
/// it; `opt_balance_tree` keeps both `$or`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, c: bool, b: bool) -> bool {
        let w = a | b;
        w | c
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 31 (a clean chain beside a combinational
/// loop): `b = a | b` beside `x = v[0] | v[1] | ... | v[7]`; `opt_balance_tree`
/// keeps the loop cell and balances the chain to depth 3: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, v: u8, b: bool) -> (bool, bool) {
        (a | b, v != 0)
    }

    holds!(top => [Verilog]);
};

/// `opt/opt_balance_tree.ys`, design 32 (a loop through another cell type): `w
/// = b & a` and `b = w | c` beside `x = v[0] | v[1] | v[2] | v[3]`;
/// `opt_balance_tree` keeps the `$and` and balances the chain to depth 2: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, c: bool, v: u8, b: bool) -> (bool, bool) {
        let w = b & a;
        (w | c, v & 0xF != 0)
    }

    holds!(top => [Verilog]);
};

/// `various/wreduce.ys`, the design `wreduce_sub_test`: `o = (j >> 4) - i`
/// over 9 bits; `opt_expr` and `wreduce` narrow the `$sub` to `A_WIDTH=4`,
/// `B_WIDTH=4` and `Y_WIDTH=5`, and `miter -equiv` with `sat -verify
/// -prove-asserts` proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn wreduce_sub_test(i: u8, j: u8) -> u16 {
        u16::from(j >> 4).wrapping_sub(u16::from(i & 0xF)) & 0x1FF
    }

    holds!(wreduce_sub_test => [Verilog]);
};

/// `various/wreduce.ys`, the design `wreduce_sub_signed_test`: `o = (j >>>
/// 4) - i` of the signed `i` and `j` over the signed 9 bits, `j` shifted with
/// its sign; `opt_expr` and `wreduce` narrow the `$sub` to `A_WIDTH=4`,
/// `B_WIDTH=4` and `Y_WIDTH=5`, and the miter proves the rewrite: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn wreduce_sub_signed_test(i: u8, j: u8) -> u16 {
        let shifted =
            (sext(u64::from(j), 8).cast_signed() >> 4).cast_unsigned();
        low(shifted.wrapping_sub(sext(u64::from(i), 4)), 9) as u16
    }

    holds!(wreduce_sub_signed_test => [Verilog]);
};

/// `various/wreduce.ys` (the case of YosysHQ/yosys commit 25680f6a), the
/// design `top`: the 3-bit `b_reg`, initially 0, clears on `posedge rst` and
/// otherwise clocks `a`, and `b = b_reg[1:0]`. `proc` and `wreduce` narrow
/// the `$adff` to `ARST_VALUE=2'b00`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(rst: bool, a: u8, b_reg: u8) -> (u8, u8) {
        let next = if rst { 0 } else { a & 0b111 };
        (next, b_reg & 0b11)
    }

    holds!(top => [Verilog]);
};

/// `various/wreduce2.ys`, the design `top`: `aext` and `bext` extend the 6-bit
/// `a` and the 8-bit `b` with their top bits into 14 bits through
/// replication, and `y = aext*bext` over 14 bits. `opt_clean` and `wreduce`
/// leave one `$mul` of `A_SIGNED=1`, `B_SIGNED=1`, `A_WIDTH=6` and
/// `B_WIDTH=8`: the design holds.
const _: () = {
    const AWIDTH: u32 = 6;
    const BWIDTH: u32 = 8;
    const YWIDTH: u32 = 14;

    #[inline(never)]
    fn top(a: u8, b: u8) -> u16 {
        let aext = low(sext(u64::from(a), AWIDTH), YWIDTH);
        let bext = low(sext(u64::from(b), BWIDTH), YWIDTH);
        low(aext.wrapping_mul(bext), YWIDTH) as u16
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys` (YosysHQ/yosys issue 3426), the first design
/// `top`: `int1 = in`, `out1 = in` and `out2 = int2` of the wire `int2`
/// nothing drives, which reads zero. `optbarriers` adds the `$barrier` cells
/// (`select -assert-any t:$barrier`), and after `opt_clean` the fan-in of
/// `out2` holds `int2` alone and that of `out1` holds `in` alone (the 20
/// `select -assert-count` checks): the design holds.
const _: () = {
    #[inline(never)]
    fn top(r#in: bool) -> (bool, bool) {
        let int2 = false;
        let _int1 = r#in;
        (r#in, int2)
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the second design `top`: `int1 = in`, `int2 =
/// int1`, `out1 = int1`, `out2 = int2` and `out3 = out1 | out2`.
/// `optbarriers` and `opt_clean` keep `int1` in the fan-in of `int2`, `out1`,
/// `out2` and `out3` (`select -assert-count 1 w:out3 %ci* w:int1 %i`): the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(r#in: bool) -> (bool, bool, bool) {
        let int1 = r#in;
        let int2 = int1;
        let out1 = int1;
        let out2 = int2;
        (out1, out2, out1 | out2)
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the third design `top`: `d = a + b + c` over 8
/// bits of `a = 12`, `b = 13` and `c = 61`. `prep` folds both additions
/// (`select -assert-none t:$add`), and `prep -barriers` keeps them
/// (`select -assert-count 2 t:$add`): the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> u8 {
        let a: u8 = 12;
        let b: u8 = 13;
        let c: u8 = 61;
        a.wrapping_add(b).wrapping_add(c)
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the fourth design `top`, a process with a
/// self-assignment: on `posedge clk`, `rst` clears the 8-bit `c` and loads
/// `d <= b`, and otherwise `c <= a`, `d` keeping its value. `optbarriers top`,
/// `proc` and `optbarriers -remove` leave no `$barrier`, and `equiv_make top
/// top_gold`, `equiv_induct` and `equiv_status -assert` prove the design
/// against its copy: the design holds.
const _: () = {
    #[inline(never)]
    fn top(rst: bool, a: u8, b: u8, (c, d): (u8, u8)) -> (u8, u8) {
        let _ = c;
        if rst { (0, b) } else { (a, d) }
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the fifth design `top`: `c = a + b` and `d = a +
/// b` over 8 bits. `prep` merges the two additions, and `prep -barriers`
/// keeps them apart (`select -assert-none w:c %ci1 w:d %ci1 %i`): the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> (u8, u8) {
        (a.wrapping_add(b), a.wrapping_add(b))
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the sixth design `top`, the initial value on a
/// flip-flop output: `reg q = 1'b1` clocks `q <= d`. `proc` and
/// `optbarriers` add one `$barrier` and move the `init` attribute to the
/// output of the `$dff`, off `q`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, q: bool) -> (bool, bool) {
        (d, q)
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the seventh design, `inout` ports: `sub`
/// answers `q = p`, and `top` connects `s` with `.p(p)` and `.q(o)`.
/// `hierarchy -top top` and `optbarriers` add two `$barrier` cells, none in
/// the fan-in of `p`: the design holds.
const _: () = {
    #[inline(never)]
    fn sub(p: bool) -> bool {
        p
    }

    #[inline(never)]
    fn top(p: bool) -> bool {
        sub(p)
    }

    holds!(sub, top => [Verilog]);
};

/// `various/optbarriers.ys`, the eighth design `top`: `y = a & b`.
/// `optbarriers -private` twice and `optbarriers` once keep two `$barrier`
/// cells each time: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        a & b
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the RTLIL design `top` with constant process
/// bits: the process `p` assigns `y = 1'1`, `z = 1'0` where `s` holds and `z
/// = s` otherwise, and updates `q` with `1'0` on `posedge clk`. `optbarriers`
/// and `proc` leave three `$barrier` cells: the design holds.
const _: () = {
    #[inline(never)]
    fn top(s: bool, q: bool) -> (bool, bool, bool) {
        let _ = q;
        let y = true;
        let z = if s { false } else { s };
        (false, y, z)
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the design `top` with `-private` process
/// temporaries: on `posedge clk or posedge rst` the 4-bit `q` clears under
/// `rst` and otherwise takes `a + q`. `optbarriers -private` and `proc` leave
/// one `$adff` of `WIDTH=4`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(rst: bool, a: u8, q: u8) -> u8 {
        if rst { 0 } else { a.wrapping_add(q) & 0xF }
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the design `top` of the SCC runtime: on `posedge
/// clk` the loops over `i` and `j` from 0 to 11 take `w[i] <= w[j]` of the
/// 12-bit `w` where `i != j` and `sel == i * 12 + j`, and `o = w[0]`.
/// `optbarriers` and `proc` add at least one `$barrier` and leave no `$aldff`:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top(sel: u8, w: u16) -> (u16, bool) {
        let mut next = w;
        let mut i = 0_u32;
        while i < 12 {
            let mut j = 0_u32;
            while j < 12 {
                if i != j
                    && u32::from(sel) == i.wrapping_mul(12).wrapping_add(j)
                {
                    let bit = w.checked_shr(j).unwrap_or(0) & 1;
                    next = (next & !1_u16.checked_shl(i).unwrap_or(0))
                        | bit.checked_shl(i).unwrap_or(0);
                }
                j = j.wrapping_add(1);
            }
            i = i.wrapping_add(1);
        }
        (next, w & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the design `top` of the asynchronous reset
/// path: on `posedge clk or negedge nReset`, `q <= 1'b0` under `~nReset` and
/// `q <= ~d` otherwise. `optbarriers -private` and `proc` leave one `$adff`:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, n_reset: bool) -> bool {
        if !n_reset { false } else { !d }
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the RTLIL design `top` of `-nocells`,
/// `-noprocs` and `-noconns`: the `$and` cell `and` answers `c = a & b`, the
/// connection `d = a`, and the process `p` updates `q` with `b` on `posedge
/// clk`. `optbarriers` puts a `$barrier` before `c`, `d` and `q`;
/// `-nocells` leaves out the one before `c`, `-noconns` the one before `d`
/// and `-noprocs` the one before `q`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> (bool, bool, bool) {
        (b, a & b, a)
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the design `top` of the connection cycles: `w =
/// w`, `u = v`, `v = u` and the 2-bit `c = {c[0], c[1]}`, each a loop
/// nothing else drives, and `y = a`. `optbarriers` adds one `$barrier` and
/// `check -assert` finds no problem: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> bool {
        a
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the design `top` of the initial value on an
/// alias: `reg q = 1'b1` clocks `q <= d` and `w = q`, `setattr -set init 1'b1
/// w:w` marks `w`, and `optbarriers -noconns` puts no `init` on the output of
/// a `$barrier`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, q: bool) -> (bool, bool, bool) {
        (d, q, q)
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the RTLIL design `top` of the rerun with an
/// alias: the `$not` cell `c` answers `$p = !i`, `$n = $p`, and the `$barrier`
/// `b` of `WIDTH 1` answers `y = $n`. `optbarriers -private` keeps one
/// `$barrier`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> bool {
        !i
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the RTLIL design `top` of the VHDL edge: the
/// `$eq` cell `$e` answers `$c = (clk == 1'1)`, and the process `p` assigns
/// `$n = q`, then `$n = d` where `$c` holds, and updates `q` with `$n` on
/// `posedge clk`, where `clk` stands at 1. `optbarriers -private` and `proc`
/// leave no `$mux`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, q: bool) -> bool {
        let clk = true;
        let c = clk;
        if c { d } else { q }
    }

    holds!(top => [Verilog]);
};

/// `various/optbarriers.ys`, the RTLIL design `top` with an `init` on its
/// input port `i`: `$a = i` and the `$barrier` `b` answers `y = $a`.
/// `optbarriers` and `opt_clean` drop the `init` of `i`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> bool {
        i
    }

    holds!(top => [Verilog]);
};

/// `various/bufnorm_opt_clean.ys`, the AIGER design `aag 124 11 9 2 104`
/// that `aigfuzz -s -1 1145242652` writes: 11 inputs, 9 latches of initial
/// value 0, 2 outputs and 104 AND gates, each literal read as its variable
/// and an odd literal as its negation. `bufnorm -update`, `delete -output
/// o:* %R1`, `opt_clean`, `tee -q debug opt_clean` and `bufnorm -reset` run
/// through: the design holds.
const _: () = {
    #[inline(never)]
    fn bufnorm_opt_clean(
        i: [bool; 11],
        l: [bool; 9],
    ) -> ([bool; 9], bool, bool) {
        let a21 = l[1] & !i[1];
        let a22 = !l[5] & !l[4];
        let a23 = l[6] & !i[0];
        let a24 = a23 & a22;
        let a25 = l[6] & !l[3];
        let a26 = l[2] & !l[0];
        let a27 = !a26 & a25;
        let a28 = !a27 & !a24;
        let a29 = l[7] & !l[0];
        let a30 = l[8] & l[2];
        let a31 = a30 & !l[0];
        let a32 = !l[6] & l[3];
        let a33 = a32 & l[0];
        let a34 = a33 & a31;
        let a35 = !l[2] & !i[2];
        let a36 = l[8] & !l[6];
        let a37 = !i[2] & i[0];
        let a38 = a37 & !a36;
        let a39 = a38 & i[5];
        let a40 = a39 & !a35;
        let a41 = a38 & !i[5];
        let a42 = !a41 & i[6];
        let a43 = a42 & a40;
        let a44 = l[5] & !l[3];
        let a45 = !a44 & a29;
        let a46 = l[8] & !l[6];
        let a47 = !l[7] & l[1];
        let a48 = a47 & !a46;
        let a49 = a48 & !a45;
        let a50 = a49 & i[6];
        let a51 = !l[7] & i[2];
        let a52 = l[8] & !l[1];
        let a53 = a52 & !a51;
        let a54 = !a53 & !a27;
        let a55 = !a54 & a49;
        let a56 = a55 & a50;
        let a57 = l[0] & i[4];
        let a58 = l[1] & i[3];
        let a59 = !i[2] & !i[1];
        let a60 = !a59 & !a58;
        let a61 = !i[1] & !i[0];
        let a62 = !l[1] & !l[0];
        let a63 = !a62 & !a61;
        let a64 = a63 & a60;
        let a65 = !a64 & !a41;
        let a66 = !a65 & !a55;
        let a67 = a24 & i[5];
        let a68 = !a60 & a24;
        let a69 = !a68 & !a67;
        let a70 = !a69 & a65;
        let a71 = a69 & !a40;
        let a72 = a57 & !a45;
        let a73 = !a72 & !a28;
        let a74 = l[7] & !l[2];
        let a75 = a74 & !l[0];
        let a76 = !a75 & a24;
        let a77 = !a76 & !a34;
        let a78 = !a77 & !a73;
        let a79 = !a78 & !a71;
        let a80 = !a79 & a70;
        let a81 = !a73 & !a40;
        let a82 = !a81 & a43;
        let a83 = !a82 & !i[9];
        let a84 = !a83 & !a80;
        let a85 = !a84 & i[10];
        let a86 = !a56 & !i[8];
        let a87 = !a66 & !a56;
        let a88 = a87 & a86;
        let a89 = a54 & !a41;
        let a90 = !a89 & !a77;
        let a91 = !a90 & !i[8];
        let a92 = a91 & a70;
        let a93 = !a92 & !a88;
        let a94 = a56 & !i[9];
        let a95 = !a94 & a88;
        let a96 = a73 & a70;
        let a97 = a96 & a82;
        let a98 = a56 & a43;
        let a99 = a98 & !a82;
        let a100 = a99 & a97;
        let a101 = !a90 & a78;
        let a102 = !a72 & !a41;
        let a103 = !a102 & !i[7];
        let a104 = a89 & a69;
        let a105 = !a104 & a103;
        let a106 = a70 & a66;
        let a107 = a106 & a105;
        let a108 = a107 & a101;
        let a109 = a97 & !a80;
        let a110 = a109 & a108;
        let a111 = a110 & !a100;
        let a112 = a111 & a95;
        let a113 = a112 & a93;
        let a114 = a113 & a85;
        let a115 = !a83 & !a78;
        let a116 = a91 & a86;
        let a117 = !a96 & !i[9];
        let a118 = !a117 & a116;
        let a119 = a101 & !a98;
        let a120 = a119 & !a92;
        let a121 = a119 & a94;
        let a122 = a121 & a120;
        let a123 = a122 & !a118;
        let a124 = a123 & !a115;
        (
            [a21, !a28, a29, a34, a43, !a56, a57, !a52, !a66],
            a114,
            a124,
        )
    }

    holds!(bufnorm_opt_clean => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftmul_0` of `N=3` and `W=3`:
/// `o = i[s*W+:W]` over the 9-bit `i` and the 2-bit `s`, the bits past `i[8]`
/// read `x`, zero. `prep -nokeepdc` and `equiv_opt -assert peepopt` prove the
/// rewrite into one `$bmux` (`select -assert-count 1 t:$bmux`): the design
/// holds.
const _: () = {
    const N: u32 = 3;
    const W: u32 = 3;

    #[inline(never)]
    fn peepopt_shiftmul_0(i: u16, s: u8) -> u8 {
        let i = low(u64::from(i), N * W);
        let s = u32::from(s & 0b11);
        low(i.checked_shr(s.wrapping_mul(W)).unwrap_or(0), W) as u8
    }

    holds!(peepopt_shiftmul_0 => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftmul_1`: `y = 1'b1 >> (w *
/// (3'b110))` over 8 bits, the product of the 3-bit `w` and `3'b110` a shift
/// amount at its own 3 bits. `equiv_opt -assert peepopt` proves the rewrite,
/// which keeps one `$shr` and one `$mul`: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftmul_1(w: u8) -> u8 {
        let amount = (w & 0b111).wrapping_mul(0b110) & 0b111;
        1_u8.checked_shr(u32::from(amount)).unwrap_or(0)
    }

    holds!(peepopt_shiftmul_1 => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftmul_2`: `Y = D >> (S*3)`
/// over the 12-bit `D` and the 2-bit `S`. `peepopt` keeps one `$shr` and one
/// `$mul`, and `miter -equiv -make_assert -make_outputs -ignore_gold_x` with
/// `sat -verify -enable_undef -prove-asserts` proves the rewrite: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftmul_2(d: u16, s: u8) -> u16 {
        let d = d & 0xFFF;
        let amount = u32::from(s & 0b11).wrapping_mul(3);
        d.checked_shr(amount).unwrap_or(0)
    }

    holds!(peepopt_shiftmul_2 => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftmul_3`: `Y = D >> (S*5)`
/// over the 8-bit `D` and the 1-bit `S`, cut to the 4 bits of `Y`. `peepopt`
/// leaves one `$bmux` and no `$shr` or `$mul`, and the miter proves the
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftmul_3(d: u8, s: bool) -> u8 {
        let amount = u32::from(s).wrapping_mul(5);
        d.checked_shr(amount).unwrap_or(0) & 0xF
    }

    holds!(peepopt_shiftmul_3 => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_muldiv_0`: `t = i * 3` over 4
/// bits and `o = t / 3` over the 2 bits of `o`, so `o = i`. `equiv_opt
/// -assert peepopt` proves the rewrite, which leaves no cell (`select
/// -assert-count 0 t:*`): the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_muldiv_0(i: u8) -> u8 {
        let t = u32::from(i & 0b11).wrapping_mul(3) & 0xF;
        ((t / 3) & 0b11) as u8
    }

    holds!(peepopt_muldiv_0 => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftpow2_0` of `M=8` and
/// `W=4`: `o = i[s*W+:W]` over the 32-bit `i` and the 3-bit `s`, a
/// power-of-two stride. `equiv_opt -assert peepopt` proves the rewrite into
/// one `$bmux`: the design holds.
const _: () = {
    const M: u32 = 8;
    const W: u32 = 4;

    #[inline(never)]
    fn peepopt_shiftpow2_0(i: u32, s: u8) -> u8 {
        let s = u32::from(s) & (M - 1);
        low(u64::from(i).checked_shr(s.wrapping_mul(W)).unwrap_or(0), W) as u8
    }

    holds!(peepopt_shiftpow2_0 => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftpow2_1`: the aligned right
/// shift `Y = D >> (S*8)` over the 64-bit `D` and the 3-bit `S`, cut to the 8
/// bits of `Y`. `peepopt` leaves one `$bmux` and no `$shr`, and the miter
/// proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftpow2_1(d: u64, s: u8) -> u8 {
        let amount = u32::from(s & 0b111).wrapping_mul(8);
        d.checked_shr(amount).unwrap_or(0) as u8
    }

    holds!(peepopt_shiftpow2_1 => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftpow2_narrow`, a width
/// below the stride: `Y = D >> (S*8)` over the 32-bit `D` and the 3-bit `S`,
/// cut to the 4 bits of `Y`; `S` from 4 shifts by 32 or more and answers
/// zero. `peepopt` leaves one `$bmux` and no `$shr`, and the miter proves the
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftpow2_narrow(d: u32, s: u8) -> u8 {
        let amount = u32::from(s & 0b111).wrapping_mul(8);
        (d.checked_shr(amount).unwrap_or(0) & 0xF) as u8
    }

    holds!(peepopt_shiftpow2_narrow => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftpow2_signed`, a signed
/// part select past its range: `o = i[s*4 +: 4]` over the signed 16-bit `i`
/// and the 3-bit `s`, the bits past `i[15]` read `x`, zero. `wreduce` and
/// `peepopt` leave one `$bmux` and no `$shiftx`, and the miter proves the
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftpow2_signed(i: u16, s: u8) -> u8 {
        let amount = u32::from(s & 0b111).wrapping_mul(4);
        (i.checked_shr(amount).unwrap_or(0) & 0xF) as u8
    }

    holds!(peepopt_shiftpow2_signed => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftpow2_signed_shr`: `Y = D
/// >> (S*8)` of the signed 4-bit `D`, which extends with its sign to the 8
/// bits of `Y` before the logical shift, and the 1-bit `S`. `peepopt` leaves
/// one `$bmux` and no `$shr`, and `miter -equiv` with `sat -verify
/// -prove-asserts` proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftpow2_signed_shr(d: u8, s: bool) -> u8 {
        let extended = low(sext(u64::from(d), 4), 8) as u8;
        let amount = u32::from(s).wrapping_mul(8);
        extended.checked_shr(amount).unwrap_or(0)
    }

    holds!(peepopt_shiftpow2_signed_shr => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftpow2_overlap`, an
/// overlapping selection: `Y = D >> (S*4)` over the 32-bit `D` and the 2-bit
/// `S`, cut to 8 bits. `peepopt` leaves no `$bmux` and one `$shr`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftpow2_overlap(d: u32, s: u8) -> u8 {
        let amount = u32::from(s & 0b11).wrapping_mul(4);
        d.checked_shr(amount).unwrap_or(0) as u8
    }

    holds!(peepopt_shiftpow2_overlap => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftpow2_shiftmul` of `M=8`
/// and `W=3`: `o = i[s*W+:W]` over the 24-bit `i` and the 3-bit `s`.
/// `equiv_opt -assert peepopt` proves the rewrite into one `$bmux`: the
/// design holds.
const _: () = {
    const M: u32 = 8;
    const W: u32 = 3;

    #[inline(never)]
    fn peepopt_shiftpow2_shiftmul(i: u32, s: u8) -> u8 {
        let i = low(u64::from(i), M * W);
        let s = u32::from(s & 0b111);
        low(i.checked_shr(s.wrapping_mul(W)).unwrap_or(0), W) as u8
    }

    holds!(peepopt_shiftpow2_shiftmul => [Verilog]);
};

/// `various/peepopt.ys` (YosysHQ/yosys issue 6214), the design
/// `peepopt_shiftadd_6214`: `Y = !((in >> 2) >> (1 + in[0]))` of the signed
/// 2-bit `in`, whose logical shift by 2 answers 0, so `Y = 1`. `synth` and
/// `sat -verify -prove Y 1'b1` prove it: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftadd_6214(r#in: u8) -> bool {
        let r#in = r#in & 0b11;
        let first = r#in.checked_shr(2).unwrap_or(0);
        let amount = 1_u32.wrapping_add(u32::from(r#in & 1));
        let y = first.checked_shr(amount).unwrap_or(0) == 0;
        asserted(y);
        y
    }

    holds!(peepopt_shiftadd_6214 => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_shiftadd_signed_shr`: the signed
/// 8-bit `A = D` extends the signed 4-bit `D`, and `Y = A >> (S + 1)` over the
/// 2-bit `S`. `wreduce` narrows `A`, and `equiv_opt -assert peepopt` proves
/// the rewrite, which leaves no `$add`: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftadd_signed_shr(d: u8, s: u8) -> u8 {
        let a = low(sext(u64::from(d), 4), 8) as u8;
        let amount = u32::from(s & 0b11).wrapping_add(1);
        a.checked_shr(amount).unwrap_or(0)
    }

    holds!(peepopt_shiftadd_signed_shr => [Verilog]);
};

/// `various/peepopt.ys`, the RTLIL design `t`, an `A_WIDTH` above `Y_WIDTH`:
/// the `$add` `a` answers the 3-bit `BS = 2'11 + S`, and the `$shr` `s` of
/// `A_SIGNED 1`, `A_WIDTH 4`, `B_WIDTH 3` and `Y_WIDTH 2` answers `Y = A >>
/// BS` over the 4 bits of `A`, cut to 2 bits. `equiv_opt -assert peepopt`
/// proves the rewrite, which leaves no `$add`: the design holds.
const _: () = {
    #[inline(never)]
    fn t(a: u8, s: bool) -> u8 {
        let bs = 0b11_u32.wrapping_add(u32::from(s)) & 0b111;
        ((a & 0xF).checked_shr(bs).unwrap_or(0)) & 0b11
    }

    holds!(t => [Verilog]);
};

/// `various/peepopt.ys` (YosysHQ/yosys issue 6241), the design
/// `peepopt_shiftadd_signed_add`: the signed 2-bit `c = -1`, the 5-bit `amt =
/// v + c` of the signed 4-bit `v`, both extended with their signs, and `out =
/// data >> amt` over 16 bits. `proc` and `equiv_opt -assert peepopt` prove
/// the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftadd_signed_add(v: u8, data: u16) -> u16 {
        let c = sext(0b11, 2);
        let amt = low(sext(u64::from(v), 4).wrapping_add(c), 5) as u32;
        data.checked_shr(amt).unwrap_or(0)
    }

    holds!(peepopt_shiftadd_signed_add => [Verilog]);
};

/// `various/peepopt.ys`, the RTLIL design `peepopt_shiftadd_unsigned_shift`:
/// the unsigned `$add` `add` answers the 5-bit `s = v + 3'011`, from 3 to 18,
/// and the `$shift` `sh` of `B_SIGNED 1` reads `s` signed, so `s` from 16
/// shifts `d` left by `-s` at 5 bits (16, 15, 14) and the rest shifts it
/// right. `equiv_opt -assert peepopt` proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_shiftadd_unsigned_shift(v: u8, d: u16) -> u16 {
        let s = u32::from(v & 0xF).wrapping_add(0b011);
        if s & 0x10 != 0 {
            let amount = 32_u32.wrapping_sub(s) & 0x1F;
            d.checked_shl(amount).unwrap_or(0)
        } else {
            d.checked_shr(s).unwrap_or(0)
        }
    }

    holds!(peepopt_shiftadd_unsigned_shift => [Verilog]);
};

/// `various/peepopt.ys` (YosysHQ/yosys issue 6255), the design
/// `peepopt_muldiv_c_0`: the signed 9-bit `p = a * 5'sd9` of the signed 4-bit
/// `a` and `y = $unsigned(p) / 9'd3`. `equiv_opt -assert peepopt` proves the
/// rewrite, which keeps one `$div`: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_muldiv_c_0(a: u8) -> u16 {
        let p = low(sext(u64::from(a), 4).wrapping_mul(9), 9);
        (p / 3) as u16
    }

    holds!(peepopt_muldiv_c_0 => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_muldiv_c_1`: the 8-bit `p = a *
/// 2'd3` of the 6-bit `a` and `y = $signed(p) / 3'sd3`, a signed division
/// over 8 bits. `equiv_opt -assert peepopt` proves the rewrite, which keeps
/// one `$div`: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_muldiv_c_1(a: u8) -> u8 {
        let p = u32::from(a & 0x3F).wrapping_mul(3) as u8;
        p.cast_signed().checked_div(3).unwrap_or(0).cast_unsigned()
    }

    holds!(peepopt_muldiv_c_1 => [Verilog]);
};

/// `various/peepopt.ys`, the design `peepopt_muldiv_c_2`: the signed 9-bit
/// `p = a * 5'sd9` of the signed 4-bit `a` and the signed 9-bit `y = p /
/// 9'sd3`, so `y = a * 3`. `equiv_opt -assert peepopt` proves the rewrite,
/// which leaves no `$div`: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_muldiv_c_2(a: u8) -> u16 {
        let p = sext(u64::from(a), 4).wrapping_mul(9).cast_signed();
        low(p.checked_div(3).unwrap_or(0).cast_unsigned(), 9) as u16
    }

    holds!(peepopt_muldiv_c_2 => [Verilog]);
};

/// `various/peepopt_formal.ys`, the design `peepopt_formal_clockgateff_0`:
/// the `always_latch` process latches `en_latched <= ena_i | enb_i` while
/// `clk_i` stays low, and `clk_o = en_latched & clk_i`. `prep -auto-top`
/// leaves one `$dlatch`; `peepopt -formalclk` turns it into one `$dff`, and
/// `clk2fflogic -nopeepopt`, `equiv_make gold gate equiv`, `equiv_induct` and
/// `equiv_status -assert` prove the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn peepopt_formal_clockgateff_0(
        clk_i: bool,
        ena_i: bool,
        enb_i: bool,
        en_latched: bool,
    ) -> (bool, bool) {
        let en_latched = if !clk_i { ena_i | enb_i } else { en_latched };
        (en_latched, en_latched & clk_i)
    }

    holds!(peepopt_formal_clockgateff_0 => [Verilog]);
};

/// `various/muxcover.ys`, the designs `gate` and `gold` and their
/// equivalence: `gate` selects the 3-bit `Y` with `(* parallel_case *) casez
/// (X)` from `A` for `3'b??1`, `B` for `3'b?1?`, `C` for `3'b1??` and `D` for
/// `3'b000`; `parallel_case` makes the `casez` one `$pmux`, whose output reads
/// `x`, zero, where several items match. `gold` selects with `casez (X)` from
/// `A` for `3'b001`, `B` for `3'b010`, `C` for `3'b100` and `D` for `3'b000`,
/// and `'bx`, zero, by `default`. `proc`, `pmuxtree`, `techmap`, `muxcover
/// -mux4` and `splitnets -ports` map `gate`, and `equiv_make gold gate equiv`,
/// `equiv_simple -undef` and `equiv_status -assert` prove the two equal: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn gate(abcd: (u8, u8, u8, u8), x: u8) -> u8 {
        let (a, b, c, d) = abcd;
        let x = x & 0b111;
        let s = [x & 0b001 != 0, x & 0b010 != 0, x & 0b100 != 0, x == 0];
        let words = [a, b, c, d];
        let mut y = 0;
        let mut found = false;
        let mut index = 0;
        while index < 4 {
            if s[index] {
                y = if found { 0 } else { words[index] & 0b111 };
                found = true;
            }
            index = index.wrapping_add(1);
        }
        y
    }

    #[inline(never)]
    fn gold(abcd: (u8, u8, u8, u8), x: u8) -> u8 {
        let (a, b, c, d) = abcd;
        match x & 0b111 {
            0b001 => a & 0b111,
            0b010 => b & 0b111,
            0b100 => c & 0b111,
            0b000 => d & 0b111,
            _ => 0,
        }
    }

    #[inline(never)]
    fn equiv(abcd: (u8, u8, u8, u8), x: u8) {
        asserted(gate(abcd, x) == gold(abcd, x));
    }

    holds!(gate, gold, equiv => [Verilog]);
};

/// `various/muxcover.ys`, the design `mux_if_bal_3_1` of `N=3` and `W=1`,
/// partial matching into `$_MUX4_`: `o` starts at `x`, zero, and takes `i[0]`
/// for `s = 2'b00`, `i[1]` for `s[0] == 0` and `s[1] == 1`, and `i[2]` for
/// `s[0] == 1` and `s[1] == 0`. `techmap` and `muxcover -mux4=150` leave one
/// `$_MUX4_` and no `$_MUX_`, and `miter -equiv` with `sat -verify
/// -prove-asserts` proves the map: the design holds.
const _: () = {
    const W: u32 = 1;

    #[inline(never)]
    fn mux_if_bal_3_1(i: u8, s: u8) -> bool {
        let bit = |index: u32| {
            i.checked_shr(index.wrapping_mul(W)).unwrap_or(0) & 1 != 0
        };
        let mut o = false;
        if s & 1 == 0 {
            if s & 0b10 == 0 {
                o = bit(0);
            } else {
                o = bit(1);
            }
        } else if s & 0b10 == 0 {
            o = bit(2);
        }
        o
    }

    pending!(mux_if_bal_3_1 => [Verilog]);
};

/// `various/muxcover.ys`, the design `mux_if_bal_5_1` of `N=5` and `W=1`,
/// read three times: `o` starts at `x`, zero, and the nested `if` over `s[0]`,
/// `s[1]` and `s[2]` takes `i[0]` to `i[3]` where `s[0] == 0` and `i[4]`
/// where `s[0] == 1`, `s[1] == 0` and `s[2] == 0`. `techmap` and `muxcover
/// -mux4=150 -mux8=200` leave one `$_MUX8_`; after `wreduce` and `opt -full`,
/// `muxcover -mux8=350` and `muxcover -mux8=350 -nodecode` leave one
/// `$_MUX8_` each (YosysHQ/yosys issue 1132); `miter -equiv` with `sat
/// -verify -prove-asserts` proves each map: the design holds.
const _: () = {
    const W: u32 = 1;

    #[inline(never)]
    fn mux_if_bal_5_1(i: u8, s: u8) -> bool {
        let bit = |index: u32| {
            i.checked_shr(index.wrapping_mul(W)).unwrap_or(0) & 1 != 0
        };
        let (s0, s1, s2) = (s & 1 != 0, s & 0b10 != 0, s & 0b100 != 0);
        let mut o = false;
        if !s0 {
            if !s1 {
                o = if !s2 { bit(0) } else { bit(1) };
            } else {
                o = if !s2 { bit(2) } else { bit(3) };
            }
        } else if !s1 && !s2 {
            o = bit(4);
        }
        o
    }

    pending!(mux_if_bal_5_1 => [Verilog]);
};

/// `various/muxcover.ys`, the first design `mux_if_bal_9_1` of `N=9` and
/// `W=1`: `o` starts at `x`, zero, and the nested `if` over `s[0]`, `s[1]`,
/// `s[2]` and `s[3]` takes `i[0]` to `i[7]` where `s[0] == 0` and `i[8]` where
/// `s[0] == 1` and `s[3:1] == 0`. `techmap` and `muxcover -mux4=150 -mux8=200
/// -mux16=250` leave one `$_MUX16_`, and the miter proves the map: the design
/// holds.
const _: () = {
    const W: u32 = 1;

    #[inline(never)]
    fn mux_if_bal_9_1(i: u16, s: u8) -> bool {
        let bit = |index: u32| {
            i.checked_shr(index.wrapping_mul(W)).unwrap_or(0) & 1 != 0
        };
        let (s0, s1, s2, s3) =
            (s & 1 != 0, s & 0b10 != 0, s & 0b100 != 0, s & 0b1000 != 0);
        let mut o = false;
        if !s0 {
            let index = u32::from(s1)
                .wrapping_mul(4)
                .wrapping_add(u32::from(s2).wrapping_mul(2))
                .wrapping_add(u32::from(s3));
            o = bit(index);
        } else if !s1 && !s2 && !s3 {
            o = bit(8);
        }
        o
    }

    pending!(mux_if_bal_9_1 => [Verilog]);
};

/// `various/muxcover.ys`, the second design `mux_if_bal_9_1` of `N=9` and
/// `W=1`, read twice: the nested `if` runs over `s[3]`, `s[2]`, `s[1]` and
/// `s[0]`, so `o` takes `i[s]` for `s` up to 8 and `x`, zero, above.
/// `wreduce`, `opt -full`, `techmap` and `muxcover -mux16=750` with and
/// without `-nodecode` leave one `$_MUX16_` each, and `miter -equiv
/// -ignore_gold_x` with `sat -verify -prove-asserts` proves each map: the
/// design holds.
const _: () = {
    const W: u32 = 1;

    #[inline(never)]
    fn mux_if_bal_9_1(i: u16, s: u8) -> bool {
        let s = u32::from(s & 0xF);
        if s <= 8 {
            i.checked_shr(s.wrapping_mul(W)).unwrap_or(0) & 1 != 0
        } else {
            false
        }
    }

    holds!(mux_if_bal_9_1 => [Verilog]);
};

/// `various/muxcover.ys`, the design `mux2in4` (YosysHQ/yosys issue 1132):
/// `o = s ? i[1] : i[0]`. `muxcover -mux4=99 -nodecode` leaves one
/// `$_MUX4_`, and the miter proves the map: the design holds.
const _: () = {
    #[inline(never)]
    fn mux2in4(i: u8, s: bool) -> bool {
        if s { i & 0b10 != 0 } else { i & 1 != 0 }
    }

    holds!(mux2in4 => [Verilog]);
};

/// `various/muxcover.ys`, the design `mux2in8`: `o = s ? i[1] : i[0]`.
/// `muxcover -mux8=99 -nodecode` leaves one `$_MUX8_`, and the miter proves
/// the map: the design holds.
const _: () = {
    #[inline(never)]
    fn mux2in8(i: u8, s: bool) -> bool {
        if s { i & 0b10 != 0 } else { i & 1 != 0 }
    }

    holds!(mux2in8 => [Verilog]);
};

/// `various/muxcover.ys`, the design `mux4in8`: `o = s[1] ? (s[0] ? i[3] :
/// i[2]) : (s[0] ? i[1] : i[0])`. `muxcover -mux8=299 -nodecode` leaves one
/// `$_MUX8_`, and the miter proves the map: the design holds.
const _: () = {
    #[inline(never)]
    fn mux4in8(i: u8, s: u8) -> bool {
        let bit = |index: u32| i.checked_shr(index).unwrap_or(0) & 1 != 0;
        if s & 0b10 != 0 {
            if s & 1 != 0 { bit(3) } else { bit(2) }
        } else if s & 1 != 0 {
            bit(1)
        } else {
            bit(0)
        }
    }

    pending!(mux4in8 => [Verilog]);
};

/// `various/muxcover.ys`, the design `mux2in16`: `o = s ? i[1] : i[0]`.
/// `muxcover -mux16=99 -nodecode` leaves one `$_MUX16_`, and the miter proves
/// the map: the design holds.
const _: () = {
    #[inline(never)]
    fn mux2in16(i: u8, s: bool) -> bool {
        if s { i & 0b10 != 0 } else { i & 1 != 0 }
    }

    holds!(mux2in16 => [Verilog]);
};

/// `various/muxcover.ys`, the first design `mux4in16`: `o = s[1] ? (s[0] ?
/// i[3] : i[2]) : (s[0] ? i[1] : i[0])`. `muxcover -mux16=299 -nodecode`
/// leaves one `$_MUX16_`, and the miter proves the map: the design holds.
const _: () = {
    #[inline(never)]
    fn mux4in16(i: u8, s: u8) -> bool {
        let bit = |index: u32| i.checked_shr(index).unwrap_or(0) & 1 != 0;
        if s & 0b10 != 0 {
            if s & 1 != 0 { bit(3) } else { bit(2) }
        } else if s & 1 != 0 {
            bit(1)
        } else {
            bit(0)
        }
    }

    pending!(mux4in16 => [Verilog]);
};

/// `various/muxcover.ys`, the second design `mux4in16`, an 8-input mux in a
/// `$_MUX16_`: `o = s[2] ? s[1] ? (s[0] ? i[3] : i[2]) : (s[0] ? i[1] : i[0])
/// : s[1] ? (s[0] ? i[7] : i[6]) : (s[0] ? i[5] : i[4])`. `muxcover
/// -mux16=699 -nodecode` leaves one `$_MUX16_`, and the miter proves the map:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn mux4in16(i: u8, s: u8) -> bool {
        let bit = |index: u32| i.checked_shr(index).unwrap_or(0) & 1 != 0;
        let low = if s & 0b10 != 0 {
            if s & 1 != 0 { bit(3) } else { bit(2) }
        } else if s & 1 != 0 {
            bit(1)
        } else {
            bit(0)
        };
        let high = if s & 0b10 != 0 {
            if s & 1 != 0 { bit(7) } else { bit(6) }
        } else if s & 1 != 0 {
            bit(5)
        } else {
            bit(4)
        };
        if s & 0b100 != 0 { low } else { high }
    }

    pending!(mux4in16 => [Verilog]);
};

/// `various/muxcover.ys` (YosysHQ/yosys issue 3591), the design `test` of
/// `INPUTS = 6`, a 6-input mux as a `$_MUX8_`: `AA` extends `A` with zeros to
/// 16 bits, `SS` extends the 3-bit `S` to 4 bits, and the tree of `?:` over
/// `SS[3]` to `SS[0]` answers `Y = AA[SS]`. `simplemap t:$mux`, `muxcover`
/// and `opt_clean -purge` leave one `$_MUX8_` and no other cell, and the miter
/// proves the map: the design holds.
const _: () = {
    const INPUTS: u32 = 6;

    #[inline(never)]
    fn test(a: u8, s: u8) -> bool {
        let aa = u16::from(a) & ((1 << INPUTS) - 1);
        let ss = u32::from(s & 0b111);
        aa.checked_shr(ss).unwrap_or(0) & 1 != 0
    }

    holds!(test => [Verilog]);
};

/// `various/muxcover_index.ys` (YosysHQ/yosys issue 964), the designs
/// `mux_index_8_2`, `mux_index_8_3` and `mux_index_8_4` of `N=8` and `W` 2, 3
/// and 4: `o = i[s*W+:W]` over the 3-bit `s`. `opt`, `peepopt`, `techmap`,
/// `opt` and `muxcover -mux8` leave `W` `$_MUX8_` cells and no other mux or
/// gate, and the miter proves each map: each design holds.
const _: () = {
    const N: u32 = 8;

    #[inline(always)]
    fn index(i: u64, s: u8, w: u32) -> u64 {
        let s = u32::from(s) & (N - 1);
        low(
            low(i, N.wrapping_mul(w))
                .checked_shr(s.wrapping_mul(w))
                .unwrap_or(0),
            w,
        )
    }

    #[inline(never)]
    fn mux_index_8_2(i: u16, s: u8) -> u8 {
        index(u64::from(i), s, 2) as u8
    }

    #[inline(never)]
    fn mux_index_8_3(i: u32, s: u8) -> u8 {
        index(u64::from(i), s, 3) as u8
    }

    #[inline(never)]
    fn mux_index_8_4(i: u32, s: u8) -> u8 {
        index(u64::from(i), s, 4) as u8
    }

    holds!(mux_index_8_2, mux_index_8_3, mux_index_8_4 => [Verilog]);
};

/// `various/muxcover_loop.ys`, the first design `top`: the combinational
/// loop `a = s ? a : d`. `simplemap` and `muxcover -mux4 -mux8` leave one
/// `$_MUX_`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(s: bool, d: bool, a: bool) -> bool {
        if s { a } else { d }
    }

    holds!(top => [Verilog]);
};

/// `various/muxcover_loop.ys`, the second design `top`: the loop `b = s[1] ?
/// a : d[1]`, `c = s[2] ? d[2] : d[3]`, `e = s[3] ? b : c` and `a = s[0] ? e
/// : d[0]` over the 4-bit `s` and `d`. `simplemap` and `muxcover -mux4 -mux8`
/// leave four `$_MUX_` and no `$_MUX4_` or `$_MUX8_`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(s: u8, d: u8, a: bool) -> bool {
        let bit = |value: u8, index: u32| {
            value.checked_shr(index).unwrap_or(0) & 1 != 0
        };
        let b = if bit(s, 1) { a } else { bit(d, 1) };
        let c = if bit(s, 2) { bit(d, 2) } else { bit(d, 3) };
        let e = if bit(s, 3) { b } else { c };
        if bit(s, 0) { e } else { bit(d, 0) }
    }

    holds!(top => [Verilog]);
};

/// `various/muxcover_loop.ys`, the third design `top`: `m = y ? b : a` and
/// the loop `y = s ? c : m`. `simplemap` and `muxcover -mux4=1 -dmux=0`
/// leave one `$_MUX4_`, whose output drives its own select, and no `$_MUX_`:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top(s: bool, abc: (bool, bool, bool), y: bool) -> bool {
        let (a, b, c) = abc;
        let m = if y { b } else { a };
        if s { c } else { m }
    }

    holds!(top => [Verilog]);
};

/// `various/muxpack_wide_y.ys` (YosysHQ/yosys issue 5734), the design `top`:
/// `h = ~|b` over the 19 bits of `h`, the reduction of one bit extended with
/// zeros. `proc` and `muxpack` run through the `$logic_not` of a wide `Y`:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top(b: bool) -> u32 {
        u32::from(!b)
    }

    holds!(top => [Verilog]);
};

/// `various/pmgen_reduce.ys`, the shape `test_pmgen -generate reduce` writes
/// as `pmtest_test_pmgen_pm_reduce`: a chain of gates of one type, `$_AND_`,
/// `$_OR_` or `$_XOR_`, each feeding the next. `test_pmgen -reduce_chain` and
/// `test_pmgen -reduce_tree` fold each chain into one `$reduce_and`,
/// `$reduce_or` or `$reduce_xor`, and `miter -equiv` with `sat -verify
/// -prove-asserts` proves each rewrite: each design holds.
const _: () = {
    #[inline(never)]
    fn gate_and(i: [bool; 4]) -> bool {
        ((i[0] & i[1]) & i[2]) & i[3]
    }

    #[inline(never)]
    fn gate_or(i: [bool; 4]) -> bool {
        ((i[0] | i[1]) | i[2]) | i[3]
    }

    #[inline(never)]
    fn gate_xor(i: [bool; 4]) -> bool {
        ((i[0] ^ i[1]) ^ i[2]) ^ i[3]
    }

    holds!(gate_and, gate_or, gate_xor => [Verilog]);
};

/// `various/celledges_shift.ys`, the cells `test_cell -s 1705659041 -n 100
/// -edges` draws, `$shift`, `$shiftx`, `$shl`, `$shr`, `$sshl` and `$sshr`, at
/// the widest widths it draws, an 8-bit `A` and `Y` and a 6-bit `B`, and once
/// more with signed operands where the signedness changes the answer; a
/// `$shiftx` reads each bit past `A` as `x`, zero. The edges of each cell
/// match the SAT model: each design holds.
const _: () = {
    #[inline(always)]
    fn amount(b: u8) -> i32 {
        i32::from((b & 0x3F) << 2).wrapping_shl(24) >> 26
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
        a.cast_signed().wrapping_shr(amount).cast_unsigned()
    }

    #[inline(never)]
    fn shift(a: u8, b: u8) -> u8 {
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shift_signed(a: u8, b: u8) -> u8 {
        let amount = amount(b);
        if amount < 0 {
            a.checked_shl(amount.unsigned_abs()).unwrap_or(0)
        } else {
            a.checked_shr(amount.cast_unsigned()).unwrap_or(0)
        }
    }

    #[inline(never)]
    fn shiftx(a: u8, b: u8) -> u8 {
        a.checked_shr(u32::from(b & 0x3F)).unwrap_or(0)
    }

    #[inline(never)]
    fn shiftx_signed(a: u8, b: u8) -> u8 {
        let amount = amount(b);
        if amount < 0 {
            a.checked_shl(amount.unsigned_abs()).unwrap_or(0)
        } else {
            a.checked_shr(amount.cast_unsigned()).unwrap_or(0)
        }
    }

    holds!(
        shl, shr, sshl, sshr, sshr_signed, shift, shift_signed, shiftx,
        shiftx_signed => [Verilog]
    );
};

/// `various/shregmap.ys`, the design `shregmap_static_test` of
/// `various/shregmap.v`: on `posedge clk`, `head <= i`, and the 4-bit
/// `shift1` and `shift2`, initially 0, each shift `head` in at bit 0; `q =
/// {shift2[3], shift1[3]}`. `techmap`, `shregmap -init` and `opt` leave one
/// `$_DFF_P_` and two `$__SHREG_DFF_P_`, and `miter -equiv` with `sat -verify
/// -prove-asserts -seq 5` proves the map against the model `$__SHREG_DFF_P_`
/// of the file: the design holds.
const _: () = {
    #[inline(never)]
    fn shregmap_static_test(
        i: bool,
        head: bool,
        shift: (u8, u8),
    ) -> (bool, u8, u8, u8) {
        let (shift1, shift2) = (shift.0 & 0xF, shift.1 & 0xF);
        let q = (((shift2 >> 3) & 1) << 1) | ((shift1 >> 3) & 1);
        let next1 = ((shift1 << 1) | u8::from(head)) & 0xF;
        let next2 = ((shift2 << 1) | u8::from(head)) & 0xF;
        (i, next1, next2, q)
    }

    holds!(shregmap_static_test => [Verilog]);
};

/// `various/deminout_unused.ys`, the design `top`: the 4-bit `ctr` counts up
/// on `posedge clk` and drives `x[7:4]` of the 8-bit `inout x`, whose low
/// bits nothing drives and read zero. `proc`, `tribuf` and `deminout` turn `x`
/// into an output alone (`select -assert-count 1 i:x o:x %i`): the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(ctr: u8) -> (u8, u8) {
        let ctr = ctr & 0xF;
        (ctr.wrapping_add(1) & 0xF, ctr << 4)
    }

    holds!(top => [Verilog]);
};

/// `various/const_shift_empty_arg.ys` (YosysHQ/yosys issue 5684), the JSON
/// design `sshl`: the cell `sshlCell` of type `$sshl` over an `A` of
/// `A_WIDTH` 0 and the 1-bit `B` answers the 1-bit `Y`, which takes zero
/// from the empty `A`. `eval -set B 0 -show Y sshl` runs through: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn sshl(b: bool) -> bool {
        let a = 0_u8;
        a.checked_shl(u32::from(b)).unwrap_or(0) & 1 != 0
    }

    holds!(sshl => [Verilog]);
};

/// The value of `word` with the bits `low_bit` to `high_bit` taking the low
/// bits of `value`, the write of a part select `word[high_bit:low_bit]`, for
/// `low_bit <= high_bit <= 63`.
#[inline(always)]
fn written(word: u64, low_bit: u32, high_bit: u32, value: u64) -> u64 {
    let mask = u64::MAX
        .wrapping_shr(63_u32.wrapping_sub(high_bit.wrapping_sub(low_bit)))
        .wrapping_shl(low_bit);
    (word & !mask) | (value.wrapping_shl(low_bit) & mask)
}

/// The run of `sat -prove-asserts -seq 10 -set-init-zero` over a miter of two
/// clocked designs: both start at zero, take the inputs of each of the 10
/// steps, and [`asserted`] stands on the equality of their outputs before
/// each edge.
#[inline(always)]
fn miter_run<I: Copy>(
    inputs: [I; 10],
    gold: impl Fn(I, u64) -> u64,
    gate: impl Fn(I, u64) -> u64,
) {
    let mut gold_state = 0;
    let mut gate_state = 0;
    let mut step = 0;
    while step < 10 {
        asserted(gold_state == gate_state);
        gold_state = gold(inputs[step], gold_state);
        gate_state = gate(inputs[step], gate_state);
        step = step.wrapping_add(1);
    }
}

/// `various/dynamic_part_select.ys`, the original case: `original` of
/// `various/dynamic_part_select/original.v`, of `WIDTH=32`, `SELW=1`,
/// `CTRLW=5`, `DINW=2` and `SLICE = 32`, clocks `dout[ctrl*sel+:SLICE] <=
/// din`, and `original_gate` of `original_gate.v` clocks `dout[31:k] <= din`
/// for each `k` from 0 to 31 that `case (({(ctrl)*(sel)})+(0))` selects.
/// `proc`, `miter -equiv -make_assert -make_outcmp -flatten gold gate equiv`
/// and `sat -prove-asserts -seq 10 -verify -set-init-zero` prove the two
/// equal: the design holds.
const _: () = {
    #[inline(never)]
    fn original(ctrl: u8, din: u8, sel: bool, dout: u64) -> u64 {
        let offset = u32::from(ctrl & 0x1F).wrapping_mul(u32::from(sel));
        if offset < 32 {
            written(dout, offset, 31, u64::from(din & 0b11))
        } else {
            dout
        }
    }

    #[inline(never)]
    fn original_gate(ctrl: u8, din: u8, sel: bool, dout: u64) -> u64 {
        match u32::from(ctrl & 0x1F).wrapping_mul(u32::from(sel)) & 0x1F {
            k @ 0..=31 => written(dout, k, 31, u64::from(din & 0b11)),
            _ => dout,
        }
    }

    #[inline(never)]
    fn equiv(inputs: [(u8, u8, bool); 10]) {
        miter_run(
            inputs,
            |(ctrl, din, sel), dout| original(ctrl, din, sel, dout),
            |(ctrl, din, sel), dout| original_gate(ctrl, din, sel, dout),
        );
    }

    holds!(original, original_gate => [Verilog]);
    pending!(equiv => [Verilog]);
};

/// `various/dynamic_part_select.ys`, multiple blocking assignments:
/// `multiple_blocking` of `multiple_blocking.v` takes, on each edge, the
/// 6-bit `a = ctrl + 1`, the 1-bit `b = sel - 1`, the 3-bit `c = ~din` of
/// `din` extended with a zero, `dout = dout + 1` and `dout[a*b+:SLICE] = c`,
/// the offset `a*b` at 6 bits; `multiple_blocking_gate` of
/// `multiple_blocking_gate.v` writes `dout[31:k] = c` for each `k` from 0 to
/// 31 that `case (({(a)*(b)})+(0))` selects. The miter over 10 steps proves
/// the two equal: the design holds.
const _: () = {
    #[inline(always)]
    fn operands(ctrl: u8, din: u8, sel: bool, dout: u64) -> (u32, u64, u64) {
        let a = u32::from(ctrl & 0x1F).wrapping_add(1) & 0x3F;
        let b = u32::from(!sel);
        let c = u64::from(!(din & 0b11) & 0b111);
        let dout = low(dout.wrapping_add(1), 32);
        (a.wrapping_mul(b) & 0x3F, c, dout)
    }

    #[inline(never)]
    fn multiple_blocking(ctrl: u8, din: u8, sel: bool, dout: u64) -> u64 {
        let (offset, c, dout) = operands(ctrl, din, sel, dout);
        if offset < 32 {
            written(dout, offset, 31, c)
        } else {
            dout
        }
    }

    #[inline(never)]
    fn multiple_blocking_gate(ctrl: u8, din: u8, sel: bool, dout: u64) -> u64 {
        let (offset, c, dout) = operands(ctrl, din, sel, dout);
        match offset {
            k @ 0..=31 => written(dout, k, 31, c),
            _ => dout,
        }
    }

    #[inline(never)]
    fn equiv(inputs: [(u8, u8, bool); 10]) {
        miter_run(
            inputs,
            |(ctrl, din, sel), dout| multiple_blocking(ctrl, din, sel, dout),
            |(ctrl, din, sel), dout| {
                multiple_blocking_gate(ctrl, din, sel, dout)
            },
        );
    }

    holds!(multiple_blocking, multiple_blocking_gate => [Verilog]);
    pending!(equiv => [Verilog]);
};

/// `various/dynamic_part_select.ys`, nonblocking assignments to one output
/// register: `nonblocking` of `nonblocking.v` clocks `dout <= dout + 1` and
/// then `dout[ctrl*sel+:SLICE] <= din`, and `nonblocking_gate` of
/// `nonblocking_gate.v` clocks `dout <= (dout)+(1)` and then `dout[31:k] <=
/// din` for each `k` its `case` selects. The miter over 10 steps proves the
/// two equal: the design holds.
const _: () = {
    #[inline(never)]
    fn nonblocking(ctrl: u8, din: u8, sel: bool, dout: u64) -> u64 {
        let next = low(dout.wrapping_add(1), 32);
        let offset = u32::from(ctrl & 0x1F).wrapping_mul(u32::from(sel));
        if offset < 32 {
            written(next, offset, 31, u64::from(din & 0b11))
        } else {
            next
        }
    }

    #[inline(never)]
    fn nonblocking_gate(ctrl: u8, din: u8, sel: bool, dout: u64) -> u64 {
        let next = low(dout.wrapping_add(1), 32);
        match u32::from(ctrl & 0x1F).wrapping_mul(u32::from(sel)) & 0x1F {
            k @ 0..=31 => written(next, k, 31, u64::from(din & 0b11)),
            _ => next,
        }
    }

    #[inline(never)]
    fn equiv(inputs: [(u8, u8, bool); 10]) {
        miter_run(
            inputs,
            |(ctrl, din, sel), dout| nonblocking(ctrl, din, sel, dout),
            |(ctrl, din, sel), dout| nonblocking_gate(ctrl, din, sel, dout),
        );
    }

    holds!(nonblocking, nonblocking_gate => [Verilog]);
    pending!(equiv => [Verilog]);
};

/// `various/dynamic_part_select.ys`, the for-loop select with one dynamic
/// input, read twice: `forloop_select` of `forloop_select.v`, of `WIDTH=16`,
/// `SELW=4`, `CTRLW=4`, `DINW=16` and `SLICE = 1`, and the same module of
/// `forloop_select_nowrshmsk.v` under `(* nowrshmsk *)`, clock, where `en`
/// holds, `dout[(ctrl*sel)+:SLICE] <= din` for the 5-bit `sel` from 0 to
/// `4'hf`, the offset at 5 bits; `forloop_select_gate` of
/// `forloop_select_gate.v` unrolls the loop into 16 `case` statements over
/// `({(ctrl)*(5'b ...)})+(0)`, each writing `dout[k:k] <= din`. The miter over
/// 10 steps proves each pair equal: the design holds.
const _: () = {
    #[inline(never)]
    fn forloop_select(ctrl: u8, din: u16, en: bool, dout: u64) -> u64 {
        let mut next = dout;
        if en {
            let mut sel = 0_u32;
            while sel <= 0xF {
                let offset = u32::from(ctrl & 0xF).wrapping_mul(sel) & 0x1F;
                if offset < 16 {
                    next = written(next, offset, offset, u64::from(din));
                }
                sel = sel.wrapping_add(1);
            }
        }
        next
    }

    #[inline(never)]
    fn forloop_select_gate(ctrl: u8, din: u16, en: bool, dout: u64) -> u64 {
        let mut next = dout;
        if en {
            let mut sel = 0_u32;
            while sel < 16 {
                if let k @ 0..=15 =
                    u32::from(ctrl & 0xF).wrapping_mul(sel) & 0x1F
                {
                    next = written(next, k, k, u64::from(din));
                }
                sel = sel.wrapping_add(1);
            }
        }
        next
    }

    #[inline(never)]
    fn equiv(inputs: [(u8, u16, bool); 10]) {
        miter_run(
            inputs,
            |(ctrl, din, en), dout| forloop_select(ctrl, din, en, dout),
            |(ctrl, din, en), dout| forloop_select_gate(ctrl, din, en, dout),
        );
    }

    holds!(forloop_select, forloop_select_gate => [Verilog]);
    pending!(equiv => [Verilog]);
};

/// `various/dynamic_part_select.ys`, the double loop with part select and
/// reset: `reset_test` of `reset_test.v` clocks, where `reset` holds,
/// `dout[i*rval+:SLICE] <= 32'hDEAD` for the 2-bit `i` below `{SELW{1'b1}}`,
/// so `i = 0`, with `rval = {reset}`, and then `dout[ctrl*sel+:SLICE] <= din`;
/// `reset_test_gate` of `reset_test_gate.v` cuts `rval = {reset, 1'b0}` to
/// its one bit 0, writes `dout[31:k] <= 57005` for the `k` of `case
/// (({(0)*(rval)})+(0))`, 0, and then `dout[31:k] <= din`. The miter over 10
/// steps proves the two equal: the design holds.
const _: () = {
    #[inline(never)]
    fn reset_test(reset: bool, ctrl: u8, din: u8, sel: bool, dout: u64) -> u64 {
        let mut next = dout;
        let rval = u32::from(reset);
        if reset {
            let mut i = 0_u32;
            while i < 1 {
                let offset = i.wrapping_mul(rval) & 0b11;
                next = written(next, offset, 31, 0xDEAD);
                i = i.wrapping_add(1);
            }
        }
        let offset = u32::from(ctrl & 0x1F).wrapping_mul(u32::from(sel));
        if offset < 32 {
            written(next, offset, 31, u64::from(din & 0b11))
        } else {
            next
        }
    }

    #[inline(never)]
    fn reset_test_gate(
        reset: bool,
        ctrl: u8,
        din: u8,
        sel: bool,
        dout: u64,
    ) -> u64 {
        let mut next = dout;
        let rval = 0_u32;
        if reset {
            if let k @ 0..=31 = 0_u32.wrapping_mul(rval) {
                next = written(next, k, 31, 57005);
            }
        }
        match u32::from(ctrl & 0x1F).wrapping_mul(u32::from(sel)) & 0x1F {
            k @ 0..=31 => written(next, k, 31, u64::from(din & 0b11)),
            _ => next,
        }
    }

    #[inline(never)]
    fn equiv(inputs: [(bool, u8, u8, bool); 10]) {
        miter_run(
            inputs,
            |(reset, ctrl, din, sel), dout| {
                reset_test(reset, ctrl, din, sel, dout)
            },
            |(reset, ctrl, din, sel), dout| {
                reset_test_gate(reset, ctrl, din, sel, dout)
            },
        );
    }

    holds!(reset_test, reset_test_gate => [Verilog]);
    pending!(equiv => [Verilog]);
};

/// `various/dynamic_part_select.ys`, the reversed part select: `reversed` of
/// `reversed.v`, of `WIDTH=32`, `SELW=4`, `CTRLW=5`, `DINW=16` and `SLICE =
/// 2`, clocks `dout[(WIDTH-ctrl*sel)-:SLICE] <= din`, the base an unsigned
/// 32-bit value whose low bit `base - 1` writes nothing past bit 31;
/// `reversed_gate` of `reversed_gate.v` writes `dout[k+1:k] <= din` for each
/// `k` from 0 to 30 and `dout[31:31] <= din` for 31 that `case
/// ((({(32)-((ctrl)*(sel))})+(1))-(2))` selects. The miter over 10 steps
/// proves the two equal: the design holds.
const _: () = {
    const WIDTH: u32 = 32;

    #[inline(never)]
    fn reversed(ctrl: u8, din: u16, sel: u8, dout: u64) -> u64 {
        let base = WIDTH.wrapping_sub(
            u32::from(ctrl & 0x1F).wrapping_mul(u32::from(sel & 0xF)),
        );
        let low_bit = base.wrapping_sub(1);
        if low_bit < 32 {
            let high_bit = if low_bit < 31 {
                low_bit.wrapping_add(1)
            } else {
                31
            };
            written(dout, low_bit, high_bit, u64::from(din & 0b11))
        } else {
            dout
        }
    }

    #[inline(never)]
    fn reversed_gate(ctrl: u8, din: u16, sel: u8, dout: u64) -> u64 {
        let base = 32_u32.wrapping_sub(
            u32::from(ctrl & 0x1F).wrapping_mul(u32::from(sel & 0xF)),
        );
        match base.wrapping_add(1).wrapping_sub(2) {
            k @ 0..=30 => written(dout, k, k.wrapping_add(1), u64::from(din)),
            31 => written(dout, 31, 31, u64::from(din)),
            _ => dout,
        }
    }

    #[inline(never)]
    fn equiv(inputs: [(u8, u16, u8); 10]) {
        miter_run(
            inputs,
            |(ctrl, din, sel), dout| reversed(ctrl, din, sel, dout),
            |(ctrl, din, sel), dout| reversed_gate(ctrl, din, sel, dout),
        );
    }

    holds!(reversed, reversed_gate => [Verilog]);
    pending!(equiv => [Verilog]);
};

/// `various/dynamic_part_select.ys`, the latch of YosysHQ/yosys issue 1990:
/// `latch_1990` of `latch_1990.v`, under `(* nowrshmsk = !BUG *)`, assigns
/// `x[z^i] = z^i` for `i` 0 and 1 over `z = 0` in `always @*`, so `x =
/// 2'b10`, and `latch_1990_gate` of `latch_1990_gate.v` answers `x = 2'b10`.
/// `prep`, `async2sync`, the miter and `sat -prove-asserts -verify
/// -set-init-zero` prove the two equal: the design holds.
const _: () = {
    #[inline(never)]
    fn latch_1990() -> u8 {
        let z = 0_u32;
        let mut x = 0_u8;
        let mut i = 0_u32;
        while i < 2 {
            let index = z ^ i;
            x = (x & !1_u8.wrapping_shl(index))
                | ((z ^ i) as u8 & 1).wrapping_shl(index);
            i = i.wrapping_add(1);
        }
        x
    }

    #[inline(never)]
    fn latch_1990_gate() -> u8 {
        0b10
    }

    #[inline(never)]
    fn equiv() {
        asserted(latch_1990() == latch_1990_gate());
    }

    holds!(latch_1990, latch_1990_gate, equiv => [Verilog]);
};

/// `various/dynamic_part_select.ys`, the part select with an obvious latch:
/// `latch_002` of `latch_002.v` latches `dword[8*sel +:8] <= vect[7:0]` while
/// `st` holds, each selected byte under its own enable and the bits past 63
/// dropped; `latch_002_gate` of `latch_002_gate.v` latches all 64 bits of
/// `dword <= ((dword)&(~(mask)))|(data)` while `st` holds, with `mask = 8'b
/// 11111111 << 8*sel` and `data = vect << 8*sel` over 64 bits. `async2sync`
/// turns the latch of `latch_002_gate`, whose data reads its own output, into
/// a loop through that output, which reads as the value of the loop before
/// the pass, an argument for each step. `sat -prove-asserts -seq 10 -falsify
/// -set-init-zero` finds the step where the two differ (the comparison with
/// the shift-and-mask transformation the script expects to fail): the design
/// breaks.
const _: () = {
    #[inline(never)]
    fn latch_002(st: bool, sel: u8, vect: u8, dword: u64) -> u64 {
        let offset = 8_u32.wrapping_mul(u32::from(sel));
        if st && offset < 64 {
            written(dword, offset, offset.wrapping_add(7), u64::from(vect))
        } else {
            dword
        }
    }

    #[inline(never)]
    fn latch_002_gate(
        st: bool,
        sel: u8,
        vect: u8,
        dword: u64,
        looped: u64,
    ) -> u64 {
        let amount = 8_u32.wrapping_mul(u32::from(sel));
        let mask = 0xFF_u64.checked_shl(amount).unwrap_or(0);
        let data = (0xFF & u64::from(vect)).checked_shl(amount).unwrap_or(0);
        if st { (looped & !mask) | data } else { dword }
    }

    #[inline(never)]
    fn equiv(inputs: [(bool, u8, u8, u64); 10]) {
        let mut gold = 0;
        let mut gate = 0;
        let mut step = 0;
        while step < 10 {
            let (st, sel, vect, looped) = inputs[step];
            gold = latch_002(st, sel, vect, gold);
            gate = latch_002_gate(st, sel, vect, gate, looped);
            asserted(gold == gate);
            step = step.wrapping_add(1);
        }
    }

    holds!(latch_002, latch_002_gate => [Verilog]);
    breaks!(equiv => [Verilog]);
};

/// `various/dynamic_part_select.ys`, the part select with a latch and no
/// shift and mask: `latch_002` of `latch_002.v` against `latch_002_gate` of
/// `latch_002_gate_good.v`, which latches `dword[k+7:k] <= vect[7:0]` (cut at
/// bit 63) for each `k` from 0 to 63 that `case ((((8)*(sel)))+(0))` selects
/// while `st` holds. `prep`, `async2sync` and the miter over 10 steps prove
/// the two equal: the design holds.
const _: () = {
    #[inline(never)]
    fn latch_002(st: bool, sel: u8, vect: u8, dword: u64) -> u64 {
        let offset = 8_u32.wrapping_mul(u32::from(sel));
        if st && offset < 64 {
            written(dword, offset, offset.wrapping_add(7), u64::from(vect))
        } else {
            dword
        }
    }

    #[inline(never)]
    fn latch_002_gate(st: bool, sel: u8, vect: u8, dword: u64) -> u64 {
        if st {
            match 8_u32.wrapping_mul(u32::from(sel)) {
                k @ 0..=56 => {
                    written(dword, k, k.wrapping_add(7), u64::from(vect))
                }
                k @ 57..=63 => written(dword, k, 63, u64::from(vect)),
                _ => dword,
            }
        } else {
            dword
        }
    }

    #[inline(never)]
    fn equiv(inputs: [(bool, u8, u8); 10]) {
        miter_run(
            inputs,
            |(st, sel, vect), dword| latch_002(st, sel, vect, dword),
            |(st, sel, vect), dword| latch_002_gate(st, sel, vect, dword),
        );
    }

    holds!(latch_002, latch_002_gate => [Verilog]);
    pending!(equiv => [Verilog]);
};

/// `various/bug1496.ys`, the RTLIL design `top`: the `$_AND_` `sub` answers `Y
/// = A & 1'0`. `extract_fa` runs through: the design holds.
const _: () = {
    const ZERO: bool = false;

    #[inline(never)]
    fn top(a: bool) -> bool {
        a & ZERO
    }

    holds!(top => [Verilog]);
};

/// `various/bug3879.ys`, the design `gcd`: `I = D[0]+D[1]+D[2]+D[3]` over the
/// 3 bits of `I`. `synth -top gcd -flatten` and `extract_fa -v` map it, and
/// `miter -equiv` with `sat -verify -prove-asserts` proves the map against
/// `prep`: the design holds.
const _: () = {
    #[inline(never)]
    fn gcd(d: u8) -> u8 {
        let bit = |index: u32| d.checked_shr(index).unwrap_or(0) & 1;
        bit(0)
            .wrapping_add(bit(1))
            .wrapping_add(bit(2))
            .wrapping_add(bit(3))
            & 0b111
    }

    pending!(gcd => [Verilog]);
};

/// `various/bug2014.ys`, the design `test`: `dout = n + 4'sd 4` of the signed
/// 2-bit `n`, extended with its sign to the 4 bits of `dout`. `alumacc`
/// leaves one `$alu`, and `equiv_opt -assert opt -fine` proves the rewrite:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn test(n: u8) -> u8 {
        low(sext(u64::from(n), 2).wrapping_add(4), 4) as u8
    }

    holds!(test => [Verilog]);
};

/// `various/bug3515.ys`, the designs `and_x3`, `y = (a&b)&(c&d)`, which
/// `extract -map ./bug3515.v` maps into one `mod_74x08_3`, and `mod_and_or`,
/// `y = (a&b)|(c&d)`, which leaves two `$and` (more needles than haystacks):
/// each design holds.
const _: () = {
    #[inline(never)]
    fn and_x3(a: bool, b: bool, c: bool, d: bool) -> bool {
        (a & b) & (c & d)
    }

    #[inline(never)]
    fn mod_and_or(a: bool, b: bool, c: bool, d: bool) -> bool {
        (a & b) | (c & d)
    }

    holds!(and_x3, mod_and_or => [Verilog]);
};

/// `various/barrier_opaque.ys`, `$barrier` opaque to the optimizers and a
/// buffer to the checkers, each `$barrier` answering its `A`: `opt
/// -share_all` keeps both barriers of `y1 = a`, `y2 = a`; `freduce` keeps the
/// barrier and the `$not` of `y = ~k` over `k = 1'b1`; `opt_dff -sat` keeps
/// the `$dff` of `q <= a & w` over `w = 1'b0`, initially 0; `sat -verify
/// -prove y a` and `eval` (`\y = 4'0101`) read `y = a` through the barrier;
/// `sim -n 1 -assert` checks `y == 4'b0101`; `equiv_simple`, `equiv_induct`
/// and `equiv_opt -assert opt -full` prove `gold`, `y = w & b` of `w = a`,
/// against `gate`, `y = a & b`: each design holds.
const _: () = {
    #[inline(never)]
    fn share_all(a: bool) -> (bool, bool) {
        (a, a)
    }

    #[inline(never)]
    fn freduce() -> bool {
        let k = true;
        !k
    }

    #[inline(never)]
    fn opt_dff(a: bool, q: bool) -> (bool, bool) {
        let w = false;
        (a & w, q)
    }

    #[inline(never)]
    fn sat(a: u8) -> u8 {
        let y = a & 0xF;
        asserted(y == a & 0xF);
        y
    }

    #[inline(never)]
    fn sim() -> u8 {
        let y = 0b0101;
        asserted(y == 0b0101);
        y
    }

    #[inline(never)]
    fn gold(a: bool, b: bool) -> bool {
        let w = a;
        w & b
    }

    #[inline(never)]
    fn gate(a: bool, b: bool) -> bool {
        a & b
    }

    #[inline(never)]
    fn equiv(a: bool, b: bool) {
        asserted(gold(a, b) == gate(a, b));
    }

    holds!(share_all, freduce, opt_dff, sat, sim, gold, gate, equiv => [Verilog]);
};

/// `various/barrier_opaque.ys`, the state machines `top`: the 2-bit `st`
/// clears under `rst` and otherwise steps 0 to 1 and 1 to 2 under `i`, holds
/// 2 under `i`, steps 2 to 3 without it and 3 to 0, every other step back to
/// 0; the first answers `o = b[1] & b[0]` of the barrier `b = {inner, i}`,
/// `inner = (st == 2)`, which `fsm -expand` keeps, and the second, under `(*
/// fsm_encoding = "auto" *)`, answers `o = st[1]` through the barrier, which
/// `fsm_detect` and `fsm_extract` keep beside one `$fsm`: each design holds.
const _: () = {
    #[inline(always)]
    fn step(rst: bool, i: bool, st: u8) -> u8 {
        if rst {
            0
        } else {
            match st & 0b11 {
                0 => u8::from(i),
                1 => {
                    if i {
                        2
                    } else {
                        0
                    }
                }
                2 => {
                    if i {
                        2
                    } else {
                        3
                    }
                }
                _ => 0,
            }
        }
    }

    #[inline(never)]
    fn fsm_expand(rst: bool, i: bool, st: u8) -> (u8, bool) {
        let inner = st & 0b11 == 2;
        (step(rst, i, st), inner & i)
    }

    #[inline(never)]
    fn fsm_extract(rst: bool, i: bool, st: u8) -> (u8, bool) {
        (step(rst, i, st), st & 0b10 != 0)
    }

    holds!(fsm_expand, fsm_extract => [Verilog]);
};

/// `various/barrier_opaque.ys`, the designs of `proc_dlatch`, `check` and
/// `share`: the latch `if (en) q = bb` of the barrier `bb` over `m = s ? d :
/// 1'bx`, which `proc` keeps as one `$mux` off `d`; the loop `w` through the
/// barrier of `n = ~w`, read as one pass over its value before it, which
/// `check` reports as `found logic loop`; `y = s ? a * c : b * d` beside the
/// barrier over `p = a * b` into the `(* keep *)` `k`, and `y = s ? t : c * d`
/// of the barrier `t` over `p`, over 4-bit operands into 8 bits, where `share
/// -aggressive` leaves two `$mul` each: each design holds.
const _: () = {
    #[inline(never)]
    fn latch(s: bool, d: bool, en: bool, q: bool) -> bool {
        let m = if s { d } else { false };
        let bb = m;
        if en { bb } else { q }
    }

    #[inline(never)]
    fn r#loop(w: bool) -> bool {
        !w
    }

    #[inline(always)]
    fn product(a: u8, b: u8) -> u8 {
        (a & 0xF).wrapping_mul(b & 0xF)
    }

    #[inline(never)]
    fn share_keep(a: u8, b: u8, c: u8, d: u8, s: bool) -> (u8, u8) {
        let k = product(a, b);
        (if s { product(a, c) } else { product(b, d) }, k)
    }

    #[inline(never)]
    fn share_through(a: u8, b: u8, c: u8, d: u8, s: bool) -> u8 {
        let t = product(a, b);
        if s { t } else { product(c, d) }
    }

    holds!(latch, r#loop, share_keep, share_through => [Verilog]);
};

/// `various/barrier_flatten_prep.ys`, the RTLIL designs: `sub` answers the
/// 2-bit `y = a`, and `top` answers `y` through `u1`, `z = $priv` through
/// `u2`, `w` and `$p`, the bits 1 and 0 of `u3`, and `v = {$p, w}`; `flatten
/// -barriers` puts five barriers on the port connections that drive public
/// wires and on the inputs, and `optbarriers -remove` removes them. The
/// second `sub` clocks `q <= d` in a `$dff` and drives `io` through the
/// `$tribuf` of `A = d` and `EN = d`, `z` reading zero, and `top` connects it,
/// the `init 1'1` of `q` moving to `u.q`: each design holds.
const _: () = {
    #[inline(never)]
    fn sub(a: u8) -> u8 {
        a & 0b11
    }

    #[inline(never)]
    fn top(a: u8) -> (u8, u8, bool, u8) {
        let y = sub(a);
        let r#priv = sub(a);
        let u3 = sub(a);
        let (w, p) = ((u3 >> 1) & 1, u3 & 1);
        (y, r#priv, w != 0, (p << 1) | w)
    }

    #[inline(never)]
    fn sub_dff(d: bool, q: bool) -> (bool, bool, bool) {
        let io = if d { d } else { false };
        (d, q, io)
    }

    #[inline(never)]
    fn top_dff(d: bool, q: bool) -> (bool, bool, bool) {
        sub_dff(d, q)
    }

    holds!(sub, top, sub_dff, top_dff => [Verilog]);
};

/// `various/barrier_flatten_prep.ys`, the Verilog designs: the asynchronous
/// reset process of the 8-bit `b` whose reset branch stays empty, so `rst`
/// keeps `b` and `b <= a` otherwise, which `prep -barriers` turns into one
/// `$dff` beside a barrier; `top` answering `o` through `sub`, `y = a + 8'd1`,
/// over `a = 8'd5`, whose constant `prep -barriers -flatten` keeps out of the
/// `$add` and `prep -flatten` folds; and `top` driving the `inout io` through
/// `sub`, `q = en ? d : 1'bz`, the `z` reading zero, which keeps a plain
/// connection: each design holds.
const _: () = {
    #[inline(never)]
    fn empty_reset(rst: bool, a: u8, b: u8) -> u8 {
        if rst { b } else { a }
    }

    #[inline(never)]
    fn sub_add(a: u8) -> u8 {
        a.wrapping_add(1)
    }

    #[inline(never)]
    fn constant() -> u8 {
        sub_add(5)
    }

    #[inline(never)]
    fn sub_tristate(en: bool, d: bool) -> bool {
        if en { d } else { false }
    }

    #[inline(never)]
    fn inout(en: bool, d: bool) -> bool {
        sub_tristate(en, d)
    }

    holds!(empty_reset, sub_add, constant, sub_tristate, inout => [Verilog]);
};

/// `various/barrier_backends.ys`, the design `top`: `y = t & a` of the 4-bit
/// barrier `t` over `a & b`. `write_functional_smt2`,
/// `write_functional_cxx`, `write_smt2`, `write_firrtl`, `write_smv`,
/// `write_cxxrtl`, `write_btor` and `write_aiger2` export the barrier as a
/// buffer, and `write_xaiger2 -mapping_prep` cuts at it: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> u8 {
        let t = a & b & 0xF;
        t & a
    }

    holds!(top => [Verilog]);
};
