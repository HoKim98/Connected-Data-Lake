//! Multiplexers: the `case` statements with their items, defaults and
//! signedness, the `if` chains, the `unique`, `unique0` and `priority`
//! keywords and the `full_case` and `parallel_case` attributes, and the
//! `$mux` and `$pmux` trees Yosys builds from them, each design a select the
//! machine spells as comparisons and conditional rows.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/muxtree.v`: `usb_tx_phy`, `default_cases`, `select_leaves`.
//! - `simple/case_expr_const.v`: `case_expr_const_top`.
//! - `simple/case_expr_non_const.v`: `case_expr_non_const_top`.
//! - `simple/case_expr_query.sv`: `top`.
//! - `simple/case_expr_extend.sv`: `top`.
//! - `simple/module_scope_case.v`: `module_scope_case_top`.
//! - `simple/case_large.v`: `case_lage_top`, its 256 items and the default.
//! - `verilog/unique_if.ys`, `verilog/unique_if_else.ys`,
//!   `verilog/unique_if_else_begin.ys`: `top`.
//! - `verilog/unique_if_enc.ys`, `verilog/unique0_if_enc.ys`,
//!   `verilog/priority_if_enc.ys`: `encoder`, `dut`, `compare_encoders`.
//! - `verilog/unique_priority_case.ys`, `verilog/unique_priority_if.ys`:
//!   `top`.
//! - `verilog/unreachable_case_sign.ys`: its two designs `top`.
//! - `various/muxpack.ys` (`muxpack.v`): the sixteen designs the script
//!   checks, `mux_if_unbal_4_1` to `case_overlap2` (the source keeps the
//!   checks of `mux_if_unbal_5_3_invert` and `clairexen_freduce` in
//!   comments).
//! - `various/pmux2shiftx.ys` (`pmux2shiftx.v`): `pmux2shiftx_test`,
//!   `issue01135`.
//! - `proc/case_attr.ys`: `top`.
//! - `proc/rmdead.ys` (`rmdead.v`): `top`.
//! - `proc/rmdead_case_x.ys`: `top`, `gold`.
//! - `proc/proc_rom.ys`: its four Verilog designs `top`.
//!
//! A `case` compares its expression with each item at the widest width of
//! all of them, unsigned where any of them is unsigned, and takes the first
//! item that matches; an item that holds an `x` bit matches only an `x` bit.
//! A select the source leaves open (`unique`, `priority`, `full_case`, an
//! `x` value) reads as the branch the source names last, a value the design
//! takes for every input the keyword admits.

use super::*;

/// `simple/muxtree.v`, the `opt_muxtree` designs: `usb_tx_phy` (`:5`, from
/// the IWLS 2005 `usb_phy` core) clocks `hold_reg` from `ld_sop_d` and
/// `DataOut_i` and the state bit from `next_state` under the active-low
/// `rst`, the `case (state)` of its combinational block marked `synopsys
/// full_case parallel_case`; `default_cases` (`:56`) places the `default`
/// before three items, which still win over it; `select_leaves` (`:76`)
/// clocks `Q <= Q ? Q : D ? D : Q` on `C`. Yosys synthesizes the modules and
/// the netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn usb_tx_phy(
        rst: bool,
        data_out_i: bool,
        tx_valid_i: bool,
        state: bool,
    ) -> (bool, bool) {
        let mut next_state = state;
        let mut ld_sop_d = false;
        let mut _ld_data_d = false;
        if !state {
            if tx_valid_i {
                ld_sop_d = true;
                next_state = true;
            }
        } else if tx_valid_i {
            _ld_data_d = true;
            next_state = false;
        }
        let hold_reg = if ld_sop_d { false } else { data_out_i };
        let state = if !rst { false } else { next_state };
        (hold_reg, state)
    }

    #[inline(never)]
    fn default_cases(a: u8) -> u8 {
        match a & 7 {
            0b000 | 0b111 => 0,
            0b001 => 1,
            0b010 => 2,
            0b100 => 3,
            _ => 4,
        }
    }

    #[inline(never)]
    fn select_leaves(r: bool, d: bool, q: bool) -> bool {
        if !r {
            r
        } else if q {
            q
        } else if d {
            d
        } else {
            q
        }
    }

    holds!(usb_tx_phy, default_cases, select_leaves => [Verilog]);
};

/// `simple/case_expr_const.v:3`, `case_expr_const_top`, and
/// `simple/case_expr_non_const.v:3`, `case_expr_non_const_top`: eight `case`
/// statements over the constants (or over variables initialized to them)
/// `2'b0`, `2'sb11`, `2'b11` and `1'sb1` against items of 1 to 3 bits,
/// signed and unsigned, each compared at the widest width of the statement,
/// with its sign where every value of the statement is signed: `2'sb11`
/// matches `1'sb1` and `1'sb1` matches `2'sb11` where every value is signed,
/// and an unsigned item turns the comparison unsigned, so `2'sb11` misses
/// `1'sb1` and `1'sb1` misses `2'sb11` beside `3'b0`. Every output reads 1.
/// Yosys folds both modules and the netlists simulate as the source does:
/// each design holds.
const _: () = {
    type Value = (u8, u32, bool);

    #[inline(always)]
    fn read((bits, width, signed): Value, all_signed: bool, to: u32) -> u8 {
        let shift = 8_u32.wrapping_sub(width);
        let value = if signed && all_signed {
            bits.wrapping_shl(shift).cast_signed().wrapping_shr(shift).cast_unsigned()
        } else {
            bits & 0xFF_u8.wrapping_shr(shift)
        };
        value & 0xFF_u8.wrapping_shr(8_u32.wrapping_sub(to))
    }

    #[inline(always)]
    fn matches(selector: Value, item: Value, all_signed: bool, to: u32) -> bool {
        read(selector, all_signed, to) == read(item, all_signed, to)
    }

    #[inline(always)]
    fn cases(values: [Value; 9]) -> [bool; 8] {
        let [
            x_1b0,
            x_1b1,
            x_1sb0,
            x_1sb1,
            x_2b0,
            x_2b11,
            x_2sb01,
            x_2sb11,
            x_3b0,
        ] = values;
        let a = matches(x_2b0, x_1b0, false, 2);
        let b = if matches(x_2sb11, x_2sb01, true, 2) {
            false
        } else {
            matches(x_2sb11, x_1sb1, true, 2)
        };
        let c = if matches(x_2sb11, x_1sb0, true, 2) {
            false
        } else {
            matches(x_2sb11, x_1sb1, true, 2)
        };
        let d = !(matches(x_2sb11, x_1b0, false, 2)
            || matches(x_2sb11, x_1sb1, false, 2));
        let e = !(matches(x_2b11, x_1sb0, false, 2)
            || matches(x_2b11, x_1sb1, false, 2));
        let f = if matches(x_1sb1, x_1sb0, true, 2) {
            false
        } else {
            matches(x_1sb1, x_2sb11, true, 2)
        };
        let g = !(matches(x_1sb1, x_1sb0, false, 3)
            || matches(x_1sb1, x_3b0, false, 3)
            || matches(x_1sb1, x_2sb11, false, 3));
        let h = if matches(x_1sb1, x_1sb0, false, 3) {
            false
        } else {
            matches(x_1sb1, x_1b1, false, 3)
        };
        [a, b, c, d, e, f, g, h]
    }

    #[inline(never)]
    fn case_expr_const_top() -> [bool; 8] {
        cases([
            (0b0, 1, false),
            (0b1, 1, false),
            (0b0, 1, true),
            (0b1, 1, true),
            (0b0, 2, false),
            (0b11, 2, false),
            (0b01, 2, true),
            (0b11, 2, true),
            (0b0, 3, false),
        ])
    }

    #[inline(never)]
    fn case_expr_non_const_top() -> [bool; 8] {
        let x_1b0 = (0b0, 1, false);
        let x_1b1 = (0b1, 1, false);
        let x_1sb0 = (0b0, 1, true);
        let x_1sb1 = (0b1, 1, true);
        let x_2b0 = (0b0, 2, false);
        let x_2b11 = (0b11, 2, false);
        let x_2sb01 = (0b01, 2, true);
        let x_2sb11 = (0b11, 2, true);
        let x_3b0 = (0b0, 3, false);
        cases([
            x_1b0, x_1b1, x_1sb0, x_1sb1, x_2b0, x_2b11, x_2sb01, x_2sb11, x_3b0,
        ])
    }

    holds!(case_expr_const_top, case_expr_non_const_top => [Verilog]);
};

/// `simple/case_expr_query.sv:1`, `top`: twelve nested `case` statements
/// match `$bits`, `$size`, `$high`, `$low`, `$left` and `$right` of the
/// 6-bit `out` against 6, 5 and 0, as the expression and as the item, and
/// the innermost assigns `'1`. Yosys folds the module and the netlist
/// simulates as the source does: the design holds.
const _: () = {
    const BITS: u32 = 6;
    const SIZE: u32 = 6;
    const HIGH: u32 = 5;
    const LOW: u32 = 0;
    const LEFT: u32 = 5;
    const RIGHT: u32 = 0;

    #[inline(never)]
    fn top() -> u8 {
        let mut out = 0;
        if BITS == 6
            && SIZE == 6
            && HIGH == 5
            && LOW == 0
            && LEFT == 5
            && RIGHT == 0
            && 6 == BITS
            && 6 == SIZE
            && 5 == HIGH
            && 0 == LOW
            && 5 == LEFT
            && 0 == RIGHT
        {
            out = 0x3F;
        }
        out
    }

    holds!(top => [Verilog]);
};

/// `simple/case_expr_extend.sv:1`, `top`: `case (1'b1 << 1)` shifts at the
/// 2 bits of its item `2'b10`, which it matches, and assigns `'1` to the 6
/// bits of `out`. Yosys folds the module and the netlist simulates as the
/// source does: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> u8 {
        let selector = (0b1_u8 << 1) & 0b11;
        if selector == 0b10 { 0x3F } else { 0 }
    }

    holds!(top => [Verilog]);
};

/// `simple/module_scope_case.v:1`, `module_scope_case_top`: a `case` over
/// the hierarchical name `module_scope_case_top.x` assigns
/// `module_scope_case_top.y`. Yosys synthesizes the module and the netlist
/// simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn module_scope_case_top(x: bool) -> bool {
        match x {
            true => false,
            false => true,
        }
    }

    holds!(module_scope_case_top => [Verilog]);
};
