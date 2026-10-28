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
//! - `verilog/unique_priority_case.ys`, `verilog/unique_priority_if.ys`: `top`.
//! - `verilog/unreachable_case_sign.ys`: its two designs `top`.
//! - `various/muxpack.ys` (`muxpack.v`): the sixteen designs the script checks,
//!   `mux_if_unbal_4_1` to `case_overlap2` (the source keeps the checks of
//!   `mux_if_unbal_5_3_invert` and `clairexen_freduce` in comments).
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
            bits.wrapping_shl(shift)
                .cast_signed()
                .wrapping_shr(shift)
                .cast_unsigned()
        } else {
            bits & 0xFF_u8.wrapping_shr(shift)
        };
        value & 0xFF_u8.wrapping_shr(8_u32.wrapping_sub(to))
    }

    #[inline(always)]
    fn matches(
        selector: Value,
        item: Value,
        all_signed: bool,
        to: u32,
    ) -> bool {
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
            x_1b0, x_1b1, x_1sb0, x_1sb1, x_2b0, x_2b11, x_2sb01, x_2sb11,
            x_3b0,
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

/// `simple/case_large.v:1`, `case_lage_top`: a `case` over the 128-bit `x`
/// with 256 items, each a concatenation of four of the 32-bit `localparam`
/// values `A = 32'hDEAD_BEEF`, `B = 32'h0BAD_0B01`, `C = 32'hC001_D00D` and
/// `D = 32'h1234_5678`, and `default: y = 0`; the first item that matches
/// assigns the 32-bit `y`. Yosys synthesizes the module (one `$pmux` of 256
/// comparisons) and the netlist simulates as the source does: the design
/// holds.
const _: () = {
    const A: u32 = 0xDEAD_BEEF;
    const B: u32 = 0x0BAD_0B01;
    const C: u32 = 0xC001_D00D;
    const D: u32 = 0x1234_5678;

    const fn word(high: u32, upper: u32, lower: u32, low: u32) -> u128 {
        (high as u128) << 96
            | (upper as u128) << 64
            | (lower as u128) << 32
            | low as u128
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro items(
        $x:ident;
        $(($high:ident, $upper:ident, $lower:ident, $low:ident) => $y:literal),+
        $(,)?
    ) {
        $(
            if $x == const { word($high, $upper, $lower, $low) } {
                return $y;
            }
        )+
    }

    #[inline(never)]
    fn case_lage_top(x: u128) -> u32 {
        items!(
            x;
            (C, A, D, B) => 142,
            (C, A, D, A) => 141,
            (D, D, A, A) => 241,
            (A, C, C, D) => 44,
            (A, A, A, C) => 3,
            (A, B, A, C) => 19,
            (A, D, C, C) => 59,
            (A, A, C, C) => 11,
            (D, C, B, B) => 230,
            (A, A, D, D) => 16,
            (A, C, A, A) => 33,
            (A, D, D, D) => 64,
            (D, B, C, B) => 218,
            (A, C, B, D) => 40,
            (C, A, B, B) => 134,
            (A, C, C, C) => 43,
            (D, A, D, D) => 208,
            (A, B, C, A) => 25,
            (B, A, B, B) => 70,
            (A, C, B, B) => 38,
            (C, C, C, B) => 170,
            (C, D, A, C) => 179,
            (B, C, D, B) => 110,
            (A, D, A, C) => 51,
            (C, C, B, B) => 166,
            (D, D, D, B) => 254,
            (C, A, D, C) => 143,
            (C, D, D, B) => 190,
            (C, B, A, A) => 145,
            (C, B, A, C) => 147,
            (B, C, C, B) => 106,
            (C, D, C, A) => 185,
            (C, D, B, D) => 184,
            (D, D, D, D) => 256,
            (D, C, C, C) => 235,
            (D, C, D, B) => 238,
            (A, B, D, C) => 31,
            (A, C, A, D) => 36,
            (C, B, C, B) => 154,
            (A, B, A, A) => 17,
            (C, B, B, A) => 149,
            (B, B, D, C) => 95,
            (B, D, C, B) => 122,
            (D, B, A, A) => 209,
            (B, A, B, A) => 69,
            (B, A, D, A) => 77,
            (A, B, B, B) => 22,
            (C, C, C, C) => 171,
            (C, A, C, B) => 138,
            (B, A, D, D) => 80,
            (C, D, D, C) => 191,
            (B, A, A, C) => 67,
            (D, C, D, C) => 239,
            (C, D, D, D) => 192,
            (C, D, B, B) => 182,
            (B, B, A, C) => 83,
            (D, A, A, D) => 196,
            (A, C, C, B) => 42,
            (B, C, A, A) => 97,
            (A, D, B, A) => 53,
            (D, D, B, C) => 247,
            (A, A, C, A) => 9,
            (D, A, C, B) => 202,
            (A, C, B, C) => 39,
            (B, C, B, A) => 101,
            (B, B, B, C) => 87,
            (C, B, A, B) => 146,
            (B, D, A, D) => 116,
            (A, B, D, D) => 32,
            (B, A, B, C) => 71,
            (C, A, A, A) => 129,
            (B, A, D, C) => 79,
            (B, A, C, B) => 74,
            (B, B, D, B) => 94,
            (B, B, C, C) => 91,
            (D, C, C, A) => 233,
            (C, A, B, A) => 133,
            (D, A, B, A) => 197,
            (D, B, B, D) => 216,
            (C, C, A, C) => 163,
            (D, D, B, A) => 245,
            (B, A, D, B) => 78,
            (A, B, C, D) => 28,
            (C, C, C, D) => 172,
            (D, C, A, D) => 228,
            (A, C, D, A) => 45,
            (B, D, C, C) => 123,
            (C, B, A, D) => 148,
            (B, D, B, B) => 118,
            (A, D, A, B) => 50,
            (C, B, B, C) => 151,
            (A, A, A, A) => 1,
            (A, A, B, B) => 6,
            (B, B, B, B) => 86,
            (A, D, A, A) => 49,
            (A, A, A, B) => 2,
            (B, D, D, A) => 125,
            (C, C, D, B) => 174,
            (D, A, D, B) => 206,
            (D, D, B, D) => 248,
            (A, A, A, D) => 4,
            (B, A, A, B) => 66,
            (B, C, C, A) => 105,
            (B, C, C, C) => 107,
            (D, D, D, C) => 255,
            (B, C, D, D) => 112,
            (A, D, B, C) => 55,
            (C, C, C, A) => 169,
            (C, D, B, C) => 183,
            (A, A, B, D) => 8,
            (D, C, B, A) => 229,
            (C, B, D, A) => 157,
            (A, D, D, C) => 63,
            (D, A, D, A) => 205,
            (A, A, B, C) => 7,
            (A, C, A, B) => 34,
            (C, B, D, C) => 159,
            (C, C, D, D) => 176,
            (D, D, D, A) => 253,
            (A, B, B, D) => 24,
            (B, B, C, A) => 89,
            (B, D, C, A) => 121,
            (A, B, C, C) => 27,
            (A, A, D, C) => 15,
            (A, B, B, A) => 21,
            (A, D, A, D) => 52,
            (D, D, C, C) => 251,
            (C, D, A, B) => 178,
            (A, A, D, B) => 14,
            (D, B, D, B) => 222,
            (A, C, C, A) => 41,
            (D, D, A, C) => 243,
            (A, C, D, B) => 46,
            (B, B, B, D) => 88,
            (D, B, B, B) => 214,
            (C, C, B, D) => 168,
            (A, D, D, A) => 61,
            (D, A, C, C) => 203,
            (D, C, A, C) => 227,
            (C, D, C, D) => 188,
            (D, B, D, D) => 224,
            (A, C, D, C) => 47,
            (B, A, B, D) => 72,
            (A, B, B, C) => 23,
            (C, C, D, A) => 173,
            (D, B, C, C) => 219,
            (D, B, C, A) => 217,
            (A, D, C, D) => 60,
            (B, B, D, A) => 93,
            (A, D, C, A) => 57,
            (C, C, A, A) => 161,
            (C, B, B, D) => 152,
            (B, B, B, A) => 85,
            (B, D, A, A) => 113,
            (D, C, D, A) => 237,
            (B, C, B, C) => 103,
            (A, B, C, B) => 26,
            (C, D, A, D) => 180,
            (A, D, B, D) => 56,
            (D, C, A, B) => 226,
            (D, B, B, C) => 215,
            (D, A, B, C) => 199,
            (B, D, A, C) => 115,
            (C, B, C, D) => 156,
            (B, D, D, B) => 126,
            (D, D, C, B) => 250,
            (D, C, C, D) => 236,
            (B, C, B, D) => 104,
            (C, B, C, A) => 153,
            (C, B, B, B) => 150,
            (C, D, C, B) => 186,
            (C, D, C, C) => 187,
            (A, D, B, B) => 54,
            (D, C, C, B) => 234,
            (C, B, D, D) => 160,
            (A, B, A, D) => 20,
            (C, C, B, A) => 165,
            (C, D, D, A) => 189,
            (C, C, D, C) => 175,
            (D, B, D, C) => 223,
            (B, C, A, B) => 98,
            (C, C, A, B) => 162,
            (B, C, D, A) => 109,
            (D, A, B, D) => 200,
            (B, D, C, D) => 124,
            (D, D, C, A) => 249,
            (B, A, C, C) => 75,
            (A, A, C, B) => 10,
            (C, A, B, D) => 136,
            (B, B, C, D) => 92,
            (D, D, C, D) => 252,
            (B, C, A, D) => 100,
            (C, A, C, C) => 139,
            (C, A, C, D) => 140,
            (D, C, A, A) => 225,
            (A, D, C, B) => 58,
            (D, B, C, D) => 220,
            (D, C, B, D) => 232,
            (B, A, C, D) => 76,
            (B, B, D, D) => 96,
            (D, D, B, B) => 246,
            (C, D, A, A) => 177,
            (D, D, A, B) => 242,
            (A, A, D, A) => 13,
            (B, B, A, D) => 84,
            (B, C, D, C) => 111,
            (D, A, A, B) => 194,
            (C, A, B, C) => 135,
            (D, A, A, C) => 195,
            (B, B, A, B) => 82,
            (D, C, D, D) => 240,
            (B, C, C, D) => 108,
            (D, B, A, C) => 211,
            (A, C, D, D) => 48,
            (D, A, A, A) => 193,
            (C, A, A, B) => 130,
            (D, B, A, D) => 212,
            (D, A, B, B) => 198,
            (A, C, B, A) => 37,
            (B, D, B, D) => 120,
            (C, C, B, C) => 167,
            (D, B, A, B) => 210,
            (A, B, A, B) => 18,
            (B, C, B, B) => 102,
            (B, B, A, A) => 81,
            (D, D, A, D) => 244,
            (A, B, D, B) => 30,
            (A, C, A, C) => 35,
            (A, A, C, D) => 12,
            (B, D, B, C) => 119,
            (B, C, A, C) => 99,
            (D, A, C, A) => 201,
            (B, A, A, D) => 68,
            (C, A, A, D) => 132,
            (B, A, C, A) => 73,
            (C, C, A, D) => 164,
            (B, D, B, A) => 117,
            (A, D, D, B) => 62,
            (B, D, D, C) => 127,
            (A, B, D, A) => 29,
            (C, D, B, A) => 181,
            (B, B, C, B) => 90,
            (B, D, A, B) => 114,
            (B, D, D, D) => 128,
            (C, A, C, A) => 137,
            (A, A, B, A) => 5,
            (C, A, D, D) => 144,
            (D, C, B, C) => 231,
            (D, A, C, D) => 204,
            (C, A, A, C) => 131,
            (C, B, D, B) => 158,
            (B, A, A, A) => 65,
            (D, A, D, C) => 207,
            (D, B, B, A) => 213,
            (D, B, D, A) => 221,
            (C, B, C, C) => 155,
        );
        0
    }

    holds!(case_lage_top => [Verilog]);
};

/// `verilog/unique_if.ys` and `verilog/unique_if_else_begin.ys`, the design
/// `top` (IEEE 1800-2012 12.4.2): a `unique if` chain over the 3-bit `a`
/// whose branches print (`$display`), which stays in simulation, the second
/// opening a nested `unique if` inside `else begin`; Yosys reads both
/// designs: each design holds. `verilog/unique_if_else.ys`: the same chain
/// with `else unique if`, which Yosys ends at elaboration (`unique keyword
/// cannot be used for 'else if' branch`, `logger -expect error`): the
/// construct reads as [`ended`] in its place, and the design breaks.
const _: () = {
    #[inline(never)]
    fn unique_if(a: u8) {
        match a & 7 {
            0 | 1 => {}
            2 => {}
            4 => {}
            _ => {}
        }
    }

    #[inline(never)]
    fn unique_if_else_begin(a: u8) {
        match a & 7 {
            0 | 1 => {}
            value => match value {
                2 => {}
                4 => {}
                _ => {}
            },
        }
    }

    #[inline(never)]
    fn unique_if_else(a: u8) {
        match a & 7 {
            0 | 1 => {}
            value => {
                ended();
                match value {
                    2 => {}
                    4 => {}
                    _ => {}
                }
            }
        }
    }

    holds!(unique_if, unique_if_else_begin => [Verilog]);
    breaks!(unique_if_else => [Verilog]);
};

/// `verilog/unique_if_enc.ys`, `verilog/unique0_if_enc.ys` and
/// `verilog/priority_if_enc.ys`: `encoder` writes a priority encoder of the
/// 3-bit `x` with a plain `if` chain, `dut` the same chain under `unique`,
/// `unique0` and `priority`, which admit a plain encoder where `x` holds one
/// bit set, at most one, or any bit set, and `compare_encoders` drives
/// `ok = encout == dutout || !$onehot( x )` (`!$onehot0( x )`,
/// `!$countones( x )`). `synth -flatten -top compare_encoders` and `sat
/// -prove ok 1` prove `ok` (`SAT proof finished - no model found:
/// SUCCESS`): each design holds.
const _: () = {
    #[inline(never)]
    fn encoder(x: u8) -> u8 {
        let mut y = 0b00;
        if (x >> 2) & 1 != 0 {
            y = 0b11;
        } else if (x >> 1) & 1 != 0 {
            y = 0b10;
        } else if x & 1 != 0 {
            y = 0b01;
        }
        y
    }

    #[inline(never)]
    fn dut(x: u8) -> u8 {
        let mut y = 0b00;
        if (x >> 2) & 1 != 0 {
            y = 0b11;
        } else if (x >> 1) & 1 != 0 {
            y = 0b10;
        } else if x & 1 != 0 {
            y = 0b01;
        }
        y
    }

    #[inline(never)]
    fn unique_if_enc(x: u8) {
        let x = x & 7;
        let ok = encoder(x) == dut(x) || x.count_ones() != 1;
        asserted(ok);
    }

    #[inline(never)]
    fn unique0_if_enc(x: u8) {
        let x = x & 7;
        let ok = encoder(x) == dut(x) || x.count_ones() > 1;
        asserted(ok);
    }

    #[inline(never)]
    fn priority_if_enc(x: u8) {
        let x = x & 7;
        let ok = encoder(x) == dut(x) || x.count_ones() == 0;
        asserted(ok);
    }

    holds!(unique_if_enc, unique0_if_enc, priority_if_enc => [Verilog]);
};

/// `verilog/unique_priority_case.ys` and `verilog/unique_priority_if.ys`,
/// the design `top`, and `proc/case_attr.ys`, the design `top`: four
/// selects of `D` and `E` by `C == A` and `C == B` over the default `F`,
/// plain (`X`), under `priority` or `full_case` (`W`), under `unique` or
/// `full_case, parallel_case` (`Y`) and under `unique0` or `parallel_case`
/// (`Z`). `priority`, `unique` and `full_case` leave the default open, so
/// `F` drops out of the input cone of `W` and `Y`, and `unique`, `unique0`
/// and `parallel_case` build one `$pmux` where the plain select builds two
/// `$mux`; every `select -assert-none` and `select -assert-count` check
/// passes after `prep`: each design holds.
const _: () = {
    type Outputs = (bool, bool, bool, bool);

    #[inline(always)]
    fn selects(inputs: [bool; 6]) -> Outputs {
        let [a, b, c, d, e, f] = inputs;
        let w = if c == a { d } else { e };
        let x = if c == a {
            d
        } else if c == b {
            e
        } else {
            f
        };
        let y = if c == a { d } else { e };
        let z = if c == a {
            d
        } else if c == b {
            e
        } else {
            f
        };
        (w, x, y, z)
    }

    #[inline(never)]
    fn unique_priority_case(inputs: [bool; 6]) -> Outputs {
        selects(inputs)
    }

    #[inline(never)]
    fn unique_priority_if(inputs: [bool; 6]) -> Outputs {
        selects(inputs)
    }

    #[inline(never)]
    fn case_attr(inputs: [bool; 6]) -> Outputs {
        selects(inputs)
    }

    holds!(unique_priority_case, unique_priority_if, case_attr => [Verilog]);
};

/// `verilog/unreachable_case_sign.ys`: the first design `top` matches `case
/// (4'sb1111)` against `15` and `4'b0000`, the unsigned item turning the
/// statement unsigned so `4'sb1111` matches `15` and sets `good`; the second
/// matches it against `4'b0000` and the signed 2-bit `case_value = -1`,
/// which extends with zeros to 3 and misses, so `good` keeps 1. Each clock
/// asserts `good`, and `sim -n 3 -clock clk` runs both after `prep` and
/// `async2sync` with a clean log (`logger -expect-no-warnings`): the design
/// holds.
const _: () = {
    #[inline(never)]
    fn unreachable_case_sign(first: bool, second: bool) -> (bool, bool) {
        let mut good = first;
        let selector = 0b1111_u32;
        match selector {
            15 => good = true,
            0b0000 => {}
            _ => {}
        }
        asserted(good);
        let first = good;

        let mut good = second;
        let case_value = (0b11_u8 << 6).cast_signed() >> 6;
        let case_value = u32::from(case_value.cast_unsigned() & 0b11);
        match selector {
            0b0000 => {}
            value if value == case_value => good = false,
            _ => {}
        }
        asserted(good);
        (first, good)
    }

    holds!(unreachable_case_sign => [Verilog]);
};

/// `various/muxpack.ys` (`muxpack.v`), the `muxpack` designs, each over the
/// input `i` of `N*W` bits and the select `s` of `$clog2(N)` bits: the
/// unbalanced `if` chains and sequences of `N = 4, W = 1` and `N = 5, W =
/// 3` (`mux_if_unbal_4_1`, `mux_if_unbal_5_3`, with a 2-bit write
/// (`_width_mismatch`), two missing arms (`_missing`), another order
/// (`_order`) and a repeated condition (`_nonexcl`)), the nested `case`
/// tree of `N = 8, W = 7` (`mux_case_unbal_8_7`), the balanced trees of `N =
/// 8, W = 2` and `N = 5, W = 1` (`mux_if_bal_8_2`, `mux_if_bal_5_1`), the
/// overlapping selects `clairexen_nonexclusive_select` and
/// `case_nonexclusive_select`, the nested `case` statements
/// `case_nonoverlap`, `case_overlap` and `case_overlap2`, and the chained
/// slices of `chain_slice_self_input`. `muxpack; opt` packs each chain into
/// the `$mux` and `$pmux` counts the script selects, and `miter -equiv` with
/// `sat -verify -prove-asserts` proves the packed design equal to the
/// design after `prep`: each design holds.
const _: () = {
    #[inline(always)]
    fn part(i: u64, index: u32, width: u32) -> u8 {
        (i.wrapping_shr(index.wrapping_mul(width))
            & u64::MAX.wrapping_shr(64_u32.wrapping_sub(width))) as u8
    }

    #[inline(never)]
    fn mux_if_unbal_4_1(i: u8, s: u8) -> u8 {
        let i = u64::from(i & 0xF);
        match s & 3 {
            0 => part(i, 0, 1),
            1 => part(i, 1, 1),
            2 => part(i, 2, 1),
            3 => part(i, 3, 1),
            _ => 0,
        }
    }

    #[inline(never)]
    fn mux_if_unbal_5_3(i: u16, s: u8) -> u8 {
        let i = u64::from(i & 0x7FFF);
        let s = s & 7;
        let mut o = 0;
        if s == 0 {
            o = part(i, 0, 3);
        }
        if s == 1 {
            o = part(i, 1, 3);
        }
        if s == 2 {
            o = part(i, 2, 3);
        }
        if s == 3 {
            o = part(i, 3, 3);
        }
        if s == 4 {
            o = part(i, 4, 3);
        }
        o
    }

    #[inline(never)]
    fn mux_if_unbal_5_3_width_mismatch(i: u16, s: u8) -> u8 {
        let i = u64::from(i & 0x7FFF);
        let s = s & 7;
        let mut o = 0;
        if s == 0 {
            o = part(i, 0, 3);
        }
        if s == 1 {
            o = part(i, 1, 3);
        }
        if s == 2 {
            o = (o & 0b100) | (part(i.wrapping_shr(6), 0, 2));
        }
        if s == 3 {
            o = part(i, 3, 3);
        }
        if s == 4 {
            o = part(i, 4, 3);
        }
        o
    }

    #[inline(never)]
    fn mux_if_unbal_4_1_missing(i: u16, s: u8) -> u8 {
        let i = u64::from(i & 0x7FFF);
        let s = s & 7;
        if s == 0 {
            part(i, 0, 3)
        } else if s == 3 {
            part(i, 3, 3)
        } else {
            0
        }
    }

    #[inline(never)]
    fn mux_if_unbal_5_3_order(i: u16, s: u8) -> u8 {
        let i = u64::from(i & 0x7FFF);
        let s = s & 7;
        let mut o = 0;
        if s == 3 {
            o = part(i, 3, 3);
        }
        if s == 2 {
            o = part(i, 2, 3);
        }
        if s == 1 {
            o = part(i, 1, 3);
        }
        if s == 4 {
            o = part(i, 4, 3);
        }
        if s == 0 {
            o = part(i, 0, 3);
        }
        o
    }

    #[inline(never)]
    fn mux_if_unbal_4_1_nonexcl(i: u8, s: u8) -> u8 {
        let i = u64::from(i & 0xF);
        let s = s & 3;
        if s == 0 {
            part(i, 0, 1)
        } else if s == 1 {
            part(i, 1, 1)
        } else if s == 2 {
            part(i, 2, 1)
        } else if s == 3 {
            part(i, 3, 1)
        } else {
            0
        }
    }

    #[inline(never)]
    fn mux_if_unbal_5_3_nonexcl(i: u16, s: u8) -> u8 {
        let i = u64::from(i & 0x7FFF);
        let s = s & 7;
        let mut o = 0;
        if s == 0 {
            o = part(i, 0, 3);
        }
        if s == 1 {
            o = part(i, 1, 3);
        }
        if s == 2 {
            o = part(i, 2, 3);
        }
        if s == 3 {
            o = part(i, 3, 3);
        }
        if s == 4 {
            o = part(i, 4, 3);
        }
        if s == 0 {
            o = part(i, 2, 3);
        }
        o
    }

    #[inline(never)]
    fn mux_case_unbal_8_7(i: u64, s: u8) -> u8 {
        let i = i & 0xFF_FFFF_FFFF_FFFF;
        match s & 7 {
            0 => part(i, 0, 7),
            1 => part(i, 1, 7),
            2 => part(i, 2, 7),
            3 => part(i, 3, 7),
            4 => part(i, 4, 7),
            5 => part(i, 5, 7),
            6 => part(i, 6, 7),
            _ => part(i, 7, 7),
        }
    }

    #[inline(never)]
    fn mux_if_bal_8_2(i: u16, s: u8) -> u8 {
        let i = u64::from(i);
        let index = if s & 1 == 0 {
            if (s >> 1) & 1 == 0 {
                if (s >> 2) & 1 == 0 { 0 } else { 1 }
            } else if (s >> 2) & 1 == 0 {
                2
            } else {
                3
            }
        } else if (s >> 1) & 1 == 0 {
            if (s >> 2) & 1 == 0 { 4 } else { 5 }
        } else if (s >> 2) & 1 == 0 {
            6
        } else {
            7
        };
        part(i, index, 2)
    }

    #[inline(never)]
    fn mux_if_bal_5_1(i: u8, s: u8) -> u8 {
        let i = u64::from(i & 0x1F);
        let index = if s & 1 == 0 {
            if (s >> 1) & 1 == 0 {
                if (s >> 2) & 1 == 0 { 0 } else { 1 }
            } else if (s >> 2) & 1 == 0 {
                2
            } else {
                3
            }
        } else {
            4
        };
        part(i, index, 1)
    }

    #[inline(never)]
    fn clairexen_nonexclusive_select(
        select: [bool; 3],
        data: [bool; 4],
    ) -> bool {
        let [x, y, z] = select;
        let [a, b, c, d] = data;
        let mut o = a;
        if x {
            o = b;
        }
        if y {
            o = c;
        }
        if z {
            o = d;
        }
        o
    }

    #[inline(never)]
    fn case_nonexclusive_select(x: u8, y: u8, data: [bool; 5]) -> bool {
        let [a, b, c, d, e] = data;
        match x & 3 {
            0 => b,
            2 => b,
            1 => c,
            _ => {
                let mut o = a;
                if y & 3 == 0 {
                    o = d;
                }
                if y & 3 == 1 {
                    o = e;
                }
                o
            }
        }
    }

    #[inline(never)]
    fn case_nonoverlap(x: u8, data: [bool; 5]) -> bool {
        let [_a, b, c, d, e] = data;
        match x & 7 {
            0 | 2 => b,
            1 => c,
            selector => match selector {
                3 => d,
                4 => d,
                5 => e,
                _ => false,
            },
        }
    }

    #[inline(never)]
    fn case_overlap(x: u8, data: [bool; 5]) -> bool {
        let [_a, b, c, d, e] = data;
        match x & 7 {
            0 | 2 => b,
            1 => c,
            selector => match selector {
                0 => true,
                3 | 4 => d,
                5 => e,
                _ => false,
            },
        }
    }

    #[inline(never)]
    fn chain_slice_self_input(a: u32, s: u8) -> u32 {
        let s = s & 3;
        let low = a & 0xFF;
        let tmp = if s == 1 {
            low << 24 | low << 16 | low << 8 | low
        } else {
            a
        };
        if s == 2 {
            (a & 0xFFFF) << 16 | (tmp & 0xFFFF)
        } else {
            tmp
        }
    }

    #[inline(never)]
    fn case_overlap2(x: u8, data: [bool; 5]) -> bool {
        let [_a, b, c, d, e] = data;
        match x & 7 {
            0 => b,
            2 => b,
            1 => c,
            selector => match selector {
                0 => d,
                2 => d,
                3 => d,
                4 => d,
                5 => e,
                _ => false,
            },
        }
    }

    holds!(
        mux_if_unbal_4_1,
        mux_if_unbal_5_3,
        mux_if_unbal_5_3_width_mismatch,
        mux_if_unbal_4_1_missing,
        mux_if_unbal_5_3_order,
        mux_if_unbal_4_1_nonexcl,
        mux_if_unbal_5_3_nonexcl,
        mux_case_unbal_8_7,
        mux_if_bal_8_2,
        mux_if_bal_5_1,
        clairexen_nonexclusive_select,
        case_nonexclusive_select,
        case_nonoverlap,
        case_overlap,
        chain_slice_self_input,
        case_overlap2
        => [Verilog]
    );
};

/// `various/pmux2shiftx.ys` (`pmux2shiftx.v`): `pmux2shiftx_test` selects
/// the 10-bit `X` from `A` to `H` by every value of `S1`, then from `I` to
/// `N` by the six values 45 to 59 of `S2`, then from `O`, `P` and `Q` by
/// `S3`, the later `case` overriding the earlier (the port list declares `D`
/// twice); `pmux2shiftx -min_density 70` and `opt` leave one `$sub`, one
/// `$mux`, one `$shift` and three `$shiftx`, and `miter -equiv` with `sat
/// -verify -prove-asserts` proves the result equal to the design after
/// `prep`. `issue01135` selects `o` by `i[6:3]`, and `pmux2shiftx -norange`
/// leaves its `$pmux`. Each design holds.
const _: () = {
    #[inline(never)]
    fn pmux2shiftx_test(s1: u8, s2: u8, s3: u8, inputs: [u16; 17]) -> u16 {
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q] = inputs;
        let mut x = match s1 & 7 {
            0 => a,
            1 => b,
            2 => c,
            3 => d,
            4 => e,
            5 => f,
            6 => g,
            _ => h,
        };
        x = match s2 & 0x3F {
            45 => i,
            47 => j,
            49 => k,
            55 => l,
            57 => m,
            59 => n,
            _ => x,
        };
        x = match s3 & 3 {
            1 => o,
            2 => p,
            3 => q,
            _ => x,
        };
        x & 0x3FF
    }

    #[inline(never)]
    fn issue01135(i: u8) -> bool {
        match (i >> 3) & 0xF {
            4 => i & 1 != 0,
            3 => (i >> 2) & 1 != 0,
            7 => (i >> 3) & 1 != 0,
            _ => false,
        }
    }

    holds!(pmux2shiftx_test, issue01135 => [Verilog]);
};

/// `proc/rmdead.ys` (`rmdead.v`), `top`: four processes select the 32-bit
/// `y` by the signed 1-bit `x`, each with items `proc_rmdead` proves dead:
/// the `default` past `1'b0` and `1'b1`, a repeated `2'sb00`, a `default`
/// and repeated items past all four values of `x` extended with its sign
/// to 2 bits (`2'sb00`, `2'sb11`), and the `default` and repeated items past
/// the four values of `{x, x}`. Each dead item reads `fail`, and `select
/// -assert-count 0 w:fail` after `proc` and `opt_clean` proves every one of
/// them gone, so each read of `fail` reads as [`ended`]; the second process
/// keeps `y` where `x` misses its item. The design holds.
const _: () = {
    #[inline(always)]
    fn fail() -> u32 {
        ended() as u32
    }

    #[inline(never)]
    fn top(x: bool, y: u32) -> [u32; 4] {
        let first = match u8::from(x) {
            0b0 => 0,
            0b1 => 1,
            _ => fail(),
        };
        let signed = if x { -1_i8 } else { 0 };
        let second = match signed {
            0b00 => 0,
            #[expect(unreachable_patterns, reason = "the item repeats")]
            0b00 => fail(),
            _ => y,
        };
        let third = match signed {
            0b00 => 0,
            0b01 => 1,
            -2 => 2,
            -1 => 3,
            #[expect(unreachable_patterns, reason = "the items repeat")]
            0b00 | 0b01 | -2 | -1 => fail(),
            _ => fail(),
        };
        let pair = u8::from(x) << 1 | u8::from(x);
        let fourth = match pair {
            0b00 => 0,
            0b01 => 1,
            0b10 => 2,
            0b11 => 3,
            #[expect(unreachable_patterns, reason = "the items repeat")]
            0b00 | 0b01 | 0b10 | 0b11 => fail(),
            _ => fail(),
        };
        [first, second, third, fourth]
    }

    holds!(top => [Verilog]);
};

/// `proc/rmdead_case_x.ys` (YosysHQ/yosys issue 5979): `top` selects the
/// 4-bit `y` by `sel` against `2'b1x`, which holds an `x` bit and matches an
/// `x` bit alone, `2'b10` and the default, and `gold` writes the same
/// select as `sel == 2'b10 ? b : a`. `select -assert-count 1 top/o:y %ci*
/// top/i:b %i` keeps `b` in the cone of `y`, and `equiv_make gold top
/// equiv`, `equiv_simple` and `equiv_status -assert` prove the two modules
/// equal after `proc` and `opt -full`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(sel: u8, a: u8, b: u8) -> u8 {
        let sel = sel & 3;
        let item_bits = 0b10;
        let item_unknown = 0b01;
        if (sel, 0) == (item_bits, item_unknown) {
            a & 0xF
        } else if sel == 0b10 {
            b & 0xF
        } else {
            a & 0xF
        }
    }

    #[inline(never)]
    fn gold(sel: u8, a: u8, b: u8) -> u8 {
        if sel & 3 == 0b10 { b & 0xF } else { a & 0xF }
    }

    #[inline(never)]
    fn rmdead_case_x(sel: u8, a: u8, b: u8) {
        asserted(gold(sel, a, b) == top(sel, a, b));
    }

    holds!(rmdead_case_x => [Verilog]);
};

/// `proc/proc_rom.ys`, its four Verilog designs `top`: a `case` over `a`
/// under `en` assigns the 8-bit `d` from a table of 16 entries
/// (`4'h0: d <= 8'h12` to `4'hf: d <= 8'h51`), of 13 entries and `default:
/// d <= 8'h11` over a 4-bit and over a 32-bit `a`, and of 16 entries with
/// the unsized items `'h0` to `'hf`, and `d <= 0` where `en` clears. `proc`
/// turns each table into one ROM read (`select -assert-count 1
/// t:$memrd_v2`), and `equiv_opt -assert` proves it equal to the design
/// `proc -norom` leaves: each design holds.
const _: () = {
    #[inline(always)]
    fn full(a: u32) -> u8 {
        match a {
            0x0 => 0x12,
            0x1 => 0x34,
            0x2 => 0x56,
            0x3 => 0x78,
            0x4 => 0x9a,
            0x5 => 0xbc,
            0x6 => 0xde,
            0x7 => 0xff,
            0x8 => 0x61,
            0x9 => 0x49,
            0xa => 0x36,
            0xb => 0x81,
            0xc => 0x8c,
            0xd => 0xa9,
            0xe => 0x99,
            _ => 0x51,
        }
    }

    #[inline(always)]
    fn partial(a: u32) -> u8 {
        match a {
            0 => 0x12,
            1 => 0x34,
            2 => 0x56,
            3 => 0x78,
            4 => 0x9a,
            5 => 0xbc,
            6 => 0xde,
            7 => 0xff,
            8 => 0x61,
            9 => 0x49,
            10 => 0x36,
            11 => 0x81,
            12 => 0x8c,
            _ => 0x11,
        }
    }

    #[inline(never)]
    fn proc_rom(a: u8, en: bool, wide: u32) -> [u8; 4] {
        let a = u32::from(a & 0xF);
        if en {
            [full(a), partial(a), partial(wide), full(a)]
        } else {
            [0; 4]
        }
    }

    holds!(proc_rom => [Verilog]);
};
