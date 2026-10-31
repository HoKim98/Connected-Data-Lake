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
//! - `hana/test_simulation_mux.v`, `hana/test_simulation_decoder.v`,
//!   `hana/test_simulation_techmap.v`: every module of each file, `f1_test` and
//!   on.
//! - `asicworld/code_hdl_models_mux_2to1_gates.v`,
//!   `code_hdl_models_mux_using_assign.v`, `code_hdl_models_mux_using_case.v`,
//!   `code_hdl_models_mux_using_if.v`, `code_verilog_tutorial_mux_21.v`: the
//!   two-way selects.
//! - `asicworld/code_hdl_models_decoder_using_assign.v`,
//!   `code_hdl_models_decoder_using_case.v`, `code_verilog_tutorial_decoder.v`,
//!   `code_verilog_tutorial_decoder_always.v`: the decoders.
//! - `asicworld/code_hdl_models_encoder_using_case.v`,
//!   `code_hdl_models_encoder_using_if.v`,
//!   `code_hdl_models_pri_encoder_using_assign.v`: the encoders.
//! - `asicworld/code_hdl_models_rom_using_case.v`: `rom_using_case`.
//! - `proc/bug5572.ys`: `top`; `proc/clean_undef_case.ys`: `a`, `b`.
//! - `verilog/bug5572.ys`, `verilog/assign_to_reg.ys`: `top`.
//! - `verilog/roundtrip_proc.ys`: its two designs `top`.
//! - `verific/case.ys` (`verific/case.sv`), `verific/range_case.ys`
//!   (`verific/range_case.sv`): `top`, read twice as `gold` and `gate`.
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

    pending!(unreachable_case_sign => [Verilog]);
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

/// `hana/test_simulation_mux.v`, the one-bit selects of the hana suite, which
/// `hana/generate_mk.py` runs through `autotest.sh -l hana_vlib.v -n 300 -e`:
/// `f1_test` to `f6_test` (`test_simulation_mux_16_test.v`, `_2_test.v`,
/// `_32_test.v`, `_4_test.v`, `_64_test.v`, `_8_test.v`) pick one bit of an
/// `in` of 16, 2, 32, 4, 64 and 8 bits through a `case` over `select`, one
/// item per bit. Yosys synthesizes each module and the netlist simulates as
/// the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn f1_test(r#in: u16, select: u8) -> bool {
        match select & 0xF {
            0 => r#in >> 0 & 1 != 0,
            1 => r#in >> 1 & 1 != 0,
            2 => r#in >> 2 & 1 != 0,
            3 => r#in >> 3 & 1 != 0,
            4 => r#in >> 4 & 1 != 0,
            5 => r#in >> 5 & 1 != 0,
            6 => r#in >> 6 & 1 != 0,
            7 => r#in >> 7 & 1 != 0,
            8 => r#in >> 8 & 1 != 0,
            9 => r#in >> 9 & 1 != 0,
            10 => r#in >> 10 & 1 != 0,
            11 => r#in >> 11 & 1 != 0,
            12 => r#in >> 12 & 1 != 0,
            13 => r#in >> 13 & 1 != 0,
            14 => r#in >> 14 & 1 != 0,
            _ => r#in >> 15 & 1 != 0,
        }
    }

    #[inline(never)]
    fn f2_test(r#in: u8, select: bool) -> bool {
        match select {
            false => r#in & 1 != 0,
            true => r#in & 2 != 0,
        }
    }

    #[inline(never)]
    fn f3_test(r#in: u32, select: u8) -> bool {
        match select & 0x1F {
            0 => r#in >> 0 & 1 != 0,
            1 => r#in >> 1 & 1 != 0,
            2 => r#in >> 2 & 1 != 0,
            3 => r#in >> 3 & 1 != 0,
            4 => r#in >> 4 & 1 != 0,
            5 => r#in >> 5 & 1 != 0,
            6 => r#in >> 6 & 1 != 0,
            7 => r#in >> 7 & 1 != 0,
            8 => r#in >> 8 & 1 != 0,
            9 => r#in >> 9 & 1 != 0,
            10 => r#in >> 10 & 1 != 0,
            11 => r#in >> 11 & 1 != 0,
            12 => r#in >> 12 & 1 != 0,
            13 => r#in >> 13 & 1 != 0,
            14 => r#in >> 14 & 1 != 0,
            15 => r#in >> 15 & 1 != 0,
            16 => r#in >> 16 & 1 != 0,
            17 => r#in >> 17 & 1 != 0,
            18 => r#in >> 18 & 1 != 0,
            19 => r#in >> 19 & 1 != 0,
            20 => r#in >> 20 & 1 != 0,
            21 => r#in >> 21 & 1 != 0,
            22 => r#in >> 22 & 1 != 0,
            23 => r#in >> 23 & 1 != 0,
            24 => r#in >> 24 & 1 != 0,
            25 => r#in >> 25 & 1 != 0,
            26 => r#in >> 26 & 1 != 0,
            27 => r#in >> 27 & 1 != 0,
            28 => r#in >> 28 & 1 != 0,
            29 => r#in >> 29 & 1 != 0,
            30 => r#in >> 30 & 1 != 0,
            _ => r#in >> 31 & 1 != 0,
        }
    }

    #[inline(never)]
    fn f4_test(r#in: u8, select: u8) -> bool {
        match select & 0x3 {
            0 => r#in >> 0 & 1 != 0,
            1 => r#in >> 1 & 1 != 0,
            2 => r#in >> 2 & 1 != 0,
            _ => r#in >> 3 & 1 != 0,
        }
    }

    #[inline(never)]
    fn f5_test(r#in: u64, select: u8) -> bool {
        match select & 0x3F {
            0 => r#in >> 0 & 1 != 0,
            1 => r#in >> 1 & 1 != 0,
            2 => r#in >> 2 & 1 != 0,
            3 => r#in >> 3 & 1 != 0,
            4 => r#in >> 4 & 1 != 0,
            5 => r#in >> 5 & 1 != 0,
            6 => r#in >> 6 & 1 != 0,
            7 => r#in >> 7 & 1 != 0,
            8 => r#in >> 8 & 1 != 0,
            9 => r#in >> 9 & 1 != 0,
            10 => r#in >> 10 & 1 != 0,
            11 => r#in >> 11 & 1 != 0,
            12 => r#in >> 12 & 1 != 0,
            13 => r#in >> 13 & 1 != 0,
            14 => r#in >> 14 & 1 != 0,
            15 => r#in >> 15 & 1 != 0,
            16 => r#in >> 16 & 1 != 0,
            17 => r#in >> 17 & 1 != 0,
            18 => r#in >> 18 & 1 != 0,
            19 => r#in >> 19 & 1 != 0,
            20 => r#in >> 20 & 1 != 0,
            21 => r#in >> 21 & 1 != 0,
            22 => r#in >> 22 & 1 != 0,
            23 => r#in >> 23 & 1 != 0,
            24 => r#in >> 24 & 1 != 0,
            25 => r#in >> 25 & 1 != 0,
            26 => r#in >> 26 & 1 != 0,
            27 => r#in >> 27 & 1 != 0,
            28 => r#in >> 28 & 1 != 0,
            29 => r#in >> 29 & 1 != 0,
            30 => r#in >> 30 & 1 != 0,
            31 => r#in >> 31 & 1 != 0,
            32 => r#in >> 32 & 1 != 0,
            33 => r#in >> 33 & 1 != 0,
            34 => r#in >> 34 & 1 != 0,
            35 => r#in >> 35 & 1 != 0,
            36 => r#in >> 36 & 1 != 0,
            37 => r#in >> 37 & 1 != 0,
            38 => r#in >> 38 & 1 != 0,
            39 => r#in >> 39 & 1 != 0,
            40 => r#in >> 40 & 1 != 0,
            41 => r#in >> 41 & 1 != 0,
            42 => r#in >> 42 & 1 != 0,
            43 => r#in >> 43 & 1 != 0,
            44 => r#in >> 44 & 1 != 0,
            45 => r#in >> 45 & 1 != 0,
            46 => r#in >> 46 & 1 != 0,
            47 => r#in >> 47 & 1 != 0,
            48 => r#in >> 48 & 1 != 0,
            49 => r#in >> 49 & 1 != 0,
            50 => r#in >> 50 & 1 != 0,
            51 => r#in >> 51 & 1 != 0,
            52 => r#in >> 52 & 1 != 0,
            53 => r#in >> 53 & 1 != 0,
            54 => r#in >> 54 & 1 != 0,
            55 => r#in >> 55 & 1 != 0,
            56 => r#in >> 56 & 1 != 0,
            57 => r#in >> 57 & 1 != 0,
            58 => r#in >> 58 & 1 != 0,
            59 => r#in >> 59 & 1 != 0,
            60 => r#in >> 60 & 1 != 0,
            61 => r#in >> 61 & 1 != 0,
            62 => r#in >> 62 & 1 != 0,
            _ => r#in >> 63 & 1 != 0,
        }
    }

    #[inline(never)]
    fn f6_test(r#in: u8, select: u8) -> bool {
        match select & 0x7 {
            0 => r#in >> 0 & 1 != 0,
            1 => r#in >> 1 & 1 != 0,
            2 => r#in >> 2 & 1 != 0,
            3 => r#in >> 3 & 1 != 0,
            4 => r#in >> 4 & 1 != 0,
            5 => r#in >> 5 & 1 != 0,
            6 => r#in >> 6 & 1 != 0,
            _ => r#in >> 7 & 1 != 0,
        }
    }

    holds!(
        f1_test, f2_test, f3_test, f4_test, f5_test, f6_test
        => [Verilog]
    );
};

/// `hana/test_simulation_decoder.v`, the decoders: `f1_test` and `f2_test`
/// (`test_simulation_decoder_2_test.v`, `_3_test.v`) map the 2-bit `in`
/// under `enable` onto one bit (`0`, `1`, `0`, `1`, the value `4'b0000` cut
/// to one bit where `enable` is low) and onto 3 bits (`3'b001`, `3'b010`,
/// `3'b010`, `3'b100`); `f3_test` (`_4_test.v`) decodes 3 bits into 8 with
/// zero enables, and `f4_test` to `f7_test` (`_5_test.v` to `_8_test.v`)
/// decode 3, 4, 5 and 6 bits into 8, 16, 32 and 64 under `enable`, one item
/// per value. Yosys synthesizes each module and the netlist simulates as the
/// source does: each design holds.
const _: () = {
    #[inline(never)]
    fn f1_test(r#in: u8, enable: bool) -> bool {
        if !enable {
            false
        } else {
            match r#in & 0x3 {
                0 => false,
                1 => true,
                2 => false,
                _ => true,
            }
        }
    }

    #[inline(never)]
    fn f2_test(r#in: u8, enable: bool) -> u8 {
        if !enable {
            0
        } else {
            match r#in & 0x3 {
                0 => 0b001,
                1 => 0b010,
                2 => 0b010,
                _ => 0b100,
            }
        }
    }

    #[inline(never)]
    fn f3_test(r#in: u8) -> u8 {
        match r#in & 0x7 {
            0 => 1,
            1 => 1 << 1,
            2 => 1 << 2,
            3 => 1 << 3,
            4 => 1 << 4,
            5 => 1 << 5,
            6 => 1 << 6,
            _ => 1 << 7,
        }
    }

    #[inline(never)]
    fn f4_test(r#in: u8, enable: bool) -> u8 {
        if !enable {
            0
        } else {
            match r#in & 0x7 {
                0 => 1,
                1 => 1 << 1,
                2 => 1 << 2,
                3 => 1 << 3,
                4 => 1 << 4,
                5 => 1 << 5,
                6 => 1 << 6,
                _ => 1 << 7,
            }
        }
    }

    #[inline(never)]
    fn f5_test(r#in: u8, enable: bool) -> u16 {
        if !enable {
            0
        } else {
            match r#in & 0xF {
                0 => 1,
                1 => 1 << 1,
                2 => 1 << 2,
                3 => 1 << 3,
                4 => 1 << 4,
                5 => 1 << 5,
                6 => 1 << 6,
                7 => 1 << 7,
                8 => 1 << 8,
                9 => 1 << 9,
                10 => 1 << 10,
                11 => 1 << 11,
                12 => 1 << 12,
                13 => 1 << 13,
                14 => 1 << 14,
                _ => 1 << 15,
            }
        }
    }

    #[inline(never)]
    fn f6_test(r#in: u8, enable: bool) -> u32 {
        if !enable {
            0
        } else {
            match r#in & 0x1F {
                0 => 1,
                1 => 1 << 1,
                2 => 1 << 2,
                3 => 1 << 3,
                4 => 1 << 4,
                5 => 1 << 5,
                6 => 1 << 6,
                7 => 1 << 7,
                8 => 1 << 8,
                9 => 1 << 9,
                10 => 1 << 10,
                11 => 1 << 11,
                12 => 1 << 12,
                13 => 1 << 13,
                14 => 1 << 14,
                15 => 1 << 15,
                16 => 1 << 16,
                17 => 1 << 17,
                18 => 1 << 18,
                19 => 1 << 19,
                20 => 1 << 20,
                21 => 1 << 21,
                22 => 1 << 22,
                23 => 1 << 23,
                24 => 1 << 24,
                25 => 1 << 25,
                26 => 1 << 26,
                27 => 1 << 27,
                28 => 1 << 28,
                29 => 1 << 29,
                30 => 1 << 30,
                _ => 1 << 31,
            }
        }
    }

    #[inline(never)]
    fn f7_test(r#in: u8, enable: bool) -> u64 {
        if !enable {
            0
        } else {
            match r#in & 0x3F {
                0 => 1,
                1 => 1 << 1,
                2 => 1 << 2,
                3 => 1 << 3,
                4 => 1 << 4,
                5 => 1 << 5,
                6 => 1 << 6,
                7 => 1 << 7,
                8 => 1 << 8,
                9 => 1 << 9,
                10 => 1 << 10,
                11 => 1 << 11,
                12 => 1 << 12,
                13 => 1 << 13,
                14 => 1 << 14,
                15 => 1 << 15,
                16 => 1 << 16,
                17 => 1 << 17,
                18 => 1 << 18,
                19 => 1 << 19,
                20 => 1 << 20,
                21 => 1 << 21,
                22 => 1 << 22,
                23 => 1 << 23,
                24 => 1 << 24,
                25 => 1 << 25,
                26 => 1 << 26,
                27 => 1 << 27,
                28 => 1 << 28,
                29 => 1 << 29,
                30 => 1 << 30,
                31 => 1 << 31,
                32 => 1 << 32,
                33 => 1 << 33,
                34 => 1 << 34,
                35 => 1 << 35,
                36 => 1 << 36,
                37 => 1 << 37,
                38 => 1 << 38,
                39 => 1 << 39,
                40 => 1 << 40,
                41 => 1 << 41,
                42 => 1 << 42,
                43 => 1 << 43,
                44 => 1 << 44,
                45 => 1 << 45,
                46 => 1 << 46,
                47 => 1 << 47,
                48 => 1 << 48,
                49 => 1 << 49,
                50 => 1 << 50,
                51 => 1 << 51,
                52 => 1 << 52,
                53 => 1 << 53,
                54 => 1 << 54,
                55 => 1 << 55,
                56 => 1 << 56,
                57 => 1 << 57,
                58 => 1 << 58,
                59 => 1 << 59,
                60 => 1 << 60,
                61 => 1 << 61,
                62 => 1 << 62,
                _ => 1 << 63,
            }
        }
    }

    holds!(
        f1_test, f2_test, f3_test, f4_test, f5_test, f6_test, f7_test
        => [Verilog]
    );
};

/// `hana/test_simulation_techmap.v`, the designs the hana techmap tests map
/// onto the cells of `test_simulation_techmap_tech.v`: `f1_test` and
/// `f2_test` (`test_simulation_techmap_buf_test.v`, `_inv_test.v`) pass and
/// invert `in`, and `f3_test` to `f5_test` (`_mux_0_test.v`,
/// `_mux_128_test.v`, `_mux_8_test.v`) pick one bit of an `in` of 2, 128 and
/// 8 bits through a `case` over `select`, one item per bit. Yosys synthesizes
/// each module and the netlist simulates as the source does: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn f1_test(r#in: bool) -> bool {
        r#in
    }

    #[inline(never)]
    fn f2_test(r#in: bool) -> bool {
        !r#in
    }

    #[inline(never)]
    fn f3_test(r#in: u8, select: bool) -> bool {
        match select {
            false => r#in & 1 != 0,
            true => r#in & 2 != 0,
        }
    }

    #[inline(never)]
    fn f4_test(r#in: u128, select: u8) -> bool {
        match select & 0x7F {
            0 => r#in >> 0 & 1 != 0,
            1 => r#in >> 1 & 1 != 0,
            2 => r#in >> 2 & 1 != 0,
            3 => r#in >> 3 & 1 != 0,
            4 => r#in >> 4 & 1 != 0,
            5 => r#in >> 5 & 1 != 0,
            6 => r#in >> 6 & 1 != 0,
            7 => r#in >> 7 & 1 != 0,
            8 => r#in >> 8 & 1 != 0,
            9 => r#in >> 9 & 1 != 0,
            10 => r#in >> 10 & 1 != 0,
            11 => r#in >> 11 & 1 != 0,
            12 => r#in >> 12 & 1 != 0,
            13 => r#in >> 13 & 1 != 0,
            14 => r#in >> 14 & 1 != 0,
            15 => r#in >> 15 & 1 != 0,
            16 => r#in >> 16 & 1 != 0,
            17 => r#in >> 17 & 1 != 0,
            18 => r#in >> 18 & 1 != 0,
            19 => r#in >> 19 & 1 != 0,
            20 => r#in >> 20 & 1 != 0,
            21 => r#in >> 21 & 1 != 0,
            22 => r#in >> 22 & 1 != 0,
            23 => r#in >> 23 & 1 != 0,
            24 => r#in >> 24 & 1 != 0,
            25 => r#in >> 25 & 1 != 0,
            26 => r#in >> 26 & 1 != 0,
            27 => r#in >> 27 & 1 != 0,
            28 => r#in >> 28 & 1 != 0,
            29 => r#in >> 29 & 1 != 0,
            30 => r#in >> 30 & 1 != 0,
            31 => r#in >> 31 & 1 != 0,
            32 => r#in >> 32 & 1 != 0,
            33 => r#in >> 33 & 1 != 0,
            34 => r#in >> 34 & 1 != 0,
            35 => r#in >> 35 & 1 != 0,
            36 => r#in >> 36 & 1 != 0,
            37 => r#in >> 37 & 1 != 0,
            38 => r#in >> 38 & 1 != 0,
            39 => r#in >> 39 & 1 != 0,
            40 => r#in >> 40 & 1 != 0,
            41 => r#in >> 41 & 1 != 0,
            42 => r#in >> 42 & 1 != 0,
            43 => r#in >> 43 & 1 != 0,
            44 => r#in >> 44 & 1 != 0,
            45 => r#in >> 45 & 1 != 0,
            46 => r#in >> 46 & 1 != 0,
            47 => r#in >> 47 & 1 != 0,
            48 => r#in >> 48 & 1 != 0,
            49 => r#in >> 49 & 1 != 0,
            50 => r#in >> 50 & 1 != 0,
            51 => r#in >> 51 & 1 != 0,
            52 => r#in >> 52 & 1 != 0,
            53 => r#in >> 53 & 1 != 0,
            54 => r#in >> 54 & 1 != 0,
            55 => r#in >> 55 & 1 != 0,
            56 => r#in >> 56 & 1 != 0,
            57 => r#in >> 57 & 1 != 0,
            58 => r#in >> 58 & 1 != 0,
            59 => r#in >> 59 & 1 != 0,
            60 => r#in >> 60 & 1 != 0,
            61 => r#in >> 61 & 1 != 0,
            62 => r#in >> 62 & 1 != 0,
            63 => r#in >> 63 & 1 != 0,
            64 => r#in >> 64 & 1 != 0,
            65 => r#in >> 65 & 1 != 0,
            66 => r#in >> 66 & 1 != 0,
            67 => r#in >> 67 & 1 != 0,
            68 => r#in >> 68 & 1 != 0,
            69 => r#in >> 69 & 1 != 0,
            70 => r#in >> 70 & 1 != 0,
            71 => r#in >> 71 & 1 != 0,
            72 => r#in >> 72 & 1 != 0,
            73 => r#in >> 73 & 1 != 0,
            74 => r#in >> 74 & 1 != 0,
            75 => r#in >> 75 & 1 != 0,
            76 => r#in >> 76 & 1 != 0,
            77 => r#in >> 77 & 1 != 0,
            78 => r#in >> 78 & 1 != 0,
            79 => r#in >> 79 & 1 != 0,
            80 => r#in >> 80 & 1 != 0,
            81 => r#in >> 81 & 1 != 0,
            82 => r#in >> 82 & 1 != 0,
            83 => r#in >> 83 & 1 != 0,
            84 => r#in >> 84 & 1 != 0,
            85 => r#in >> 85 & 1 != 0,
            86 => r#in >> 86 & 1 != 0,
            87 => r#in >> 87 & 1 != 0,
            88 => r#in >> 88 & 1 != 0,
            89 => r#in >> 89 & 1 != 0,
            90 => r#in >> 90 & 1 != 0,
            91 => r#in >> 91 & 1 != 0,
            92 => r#in >> 92 & 1 != 0,
            93 => r#in >> 93 & 1 != 0,
            94 => r#in >> 94 & 1 != 0,
            95 => r#in >> 95 & 1 != 0,
            96 => r#in >> 96 & 1 != 0,
            97 => r#in >> 97 & 1 != 0,
            98 => r#in >> 98 & 1 != 0,
            99 => r#in >> 99 & 1 != 0,
            100 => r#in >> 100 & 1 != 0,
            101 => r#in >> 101 & 1 != 0,
            102 => r#in >> 102 & 1 != 0,
            103 => r#in >> 103 & 1 != 0,
            104 => r#in >> 104 & 1 != 0,
            105 => r#in >> 105 & 1 != 0,
            106 => r#in >> 106 & 1 != 0,
            107 => r#in >> 107 & 1 != 0,
            108 => r#in >> 108 & 1 != 0,
            109 => r#in >> 109 & 1 != 0,
            110 => r#in >> 110 & 1 != 0,
            111 => r#in >> 111 & 1 != 0,
            112 => r#in >> 112 & 1 != 0,
            113 => r#in >> 113 & 1 != 0,
            114 => r#in >> 114 & 1 != 0,
            115 => r#in >> 115 & 1 != 0,
            116 => r#in >> 116 & 1 != 0,
            117 => r#in >> 117 & 1 != 0,
            118 => r#in >> 118 & 1 != 0,
            119 => r#in >> 119 & 1 != 0,
            120 => r#in >> 120 & 1 != 0,
            121 => r#in >> 121 & 1 != 0,
            122 => r#in >> 122 & 1 != 0,
            123 => r#in >> 123 & 1 != 0,
            124 => r#in >> 124 & 1 != 0,
            125 => r#in >> 125 & 1 != 0,
            126 => r#in >> 126 & 1 != 0,
            _ => r#in >> 127 & 1 != 0,
        }
    }

    #[inline(never)]
    fn f5_test(r#in: u8, select: u8) -> bool {
        match select & 0x7 {
            0 => r#in >> 0 & 1 != 0,
            1 => r#in >> 1 & 1 != 0,
            2 => r#in >> 2 & 1 != 0,
            3 => r#in >> 3 & 1 != 0,
            4 => r#in >> 4 & 1 != 0,
            5 => r#in >> 5 & 1 != 0,
            6 => r#in >> 6 & 1 != 0,
            _ => r#in >> 7 & 1 != 0,
        }
    }

    holds!(f1_test, f2_test, f3_test, f4_test, f5_test => [Verilog]);
};

/// `asicworld/code_hdl_models_mux_2to1_gates.v`, `mux_2to1_gates`,
/// `asicworld/code_hdl_models_mux_using_assign.v`, `mux_using_assign`,
/// `asicworld/code_hdl_models_mux_using_case.v`, `mux_using_case`,
/// `asicworld/code_hdl_models_mux_using_if.v`, `mux_using_if`, and
/// `asicworld/code_verilog_tutorial_mux_21.v`, `mux_21`: the two-way select
/// written with the primitives `not`, `and` and `or` over the implicit wires
/// `inv_sel`, `asel` and `bsel`, with `?:`, with a `case` over `sel` in the
/// named block `MUX`, and with `if`. Yosys synthesizes each module and the
/// netlist simulates as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn mux_2to1_gates(a: bool, b: bool, sel: bool) -> bool {
        let inv_sel = !sel;
        let asel = a & inv_sel;
        let bsel = b & sel;
        asel | bsel
    }

    #[inline(never)]
    fn mux_using_assign(din_0: bool, din_1: bool, sel: bool) -> bool {
        if sel { din_1 } else { din_0 }
    }

    #[inline(never)]
    fn mux_using_case(din_0: bool, din_1: bool, sel: bool) -> bool {
        match sel {
            false => din_0,
            true => din_1,
        }
    }

    #[inline(never)]
    fn mux_using_if(din_0: bool, din_1: bool, sel: bool) -> bool {
        if !sel { din_0 } else { din_1 }
    }

    #[inline(never)]
    fn mux_21(a: bool, b: bool, sel: bool) -> bool {
        if sel { b } else { a }
    }

    holds!(
        mux_2to1_gates,
        mux_using_assign,
        mux_using_case,
        mux_using_if,
        mux_21
        => [Verilog]
    );
};

/// `asicworld/code_hdl_models_decoder_using_assign.v`,
/// `decoder_using_assign`, `asicworld/code_hdl_models_decoder_using_case.v`,
/// `decoder_using_case`, `asicworld/code_verilog_tutorial_decoder.v`,
/// `decoder`, and `asicworld/code_verilog_tutorial_decoder_always.v`,
/// `decoder_always`: the decoders of 4 bits into 16 under `enable`, as `1 <<
/// binary_in` (32 bits wide, cut to 16) and as a `case` of sixteen items, and
/// of 3 bits into 8, as a chain of `?:` and as a `case` whose item `3'b000`
/// stays out, so `0` keeps the value the process writes first, and whose
/// items `3'b101` to `3'b111` answer `8'b0001_0000`, `8'b0100_0000` and
/// `8'b1000_0000`. Yosys synthesizes each module and the netlist simulates as
/// the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn decoder_using_assign(binary_in: u8, enable: bool) -> u16 {
        if enable {
            1_u32.wrapping_shl(u32::from(binary_in & 0xF)) as u16
        } else {
            0
        }
    }

    #[inline(never)]
    fn decoder_using_case(binary_in: u8, enable: bool) -> u16 {
        let mut decoder_out = 0;
        if enable {
            decoder_out = match binary_in & 0xF {
                0x0 => 0x0001,
                0x1 => 0x0002,
                0x2 => 0x0004,
                0x3 => 0x0008,
                0x4 => 0x0010,
                0x5 => 0x0020,
                0x6 => 0x0040,
                0x7 => 0x0080,
                0x8 => 0x0100,
                0x9 => 0x0200,
                0xA => 0x0400,
                0xB => 0x0800,
                0xC => 0x1000,
                0xD => 0x2000,
                0xE => 0x4000,
                _ => 0x8000,
            };
        }
        decoder_out
    }

    #[inline(never)]
    fn decoder(r#in: u8) -> u8 {
        let r#in = r#in & 7;
        if r#in == 0b000 {
            0b0000_0001
        } else if r#in == 0b001 {
            0b0000_0010
        } else if r#in == 0b010 {
            0b0000_0100
        } else if r#in == 0b011 {
            0b0000_1000
        } else if r#in == 0b100 {
            0b0001_0000
        } else if r#in == 0b101 {
            0b0010_0000
        } else if r#in == 0b110 {
            0b0100_0000
        } else if r#in == 0b111 {
            0b1000_0000
        } else {
            0x00
        }
    }

    #[inline(never)]
    fn decoder_always(r#in: u8) -> u8 {
        let mut out = 0;
        match r#in & 7 {
            0b001 => out = 0b0000_0001,
            0b010 => out = 0b0000_0010,
            0b011 => out = 0b0000_0100,
            0b100 => out = 0b0000_1000,
            0b101 => out = 0b0001_0000,
            0b110 => out = 0b0100_0000,
            0b111 => out = 0b1000_0000,
            _ => {}
        }
        out
    }

    holds!(
        decoder_using_assign,
        decoder_using_case,
        decoder,
        decoder_always
        => [Verilog]
    );
};

/// `asicworld/code_hdl_models_encoder_using_case.v`, `encoder_using_case`,
/// `asicworld/code_hdl_models_encoder_using_if.v`, `encoder_using_if`, and
/// `asicworld/code_hdl_models_pri_encoder_using_assign.v`,
/// `pri_encoder_using_assign`: the encoders of a one-hot 16-bit
/// `encoder_in` into 4 bits under `enable`, as a `case` of fifteen items, as
/// fifteen `if` statements in a row, each overriding the last, and as a
/// chain of `?:` over comparisons with constants of `x` bits
/// (`16'bxxxx_xxxx_xxxx_xxx1`), whose `x` bits read as zero, so each
/// comparison reads the one-hot value of its arm. Yosys synthesizes each
/// module and the netlist simulates as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn encoder_using_case(encoder_in: u16, enable: bool) -> u8 {
        let mut binary_out = 0;
        if enable {
            match encoder_in {
                0x0002 => binary_out = 1,
                0x0004 => binary_out = 2,
                0x0008 => binary_out = 3,
                0x0010 => binary_out = 4,
                0x0020 => binary_out = 5,
                0x0040 => binary_out = 6,
                0x0080 => binary_out = 7,
                0x0100 => binary_out = 8,
                0x0200 => binary_out = 9,
                0x0400 => binary_out = 10,
                0x0800 => binary_out = 11,
                0x1000 => binary_out = 12,
                0x2000 => binary_out = 13,
                0x4000 => binary_out = 14,
                0x8000 => binary_out = 15,
                _ => {}
            }
        }
        binary_out
    }

    #[inline(never)]
    fn encoder_using_if(encoder_in: u16, enable: bool) -> u8 {
        let mut binary_out = 0;
        if enable {
            if encoder_in == 0x0002 {
                binary_out = 1;
            }
            if encoder_in == 0x0004 {
                binary_out = 2;
            }
            if encoder_in == 0x0008 {
                binary_out = 3;
            }
            if encoder_in == 0x0010 {
                binary_out = 4;
            }
            if encoder_in == 0x0020 {
                binary_out = 5;
            }
            if encoder_in == 0x0040 {
                binary_out = 6;
            }
            if encoder_in == 0x0080 {
                binary_out = 7;
            }
            if encoder_in == 0x0100 {
                binary_out = 8;
            }
            if encoder_in == 0x0200 {
                binary_out = 9;
            }
            if encoder_in == 0x0400 {
                binary_out = 10;
            }
            if encoder_in == 0x0800 {
                binary_out = 11;
            }
            if encoder_in == 0x1000 {
                binary_out = 12;
            }
            if encoder_in == 0x2000 {
                binary_out = 13;
            }
            if encoder_in == 0x4000 {
                binary_out = 14;
            }
            if encoder_in == 0x8000 {
                binary_out = 15;
            }
        }
        binary_out
    }

    #[inline(never)]
    fn pri_encoder_using_assign(encoder_in: u16, enable: bool) -> u8 {
        if !enable {
            0
        } else if encoder_in == 0b0000_0000_0000_0001 {
            0
        } else if encoder_in == 0b0000_0000_0000_0010 {
            1
        } else if encoder_in == 0b0000_0000_0000_0100 {
            2
        } else if encoder_in == 0b0000_0000_0000_1000 {
            3
        } else if encoder_in == 0b0000_0000_0001_0000 {
            4
        } else if encoder_in == 0b0000_0000_0010_0000 {
            5
        } else if encoder_in == 0b0000_0000_0100_0000 {
            6
        } else if encoder_in == 0b0000_0000_1000_0000 {
            7
        } else if encoder_in == 0b0000_0001_0000_0000 {
            8
        } else if encoder_in == 0b0000_0010_0000_0000 {
            9
        } else if encoder_in == 0b0000_0100_0000_0000 {
            10
        } else if encoder_in == 0b0000_1000_0000_0000 {
            11
        } else if encoder_in == 0b0001_0000_0000_0000 {
            12
        } else if encoder_in == 0b0010_0000_0000_0000 {
            13
        } else if encoder_in == 0b0100_0000_0000_0000 {
            14
        } else {
            15
        }
    }

    holds!(
        encoder_using_case,
        encoder_using_if,
        pri_encoder_using_assign
        => [Verilog]
    );
};

/// `asicworld/code_hdl_models_rom_using_case.v`, `rom_using_case`: a ROM of
/// sixteen bytes written as a `case` over `address` in a process whose
/// sensitivity list names `ce`, `read_en` and `address` and whose body reads
/// `address` alone. Yosys synthesizes the module and the netlist simulates
/// as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn rom_using_case(address: u8, _read_en: bool, _ce: bool) -> u8 {
        match address & 0xF {
            0 => 10,
            1 => 55,
            2 => 244,
            3 => 0,
            4 => 1,
            5 => 0xff,
            6 => 0x11,
            7 => 0x1,
            8 => 0x10,
            9 => 0x0,
            10 => 0x10,
            11 => 0x15,
            12 => 0x60,
            13 => 0x90,
            14 => 0x70,
            _ => 0x90,
        }
    }

    holds!(rom_using_case => [Verilog]);
};

/// `proc/bug5572.ys` (YosysHQ/yosys issue 5572), the RTLIL design `top`: a
/// process switches on the undriven `sig[0]` with the empty cases `1'0` and
/// `1'1` and a default case that assigns `val[0] = 1'1`, which stands beyond
/// both values of one bit; `proc_rmdead` and `proc_clean` remove the process
/// (`select -assert-none p:*`): the design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let sig = false;
        let mut val = false;
        match sig {
            false => {}
            true => {}
            #[expect(
                unreachable_patterns,
                reason = "the default case stands last"
            )]
            _ => val = true,
        }
        let _ = val;
    }

    holds!(top => [Verilog]);
};

/// `proc/clean_undef_case.ys`, the RTLIL designs `a` and `b`: `a` switches
/// on the constant `3'001` over the cases `3'--1`, `3'-1-` and `3'1--`,
/// whose `-` bits match every bit, and `b` switches on `3'--1` over the cases
/// `3'001`, `3'010` and `3'100`, each case assigning its value to the one bit
/// of `w`; two runs of `proc_clean` keep one process in each module
/// (`select -assert-count 1 a/p:*`, `1 b/p:*`): each design holds.
const _: () = {
    #[inline(never)]
    fn a() -> bool {
        let selector = 0b001_u8;
        let mut w = false;
        if selector & 0b001 == 0b001 {
            w = 0b001 & 1 != 0;
        } else if selector & 0b010 == 0b010 {
            w = 0b010 & 1 != 0;
        } else if selector & 0b100 == 0b100 {
            w = 0b100 & 1 != 0;
        }
        w
    }

    #[inline(never)]
    fn b() -> bool {
        let selector = 0b001_u8;
        let mut w = false;
        match selector {
            0b001 => w = 0b001 & 1 != 0,
            0b010 => w = 0b010 & 1 != 0,
            0b100 => w = 0b100 & 1 != 0,
            _ => {}
        }
        w
    }

    holds!(a, b => [Verilog]);
};

/// `verilog/bug5572.ys` (YosysHQ/yosys issue 5572), the RTLIL design `top`:
/// a process holds a `full_case` switch on `sig` with zero cases;
/// `write_verilog` writes it and `read_verilog` reads the written design
/// back: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let _sig = false;
        let _val = false;
    }

    holds!(top => [Verilog]);
};

/// `verilog/assign_to_reg.ys` (YosysHQ/yosys issue 2035), the RTLIL design
/// `top`: the process assigns `r_on[1:0] = 2'00`, then `2'11`, then
/// `r_on[1] = 1'0` under `halfbrite[0]`; `proc_prune`, `write_verilog` and a
/// second `read_verilog` under `logger -expect-no-warnings` read the
/// written design back with zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn top(halfbrite: bool) -> u8 {
        let _first = 0b00_u8;
        let mut r_on = 0b11_u8;
        if halfbrite {
            r_on &= !0b10;
        }
        r_on
    }

    holds!(top => [Verilog]);
};

/// `verilog/roundtrip_proc.ys`, its first design `top`: the `casez
/// ({c, b, a})` over `3'b??1`, `3'b?1?` and `3'b1??` answering 0, 1 and 2
/// and the default 3, which `write_verilog` writes as a chain of `if` and
/// `else if`; `miter -equiv -flatten -make_assert gold gate miter` and `sat
/// -prove-asserts -verify` prove the written design equal to the source:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn gold(a: bool, b: bool, c: bool) -> u8 {
        let selector = u8::from(c) << 2 | u8::from(b) << 1 | u8::from(a);
        if selector & 0b001 == 0b001 {
            0
        } else if selector & 0b010 == 0b010 {
            1
        } else if selector & 0b100 == 0b100 {
            2
        } else {
            3
        }
    }

    #[inline(never)]
    fn gate(a: bool, b: bool, c: bool) -> u8 {
        if a {
            0
        } else if b {
            1
        } else if c {
            2
        } else {
            3
        }
    }

    #[inline(never)]
    fn roundtrip_proc(a: bool, b: bool, c: bool) {
        asserted(gold(a, b, c) == gate(a, b, c));
    }

    holds!(roundtrip_proc => [Verilog]);
};

/// `verilog/roundtrip_proc.ys`, its second design `top`: `out <= 0`, then
/// `out <= 1` under `a` and `b`, and `out <= 2` or 3 by `c` where `a` is
/// low; `proc_clean`, `write_verilog` and the miter of the written design
/// against the source under `sat -prove-asserts -verify` prove the two
/// equal: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(a: bool, b: bool, c: bool) -> u8 {
        let mut out = 0;
        if a {
            if b {
                out = 1;
            }
        } else if c {
            out = 2;
        } else {
            out = 3;
        }
        out
    }

    #[inline(never)]
    fn gate(a: bool, b: bool, c: bool) -> u8 {
        match (a, b, c) {
            (true, true, _) => 1,
            (true, false, _) => 0,
            (false, _, true) => 2,
            (false, _, false) => 3,
        }
    }

    #[inline(never)]
    fn roundtrip_proc(a: bool, b: bool, c: bool) {
        asserted(gold(a, b, c) == gate(a, b, c));
    }

    holds!(roundtrip_proc => [Verilog]);
};

/// `verific/case.ys`, the design `top` of `verific/case.sv`: on `posedge
/// clk`, `o` takes `2'b01` for `currentstate` `5'd1`, `5'd2` and `5'd3`,
/// `2'b10` for `5'd4`, `2'b11` for `5'd5`, `5'd6` and `5'd7`, and `2'b00` by
/// default, the 6-bit `currentstate` compared at 6 bits. The script reads the
/// design as `gold` under `verific -cfg db_abstract_case_statement_synthesis
/// 0` and as `gate` under `1`, and `miter -equiv -flatten -make_assert`,
/// `clk2fflogic` and `sat -set-init-zero -tempinduct -prove-asserts -verify`
/// prove the two equal: the design holds.
const _: () = {
    #[inline(always)]
    fn top(currentstate: u8) -> u8 {
        match currentstate & 0x3F {
            1 | 2 | 3 => 0b01,
            4 => 0b10,
            5 | 6 | 7 => 0b11,
            _ => 0b00,
        }
    }

    #[inline(never)]
    fn case(currentstate: u8) {
        asserted(top(currentstate) == top(currentstate));
    }

    holds!(case => [Verilog]);
};

/// `verific/range_case.ys`, the design `top` of `verific/range_case.sv`: on
/// `posedge clk`, `case (sel_w) inside` over the signed 4-bit `sel_w` sets
/// `out` to `1'b1` for `[-4:3]` and to `1'b0` for `[4:5]`, and `out` keeps
/// its value for -8 to -5, 6 and 7. The script reads the design as `gold`
/// and as `gate` under `db_abstract_case_statement_synthesis` 0 and 1, and
/// `miter -equiv`, `clk2fflogic` and `sat -set-init-zero -tempinduct
/// -prove-asserts -verify` prove the two equal: the design holds.
const _: () = {
    #[inline(always)]
    fn top(sel_w: u8, out: bool) -> bool {
        let sel_w = (sel_w << 4).cast_signed() >> 4;
        if (-4..=3).contains(&sel_w) {
            true
        } else if (4..=5).contains(&sel_w) {
            false
        } else {
            out
        }
    }

    #[inline(never)]
    fn range_case(sel_w: u8, out: bool) {
        asserted(top(sel_w, out) == top(sel_w, out));
    }

    pending!(range_case => [Verilog]);
};
