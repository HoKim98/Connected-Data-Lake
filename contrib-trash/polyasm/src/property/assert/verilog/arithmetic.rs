//! Arithmetic: the adder chains and trees `arith_tree` compresses into full
//! adders and one final adder, the `$alu` and `$macc` cells `alumacc` and
//! `maccmap` build, the multiply-accumulates, the products and quotients
//! `peepopt` folds, the lookahead carry units, and the multipliers and
//! counters built from adders, each design a run of the infix rows the
//! machine spells at the width of each expression.
//!
//! The family gathers, below `tests`:
//!
//! - `arith_tree/arith_tree_add_chains.ys`: `add3`, `add5`, `add8`, `add16`,
//!   `alu_add3`, `alu_add4`, `alu_add5`, `macc_add3`, `macc_add5`, `macc_add8`.
//! - `arith_tree/arith_tree_sub_chains.ys`: `sub_3op`, `sub_mixed`, `sub_all`,
//!   `sub_5op`, `sub_signed`, `sub_double_neg`, `macc_sub_3op`,
//!   `macc_sub_mixed2`, `macc_sub_all`, `macc_sub_signed`, `macc_sub_mixed`,
//!   `macc_const`, `macc_two`.
//! - `arith_tree/arith_tree_42.ys`: `four_op_42`, `four_op_fa`, `eight_op_42`,
//!   `sixteen_op_42`, `five_op_42`, `six_op_42`, `seven_op_42`.
//! - `arith_tree/arith_tree_negative.ys`: `add2`, `add_fanout`, `sub2`,
//!   `add_multi_const`, `add_partial`.
//! - `arith_tree/arith_tree_edge_cases.ys`: its 26 designs, `add_1bit` to
//!   `trunc_narrow_no_fold_alu`.
//! - `arith_tree/arith_tree_equiv.ys`: `equiv_add3` to `equiv_trunc_mixed`.
//! - `arith_tree/arith_tree_fma.ys`: `fma_mul_only`, `fma_mac`, `fma_dot2`,
//!   `fma_mac_sub`, `fma_disabled`, `fma_signed`.
//! - `arith_tree/arith_tree_signed_fma.ys`: `signed_mac`, `signed_mul`,
//!   `signed_dot2`, `signed_mac_sub`, `signed_mac_negprod`, `signed_mac_wide`,
//!   `signed_mac_nofma`.
//! - `arith_tree/arith_tree_signed_fma_wide.ys`: `signed_fma_wide`.
//! - `arith_tree/arith_tree_defaults.ys`: `idem_add4`, `idem_mac`,
//!   `default_smoke`, `default_narrow`.
//! - `arith_tree/arith_tree_final_adder.ys`: `final_auto_wide`,
//!   `final_auto_narrow`, `final_ripple`, `final_prefix_narrow`.
//! - `arith_tree/arith_tree_idempotent.ys`: `add8`, `macc_idempotent`.
//! - `arith_tree/arith_tree_link_shape.ys`: `rotr1`, `both`, `shiftadd`.
//! - `arith_tree/arith_tree_alu_macc_equiv.ys`: `equiv_macc_add3` to
//!   `equiv_macc_sub_all`.
//! - `arith_tree/kogge_stone_equiv.ys`: the eleven widths of
//!   `test_kogge_stone`.
//! - `alumacc/basic.ys`: its four designs `gate`.
//! - `alumacc/cmp_merge.ys`: its two designs `top`.
//! - `alumacc/macc_b_port_compat.ys`: `gold`.
//! - `alumacc/macc_infer_n_unmap.ys`: `gate`.
//! - `alumacc/macc_only.ys`: its two designs `top`.
//! - `peepopt/muldiv_c.ys`: its seventeen designs `top`.
//! - `simple/multiplier.v`: `Multiplier_flat`, `Multiplier_2D`,
//!   `RippleCarryAdder`, `FullAdder`.
//! - `simple/fiedler-cooley.v`: `up3down5`.
//!
//! Each script checks the rewrite of its pass against the design before it
//! (`equiv_opt -assert`, `miter -equiv` with `sat -verify`) or the cells it
//! leaves (`select -assert-count`), and every check passes: each design
//! holds. An input or output list longer than seven ports of one width
//! reads as an array.

use super::*;

/// `arith_tree/arith_tree_add_chains.ys`: the sums of 3, 5, 8 and 16
/// operands of 8, 12 and 16 bits written as one expression (`add3`, `add5`,
/// `add8`, `add16`), as chains of `$alu` cells (`alu_add3`, `alu_add4`,
/// `alu_add5`) and through `alumacc` (`macc_add3`, `macc_add5`,
/// `macc_add8`). `arith_tree` leaves `n - 2` full adders `$fa` and one
/// `$add` for `n` operands and removes every `$alu` and `$macc`: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn add3(a: u8, b: u8, c: u8) -> u8 {
        a.wrapping_add(b).wrapping_add(c)
    }

    #[inline(never)]
    fn add5(operands: [u16; 5]) -> u16 {
        let [a, b, c, d, e] = operands;
        let y = a
            .wrapping_add(b)
            .wrapping_add(c)
            .wrapping_add(d)
            .wrapping_add(e);
        y & 0xFFF
    }

    #[inline(never)]
    fn add8(operands: [u16; 8]) -> u16 {
        let mut y = 0_u16;
        let mut i = 0_usize;
        while i < 8 {
            y = y.wrapping_add(operands[i]);
            i = i.wrapping_add(1);
        }
        y
    }

    #[inline(never)]
    fn add16(operands: [u16; 16]) -> u16 {
        let mut y = 0_u16;
        let mut i = 0_usize;
        while i < 16 {
            y = y.wrapping_add(operands[i]);
            i = i.wrapping_add(1);
        }
        y
    }

    #[inline(never)]
    fn alu_add3(a: u8, b: u8, c: u8) -> u8 {
        let tmp = a.wrapping_add(b);
        tmp.wrapping_add(c)
    }

    #[inline(never)]
    fn alu_add4(a: u8, b: u8, c: u8, d: u8) -> u8 {
        let tmp1 = a.wrapping_add(b);
        let tmp2 = c.wrapping_add(d);
        tmp1.wrapping_add(tmp2)
    }

    #[inline(never)]
    fn alu_add5(operands: [u16; 5]) -> u16 {
        let [a, b, c, d, e] = operands;
        let tmp1 = a.wrapping_add(b) & 0xFFF;
        let tmp2 = c.wrapping_add(d) & 0xFFF;
        let tmp3 = tmp1.wrapping_add(tmp2) & 0xFFF;
        tmp3.wrapping_add(e) & 0xFFF
    }

    #[inline(never)]
    fn macc_add3(a: u8, b: u8, c: u8) -> u8 {
        add3(a, b, c)
    }

    #[inline(never)]
    fn macc_add5(operands: [u16; 5]) -> u16 {
        add5(operands)
    }

    #[inline(never)]
    fn macc_add8(operands: [u16; 8]) -> u16 {
        add8(operands)
    }

    holds!(
        add3, add5, add8, add16, alu_add3, alu_add4, alu_add5, macc_add3,
        macc_add5, macc_add8
        => [Verilog]
    );
};

/// `arith_tree/arith_tree_sub_chains.ys`: the chains of additions and
/// subtractions of 8 and 12 bits (`sub_3op`, `sub_mixed`, `sub_all`,
/// `sub_5op`), of signed 8-bit operands into a signed 10-bit sum
/// (`sub_signed`), of a difference subtracted again (`sub_double_neg`), the
/// same through `alumacc` (`macc_sub_3op`, `macc_sub_mixed2`,
/// `macc_sub_all`, `macc_sub_signed`, `macc_sub_mixed`), with the constant
/// `8'd42` (`macc_const`) and two sums in one module (`macc_two`).
/// `arith_tree` folds each chain into full adders and one `$add`, and
/// `equiv_opt -assert` proves each rewrite: each design holds.
const _: () = {
    #[inline(never)]
    fn sub_3op(a: u8, b: u8, c: u8) -> u8 {
        a.wrapping_sub(b).wrapping_add(c)
    }

    #[inline(never)]
    fn sub_mixed(a: u8, b: u8, c: u8, d: u8) -> u8 {
        a.wrapping_add(b).wrapping_sub(c).wrapping_add(d)
    }

    #[inline(never)]
    fn sub_all(a: u8, b: u8, c: u8, d: u8) -> u8 {
        a.wrapping_sub(b).wrapping_sub(c).wrapping_sub(d)
    }

    #[inline(never)]
    fn sub_5op(operands: [u16; 5]) -> u16 {
        let [a, b, c, d, e] = operands;
        a.wrapping_sub(b)
            .wrapping_add(c)
            .wrapping_sub(d)
            .wrapping_add(e)
            & 0xFFF
    }

    #[inline(never)]
    fn sub_signed(a: u8, b: u8, c: u8, d: u8) -> u16 {
        let (a, b) = (sext(u64::from(a), 8), sext(u64::from(b), 8));
        let (c, d) = (sext(u64::from(c), 8), sext(u64::from(d), 8));
        low(a.wrapping_add(b).wrapping_sub(c).wrapping_sub(d), 10) as u16
    }

    #[inline(never)]
    fn sub_double_neg(a: u8, b: u8, c: u8) -> u8 {
        let ab = a.wrapping_sub(b);
        c.wrapping_sub(ab)
    }

    #[inline(never)]
    fn macc_sub_3op(a: u8, b: u8, c: u8) -> u8 {
        sub_3op(a, b, c)
    }

    #[inline(never)]
    fn macc_sub_mixed2(a: u8, b: u8, c: u8, d: u8) -> u8 {
        sub_mixed(a, b, c, d)
    }

    #[inline(never)]
    fn macc_sub_all(a: u8, b: u8, c: u8, d: u8) -> u8 {
        sub_all(a, b, c, d)
    }

    #[inline(never)]
    fn macc_sub_signed(a: u8, b: u8, c: u8, d: u8) -> u16 {
        sub_signed(a, b, c, d)
    }

    #[inline(never)]
    fn macc_sub_mixed(a: u8, b: u8, c: u8, d: u8) -> u8 {
        sub_mixed(a, b, c, d)
    }

    #[inline(never)]
    fn macc_const(a: u8, b: u8, c: u8) -> u8 {
        a.wrapping_add(b).wrapping_add(c).wrapping_add(42)
    }

    #[inline(never)]
    fn macc_two(operands: [u8; 8]) -> (u8, u8) {
        let [a, b, c, d, e, f, g, h] = operands;
        (
            a.wrapping_add(b).wrapping_add(c).wrapping_add(d),
            e.wrapping_add(f).wrapping_add(g).wrapping_add(h),
        )
    }

    holds!(
        sub_3op,
        sub_mixed,
        sub_all,
        sub_5op,
        sub_signed,
        sub_double_neg,
        macc_sub_3op,
        macc_sub_mixed2,
        macc_sub_all,
        macc_sub_signed,
        macc_sub_mixed,
        macc_const,
        macc_two
        => [Verilog]
    );
};

/// `arith_tree/arith_tree_42.ys`: the sums of 4, 8, 16, 5, 6 and 7 operands
/// of 4 bits, which `arith_tree` compresses with 4:2 compressors where the
/// script asks for them (`four_op_42`, `eight_op_42`, `sixteen_op_42`,
/// `five_op_42`, `six_op_42`, `seven_op_42`) and with full adders otherwise
/// (`four_op_fa`), and `equiv_opt -assert` proves each tree: each design
/// holds.
const _: () = {
    #[inline(always)]
    fn sum4(operands: [u8; 16]) -> u8 {
        let mut y = 0_u8;
        let mut i = 0_usize;
        while i < 16 {
            y = y.wrapping_add(operands[i]);
            i = i.wrapping_add(1);
        }
        y & 0xF
    }

    #[inline(never)]
    fn four_op_42(a: u8, b: u8, c: u8, d: u8) -> u8 {
        sum4([a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    #[inline(never)]
    fn four_op_fa(a: u8, b: u8, c: u8, d: u8) -> u8 {
        sum4([a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    #[inline(never)]
    fn eight_op_42(operands: [u8; 8]) -> u8 {
        let [a, b, c, d, e, f, g, h] = operands;
        sum4([a, b, c, d, e, f, g, h, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    #[inline(never)]
    fn sixteen_op_42(operands: [u8; 16]) -> u8 {
        sum4(operands)
    }

    #[inline(never)]
    fn five_op_42(a: u8, b: u8, c: u8, d: u8, e: u8) -> u8 {
        sum4([a, b, c, d, e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    #[inline(never)]
    fn six_op_42(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8) -> u8 {
        sum4([a, b, c, d, e, f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    #[inline(never)]
    fn seven_op_42(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8, g: u8) -> u8 {
        sum4([a, b, c, d, e, f, g, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    holds!(
        four_op_42,
        four_op_fa,
        eight_op_42,
        sixteen_op_42,
        five_op_42,
        six_op_42,
        seven_op_42
        => [Verilog]
    );
};

/// `arith_tree/arith_tree_negative.ys`: the designs `arith_tree` leaves as
/// they stand: one addition (`add2`), a sum whose partial result drives an
/// output too (`add_fanout`, `add_partial`), one subtraction (`sub2`) and a
/// sum of constants `8'd1 + 8'd2 + 8'd3` with `x` (`add_multi_const`), each
/// checked by its `select -assert-count`: each design holds.
const _: () = {
    #[inline(never)]
    fn add2(a: u8, b: u8) -> u8 {
        a.wrapping_add(b)
    }

    #[inline(never)]
    fn add_fanout(a: u8, b: u8, c: u8) -> (u8, u8) {
        let ab = a.wrapping_add(b);
        (ab, ab.wrapping_add(c))
    }

    #[inline(never)]
    fn sub2(a: u8, b: u8) -> u8 {
        a.wrapping_sub(b)
    }

    #[inline(never)]
    fn add_multi_const(x: u8) -> u8 {
        1_u8.wrapping_add(2).wrapping_add(3).wrapping_add(x)
    }

    #[inline(never)]
    fn add_partial(a: u8, b: u8, c: u8, d: u8, e: u8) -> (u8, u8) {
        let ab = a.wrapping_add(b);
        (ab, ab.wrapping_add(c).wrapping_add(d).wrapping_add(e))
    }

    holds!(add2, add_fanout, sub2, add_multi_const, add_partial => [Verilog]);
};

/// `arith_tree/arith_tree_edge_cases.ys`: sums of one-bit operands into 2
/// and 4 bits (`add_1bit`, `add_1bit_wide`), of 8-bit operands into 32 bits
/// (`add_wide_out`), of mixed widths (`add_mixed`, `macc_mixed_width`), of
/// signed operands (`add_signed`, `macc_signed`), of one operand four times
/// (`add_repeated`), with a constant (`add_const`), two sums (`add_two`),
/// the four-tap filter `x*c0 + x1*c1 + x2*c2 + x3*c3` over a clocked delay
/// line (`fir_4tap`, `fir_4tap_macc`), one `$alu` sum, difference and
/// comparison (`alu_add2`, `alu_sub2`, `alu_compare`), a product plus one or
/// two addends with and without fused multiply-adds (`macc_mul`,
/// `macc_mul_nofma`, `macc_mul_survives`, `macc_mul_survives_nofma`), a sum
/// whose partial result fans out (`alu_fanout`), one `$macc` of two ports
/// (`macc_2port`), signed and unsigned operands together, which turn the
/// sum unsigned (`macc_mixed_sign`), four 32-bit operands (`macc_wide32`),
/// a wire (`passthrough`) and an 8-bit partial sum widened into 9 bits
/// (`trunc_narrow_no_fold`, `trunc_narrow_no_fold_alu`). Each check of the
/// script passes: each design holds.
const _: () = {
    #[inline(never)]
    fn add_1bit(a: bool, b: bool, c: bool) -> u8 {
        u8::from(a)
            .wrapping_add(u8::from(b))
            .wrapping_add(u8::from(c))
    }

    #[inline(never)]
    fn add_1bit_wide(a: bool, b: bool, c: bool, d: bool) -> u8 {
        u8::from(a)
            .wrapping_add(u8::from(b))
            .wrapping_add(u8::from(c))
            .wrapping_add(u8::from(d))
    }

    #[inline(never)]
    fn add_wide_out(a: u8, b: u8, c: u8, d: u8) -> u32 {
        u32::from(a)
            .wrapping_add(u32::from(b))
            .wrapping_add(u32::from(c))
            .wrapping_add(u32::from(d))
    }

    #[inline(never)]
    fn add_mixed(a: u8, b: u8, c: u16, d: u8) -> u16 {
        u16::from(a)
            .wrapping_add(u16::from(b & 0xF))
            .wrapping_add(c)
            .wrapping_add(u16::from(d))
    }

    #[inline(never)]
    fn add_signed(a: u8, b: u8, c: u8, d: u8) -> u16 {
        let (a, b) = (sext(u64::from(a), 8), sext(u64::from(b), 8));
        let (c, d) = (sext(u64::from(c), 8), sext(u64::from(d), 8));
        low(a.wrapping_add(b).wrapping_add(c).wrapping_add(d), 10) as u16
    }

    #[inline(never)]
    fn add_repeated(a: u8) -> u8 {
        a.wrapping_add(a).wrapping_add(a).wrapping_add(a)
    }

    #[inline(never)]
    fn add_const(a: u8, b: u8, c: u8) -> u8 {
        a.wrapping_add(b).wrapping_add(c).wrapping_add(42)
    }

    #[inline(never)]
    fn add_two(operands: [u8; 8]) -> (u8, u8) {
        let [a, b, c, d, e, f, g, h] = operands;
        (
            a.wrapping_add(b).wrapping_add(c).wrapping_add(d),
            e.wrapping_add(f).wrapping_add(g).wrapping_add(h),
        )
    }

    #[inline(always)]
    fn fir(x: u16, coefficients: [u16; 4], line: [u16; 3]) -> ([u16; 3], u32) {
        let [c0, c1, c2, c3] = coefficients;
        let (c0, c1) = (u32::from(c0), u32::from(c1));
        let (c2, c3) = (u32::from(c2), u32::from(c3));
        let [x1, x2, x3] = line;
        let sum = u32::from(x)
            .wrapping_mul(c0)
            .wrapping_add(u32::from(x1).wrapping_mul(c1))
            .wrapping_add(u32::from(x2).wrapping_mul(c2))
            .wrapping_add(u32::from(x3).wrapping_mul(c3));
        ([x, x1, x2], sum)
    }

    #[inline(never)]
    fn fir_4tap(
        x: u16,
        coefficients: [u16; 4],
        line: [u16; 3],
    ) -> ([u16; 3], u32) {
        fir(x, coefficients, line)
    }

    #[inline(never)]
    fn alu_add2(a: u8, b: u8) -> u8 {
        a.wrapping_add(b)
    }

    #[inline(never)]
    fn alu_sub2(a: u8, b: u8) -> u8 {
        a.wrapping_sub(b)
    }

    #[inline(never)]
    fn alu_compare(a: u8, b: u8) -> bool {
        a < b
    }

    #[inline(never)]
    fn macc_mul(a: u8, b: u8, c: u8) -> u16 {
        u16::from(a)
            .wrapping_mul(u16::from(b))
            .wrapping_add(u16::from(c))
    }

    #[inline(never)]
    fn macc_mul_nofma(a: u8, b: u8, c: u8) -> u16 {
        macc_mul(a, b, c)
    }

    #[inline(never)]
    fn alu_fanout(a: u8, b: u8, c: u8) -> (u8, u8) {
        let ab = a.wrapping_add(b);
        (ab, ab.wrapping_add(c))
    }

    #[inline(never)]
    fn macc_2port(a: u8, b: u8) -> u8 {
        a.wrapping_add(b)
    }

    #[inline(never)]
    fn macc_mixed_width(a: u8, b: u8, c: u16, d: u8) -> u16 {
        add_mixed(a, b, c, d)
    }

    #[inline(never)]
    fn macc_signed(a: u8, b: u8, c: u8, d: u8) -> u16 {
        add_signed(a, b, c, d)
    }

    #[inline(never)]
    fn fir_4tap_macc(
        x: u16,
        coefficients: [u16; 4],
        line: [u16; 3],
    ) -> ([u16; 3], u32) {
        fir(x, coefficients, line)
    }

    #[inline(never)]
    fn macc_mixed_sign(a: u8, b: u8, c: u8) -> u16 {
        u16::from(a)
            .wrapping_add(u16::from(b))
            .wrapping_add(u16::from(c))
            & 0x3FF
    }

    #[inline(never)]
    fn macc_wide32(a: u32, b: u32, c: u32, d: u32) -> u32 {
        a.wrapping_add(b).wrapping_add(c).wrapping_add(d)
    }

    #[inline(never)]
    fn passthrough(a: u8) -> u8 {
        a
    }

    #[inline(never)]
    fn macc_mul_survives(a: u8, b: u8, c: u8, d: u8) -> u16 {
        u16::from(a)
            .wrapping_mul(u16::from(b))
            .wrapping_add(u16::from(c))
            .wrapping_add(u16::from(d))
    }

    #[inline(never)]
    fn macc_mul_survives_nofma(a: u8, b: u8, c: u8, d: u8) -> u16 {
        macc_mul_survives(a, b, c, d)
    }

    #[inline(never)]
    fn trunc_narrow_no_fold(a: u8, b: u8, c: u8) -> u16 {
        let t = a.wrapping_add(b);
        u16::from(t).wrapping_add(u16::from(c)) & 0x1FF
    }

    #[inline(never)]
    fn trunc_narrow_no_fold_alu(a: u8, b: u8, c: u8) -> u16 {
        trunc_narrow_no_fold(a, b, c)
    }

    holds!(
        add_1bit,
        add_1bit_wide,
        add_wide_out,
        add_mixed,
        add_signed,
        add_repeated,
        add_const,
        add_two,
        fir_4tap,
        alu_add2,
        alu_sub2,
        alu_compare,
        macc_mul,
        macc_mul_nofma,
        alu_fanout,
        macc_2port,
        macc_mixed_width,
        macc_signed,
        fir_4tap_macc,
        macc_mixed_sign,
        macc_wide32,
        passthrough,
        macc_mul_survives,
        macc_mul_survives_nofma,
        trunc_narrow_no_fold,
        trunc_narrow_no_fold_alu
        => [Verilog]
    );
};

/// `arith_tree/arith_tree_equiv.ys` and
/// `arith_tree/arith_tree_alu_macc_equiv.ys`: sums and differences of 4-bit
/// operands (`equiv_add3`, `equiv_add4`, `equiv_add5`, `equiv_add8`,
/// `equiv_sub_3op`, `equiv_sub_mixed`, `equiv_sub_all`, and their
/// `equiv_macc_` forms), of signed 4-bit operands into 6 bits
/// (`equiv_signed`, `equiv_sub_signed`, `equiv_macc_signed`), of 2, 4 and 6
/// bits (`equiv_mixed`), a difference subtracted from `c` at 5 bits
/// (`equiv_double_neg`), and an 8-bit partial sum widened into 9 and 10
/// bits (`equiv_narrow_intermediate`, `equiv_trunc_mixed`). `equiv_opt
/// -assert arith_tree` proves each rewrite: each design holds.
const _: () = {
    #[inline(always)]
    fn nibble(value: u8) -> u8 {
        value & 0xF
    }

    #[inline(always)]
    fn signed4(value: u8) -> u64 {
        sext(u64::from(value), 4)
    }

    #[inline(never)]
    fn equiv_add3(a: u8, b: u8, c: u8) -> u8 {
        nibble(a.wrapping_add(b).wrapping_add(c))
    }

    #[inline(never)]
    fn equiv_add4(a: u8, b: u8, c: u8, d: u8) -> u8 {
        nibble(a.wrapping_add(b).wrapping_add(c).wrapping_add(d))
    }

    #[inline(never)]
    fn equiv_add5(a: u8, b: u8, c: u8, d: u8, e: u8) -> u8 {
        nibble(
            a.wrapping_add(b)
                .wrapping_add(c)
                .wrapping_add(d)
                .wrapping_add(e),
        )
    }

    #[inline(never)]
    fn equiv_add8(operands: [u8; 8]) -> u8 {
        let mut y = 0_u8;
        let mut i = 0_usize;
        while i < 8 {
            y = y.wrapping_add(operands[i]);
            i = i.wrapping_add(1);
        }
        nibble(y)
    }

    #[inline(never)]
    fn equiv_signed(a: u8, b: u8, c: u8, d: u8) -> u8 {
        let y = signed4(a)
            .wrapping_add(signed4(b))
            .wrapping_add(signed4(c))
            .wrapping_add(signed4(d));
        low(y, 6) as u8
    }

    #[inline(never)]
    fn equiv_mixed(a: u8, b: u8, c: u8) -> u8 {
        (a & 3).wrapping_add(b & 0xF).wrapping_add(c & 0x3F) & 0x3F
    }

    #[inline(never)]
    fn equiv_sub_3op(a: u8, b: u8, c: u8) -> u8 {
        nibble(a.wrapping_sub(b).wrapping_add(c))
    }

    #[inline(never)]
    fn equiv_sub_mixed(a: u8, b: u8, c: u8, d: u8) -> u8 {
        nibble(a.wrapping_add(b).wrapping_sub(c).wrapping_add(d))
    }

    #[inline(never)]
    fn equiv_sub_all(a: u8, b: u8, c: u8, d: u8) -> u8 {
        nibble(a.wrapping_sub(b).wrapping_sub(c).wrapping_sub(d))
    }

    #[inline(never)]
    fn equiv_sub_signed(a: u8, b: u8, c: u8, d: u8) -> u8 {
        let y = signed4(a)
            .wrapping_add(signed4(b))
            .wrapping_sub(signed4(c))
            .wrapping_sub(signed4(d));
        low(y, 6) as u8
    }

    #[inline(never)]
    fn equiv_double_neg(a: u8, b: u8, c: u8) -> u8 {
        let ab = nibble(a.wrapping_sub(b));
        nibble(c).wrapping_sub(ab) & 0x1F
    }

    #[inline(never)]
    fn equiv_narrow_intermediate(a: u8, b: u8, c: u8) -> u16 {
        let t = a.wrapping_add(b);
        u16::from(t).wrapping_add(u16::from(c)) & 0x1FF
    }

    #[inline(never)]
    fn equiv_trunc_mixed(a: u8, b: u8, c: u8, d: u8) -> u16 {
        let t = a.wrapping_add(b);
        u16::from(t)
            .wrapping_add(u16::from(c))
            .wrapping_add(u16::from(d))
            & 0x3FF
    }

    #[inline(never)]
    fn equiv_macc_add3(a: u8, b: u8, c: u8) -> u8 {
        equiv_add3(a, b, c)
    }

    #[inline(never)]
    fn equiv_macc_add4(a: u8, b: u8, c: u8, d: u8) -> u8 {
        equiv_add4(a, b, c, d)
    }

    #[inline(never)]
    fn equiv_macc_add8(operands: [u8; 8]) -> u8 {
        equiv_add8(operands)
    }

    #[inline(never)]
    fn equiv_macc_signed(a: u8, b: u8, c: u8, d: u8) -> u8 {
        equiv_signed(a, b, c, d)
    }

    #[inline(never)]
    fn equiv_macc_sub_mixed(a: u8, b: u8, c: u8, d: u8) -> u8 {
        equiv_sub_mixed(a, b, c, d)
    }

    #[inline(never)]
    fn equiv_macc_sub_all(a: u8, b: u8, c: u8, d: u8) -> u8 {
        equiv_sub_all(a, b, c, d)
    }

    holds!(
        equiv_add3,
        equiv_add4,
        equiv_add5,
        equiv_add8,
        equiv_signed,
        equiv_mixed,
        equiv_sub_3op,
        equiv_sub_mixed,
        equiv_sub_all,
        equiv_sub_signed,
        equiv_double_neg,
        equiv_narrow_intermediate,
        equiv_trunc_mixed,
        equiv_macc_add3,
        equiv_macc_add4,
        equiv_macc_add8,
        equiv_macc_signed,
        equiv_macc_sub_mixed,
        equiv_macc_sub_all
        => [Verilog]
    );
};

/// `arith_tree/arith_tree_fma.ys`, `arith_tree/arith_tree_signed_fma.ys`
/// and `arith_tree/arith_tree_defaults.ys`, the multiply-accumulates: the
/// product of two 4-bit operands at 8 bits alone, plus an 8-bit addend,
/// plus a second product and minus the addend (`fma_mul_only`, `fma_mac`,
/// `fma_dot2`, `fma_mac_sub`, `fma_disabled` under `-no-fma`, `idem_mac`),
/// the same over signed operands (`fma_signed`, `signed_mac`, `signed_mul`,
/// `signed_dot2`, `signed_mac_sub`, `signed_mac_nofma`), the addend minus
/// the product (`signed_mac_negprod`) and the signed product of 8-bit
/// operands plus a 16-bit addend (`signed_mac_wide`); and the sums of four
/// operands of 4, 16 and 15 bits (`idem_add4`, `default_smoke`,
/// `default_narrow`). `equiv_opt -assert arith_tree` proves each rewrite:
/// each design holds.
const _: () = {
    #[inline(always)]
    fn s4(value: u8) -> u64 {
        sext(u64::from(value), 4)
    }

    #[inline(always)]
    fn s8(value: u8) -> u64 {
        sext(u64::from(value), 8)
    }

    #[inline(never)]
    fn fma_mul_only(a: u8, b: u8) -> u8 {
        (a & 0xF).wrapping_mul(b & 0xF)
    }

    #[inline(never)]
    fn fma_mac(a: u8, b: u8, c: u8) -> u8 {
        (a & 0xF).wrapping_mul(b & 0xF).wrapping_add(c)
    }

    #[inline(never)]
    fn fma_dot2(a: u8, b: u8, c: u8, d: u8) -> u8 {
        (a & 0xF)
            .wrapping_mul(b & 0xF)
            .wrapping_add((c & 0xF).wrapping_mul(d & 0xF))
    }

    #[inline(never)]
    fn fma_mac_sub(a: u8, b: u8, c: u8) -> u8 {
        (a & 0xF).wrapping_mul(b & 0xF).wrapping_sub(c)
    }

    #[inline(never)]
    fn fma_disabled(a: u8, b: u8, c: u8) -> u8 {
        fma_mac(a, b, c)
    }

    #[inline(never)]
    fn idem_mac(a: u8, b: u8, c: u8) -> u8 {
        fma_mac(a, b, c)
    }

    #[inline(never)]
    fn fma_signed(a: u8, b: u8, c: u8) -> u8 {
        low(s4(a).wrapping_mul(s4(b)).wrapping_add(s8(c)), 8) as u8
    }

    #[inline(never)]
    fn signed_mac(a: u8, b: u8, c: u8) -> u8 {
        fma_signed(a, b, c)
    }

    #[inline(never)]
    fn signed_mul(a: u8, b: u8) -> u8 {
        low(s4(a).wrapping_mul(s4(b)), 8) as u8
    }

    #[inline(never)]
    fn signed_dot2(a: u8, b: u8, c: u8, d: u8) -> u8 {
        let y = s4(a)
            .wrapping_mul(s4(b))
            .wrapping_add(s4(c).wrapping_mul(s4(d)));
        low(y, 8) as u8
    }

    #[inline(never)]
    fn signed_mac_sub(a: u8, b: u8, c: u8) -> u8 {
        low(s4(a).wrapping_mul(s4(b)).wrapping_sub(s8(c)), 8) as u8
    }

    #[inline(never)]
    fn signed_mac_negprod(a: u8, b: u8, c: u8) -> u8 {
        low(s8(c).wrapping_sub(s4(a).wrapping_mul(s4(b))), 8) as u8
    }

    #[inline(never)]
    fn signed_mac_wide(a: u8, b: u8, c: u16) -> u16 {
        let c = sext(u64::from(c), 16);
        low(s8(a).wrapping_mul(s8(b)).wrapping_add(c), 16) as u16
    }

    #[inline(never)]
    fn signed_mac_nofma(a: u8, b: u8, c: u8) -> u8 {
        fma_signed(a, b, c)
    }

    #[inline(never)]
    fn idem_add4(a: u8, b: u8, c: u8, d: u8) -> u8 {
        a.wrapping_add(b).wrapping_add(c).wrapping_add(d) & 0xF
    }

    #[inline(never)]
    fn default_smoke(a: u16, b: u16, c: u16, d: u16) -> u16 {
        a.wrapping_add(b).wrapping_add(c).wrapping_add(d)
    }

    #[inline(never)]
    fn default_narrow(a: u16, b: u16, c: u16, d: u16) -> u16 {
        a.wrapping_add(b).wrapping_add(c).wrapping_add(d) & 0x7FFF
    }

    holds!(
        fma_mul_only,
        fma_mac,
        fma_dot2,
        fma_mac_sub,
        fma_disabled,
        idem_mac,
        fma_signed,
        signed_mac,
        signed_mul,
        signed_dot2,
        signed_mac_sub,
        signed_mac_negprod,
        signed_mac_wide,
        signed_mac_nofma,
        idem_add4,
        default_smoke,
        default_narrow
        => [Verilog]
    );
};

/// `arith_tree/arith_tree_signed_fma_wide.ys`, `signed_fma_wide`: the
/// signed 4-bit `a` and `b` extended by replication into 20 bits and scaled
/// by `24'sd3` and `-24'sd2` at the 24 bits of the constants, truncated to
/// the 20 bits of `p0` and `p1`, give `y_add = p0 + p1`, and `y_sub = c - a *
/// b` extends the product into the 20 bits of `c`. `miter -equiv` and `sat
/// -verify -prove-asserts -show-ports miter` prove the rewrite: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn signed_fma_wide(a: u8, b: u8, c: u32) -> (u32, u32) {
        let sa = low(sext(u64::from(a), 4), 20);
        let sb = low(sext(u64::from(b), 4), 20);
        let p0 = low(sext(sa, 20).wrapping_mul(3), 20);
        let p1 = low(sext(sb, 20).wrapping_mul(2_u64.wrapping_neg()), 20);
        let y_add = low(p0.wrapping_add(p1), 20);
        let product = sext(u64::from(a), 4).wrapping_mul(sext(u64::from(b), 4));
        let y_sub = low(sext(u64::from(c), 20).wrapping_sub(product), 20);
        (y_add as u32, y_sub as u32)
    }

    holds!(signed_fma_wide => [Verilog]);
};

/// `arith_tree/arith_tree_final_adder.ys`,
/// `arith_tree/arith_tree_idempotent.ys` and `arith_tree/arith_tree_link_shape.
/// ys`: the sums of four operands of 32 and 8 bits under the final adders
/// `-final auto`, ripple and `-final prefix` (`final_auto_wide`,
/// `final_auto_narrow`, `final_ripple`, `final_prefix_narrow`); the sums of
/// eight 16-bit operands that a second `arith_tree` leaves as they stand
/// (`add8`, `macc_idempotent`); and the sums whose partial result rotates
/// (`rotr1`, `{c[0], c[3:1]} + d`), doubles (`both`) or adds its own shift
/// (`shiftadd`, `u + {u[4:0], 3'b000} + d`). `equiv_opt -assert arith_tree`
/// proves each rewrite: each design holds.
const _: () = {
    #[inline(never)]
    fn final_auto_wide(a: u32, b: u32, c: u32, d: u32) -> u32 {
        a.wrapping_add(b).wrapping_add(c).wrapping_add(d)
    }

    #[inline(never)]
    fn final_auto_narrow(a: u8, b: u8, c: u8, d: u8) -> u8 {
        a.wrapping_add(b).wrapping_add(c).wrapping_add(d)
    }

    #[inline(never)]
    fn final_ripple(a: u32, b: u32, c: u32, d: u32) -> u32 {
        final_auto_wide(a, b, c, d)
    }

    #[inline(never)]
    fn final_prefix_narrow(a: u8, b: u8, c: u8, d: u8) -> u8 {
        final_auto_narrow(a, b, c, d)
    }

    #[inline(never)]
    fn add8(operands: [u16; 8]) -> u16 {
        let mut y = 0_u16;
        let mut i = 0_usize;
        while i < 8 {
            y = y.wrapping_add(operands[i]);
            i = i.wrapping_add(1);
        }
        y
    }

    #[inline(never)]
    fn macc_idempotent(operands: [u16; 8]) -> u16 {
        add8(operands)
    }

    #[inline(never)]
    fn rotr1(a: u8, b: u8, d: u8) -> u8 {
        let c = a.wrapping_add(b) & 0xF;
        let rotated = (c & 1) << 3 | c >> 1;
        rotated.wrapping_add(d) & 0xF
    }

    #[inline(never)]
    fn both(a: u8, b: u8, d: u8) -> u8 {
        let v = a.wrapping_add(b) & 0xF;
        let w = v.wrapping_add(v) & 0xF;
        w.wrapping_add(d) & 0xF
    }

    #[inline(never)]
    fn shiftadd(a: u8, b: u8, d: u8) -> u8 {
        let u = a.wrapping_add(b);
        u.wrapping_add((u & 0x1F) << 3).wrapping_add(d)
    }

    holds!(
        final_auto_wide,
        final_auto_narrow,
        final_ripple,
        final_prefix_narrow,
        add8,
        macc_idempotent,
        rotr1,
        both,
        shiftadd
        => [Verilog]
    );
};

/// `arith_tree/kogge_stone_equiv.ys`: for the widths 1, 2, 3, 4, 5, 7, 8,
/// 16, 17, 32 and 33, the lookahead carry unit `$lcu` of
/// `techlibs/common/choices/kogge-stone.v` folds `g[0] = g[0] | (p[0] &
/// CI)` and then, for `i` below `$clog2(WIDTH)`, combines each `g[j]` and
/// `p[j]` with the bits `2**i` below it, and `test_kogge_stone` builds the
/// same unit from `CompressorTree::emit_kogge_stone()`; both answer the
/// ripple carries `CO[j] = G[j] | P[j] & CO[j-1]`. `miter -equiv -flatten
/// -make_outputs gold gate miter` and `sat -verify -prove trigger 0 miter`
/// prove each width: the design holds.
const _: () = {
    const WIDTHS: [u32; 11] = [1, 2, 3, 4, 5, 7, 8, 16, 17, 32, 33];

    #[inline(always)]
    fn clog2(value: u32) -> u32 {
        u32::BITS - value.wrapping_sub(1).leading_zeros()
    }

    #[inline(always)]
    fn kogge_stone(width: u32, p: u64, g: u64, ci: bool) -> u64 {
        let mut p = low(p, width);
        let mut g = low(g, width);
        g |= p & u64::from(ci) & 1;
        let mut i = 0_u32;
        while i < clog2(width) {
            let span = 1_u32.wrapping_shl(i);
            let mut j = width.wrapping_sub(1);
            while j >= span {
                let below = j.wrapping_sub(span);
                let gj = g.wrapping_shr(j) & 1;
                let pj = p.wrapping_shr(j) & 1;
                let gb = g.wrapping_shr(below) & 1;
                let pb = p.wrapping_shr(below) & 1;
                g = (g & !1_u64.wrapping_shl(j))
                    | (gj | pj & gb).wrapping_shl(j);
                p = (p & !1_u64.wrapping_shl(j)) | (pj & pb).wrapping_shl(j);
                j = j.wrapping_sub(1);
            }
            i = i.wrapping_add(1);
        }
        g
    }

    #[inline(always)]
    fn ripple(width: u32, p: u64, g: u64, ci: bool) -> u64 {
        let mut co = 0_u64;
        let mut carry = u64::from(ci);
        let mut j = 0_u32;
        while j < width {
            carry = (g.wrapping_shr(j) & 1) | (p.wrapping_shr(j) & 1) & carry;
            co |= carry.wrapping_shl(j);
            j = j.wrapping_add(1);
        }
        co
    }

    #[inline(never)]
    fn kogge_stone_equiv(p: u64, g: u64, ci: bool) {
        let mut k = 0_usize;
        while k < WIDTHS.len() {
            let width = WIDTHS[k];
            asserted(kogge_stone(width, p, g, ci) == ripple(width, p, g, ci));
            k = k.wrapping_add(1);
        }
    }

    holds!(kogge_stone_equiv => [Verilog]);
};

/// `alumacc/basic.ys` and `alumacc/macc_infer_n_unmap.ys`, the design `gate`
/// of the signed product `ab1 = a1 * b1` at 4 bits plus `a2*b2 + c + d + 1`,
/// which the unsigned `a2*b2` turns unsigned, and
/// `alumacc/macc_b_port_compat.ys`, the same design as `gold` against a `$macc`
/// cell of its `B` port written in RTLIL. `equiv_opt -assert alumacc`,
/// `maccmap` and `maccmap -unmap`, and `equiv_make`, `equiv_induct` and
/// `equiv_status -assert` prove each map: each design holds.
const _: () = {
    #[inline(always)]
    fn macc(signed: (u8, u8), unsigned: (u8, u8), c: bool, d: bool) -> u8 {
        let (a1, b1) = signed;
        let (a2, b2) = unsigned;
        let ab1 = low(
            sext(u64::from(a1), 3).wrapping_mul(sext(u64::from(b1), 3)),
            4,
        );
        let a2b2 = u64::from(a2 & 3).wrapping_mul(u64::from(b2 & 0xF));
        let y = ab1
            .wrapping_add(a2b2)
            .wrapping_add(u64::from(c))
            .wrapping_add(u64::from(d))
            .wrapping_add(1);
        low(y, 4) as u8
    }

    #[inline(never)]
    fn gate(signed: (u8, u8), unsigned: (u8, u8), c: bool, d: bool) -> u8 {
        macc(signed, unsigned, c, d)
    }

    #[inline(never)]
    fn gold(signed: (u8, u8), unsigned: (u8, u8), c: bool, d: bool) -> u8 {
        macc(signed, unsigned, c, d)
    }

    holds!(gate, gold => [Verilog]);
};

/// `alumacc/basic.ys`, its second design `gate`: the signed product of the
/// 3-bit `a1` and the 2-bit `b1` at the 4 bits of `y`; `equiv_opt -assert`
/// proves `alumacc`, `maccmap` and `maccmap -unmap`: the design holds.
const _: () = {
    #[inline(never)]
    fn gate(a1: u8, b1: u8) -> u8 {
        low(
            sext(u64::from(a1), 3).wrapping_mul(sext(u64::from(b1), 2)),
            4,
        ) as u8
    }

    holds!(gate => [Verilog]);
};

/// `alumacc/basic.ys`, its third design `gate`: the unsigned product of the
/// 3-bit `a` and the 2-bit `b` at the 4 bits of `y`; `equiv_opt -assert`
/// proves each map: the design holds.
const _: () = {
    #[inline(never)]
    fn gate(a: u8, b: u8) -> u8 {
        (a & 7).wrapping_mul(b & 3) & 0xF
    }

    holds!(gate => [Verilog]);
};

/// `alumacc/basic.ys`, its fourth design `gate`: `a * b - c` at the 4 bits
/// of `y`; `equiv_opt -assert` proves each map: the design holds.
const _: () = {
    #[inline(never)]
    fn gate(a: u8, b: u8, c: u8) -> u8 {
        (a & 7).wrapping_mul(b & 3).wrapping_sub(c & 3) & 0xF
    }

    holds!(gate => [Verilog]);
};

/// `alumacc/cmp_merge.ys`, its first design `top`: the eight comparisons of
/// the 8-bit `ra` and `rb`, unsigned and through `$signed`, which `alumacc`
/// merges into one `$alu` (`select -assert-count 1 t:$alu`), and `equiv_opt
/// -assert alumacc` proves the merge: the design holds.
const _: () = {
    #[inline(never)]
    fn top(ra: u8, rb: u8) -> [bool; 8] {
        let (sa, sb) = (ra.cast_signed(), rb.cast_signed());
        [
            ra > rb,
            sa > sb,
            ra < rb,
            sa < sb,
            ra >= rb,
            ra == rb,
            sa == sb,
            ra != rb,
        ]
    }

    holds!(top => [Verilog]);
};

/// `alumacc/cmp_merge.ys`, its second design `top`: the signed 1-bit `a`
/// and `b` subtract through `$unsigned` into the 2 bits of `y`, and `x = a
/// > b` compares their signed values; `equiv_opt -assert alumacc` proves the
/// map: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> (bool, u8) {
        let y = u8::from(a).wrapping_sub(u8::from(b)) & 3;
        let x = i8::from(a).wrapping_neg() > i8::from(b).wrapping_neg();
        (x, y)
    }

    holds!(top => [Verilog]);
};

/// `alumacc/macc_only.ys`, its first design `top`: the signed `a*b + c*d +
/// e` at 16 bits, which `alumacc -macc_only` builds as one `$macc_v2`, beside
/// the sum `p + q` at 9 bits and the comparison `p < q`, which stay `$add`
/// and `$lt`; `miter -equiv` and `sat -verify -prove-asserts` prove the map:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top(products: [u8; 4], e: u16, p: u8, q: u8) -> (u16, u16, bool) {
        let [a, b, c, d] = products;
        let (a, b) = (sext(u64::from(a), 8), sext(u64::from(b), 8));
        let (c, d) = (sext(u64::from(c), 8), sext(u64::from(d), 8));
        let y = a
            .wrapping_mul(b)
            .wrapping_add(c.wrapping_mul(d))
            .wrapping_add(sext(u64::from(e), 16));
        let s = u16::from(p).wrapping_add(u16::from(q)) & 0x1FF;
        (low(y, 16) as u16, s, p < q)
    }

    holds!(top => [Verilog]);
};

/// `alumacc/macc_only.ys`, its second design `top`: the partial sum `t =
/// a*b + c*d`, kept on the wire `probe`, plus `e`; `alumacc -macc_only`
/// leaves two `$mul` cells feeding the `$add` cells the script selects: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(products: [u8; 4], e: u16) -> u16 {
        let [a, b, c, d] = products;
        let (a, b) = (sext(u64::from(a), 8), sext(u64::from(b), 8));
        let (c, d) = (sext(u64::from(c), 8), sext(u64::from(d), 8));
        let t = low(a.wrapping_mul(b).wrapping_add(c.wrapping_mul(d)), 16);
        let probe = t;
        low(probe.wrapping_add(u64::from(e)), 16) as u16
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its first design `top`: `(a * 16'd5140) / (257 *
/// 2)` over the 12-bit `a` at 32 bits, which `peepopt` folds into one
/// product by 10 (`select -assert-count 0 t:$div`); `equiv_opt -assert
/// peepopt` proves the fold: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16) -> u16 {
        let y = u32::from(a & 0xFFF).wrapping_mul(5140) / (257 * 2);
        (y & 0xFFF) as u16
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its second design `top`: the 29-bit `tmp = a *
/// 16'd5140` of the signed 12-bit `a`, which the unsigned constant turns
/// unsigned, its top bit `probe` and `tmp[27:0] / (257 * 2)`, which keeps
/// its `$div` (`select -assert-any t:$div`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16) -> (u32, bool) {
        let tmp = low(u64::from(a & 0xFFF).wrapping_mul(5140), 29);
        let probe = tmp >> 28 & 1 != 0;
        let y = low(tmp, 28) / (257 * 2);
        (y as u32, probe)
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its third design `top`: the signed 8-bit `mul = a *
/// 4'sd6` of the 4-bit `a` divided by `8'sd3`, which `peepopt` folds into one
/// product by 2 (`select -assert-count 0 t:$div`); `equiv_opt -assert peepopt`
/// proves the rewrite: the design holds.
const _: () = {
    #[inline(always)]
    fn product(a: u8, factor: i8, width: u32) -> i8 {
        let mul = sext(u64::from(a), 4)
            .wrapping_mul(i64::from(factor).cast_unsigned());
        sext(low(mul, width), width) as i8
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        (product(a, 6, 8) / 3).cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its fourth design `top`: the same with the operands
/// swapped, `mul = 4'sd6 * a`, divided by `8'sd3`; `equiv_opt -assert peepopt`
/// proves the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> u8 {
        let mul = sext(u64::from(6_u8), 4).wrapping_mul(sext(u64::from(a), 4));
        (sext(low(mul, 8), 8) as i8 / 3).cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its fifth design `top`: `mul = a * 4'sd6` divided by
/// `8'sd6`; `equiv_opt -assert peepopt` proves the rewrite: the design holds.
const _: () = {
    #[inline(always)]
    fn product(a: u8, factor: i8, width: u32) -> i8 {
        let mul = sext(u64::from(a), 4)
            .wrapping_mul(i64::from(factor).cast_unsigned());
        sext(low(mul, width), width) as i8
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        (product(a, 6, 8) / 6).cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its sixth design `top`: `mul = a * -4'sd6` divided by
/// `8'sd3`; `equiv_opt -assert peepopt` proves the rewrite: the design holds.
const _: () = {
    #[inline(always)]
    fn product(a: u8, factor: i8, width: u32) -> i8 {
        let mul = sext(u64::from(a), 4)
            .wrapping_mul(i64::from(factor).cast_unsigned());
        sext(low(mul, width), width) as i8
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        (product(a, -6, 8) / 3).cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its seventh design `top`: `mul = a * 4'sd6` divided
/// by `-8'sd3`; `equiv_opt -assert peepopt` proves the rewrite: the design
/// holds.
const _: () = {
    #[inline(always)]
    fn product(a: u8, factor: i8, width: u32) -> i8 {
        let mul = sext(u64::from(a), 4)
            .wrapping_mul(i64::from(factor).cast_unsigned());
        sext(low(mul, width), width) as i8
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        (product(a, 6, 8) / -3).cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its eighth design `top`: `mul = a * 4'sd3` divided by
/// `8'sd2`, which keeps its `$div`; `equiv_opt -assert peepopt` proves the
/// rewrite: the design holds.
const _: () = {
    #[inline(always)]
    fn product(a: u8, factor: i8, width: u32) -> i8 {
        let mul = sext(u64::from(a), 4)
            .wrapping_mul(i64::from(factor).cast_unsigned());
        sext(low(mul, width), width) as i8
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        (product(a, 3, 8) / 2).cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its ninth design `top`: `mul = a * 4'sd6` divided by
/// `8'sd3`, `mul` driving the second output `z`; `equiv_opt -assert peepopt`
/// proves the rewrite: the design holds.
const _: () = {
    #[inline(always)]
    fn product(a: u8, factor: i8, width: u32) -> i8 {
        let mul = sext(u64::from(a), 4)
            .wrapping_mul(i64::from(factor).cast_unsigned());
        sext(low(mul, width), width) as i8
    }

    #[inline(never)]
    fn top(a: u8) -> (u8, u8) {
        let mul = product(a, 6, 8);
        ((mul / 3).cast_unsigned(), mul.cast_unsigned())
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its tenth design `top`: `mul = a * 4'sd4` divided by
/// `8'sd0`, the quotient `x`; `equiv_opt -assert peepopt` proves the rewrite:
/// the design holds.
const _: () = {
    #[inline(always)]
    fn product(a: u8, factor: i8, width: u32) -> i8 {
        let mul = sext(u64::from(a), 4)
            .wrapping_mul(i64::from(factor).cast_unsigned());
        sext(low(mul, width), width) as i8
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        product(a, 4, 8).checked_div(0).unwrap_or(0).cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its eleventh design `top`: `mul = a * 4'sd6` held in
/// 6 bits, divided by `8'sd3`; `equiv_opt -assert peepopt` proves the rewrite:
/// the design holds.
const _: () = {
    #[inline(always)]
    fn product(a: u8, factor: i8, width: u32) -> i8 {
        let mul = sext(u64::from(a), 4)
            .wrapping_mul(i64::from(factor).cast_unsigned());
        sext(low(mul, width), width) as i8
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        (product(a, 6, 6) / 3).cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its twelfth design `top`: `mul = a * 4'sd6` held in 7
/// bits, divided by `8'sd3`; `equiv_opt -assert peepopt` proves the rewrite:
/// the design holds.
const _: () = {
    #[inline(always)]
    fn product(a: u8, factor: i8, width: u32) -> i8 {
        let mul = sext(u64::from(a), 4)
            .wrapping_mul(i64::from(factor).cast_unsigned());
        sext(low(mul, width), width) as i8
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        (product(a, 6, 7) / 3).cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its thirteenth design `top`: the unsigned `mul = a *
/// 4'd4` held in 5 bits, divided by `8'd2`; `equiv_opt -assert peepopt` proves
/// the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> u8 {
        ((a & 0xF).wrapping_mul(4) & 0x1F) / 2
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its fourteenth design `top`: the unsigned `mul = a *
/// 4'd8` held in 7 bits, divided by `8'd2`; `equiv_opt -assert peepopt` proves
/// the rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> u8 {
        ((a & 0xF).wrapping_mul(8) & 0x7F) / 2
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its fifteenth design `top`: the product `y = a *
/// 4'sd6` and the quotient `z = b / 8'sd3` share no operand, so `peepopt`
/// keeps the `$mul` and the `$div`; `equiv_opt -assert peepopt` proves the
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> (u8, u8) {
        let y = low(sext(u64::from(a), 4).wrapping_mul(6), 8) as u8;
        let z = (b.cast_signed() / 3).cast_unsigned();
        (y, z)
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its sixteenth design `top`: `mul = a * 4'sb1001`,
/// which reads `-7`, divided by `8'sb11`; `equiv_opt -assert peepopt` proves
/// the rewrite: the design holds.
const _: () = {
    #[inline(always)]
    fn product(a: u8, factor: i8, width: u32) -> i8 {
        let mul = sext(u64::from(a), 4)
            .wrapping_mul(i64::from(factor).cast_unsigned());
        sext(low(mul, width), width) as i8
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        (product(a, -7, 8) / 0b11).cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `peepopt/muldiv_c.ys`, its seventeenth design `top`: the unsigned `mul = a *
/// 4'd6` in 8 bits divided by `8'd3`; `equiv_opt -assert peepopt` proves the
/// rewrite: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> u8 {
        (a & 0xF).wrapping_mul(6) / 3
    }

    holds!(top => [Verilog]);
};

/// `simple/multiplier.v`, the multipliers built from adders: `FullAdder`
/// (`{Cout,S} = A+B+Cin`), `RippleCarryAdder` (`N = 4` full adders),
/// `Multiplier_flat` and `Multiplier_2D` (`M = 4`, `N = 4`), which add the
/// partial products `A & {M{B[i]}}` shifted by `i` through ripple-carry
/// adders of `M+i` bits, packed into one vector `PP` and into an array of
/// `N` words. Yosys synthesizes the modules and the netlists simulate as the
/// source does: each design holds.
const _: () = {
    const M: u32 = 4;
    const N: u32 = 4;

    #[inline(never)]
    fn full_adder(a: bool, b: bool, cin: bool) -> (bool, bool) {
        let sum = u8::from(a)
            .wrapping_add(u8::from(b))
            .wrapping_add(u8::from(cin));
        (sum & 1 != 0, sum >> 1 != 0)
    }

    #[inline(always)]
    fn ripple(width: u32, a: u32, b: u32, cin: bool) -> (u32, bool) {
        let mut s = 0_u32;
        let mut carry = cin;
        let mut i = 0_u32;
        while i < width {
            let (bit, next) = full_adder(
                a.wrapping_shr(i) & 1 != 0,
                b.wrapping_shr(i) & 1 != 0,
                carry,
            );
            s |= u32::from(bit).wrapping_shl(i);
            carry = next;
            i = i.wrapping_add(1);
        }
        (s, carry)
    }

    #[inline(never)]
    fn ripple_carry_adder(a: u8, b: u8, cin: bool) -> (u8, bool) {
        let (s, cout) = ripple(N, u32::from(a & 0xF), u32::from(b & 0xF), cin);
        (s as u8, cout)
    }

    #[inline(always)]
    fn partial(a: u32, b: u32, i: u32) -> u32 {
        if b.wrapping_shr(i) & 1 != 0 { a } else { 0 }
    }

    #[inline(never)]
    fn multiplier_flat(a: u8, b: u8) -> u8 {
        let (a, b) = (u32::from(a & 0xF), u32::from(b & 0xF));
        let mut pp = partial(a, b, 0);
        let mut i = 1_u32;
        while i < N {
            let g_a = partial(a, b, i).wrapping_shl(i);
            let (g_s, cout) = ripple(M.wrapping_add(i), g_a, pp, false);
            pp = g_s | u32::from(cout).wrapping_shl(M.wrapping_add(i));
            i = i.wrapping_add(1);
        }
        pp as u8
    }

    #[inline(never)]
    fn multiplier_2d(a: u8, b: u8) -> u8 {
        let (a, b) = (u32::from(a & 0xF), u32::from(b & 0xF));
        let mut pp = [0_u32; N as usize];
        pp[0] = partial(a, b, 0);
        let mut i = 1_u32;
        while i < N {
            let g_a = partial(a, b, i).wrapping_shl(i);
            let width = M.wrapping_add(i);
            let g_b =
                low(u64::from(pp[i.wrapping_sub(1) as usize]), width) as u32;
            let (g_s, cout) = ripple(width, g_a, g_b, false);
            pp[i as usize] = g_s | u32::from(cout).wrapping_shl(width);
            i = i.wrapping_add(1);
        }
        pp[(N - 1) as usize] as u8
    }

    holds!(full_adder, ripple_carry_adder, multiplier_flat, multiplier_2d => [Verilog]);
};

/// `simple/fiedler-cooley.v:3`, `up3down5` (from the Fiedler and Cooley
/// Verilog manual): the 9-bit counter `count_out` loads `data_in`, counts
/// down by `3'b 101` or up by `2'b 11` at 10 bits, or holds, by `{up,
/// down}`, and clocks the parity of the next count and the carry and borrow
/// bits `cnt_up[9]` and `cnt_dn[9]`. Yosys synthesizes the module and the
/// netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn up3down5(
        data_in: u16,
        up: bool,
        down: bool,
        count_out: u16,
    ) -> (u16, [bool; 3]) {
        let count_out = count_out & 0x1FF;
        let cnt_dn = count_out.wrapping_sub(0b101) & 0x3FF;
        let cnt_up = count_out.wrapping_add(0b11) & 0x3FF;
        let count_nxt = match (up, down) {
            (false, false) => data_in & 0x1FF,
            (false, true) => cnt_dn & 0x1FF,
            (true, false) => cnt_up & 0x1FF,
            (true, true) => count_out,
        };
        let parity_out = count_nxt.count_ones() % 2 == 1;
        let carry_out = up & (cnt_up >> 9 != 0);
        let borrow_out = down & (cnt_dn >> 9 != 0);
        (count_nxt, [carry_out, borrow_out, parity_out])
    }

    holds!(up3down5 => [Verilog]);
};
