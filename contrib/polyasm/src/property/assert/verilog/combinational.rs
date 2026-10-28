//! Combinational logic: the operators, the widths and the signedness IEEE
//! 1364-2005 gives an expression, the casts, the concatenations and
//! replications, the part selects and the constants, each design the
//! combinational network Yosys synthesizes and the machine spells as a
//! straight run of arithmetic rows.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/operators.v`: `optest`, its 84 operator arms and the default.
//! - `simple/values.v`: `test_signed`, `test_const`.
//! - `simple/signedexpr.v`: `signed_test01`.
//! - `simple/wreduce.v`: `wreduce_test0`, `wreduce_test1`.
//! - `simple/lesser_size_cast.sv`: `top`.
//! - `simple/asgn_binop.sv`: the twelve `TEST` modules, `test_add` to
//!   `test_sshr`.
//! - `simple/carryadd.v`: `carryadd`.
//! - `simple/constpower.v`: `constpower`.
//! - `simple/constmuldivmod.v`: `constmuldivmod`.
//! - `simple/partsel.v`: `partsel_test001` to `partsel_test008`.
//! - `simple/rotate.v`: `a23_barrel_shift_fpga_rotate`.
//! - `simple/dynslice.v`: `dynslice`.
//! - `simple/signed_full_slice.v`: `pass_through_a`, `top_a`, `top_b`,
//!   `pass_through_b`.
//! - `simple/sign_part_assign.v`: `test`.
//! - `simple/undef_eqx_nex.v`: `undef_eqx_nex`.
//! - `simple/graphtest.v`: `graphtest`.
//! - `simple/wandwor.v`: `wandwor_test0`, `wandwor_test1`, `wandwor_foo`,
//!   `wandwor_bar`.
//! - `simple/verilog_primitives.v`: `verilog_primitives`.
//! - `simple/vloghammer.v`: `test01` to `test04`, `test07` to `test10` (the
//!   source keeps `test05`, `test06` and `test11` in comments).
//! - `verilog/size_cast.ys` (`size_cast.sv`): its 552 assertions.
//! - `verilog/unbased_unsized.ys` (`unbased_unsized.sv`): `top`,
//!   `pass_through`, `set_param`.
//! - `verilog/unbased_unsized_tern.ys` (`unbased_unsized_tern.sv`): `gate`,
//!   `gold`, `pass_through`.
//! - `verilog/unbased_unsized_shift.ys` (`unbased_unsized_shift.sv`): `top`,
//!   `pass_through`.
//! - `verilog/unbased_unsized_whitebox.ys`: `top`, `wb`.
//! - `verilog/atom_type_signedness.ys`: `dut`.
//! - `verilog/int_types.ys` (`int_types.sv`): the 33 `TEST` blocks of `top`.
//! - `verilog/port_int_types.ys` (`port_int_types.sv`): `gate_a`, `gate_b`,
//!   `gold`.
//! - `verilog/param_int_types.ys` (`param_int_types.sv`): `gate`, `gold`.
//! - `verilog/incdec.ys`: `expr_postsub_comb`, `top`.
//! - `verilog/asgn_expr.ys` (`asgn_expr.sv`): `top`.
//! - `verilog/sbvector.ys`: `foo`.
//! - `verilog/absurd_width.ys`, `verilog/absurd_width_const.ys`: `top`.
//! - `verilog/reset_auto_counter.ys`: `arithmetic`.
//! - `various/signext.ys`: `gate`, `gold`.
//! - `various/port_sign_extend.ys` (`port_sign_extend.v`): `act`, `ref`,
//!   `PassThrough`, `GeneratorSigned1`, `GeneratorUnsigned1`,
//!   `GeneratorSigned2`, `GeneratorUnsigned2`.
//! - `various/countbits.ys` (`countbits.sv`): `top`.
//! - `various/constmsk_test.ys` (`constmsk_test.v`, `constmsk_testmap.v`):
//!   `test` and its techmapped copy.
//!
//! Each design of `simple` takes the verdict `autotest.sh` gives it: Yosys
//! reads it (`read_verilog -noblackbox`), synthesizes it through both of its
//! flows and the netlist simulates as the source does under Icarus Verilog,
//! and the machine admits the body that spells it. Each script takes the
//! verdict of the checks it runs.

use super::*;

/// `simple/operators.v:1`, `optest`: one clocked register `y` of 8 bits
/// takes `8'h42` and then the arm of `mode` (7 bits) over the unsigned
/// operands `u1`, `u2` and the signed operands `s1`, `s2` (4 bits each): the
/// shifts `<<`, `>>`, `<<<`, `>>>` (arms 0 to 15), the relations `<`, `<=`,
/// `==`, `!=`, `>=`, `>` (16 to 39), `+`, `-`, `*`, `/`, `%` (40 to 59), the
/// powers of `4'd2` and `4'sd2` (60 to 63), the unary `+`, `-`, `~`, `!` (64
/// to 71), the reductions (72 to 75), the logical and replication arms (76,
/// 77), the bitwise arms over concatenations (78, 79) and the conditional
/// arms (80 to 83). The 8-bit target sets the width of every arithmetic arm;
/// an arm with one unsigned operand reads both unsigned, a relation reads its
/// operands at 4 bits, and a shift amount reads unsigned. Yosys synthesizes
/// the module and the netlist simulates as the source does: the design
/// holds.
const _: () = {
    #[inline(always)]
    fn reductions(value: u8, ones: u8) -> u8 {
        let all = value == ones;
        let any = value != 0;
        let parity = value.count_ones() % 2 == 1;
        u8::from(all) << 6
            | u8::from(!all) << 5
            | u8::from(any) << 4
            | u8::from(!any) << 3
            | u8::from(parity) << 2
            | u8::from(!parity) << 1
            | u8::from(!parity)
    }

    #[inline(always)]
    fn power(exponent: u8) -> u8 {
        1_u8.checked_shl(u32::from(exponent)).unwrap_or(0)
    }

    #[inline(always)]
    fn signed_power(exponent: i8) -> u8 {
        if exponent < 0 {
            0
        } else {
            power(exponent.cast_unsigned())
        }
    }

    #[inline(always)]
    fn fill(value: i8, amount: u8) -> u8 {
        value
            .checked_shr(u32::from(amount))
            .unwrap_or(if value < 0 { -1 } else { 0 })
            .cast_unsigned()
    }

    #[inline(never)]
    fn optest(mode: u8, u1: u8, s1: u8, u2: u8, s2: u8) -> u8 {
        let mode = mode & 0x7F;
        let u1 = u1 & 0xF;
        let u2 = u2 & 0xF;
        let s1w = s1 & 0xF;
        let s2w = s2 & 0xF;
        let s1x = (s1 << 4).cast_signed() >> 4;
        let s2x = (s2 << 4).cast_signed() >> 4;
        let s1e = s1x.cast_unsigned();
        let s2e = s2x.cast_unsigned();
        let mut y: u8 = 0x42;
        y = match mode {
            0 => u1.checked_shl(u32::from(u2)).unwrap_or(0),
            1 => u1.checked_shl(u32::from(s2w)).unwrap_or(0),
            2 => s1e.checked_shl(u32::from(u2)).unwrap_or(0),
            3 => s1e.checked_shl(u32::from(s2w)).unwrap_or(0),

            4 => u1.checked_shr(u32::from(u2)).unwrap_or(0),
            5 => u1.checked_shr(u32::from(s2w)).unwrap_or(0),
            6 => s1e.checked_shr(u32::from(u2)).unwrap_or(0),
            7 => s1e.checked_shr(u32::from(s2w)).unwrap_or(0),

            8 => u1.checked_shl(u32::from(u2)).unwrap_or(0),
            9 => u1.checked_shl(u32::from(s2w)).unwrap_or(0),
            10 => s1e.checked_shl(u32::from(u2)).unwrap_or(0),
            11 => s1e.checked_shl(u32::from(s2w)).unwrap_or(0),

            12 => u1.checked_shr(u32::from(u2)).unwrap_or(0),
            13 => u1.checked_shr(u32::from(s2w)).unwrap_or(0),
            14 => fill(s1x, u2),
            15 => fill(s1x, s2w),

            16 => u8::from(u1 < u2),
            17 => u8::from(u1 < s2w),
            18 => u8::from(s1w < u2),
            19 => u8::from(s1x < s2x),

            20 => u8::from(u1 <= u2),
            21 => u8::from(u1 <= s2w),
            22 => u8::from(s1w <= u2),
            23 => u8::from(s1x <= s2x),

            24 => u8::from(u1 == u2),
            25 => u8::from(u1 == s2w),
            26 => u8::from(s1w == u2),
            27 => u8::from(s1x == s2x),

            28 => u8::from(u1 != u2),
            29 => u8::from(u1 != s2w),
            30 => u8::from(s1w != u2),
            31 => u8::from(s1x != s2x),

            32 => u8::from(u1 >= u2),
            33 => u8::from(u1 >= s2w),
            34 => u8::from(s1w >= u2),
            35 => u8::from(s1x >= s2x),

            36 => u8::from(u1 > u2),
            37 => u8::from(u1 > s2w),
            38 => u8::from(s1w > u2),
            39 => u8::from(s1x > s2x),

            40 => u1.wrapping_add(u2),
            41 => u1.wrapping_add(s2w),
            42 => s1w.wrapping_add(u2),
            43 => s1x.wrapping_add(s2x).cast_unsigned(),

            44 => u1.wrapping_sub(u2),
            45 => u1.wrapping_sub(s2w),
            46 => s1w.wrapping_sub(u2),
            47 => s1x.wrapping_sub(s2x).cast_unsigned(),

            48 => u1.wrapping_mul(u2),
            49 => u1.wrapping_mul(s2w),
            50 => s1w.wrapping_mul(u2),
            51 => s1x.wrapping_mul(s2x).cast_unsigned(),

            52 => u1.checked_div(u2).unwrap_or(0),
            53 => u1.checked_div(s2w).unwrap_or(0),
            54 => s1w.checked_div(u2).unwrap_or(0),
            55 => s1x.checked_div(s2x).unwrap_or(0).cast_unsigned(),

            56 => u1.checked_rem(u2).unwrap_or(0),
            57 => u1.checked_rem(s2w).unwrap_or(0),
            58 => s1w.checked_rem(u2).unwrap_or(0),
            59 => s1x.checked_rem(s2x).unwrap_or(0).cast_unsigned(),

            60 => power(u1),
            61 => signed_power(s1x),
            62 => power(u1),
            63 => signed_power(s1x),

            64 => u1,
            65 => u1.wrapping_neg(),
            66 => !u1,
            67 => u8::from(u1 == 0),

            68 => s1e,
            69 => s1x.wrapping_neg().cast_unsigned(),
            70 => !s1e,
            71 => u8::from(s1w == 0),

            72 => reductions(u1, 0xF),
            73 => reductions(s1w, 0xF),
            74 => reductions(u1 & 3, 3),
            75 => reductions(s1w & 3, 3),

            76 => {
                let both = u8::from(u1 & 3 != 0 && u2 & 3 != 0);
                both << 2 | both << 1 | u8::from(u1 & 3 == 0)
            }
            77 => {
                let low = u1 & 3;
                low << 6 | low << 4 | low << 2 | low
            }
            78 => (u1 << 4 | u2) ^ (s1w << 4 | s2w),
            79 => (u1 << 4 | u2) & (s1w << 4 | s2w),

            80 => {
                if u1 & 1 != 0 {
                    u1
                } else {
                    u2
                }
            }
            81 => {
                if u1 & 1 != 0 {
                    u1
                } else {
                    s2w
                }
            }
            82 => {
                if u1 & 1 != 0 {
                    s1w
                } else {
                    u2
                }
            }
            83 => {
                if u1 & 1 != 0 {
                    s1e
                } else {
                    s2e
                }
            }
            _ => y,
        };
        y
    }

    holds!(optest => [Verilog]);
};

/// `simple/values.v:2`, `test_signed`: `y = c` where `a && b` holds and `y =
/// d` otherwise, the signed `d` (4 bits) extending with its sign into the
/// 8 bits of `y`. `simple/values.v:17`, `test_const`: a `case` over `a` (4
/// bits) of the literals `0`, `11`, `222`, `3456`, `'b10010010`,
/// `'h123abc`, `'o1234567`, `'d3456789`, their 16-bit forms, which Yosys
/// truncates to 16 bits, the strings `{ "foo", "bar" }` and
/// `"foobarfoobarfoobar"`, whose low 29 bits both spell `"obar"`, `16'h1`,
/// `a`, and `'bx`, each into the 29 bits of `y`. Yosys synthesizes both
/// modules and the netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn test_signed(a: u8, b: u8, c: u8, d: u8) -> u8 {
        if a & 0xF != 0 && b & 0xF != 0 {
            c & 0xF
        } else {
            ((d << 4).cast_signed() >> 4).cast_unsigned()
        }
    }

    #[inline(never)]
    fn test_const(a: u8) -> u32 {
        let string = *b"foobarfoobarfoobar";
        let pair = *b"foobar";
        let y: u32 = match a & 0xF {
            0b0000 => 0,
            0b0001 => 11,
            0b0010 => 222,
            0b0011 => 3456,
            0b0100 => 0b10010010,
            0b0101 => 0x123abc,
            0b0110 => 0o1234567,
            0b0111 => 3456789,
            0b1000 => 0b10010010 & 0xFFFF,
            0b1001 => 0x123abc & 0xFFFF,
            0b1010 => 0o1234567 & 0xFFFF,
            0b1011 => 3456789 & 0xFFFF,
            0b1100 => u32::from_be_bytes([pair[2], pair[3], pair[4], pair[5]]),
            0b1101 => u32::from_be_bytes([
                string[14], string[15], string[16], string[17],
            ]),
            0b1110 => 0x1,
            0b1111 => u32::from(a & 0xF),
            _ => 0,
        };
        y & 0x1FFF_FFFF
    }

    holds!(test_signed, test_const => [Verilog]);
};

/// `simple/signedexpr.v:1`, `signed_test01`: the signed `a` (2 bits) and `b`
/// (3 bits) sum at 4 bits with zeros past their width where the expression
/// holds the unsigned `3'd0` (`xu`) and with their signs where every operand
/// is signed (`xs`); the concatenation `{a + b}` sums at its own 3 bits and
/// answers an unsigned value (`yu`, `ys`), and the relations `!=` sum at 3
/// bits, zero-extended against `3'd0` (`zu`) and sign-extended against
/// `3'sd0` (`zs`). Yosys synthesizes the module and the netlist simulates as
/// the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn signed_test01(a: u8, b: u8) -> (u8, u8, u8, u8, bool, bool) {
        let a2 = a & 3;
        let b3 = b & 7;
        let ax = (a << 6).cast_signed() >> 6;
        let bx = (b << 5).cast_signed() >> 5;
        let xu = a2.wrapping_add(b3) & 0xF;
        let xs = ax.wrapping_add(bx).cast_unsigned() & 0xF;
        let sum3 = ax.wrapping_add(bx).cast_unsigned() & 7;
        let yu = sum3;
        let ys = sum3;
        let zu = a2.wrapping_add(b3) & 7 != 0;
        let zs = sum3 != 0;
        (xu, xs, yu, ys, zu, zs)
    }

    holds!(signed_test01 => [Verilog]);
};

/// `simple/wreduce.v:1`, `wreduce_test0`: the negation and the sum of the
/// signed 9-bit values `{1'b0, a}` and `{1'b0, b}` at the 16 bits of `x` and
/// `y`, and `z = x ^ y`. `simple/wreduce.v:7`, `wreduce_test1`: the
/// difference, the product and the two shifts of the 32-bit `a` and `b`,
/// each truncated to its 8-bit output, the shift by `b` of 32 or more
/// answering zero. Yosys synthesizes both modules (`wreduce` narrows each
/// cell to the bits its output reads) and the netlists simulate as the
/// source does: each design holds.
const _: () = {
    #[inline(never)]
    fn wreduce_test0(a: u8, b: u8) -> (u16, u16, u16) {
        let x = u16::from(a).wrapping_neg();
        let y = u16::from(a).wrapping_add(u16::from(b));
        (x, y, x ^ y)
    }

    #[inline(never)]
    fn wreduce_test1(a: u32, b: u32) -> (u8, u8, u8, u8) {
        let x = a.wrapping_sub(b) as u8;
        let y = a.wrapping_mul(b) as u8;
        let z = a.checked_shr(b).unwrap_or(0) as u8;
        let w = a.checked_shl(b).unwrap_or(0) as u8;
        (x, y, z, w)
    }

    holds!(wreduce_test0, wreduce_test1 => [Verilog]);
};

/// `simple/lesser_size_cast.sv:1`, `top`: the size cast `2'(a)` keeps the
/// sign of the signed `a` (2 bits), and the product with the signed `b` (3
/// bits) extends both with their signs into the 5 bits of `c`. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> u8 {
        let ax = (a << 6).cast_signed() >> 6;
        let bx = (b << 5).cast_signed() >> 5;
        ax.wrapping_mul(bx).cast_unsigned() & 0x1F
    }

    holds!(top => [Verilog]);
};

/// `simple/asgn_binop.sv:12` to `:23`, the twelve `TEST` modules: `c = a`
/// and then the assignment operator `+=`, `-=`, `*=`, `/=`, `%=`, `&=`, `|=`,
/// `^=`, `<<=`, `>>=`, `<<<=`, `>>>=` with `b`, every value 4 bits and
/// unsigned, so `>>>=` shifts in zeros and `/=` and `%=` by zero answer `x`.
/// Yosys synthesizes each module and the netlists simulate as the source
/// does: each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro operators($($name:ident => |$a:ident, $b:ident| $value:expr),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(a: u8, b: u8) -> u8 {
                let $a = a & 0xF;
                let $b = b & 0xF;
                let c: u8 = $value;
                c & 0xF
            }
        )+
    }

    operators!(
        test_add => |a, b| a.wrapping_add(b),
        test_sub => |a, b| a.wrapping_sub(b),
        test_mul => |a, b| a.wrapping_mul(b),
        test_div => |a, b| a.checked_div(b).unwrap_or(0),
        test_mod => |a, b| a.checked_rem(b).unwrap_or(0),
        test_bit_and => |a, b| a & b,
        test_bit_or => |a, b| a | b,
        test_bit_xor => |a, b| a ^ b,
        test_shl => |a, b| a.checked_shl(u32::from(b)).unwrap_or(0),
        test_shr => |a, b| a.checked_shr(u32::from(b)).unwrap_or(0),
        test_sshl => |a, b| a.checked_shl(u32::from(b)).unwrap_or(0),
        test_sshr => |a, b| a.checked_shr(u32::from(b)).unwrap_or(0),
    );

    holds!(
        test_add,
        test_sub,
        test_mul,
        test_div,
        test_mod,
        test_bit_and,
        test_bit_or,
        test_bit_xor,
        test_shl,
        test_shr,
        test_sshl,
        test_sshr
        => [Verilog]
    );
};

/// `simple/carryadd.v:1`, `carryadd`: a ripple-carry adder of `WIDTH = 8`
/// stages a `generate` loop writes, stage 0 a half adder (`C = IN1 & IN2`,
/// `Y = IN1 ^ IN2`) and each later stage a full adder over the carry of
/// `STAGE[i-1]`; the source states `y == a + b` in a comment. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    const WIDTH: u32 = 8;

    #[inline(never)]
    fn carryadd(a: u8, b: u8) -> u8 {
        let mut y = 0_u8;
        let mut carry = 0_u8;
        let mut i = 0;
        while i < WIDTH {
            let in1 = a.wrapping_shr(i) & 1;
            let in2 = b.wrapping_shr(i) & 1;
            let (c, bit) = if i == 0 {
                (in1 & in2, in1 ^ in2)
            } else {
                ((in1 & in2) | ((in1 | in2) & carry), in1 ^ in2 ^ carry)
            };
            y |= bit.wrapping_shl(i);
            carry = c;
            i = i.wrapping_add(1);
        }
        y
    }

    holds!(carryadd => [Verilog]);
};

/// `simple/constpower.v:1`, `constpower`: the 64 bytes of `ys` and of `yu`
/// (512 bits each), byte `i*8 + j*64` taking `$signed(i-4) ** $signed(j-4)`
/// and `$unsigned(i) ** $unsigned(j)` over `i` and `j` from 0 to 7, the
/// negative exponents taking the values IEEE 1364-2005 Table 5-6 gives (`x`
/// for a zero base, `1` for `1`, `±1` for `-1`, `0` for the rest). Yosys
/// folds every power at elaboration and the netlist simulates as the source
/// does: the design holds.
const _: () = {
    #[inline(always)]
    fn power(base: i64, exponent: i64) -> i64 {
        if exponent < 0 {
            return match base {
                1 => 1,
                -1 => {
                    if exponent % 2 == 0 {
                        1
                    } else {
                        -1
                    }
                }
                _ => 0,
            };
        }
        let mut product = 1_i64;
        let mut count = 0;
        while count < exponent {
            product = product.wrapping_mul(base);
            count = count.wrapping_add(1);
        }
        product
    }

    #[inline(never)]
    fn constpower() -> ([u64; 8], [u64; 8]) {
        let mut ys = [0_u64; 8];
        let mut yu = [0_u64; 8];
        let mut i = 0_i64;
        while i < 8 {
            let mut j = 0_i64;
            while j < 8 {
                let signed = power(i.wrapping_sub(4), j.wrapping_sub(4))
                    .cast_unsigned()
                    & 0xFF;
                let unsigned = power(i, j).cast_unsigned() & 0xFF;
                let at = i.wrapping_mul(8) as u32;
                ys[j as usize] |= signed.wrapping_shl(at);
                yu[j as usize] |= unsigned.wrapping_shl(at);
                j = j.wrapping_add(1);
            }
            i = i.wrapping_add(1);
        }
        (ys, yu)
    }

    holds!(constpower => [Verilog]);
};

/// `simple/constmuldivmod.v:1`, `constmuldivmod`: `A` (8 bits) divided,
/// reduced and multiplied by `8'd0`, `8'd1`, `8'd2`, `8'd4`, `8'd8`
/// unsigned (arms 0 to 14), and signed by the same divisors (15 to 29) and
/// by their negations `-8'd0` to `-8'd8` (30 to 44); the division by zero
/// answers `x`, and the default arm answers `8'd16 * A`. Yosys synthesizes
/// the module and the netlist simulates as the source does: the design
/// holds.
const _: () = {
    #[inline(always)]
    fn signed(a: i8, divisor: i8, arm: u8) -> u8 {
        let quotient = if divisor == 0 { 0 } else { a.wrapping_neg() };
        match arm {
            0 => a.checked_div(divisor).unwrap_or(quotient).cast_unsigned(),
            1 => a.checked_rem(divisor).unwrap_or(0).cast_unsigned(),
            _ => a.wrapping_mul(divisor).cast_unsigned(),
        }
    }

    #[inline(never)]
    fn constmuldivmod(a: u8, mode: u8) -> u8 {
        let s = a.cast_signed();
        match mode & 0x3F {
            0 => 0,
            1 => 0,
            2 => a.wrapping_mul(0),

            3 => a / 1,
            4 => a % 1,
            5 => a.wrapping_mul(1),

            6 => a / 2,
            7 => a % 2,
            8 => a.wrapping_mul(2),

            9 => a / 4,
            10 => a % 4,
            11 => a.wrapping_mul(4),

            12 => a / 8,
            13 => a % 8,
            14 => a.wrapping_mul(8),

            15 => signed(s, 0, 0),
            16 => signed(s, 0, 1),
            17 => signed(s, 0, 2),

            18 => signed(s, 1, 0),
            19 => signed(s, 1, 1),
            20 => signed(s, 1, 2),

            21 => signed(s, 2, 0),
            22 => signed(s, 2, 1),
            23 => signed(s, 2, 2),

            24 => signed(s, 4, 0),
            25 => signed(s, 4, 1),
            26 => signed(s, 4, 2),

            27 => signed(s, 8, 0),
            28 => signed(s, 8, 1),
            29 => signed(s, 8, 2),

            30 => signed(s, 0_i8.wrapping_neg(), 0),
            31 => signed(s, 0_i8.wrapping_neg(), 1),
            32 => signed(s, 0_i8.wrapping_neg(), 2),

            33 => signed(s, -1, 0),
            34 => signed(s, -1, 1),
            35 => signed(s, -1, 2),

            36 => signed(s, -2, 0),
            37 => signed(s, -2, 1),
            38 => signed(s, -2, 2),

            39 => signed(s, -4, 0),
            40 => signed(s, -4, 1),
            41 => signed(s, -4, 2),

            42 => signed(s, -8, 0),
            43 => signed(s, -8, 1),
            44 => signed(s, -8, 2),

            _ => 16_u8.wrapping_mul(a),
        }
    }

    holds!(constmuldivmod => [Verilog]);
};

/// `simple/partsel.v`, the part selects: `partsel_test001` (`:1`) selects 4
/// bits at `offset = idx << 2` upward (`+:`) and from `offset + 3` downward
/// (`-:`); `partsel_test002` (`:7`) reads the fixed and indexed part selects
/// of the descending `a` and the ascending `b` (`[0:7]`, whose index 0 is
/// the top bit) and writes the halves of the registers `r1` and `r2` in a
/// clocked `case` over `s`, after the blocking reset `{ r1, r2 } = 16'h1337
/// ^ {a, b}`; `partsel_test003` (`:64`) selects 2 bits at `a*b`, which
/// multiplies at its own 3 bits; `partsel_test004` to `partsel_test007`
/// (`:68` to `:112`) copy 2 bits or 1 bit from `din[n]` to `dout[n+1]` for
/// the signed `n` (5 bits), over `[31:0]` and over `[31:-32]`, the bits past
/// either end reading `x` and the writes past either end landing nowhere;
/// `partsel_test008` (`:115`) selects 8, 4 and 12 bits of the 128-bit `din`
/// at `idx*8` plus and minus `uoffset` and `soffset`, the expression with the
/// unsigned `idx` reading the signed `soffset` unsigned. Yosys synthesizes
/// every module and the netlists simulate as the source does: each design
/// holds.
const _: () = {
    #[inline(always)]
    fn bit(value: u32, index: i32) -> u32 {
        if (0..32).contains(&index) {
            value.wrapping_shr(index.cast_unsigned()) & 1
        } else {
            0
        }
    }

    #[inline(always)]
    fn put(value: u32, index: i32, bit: u32) -> u32 {
        if (0..32).contains(&index) {
            value | bit.wrapping_shl(index.cast_unsigned())
        } else {
            value
        }
    }

    #[inline(always)]
    fn wide_bit(value: u64, index: i32) -> u64 {
        if (-32..32).contains(&index) {
            value.wrapping_shr(index.wrapping_add(32).cast_unsigned()) & 1
        } else {
            0
        }
    }

    #[inline(always)]
    fn wide_put(value: u64, index: i32, bit: u64) -> u64 {
        if (-32..32).contains(&index) {
            value | bit.wrapping_shl(index.wrapping_add(32).cast_unsigned())
        } else {
            value
        }
    }

    #[inline(always)]
    fn slice(din: u128, start: u32, mask: u128) -> u16 {
        (din.checked_shr(start).unwrap_or(0) & mask) as u16
    }

    #[inline(never)]
    fn partsel_test001(idx: u8, data: u32) -> (u8, u8) {
        let offset = u32::from(idx & 7) << 2;
        let slice_up = (data.wrapping_shr(offset) & 0xF) as u8;
        let top = offset.wrapping_add(3);
        let slice_down = (data.wrapping_shr(top.wrapping_sub(3)) & 0xF) as u8;
        (slice_up, slice_down)
    }

    #[inline(never)]
    fn partsel_test002(
        rst: bool,
        a: u8,
        b: u8,
        s: u8,
        r1: u8,
        r2: u8,
    ) -> (u8, u8, [u8; 36]) {
        let s = u32::from(s & 3);
        let x1 = a;
        let x2 = a.wrapping_add(b);
        let x3 = b;
        let y1 = (a >> 4) & 7;
        let y2 = y1.wrapping_add((b >> 1) & 7);
        let y3 = (b >> 1) & 7;
        let z1 = (a >> 2) & 7;
        let z2 = z1.wrapping_add((b >> 3) & 7);
        let z3 = (b >> 3) & 7;
        let w1 = (a >> 3) & 0xF;
        let w2 = w1.wrapping_add((b >> 1) & 0xF);
        let w3 = (b >> 1) & 0xF;
        let p1 = a.wrapping_shr(s) & 1;
        let p2 = b.wrapping_shr(7_u32.wrapping_sub(s)) & 1;
        let p3 = a.wrapping_shr(s.wrapping_add(2)) & 3;
        let p4 = b.wrapping_shr(4_u32.wrapping_sub(s)) & 3;
        let p5 = a.wrapping_shr(s.wrapping_add(1)) & 3;
        let p6 = b.wrapping_shr(5_u32.wrapping_sub(s)) & 3;
        let (r1, r2) = if rst {
            (0x13 ^ a, 0x37 ^ b)
        } else {
            match s {
                0 => (
                    (r1 & 0xF0) | (((r2 >> 4) ^ x1) & 0xF),
                    (r2 & 0xF0) | (((r1 >> 4) ^ x1) & 0xF),
                ),
                1 => (
                    (r1 & !0x1C)
                        | ((((r2 >> 2) & 7).wrapping_add(x1) & 7) << 2),
                    (r2 & !0x1C)
                        | ((((r1 >> 4) & 7).wrapping_add(x1) & 7) << 2),
                ),
                2 => (
                    (r1 & !0x70)
                        | ((((r2 >> 2) & 7).wrapping_sub(x1) & 7) << 4),
                    (r2 & !0x07) | (((r1 >> 4) & 7).wrapping_sub(x1) & 7),
                ),
                _ => (r2, r1),
            }
        };
        (
            r1,
            r2,
            [
                x1, x2, x3, x1, x2, x3, y1, y2, y3, y1, y2, y3, z1, z2, z3, z1,
                z2, z3, w1, w2, w3, w1, w2, w3, p1, p2, p3, p4, p5, p6, p1, p2,
                p3, p4, p5, p6,
            ],
        )
    }

    #[inline(never)]
    fn partsel_test003(a: u8, b: u8, din: u32) -> u8 {
        let index = (a & 7).wrapping_mul(b & 7) & 7;
        (din.wrapping_shr(u32::from(index)) & 3) as u8
    }

    #[inline(never)]
    fn partsel_test004(din: u32, n: u8) -> u32 {
        let n = i32::from((n << 3).cast_signed() >> 3);
        let mut dout = 0;
        dout = put(dout, n.wrapping_add(1), bit(din, n));
        dout = put(dout, n.wrapping_add(2), bit(din, n.wrapping_add(1)));
        dout
    }

    #[inline(never)]
    fn partsel_test005(din: u32, n: u8) -> u32 {
        let n = i32::from((n << 3).cast_signed() >> 3);
        put(0, n.wrapping_add(1), bit(din, n))
    }

    #[inline(never)]
    fn partsel_test006(din: u64, n: u8) -> u64 {
        let n = i32::from((n << 3).cast_signed() >> 3);
        let mut dout = 0;
        dout = wide_put(dout, n.wrapping_add(1), wide_bit(din, n));
        dout =
            wide_put(dout, n.wrapping_add(2), wide_bit(din, n.wrapping_add(1)));
        dout
    }

    #[inline(never)]
    fn partsel_test007(din: u64, n: u8) -> u64 {
        let n = i32::from((n << 3).cast_signed() >> 3);
        wide_put(0, n.wrapping_add(1), wide_bit(din, n))
    }

    #[inline(never)]
    fn partsel_test008(
        din: u128,
        idx: u8,
        uoffset: u8,
        soffset: u8,
    ) -> [u16; 12] {
        let block = u32::from(idx & 0xF).wrapping_mul(8);
        let uoffset = u32::from(uoffset & 0x1F);
        let soffset = u32::from(soffset & 0x1F);
        let up = block.wrapping_add(uoffset);
        let down = block.wrapping_sub(uoffset);
        let signed_up = block.wrapping_add(soffset);
        let signed_down = block.wrapping_sub(soffset);
        [
            slice(din, up, 0xFF),
            slice(din, down, 0xFF),
            slice(din, signed_up, 0xFF),
            slice(din, signed_down, 0xFF),
            slice(din, up, 0xF),
            slice(din, down, 0xF),
            slice(din, signed_up, 0xF),
            slice(din, signed_down, 0xF),
            slice(din, up, 0xFFF),
            slice(din, down, 0xFFF),
            slice(din, signed_up, 0xFFF),
            slice(din, signed_down, 0xFFF),
        ]
    }

    holds!(
        partsel_test001,
        partsel_test002,
        partsel_test003,
        partsel_test004,
        partsel_test005,
        partsel_test006,
        partsel_test007,
        partsel_test008
        => [Verilog]
    );
};

/// `simple/rotate.v:3`, `a23_barrel_shift_fpga_rotate` (the amber23 barrel
/// rotator): five stages from `netgen[4]` down to `netgen[0]`, stage `i`
/// taking bit `j` from `in[j]` where `shift_amount[i] ^ direction` clears and
/// from `in[wrap(j, i)]` where it sets, `wrap` the low 5 bits of `pos - (1 <<
/// level)`, so each set stage rotates the word left by `1 << i`. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    #[inline(always)]
    fn wrap(pos: i32, level: i32) -> u32 {
        pos.wrapping_sub(1_i32.wrapping_shl(level.cast_unsigned()))
            .cast_unsigned()
            & 0x1F
    }

    #[inline(never)]
    fn a23_barrel_shift_fpga_rotate(
        i_in: u32,
        direction: bool,
        shift_amount: u8,
    ) -> u32 {
        let direction = u32::from(direction);
        let mut value = i_in;
        let mut i = 5_i32;
        while i > 0 {
            i = i.wrapping_sub(1);
            let amount =
                u32::from(shift_amount).wrapping_shr(i.cast_unsigned()) & 1;
            let keep = (!amount & 1) ^ direction;
            let take = amount ^ direction;
            let mut out = 0_u32;
            let mut j = 0_i32;
            while j < 32 {
                let own = value.wrapping_shr(j.cast_unsigned()) & 1;
                let other = value.wrapping_shr(wrap(j, i)) & 1;
                out |= ((own & keep) | (other & take))
                    .wrapping_shl(j.cast_unsigned());
                j = j.wrapping_add(1);
            }
            value = out;
        }
        value
    }

    holds!(a23_barrel_shift_fpga_rotate => [Verilog]);
};

/// `simple/dynslice.v:1`, `dynslice`: the clocked register `dout` (128 bits)
/// takes `din` (16 bits) at bit `ctrl*sel`, the product at its own 10 bits,
/// the bits past bit 127 landing nowhere. Yosys synthesizes the module (a
/// shift of `din` and of its mask into the 128 bits) and the netlist
/// simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn dynslice(ctrl: u16, din: u16, sel: u8, dout: u128) -> u128 {
        let at = u32::from(
            (ctrl & 0x3FF).wrapping_mul(u16::from(sel & 0xF)) & 0x3FF,
        );
        let mask = 0xFFFF_u128.checked_shl(at).unwrap_or(0);
        let value = u128::from(din).checked_shl(at).unwrap_or(0);
        (dout & !mask) | value
    }

    holds!(dynslice => [Verilog]);
};

/// `simple/signed_full_slice.v`, `pass_through_a` (`:1`), `top_a` (`:8`),
/// `top_b` (`:17`) and `pass_through_b` (`:24`): the full slice `inp[31:0]`
/// of a signed port passes through an instance of an unsigned module into the
/// full slice `out[31:0]`, with the instance declared before its module and
/// after it. Yosys synthesizes the four modules and the netlists simulate as
/// the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn pass_through_a(inp: u32) -> u32 {
        inp
    }

    #[inline(never)]
    fn top_a(inp: u32) -> u32 {
        pass_through_a(inp)
    }

    #[inline(never)]
    fn top_b(inp: u32) -> u32 {
        pass_through_b(inp)
    }

    #[inline(never)]
    fn pass_through_b(inp: u32) -> u32 {
        inp
    }

    holds!(pass_through_a, top_a, top_b, pass_through_b => [Verilog]);
};

/// `simple/sign_part_assign.v:1`, `test`: `data_ref_o[offset_i+:4] =
/// 4'b1111` and `data_o[offset_i+:4] = 1'sb1`, the signed one-bit literal
/// extending with its sign into the four bits, after both outputs (16 bits)
/// take `'0`. Yosys synthesizes the module and the netlist simulates as the
/// source does: the design holds.
const _: () = {
    #[inline(never)]
    fn test(offset_i: u8) -> (u16, u16) {
        let offset = u32::from(offset_i & 7);
        let data_ref_o = 0b1111_u16.wrapping_shl(offset);
        let data_o = ((1_u8 << 7).cast_signed() >> 7).cast_unsigned();
        let data_o = (u16::from(data_o) & 0xF).wrapping_shl(offset);
        (data_o, data_ref_o)
    }

    holds!(test => [Verilog]);
};

/// `simple/undef_eqx_nex.v:1`, `undef_eqx_nex`: the eight bits of `y` take
/// `0/0` (`x`), `0/1`, the relations `==` and `!=` of `0/0` with `32'bx`
/// (`x`), and the case relations `===` and `!==` of `0/0` and of `0/1` with
/// `32'bx`, which compare the four states (`x === x` holds and `0 === x`
/// fails). Yosys folds the module at elaboration and the netlist simulates
/// as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn undef_eqx_nex() -> u8 {
        let undefined_matches_undefined = true;
        let zero_matches_undefined = false;
        u8::from(undefined_matches_undefined) << 4
            | u8::from(!undefined_matches_undefined) << 5
            | u8::from(zero_matches_undefined) << 6
            | u8::from(!zero_matches_undefined) << 7
            | 0_u8.checked_div(1).unwrap_or(0) << 1
    }

    holds!(undef_eqx_nex => [Verilog]);
};

/// `simple/graphtest.v:1`, `graphtest`: the wire `t` (5 bits) takes `1'b0`,
/// `A[2:0] & { 2'b10, B[3]}` and `A[2] ^ B[3]`; `Y = {3'b111, A, t[2:0]}`
/// (10 bits), `Z` (8 bits) gathers constants, `t[3]` and slices of `A` and
/// `B`, and `X` takes `B` where `A == 4'b1111` and `4'b0000` otherwise.
/// Yosys synthesizes the module and the netlist simulates as the source does:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn graphtest(a: u8, b: u8) -> (u8, u16, u8) {
        let a = a & 0xF;
        let b = b & 0xF;
        let t_low = (a & 7) & (0b10 << 1 | (b >> 3));
        let t3 = ((a >> 2) ^ (b >> 3)) & 1;
        let y = 0b111 << 7 | u16::from(a) << 3 | u16::from(t_low);
        let z = t3 << 1 | ((a >> 1) & 3) << 2 | (b & 7) << 4;
        let x = if a == 0b1111 { b } else { 0b0000 };
        (x, y, z)
    }

    holds!(graphtest => [Verilog]);
};

/// `simple/wandwor.v`, the wired nets: `wandwor_test0` (`:1`) drives the
/// `wor` net `X` from `A`, `B` and the instance `foo_0` (`C ^ D`), the
/// `wand` net `Y` from `C`, `D` and `foo_1` (`A ^ B`), and `Z` from `foo_2`
/// (`X ^ Y`); `wandwor_test1` (`:13`) drives the 4-bit `X` and `Y` from the
/// halves of the 8-bit sum of `bar_inst` (`{A, B} + {B, A}`) and from `C`
/// and `D`, and `Z = ^{X,Y}`; `wandwor_foo` (`:30`) and `wandwor_bar`
/// (`:34`) stand on their own too. Yosys resolves each `wor` net to the
/// disjunction and each `wand` net to the conjunction of its drivers and
/// the netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn wandwor_foo(i0: bool, i1: bool) -> bool {
        i0 ^ i1
    }

    #[inline(never)]
    fn wandwor_bar(i0: u8, i1: u8) -> u8 {
        i0.wrapping_add(i1)
    }

    #[inline(never)]
    fn wandwor_test0(a: bool, b: bool, c: bool, d: bool) -> (bool, bool, bool) {
        let x = a | b | wandwor_foo(c, d);
        let y = c & d & wandwor_foo(a, b);
        let z = wandwor_foo(x, y);
        (x, y, z)
    }

    #[inline(never)]
    fn wandwor_test1(a: u8, b: u8, c: u8, d: u8) -> (u8, u8, bool) {
        let (a, b, c, d) = (a & 0xF, b & 0xF, c & 0xF, d & 0xF);
        let o = wandwor_bar(a << 4 | b, b << 4 | a);
        let x = (o >> 4) | c | d;
        let y = (o & 0xF) & c & d;
        let z = (x << 4 | y).count_ones() % 2 == 1;
        (x, y, z)
    }

    holds!(wandwor_foo, wandwor_bar, wandwor_test0, wandwor_test1 => [Verilog]);
};

/// `simple/verilog_primitives.v:1`, `verilog_primitives`: the gate
/// primitives `buf` with one and with four outputs, `not` with three outputs
/// and `xnor` with three inputs. Yosys synthesizes the module and the netlist
/// simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn verilog_primitives(in1: bool, in2: bool, in3: bool) -> [bool; 9] {
        let out_buf0 = in1;
        let out_buf = in2;
        let out_not = !in1;
        let out_xnor = !(in1 ^ in2 ^ in3);
        [
            out_buf0, out_buf, out_buf, out_buf, out_buf, out_not, out_not,
            out_not, out_xnor,
        ]
    }

    holds!(verilog_primitives => [Verilog]);
};

/// `simple/vloghammer.v`, the VlogHammer designs: `test01` (`:5`, `~a >> 4`
/// at the 8 bits of `a`), `test02` (`:11`, `(~a) >> 1` with the signed `a`
/// extended to the 5 bits of `y`), `test03` (`:17`, `~(a >>> 1) == b`, the
/// unsigned `a` turning the relation unsigned), `test04` (`:24`, `~(a -
/// 1'b0)` at the 2 bits of `y`), `test07` (`:46`, `2'b11 != a+b`, unsigned
/// at 3 bits), `test08` (`:53`, `a == ($signed(b) >>> 1)`, where the
/// unsigned `a` turns the shift logical), `test09` (`:60`, `a ? b : c` of two
/// signed values extended to 4 bits) and `test10` (`:68`, the parity of the
/// same choice at its own 3 bits). Yosys synthesizes the modules and the
/// netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn test01(a: u8) -> u8 {
        (!a >> 4) & 0xF
    }

    #[inline(never)]
    fn test02(a: u8) -> u8 {
        let a = ((a << 4).cast_signed() >> 4).cast_unsigned() & 0x1F;
        ((!a) & 0x1F) >> 1
    }

    #[inline(never)]
    fn test03(a: u8, b: u8) -> bool {
        (!((a & 7) >> 1)) & 7 == b & 3
    }

    #[inline(never)]
    fn test04(a: bool) -> u8 {
        !u8::from(a).wrapping_sub(0) & 3
    }

    #[inline(never)]
    fn test07(a: u8, b: u8) -> bool {
        0b11 != (a & 3).wrapping_add(b & 7) & 7
    }

    #[inline(never)]
    fn test08(a: u8, b: u8) -> bool {
        a & 3 == (b & 3) >> 1
    }

    #[inline(never)]
    fn test09(a: bool, b: u8, c: u8) -> u8 {
        let b = (b << 6).cast_signed() >> 6;
        let c = (c << 5).cast_signed() >> 5;
        (if a { b } else { c }).cast_unsigned() & 0xF
    }

    #[inline(never)]
    fn test10(a: bool, b: u8, c: u8) -> bool {
        let b = (b << 6).cast_signed() >> 6;
        let c = (c << 5).cast_signed() >> 5;
        let choice = (if a { b } else { c }).cast_unsigned() & 7;
        choice.count_ones() % 2 == 1
    }

    holds!(
        test01, test02, test03, test04, test07, test08, test09, test10
        => [Verilog]
    );
};

/// `verilog/size_cast.ys`, the design `top` of `verilog/size_cast.sv`: the
/// 552 assertions of its `always @*` block, each a size cast (`1'`, `2'`,
/// `3'`, the typedefs `u1bit_t`, `s1bit_t`, `u2bit_t`, `s2bit_t`, `u3bit_t`,
/// `byte`, `int` and the packed struct `s12bit_packed_struct_t` of 12 bits)
/// of a 1-bit or 2-bit variable `L1b0` to `L2sb11`, plain, ored with `'1` or
/// with `'0`, or chosen by `y` against `'0`, `'1`, `1'sb0`, `1'sb1`,
/// `s1bit_t'(0)` and `s1bit_t'(1)`, compared with the value the source
/// spells. A cast extends its operand with its sign where every operand of
/// the expression is signed and with zeros otherwise, and `'1` fills the
/// width of the cast. `sat -prove-asserts` proves every assertion after
/// `proc`, `opt -full` and `async2sync`: the design holds.
const _: () = {
    type Value = (u64, u32, bool);

    const L1B0: Value = (0, 1, false);
    const L1B1: Value = (1, 1, false);
    const L1SB0: Value = (0, 1, true);
    const L1SB1: Value = (1, 1, true);
    const L2B00: Value = (0, 2, false);
    const L2B01: Value = (1, 2, false);
    const L2B10: Value = (2, 2, false);
    const L2B11: Value = (3, 2, false);
    const L2SB00: Value = (0, 2, true);
    const L2SB01: Value = (1, 2, true);
    const L2SB10: Value = (2, 2, true);
    const L2SB11: Value = (3, 2, true);
    const ZEROS: Value = (0, 64, false);
    const ONES: Value = (u64::MAX, 64, false);
    const SB0: Value = (0, 1, true);
    const SB1: Value = (1, 1, true);

    #[inline(always)]
    fn mask(width: u32) -> u64 {
        u64::MAX.wrapping_shr(64_u32.wrapping_sub(width))
    }

    #[inline(always)]
    fn cast((bits, width, signed): Value, to: u32) -> u64 {
        let shift = 64_u32.wrapping_sub(width);
        let value = if signed {
            bits.wrapping_shl(shift)
                .cast_signed()
                .wrapping_shr(shift)
                .cast_unsigned()
        } else {
            bits & mask(width)
        };
        value & mask(to)
    }

    #[inline(always)]
    fn fill(_value: Value, to: u32) -> u64 {
        mask(to)
    }

    #[inline(always)]
    fn unsigned((bits, width, _): Value) -> Value {
        (bits, width, false)
    }

    #[inline(always)]
    fn choose(y: bool, value: Value, other: Value, to: u32) -> u64 {
        let signed = value.2 && other.2;
        let (bits, width, _) = if y { value } else { other };
        cast((bits, width, signed), to)
    }

    #[inline(never)]
    fn size_cast() {
        let y = true;
        asserted(cast(L1B0, 1) == 0b0);
        asserted(cast(L1B1, 1) == 0b1);
        asserted(cast(L1SB0, 1) == 0b0);
        asserted(cast(L1SB1, 1) == 0b1);
        asserted(cast(L2B00, 1) == 0b0);
        asserted(cast(L2B01, 1) == 0b1);
        asserted(cast(L2B10, 1) == 0b0);
        asserted(cast(L2B11, 1) == 0b1);
        asserted(cast(L2SB00, 1) == 0b0);
        asserted(cast(L2SB01, 1) == 0b1);
        asserted(cast(L2SB10, 1) == 0b0);
        asserted(cast(L2SB11, 1) == 0b1);
        asserted(cast(L1B0, 1) == 0b0);
        asserted(cast(L1B1, 1) == 0b1);
        asserted(cast(L1SB0, 1) == 0b0);
        asserted(cast(L1SB1, 1) == 0b1);
        asserted(cast(L2B00, 1) == 0b0);
        asserted(cast(L2B01, 1) == 0b1);
        asserted(cast(L2B10, 1) == 0b0);
        asserted(cast(L2B11, 1) == 0b1);
        asserted(cast(L2SB00, 1) == 0b0);
        asserted(cast(L2SB01, 1) == 0b1);
        asserted(cast(L2SB10, 1) == 0b0);
        asserted(cast(L2SB11, 1) == 0b1);
        asserted(cast(L1B0, 2) == 0b00);
        asserted(cast(L1B1, 2) == 0b01);
        asserted(cast(L1SB0, 2) == 0b00);
        asserted(cast(L1SB1, 2) == 0b11);
        asserted(cast(L2B00, 2) == 0b00);
        asserted(cast(L2B01, 2) == 0b01);
        asserted(cast(L2B10, 2) == 0b10);
        asserted(cast(L2B11, 2) == 0b11);
        asserted(cast(L2SB00, 2) == 0b00);
        asserted(cast(L2SB01, 2) == 0b01);
        asserted(cast(L2SB10, 2) == 0b10);
        asserted(cast(L2SB11, 2) == 0b11);
        asserted(cast(L1B0, 2) == 0b00);
        asserted(cast(L1B1, 2) == 0b01);
        asserted(cast(L1SB0, 2) == 0b00);
        asserted(cast(L1SB1, 2) == 0b11);
        asserted(cast(L2B00, 2) == 0b00);
        asserted(cast(L2B01, 2) == 0b01);
        asserted(cast(L2B10, 2) == 0b10);
        asserted(cast(L2B11, 2) == 0b11);
        asserted(cast(L2SB00, 2) == 0b00);
        asserted(cast(L2SB01, 2) == 0b01);
        asserted(cast(L2SB10, 2) == 0b10);
        asserted(cast(L2SB11, 2) == 0b11);
        asserted(cast(L1B0, 3) == 0b000);
        asserted(cast(L1B1, 3) == 0b001);
        asserted(cast(L1SB0, 3) == 0b000);
        asserted(cast(L1SB1, 3) == 0b111);
        asserted(cast(L2B00, 3) == 0b000);
        asserted(cast(L2B01, 3) == 0b001);
        asserted(cast(L2B10, 3) == 0b010);
        asserted(cast(L2B11, 3) == 0b011);
        asserted(cast(L2SB00, 3) == 0b000);
        asserted(cast(L2SB01, 3) == 0b001);
        asserted(cast(L2SB10, 3) == 0b110);
        asserted(cast(L2SB11, 3) == 0b111);
        asserted(cast(L1B0, 3) == 0b000);
        asserted(cast(L1B1, 3) == 0b001);
        asserted(cast(L1SB0, 3) == 0b000);
        asserted(cast(L1SB1, 3) == 0b111);
        asserted(cast(L2B00, 3) == 0b000);
        asserted(cast(L2B01, 3) == 0b001);
        asserted(cast(L2B10, 3) == 0b010);
        asserted(cast(L2B11, 3) == 0b011);
        asserted(cast(L2SB00, 3) == 0b000);
        asserted(cast(L2SB01, 3) == 0b001);
        asserted(cast(L2SB10, 3) == 0b110);
        asserted(cast(L2SB11, 3) == 0b111);
        asserted(fill(L1B0, 3) == 0b111);
        asserted(fill(L1B1, 3) == 0b111);
        asserted(fill(L1SB0, 3) == 0b111);
        asserted(fill(L1SB1, 3) == 0b111);
        asserted(fill(L2B00, 3) == 0b111);
        asserted(fill(L2B01, 3) == 0b111);
        asserted(fill(L2B10, 3) == 0b111);
        asserted(fill(L2B11, 3) == 0b111);
        asserted(fill(L2SB00, 3) == 0b111);
        asserted(fill(L2SB01, 3) == 0b111);
        asserted(fill(L2SB10, 3) == 0b111);
        asserted(fill(L2SB11, 3) == 0b111);
        asserted(fill(L1B0, 3) == 0b111);
        asserted(fill(L1B1, 3) == 0b111);
        asserted(fill(L1SB0, 3) == 0b111);
        asserted(fill(L1SB1, 3) == 0b111);
        asserted(fill(L2B00, 3) == 0b111);
        asserted(fill(L2B01, 3) == 0b111);
        asserted(fill(L2B10, 3) == 0b111);
        asserted(fill(L2B11, 3) == 0b111);
        asserted(fill(L2SB00, 3) == 0b111);
        asserted(fill(L2SB01, 3) == 0b111);
        asserted(fill(L2SB10, 3) == 0b111);
        asserted(fill(L2SB11, 3) == 0b111);
        asserted(fill(L1B0, 8) == 0xff);
        asserted(fill(L1B1, 8) == 0xff);
        asserted(fill(L1SB0, 8) == 0xff);
        asserted(fill(L1SB1, 8) == 0xff);
        asserted(fill(L2B00, 8) == 0xff);
        asserted(fill(L2B01, 8) == 0xff);
        asserted(fill(L2B10, 8) == 0xff);
        asserted(fill(L2B11, 8) == 0xff);
        asserted(fill(L2SB00, 8) == 0xff);
        asserted(fill(L2SB01, 8) == 0xff);
        asserted(fill(L2SB10, 8) == 0xff);
        asserted(fill(L2SB11, 8) == 0xff);
        asserted(fill(L1B0, 32) == 0xffff_ffff);
        asserted(fill(L1B1, 32) == 0xffff_ffff);
        asserted(fill(L1SB0, 32) == 0xffff_ffff);
        asserted(fill(L1SB1, 32) == 0xffff_ffff);
        asserted(fill(L2B00, 32) == 0xffff_ffff);
        asserted(fill(L2B01, 32) == 0xffff_ffff);
        asserted(fill(L2B10, 32) == 0xffff_ffff);
        asserted(fill(L2B11, 32) == 0xffff_ffff);
        asserted(fill(L2SB00, 32) == 0xffff_ffff);
        asserted(fill(L2SB01, 32) == 0xffff_ffff);
        asserted(fill(L2SB10, 32) == 0xffff_ffff);
        asserted(fill(L2SB11, 32) == 0xffff_ffff);
        asserted(fill(L1B0, 12) == 0xfff);
        asserted(fill(L1B1, 12) == 0xfff);
        asserted(fill(L1SB0, 12) == 0xfff);
        asserted(fill(L1SB1, 12) == 0xfff);
        asserted(fill(L2B00, 12) == 0xfff);
        asserted(fill(L2B01, 12) == 0xfff);
        asserted(fill(L2B10, 12) == 0xfff);
        asserted(fill(L2B11, 12) == 0xfff);
        asserted(fill(L2SB00, 12) == 0xfff);
        asserted(fill(L2SB01, 12) == 0xfff);
        asserted(fill(L2SB10, 12) == 0xfff);
        asserted(fill(L2SB11, 12) == 0xfff);
        asserted(cast(unsigned(L1B0), 3) == 0b000);
        asserted(cast(unsigned(L1B1), 3) == 0b001);
        asserted(cast(unsigned(L1SB0), 3) == 0b000);
        asserted(cast(unsigned(L1SB1), 3) == 0b001);
        asserted(cast(unsigned(L2B00), 3) == 0b000);
        asserted(cast(unsigned(L2B01), 3) == 0b001);
        asserted(cast(unsigned(L2B10), 3) == 0b010);
        asserted(cast(unsigned(L2B11), 3) == 0b011);
        asserted(cast(unsigned(L2SB00), 3) == 0b000);
        asserted(cast(unsigned(L2SB01), 3) == 0b001);
        asserted(cast(unsigned(L2SB10), 3) == 0b010);
        asserted(cast(unsigned(L2SB11), 3) == 0b011);
        asserted(cast(unsigned(L1B0), 3) == 0b000);
        asserted(cast(unsigned(L1B1), 3) == 0b001);
        asserted(cast(unsigned(L1SB0), 3) == 0b000);
        asserted(cast(unsigned(L1SB1), 3) == 0b001);
        asserted(cast(unsigned(L2B00), 3) == 0b000);
        asserted(cast(unsigned(L2B01), 3) == 0b001);
        asserted(cast(unsigned(L2B10), 3) == 0b010);
        asserted(cast(unsigned(L2B11), 3) == 0b011);
        asserted(cast(unsigned(L2SB00), 3) == 0b000);
        asserted(cast(unsigned(L2SB01), 3) == 0b001);
        asserted(cast(unsigned(L2SB10), 3) == 0b010);
        asserted(cast(unsigned(L2SB11), 3) == 0b011);
        asserted(cast(unsigned(L1B0), 8) == 0x00);
        asserted(cast(unsigned(L1B1), 8) == 0x01);
        asserted(cast(unsigned(L1SB0), 8) == 0x00);
        asserted(cast(unsigned(L1SB1), 8) == 0x01);
        asserted(cast(unsigned(L2B00), 8) == 0x00);
        asserted(cast(unsigned(L2B01), 8) == 0x01);
        asserted(cast(unsigned(L2B10), 8) == 0x02);
        asserted(cast(unsigned(L2B11), 8) == 0x03);
        asserted(cast(unsigned(L2SB00), 8) == 0x00);
        asserted(cast(unsigned(L2SB01), 8) == 0x01);
        asserted(cast(unsigned(L2SB10), 8) == 0x02);
        asserted(cast(unsigned(L2SB11), 8) == 0x03);
        asserted(cast(unsigned(L1B0), 32) == 0x0000_0000);
        asserted(cast(unsigned(L1B1), 32) == 0x0000_0001);
        asserted(cast(unsigned(L1SB0), 32) == 0x0000_0000);
        asserted(cast(unsigned(L1SB1), 32) == 0x0000_0001);
        asserted(cast(unsigned(L2B00), 32) == 0x0000_0000);
        asserted(cast(unsigned(L2B01), 32) == 0x0000_0001);
        asserted(cast(unsigned(L2B10), 32) == 0x0000_0002);
        asserted(cast(unsigned(L2B11), 32) == 0x0000_0003);
        asserted(cast(unsigned(L2SB00), 32) == 0x0000_0000);
        asserted(cast(unsigned(L2SB01), 32) == 0x0000_0001);
        asserted(cast(unsigned(L2SB10), 32) == 0x0000_0002);
        asserted(cast(unsigned(L2SB11), 32) == 0x0000_0003);
        asserted(cast(unsigned(L1B0), 12) == 0x000);
        asserted(cast(unsigned(L1B1), 12) == 0x001);
        asserted(cast(unsigned(L1SB0), 12) == 0x000);
        asserted(cast(unsigned(L1SB1), 12) == 0x001);
        asserted(cast(unsigned(L2B00), 12) == 0x000);
        asserted(cast(unsigned(L2B01), 12) == 0x001);
        asserted(cast(unsigned(L2B10), 12) == 0x002);
        asserted(cast(unsigned(L2B11), 12) == 0x003);
        asserted(cast(unsigned(L2SB00), 12) == 0x000);
        asserted(cast(unsigned(L2SB01), 12) == 0x001);
        asserted(cast(unsigned(L2SB10), 12) == 0x002);
        asserted(cast(unsigned(L2SB11), 12) == 0x003);
        asserted(choose(y, L1B0, ONES, 3) == 0b000);
        asserted(choose(y, L1B1, ONES, 3) == 0b001);
        asserted(choose(y, L1SB0, ONES, 3) == 0b000);
        asserted(choose(y, L1SB1, ONES, 3) == 0b001);
        asserted(choose(y, L2B00, ONES, 3) == 0b000);
        asserted(choose(y, L2B01, ONES, 3) == 0b001);
        asserted(choose(y, L2B10, ONES, 3) == 0b010);
        asserted(choose(y, L2B11, ONES, 3) == 0b011);
        asserted(choose(y, L2SB00, ONES, 3) == 0b000);
        asserted(choose(y, L2SB01, ONES, 3) == 0b001);
        asserted(choose(y, L2SB10, ONES, 3) == 0b010);
        asserted(choose(y, L2SB11, ONES, 3) == 0b011);
        asserted(choose(y, L1B0, ONES, 3) == 0b000);
        asserted(choose(y, L1B1, ONES, 3) == 0b001);
        asserted(choose(y, L1SB0, ONES, 3) == 0b000);
        asserted(choose(y, L1SB1, ONES, 3) == 0b001);
        asserted(choose(y, L2B00, ONES, 3) == 0b000);
        asserted(choose(y, L2B01, ONES, 3) == 0b001);
        asserted(choose(y, L2B10, ONES, 3) == 0b010);
        asserted(choose(y, L2B11, ONES, 3) == 0b011);
        asserted(choose(y, L2SB00, ONES, 3) == 0b000);
        asserted(choose(y, L2SB01, ONES, 3) == 0b001);
        asserted(choose(y, L2SB10, ONES, 3) == 0b010);
        asserted(choose(y, L2SB11, ONES, 3) == 0b011);
        asserted(choose(y, L1B0, ONES, 8) == 0x00);
        asserted(choose(y, L1B1, ONES, 8) == 0x01);
        asserted(choose(y, L1SB0, ONES, 8) == 0x00);
        asserted(choose(y, L1SB1, ONES, 8) == 0x01);
        asserted(choose(y, L2B00, ONES, 8) == 0x00);
        asserted(choose(y, L2B01, ONES, 8) == 0x01);
        asserted(choose(y, L2B10, ONES, 8) == 0x02);
        asserted(choose(y, L2B11, ONES, 8) == 0x03);
        asserted(choose(y, L2SB00, ONES, 8) == 0x00);
        asserted(choose(y, L2SB01, ONES, 8) == 0x01);
        asserted(choose(y, L2SB10, ONES, 8) == 0x02);
        asserted(choose(y, L2SB11, ONES, 8) == 0x03);
        asserted(choose(y, L1B0, ONES, 32) == 0x0000_0000);
        asserted(choose(y, L1B1, ONES, 32) == 0x0000_0001);
        asserted(choose(y, L1SB0, ONES, 32) == 0x0000_0000);
        asserted(choose(y, L1SB1, ONES, 32) == 0x0000_0001);
        asserted(choose(y, L2B00, ONES, 32) == 0x0000_0000);
        asserted(choose(y, L2B01, ONES, 32) == 0x0000_0001);
        asserted(choose(y, L2B10, ONES, 32) == 0x0000_0002);
        asserted(choose(y, L2B11, ONES, 32) == 0x0000_0003);
        asserted(choose(y, L2SB00, ONES, 32) == 0x0000_0000);
        asserted(choose(y, L2SB01, ONES, 32) == 0x0000_0001);
        asserted(choose(y, L2SB10, ONES, 32) == 0x0000_0002);
        asserted(choose(y, L2SB11, ONES, 32) == 0x0000_0003);
        asserted(choose(y, L1B0, ONES, 12) == 0x000);
        asserted(choose(y, L1B1, ONES, 12) == 0x001);
        asserted(choose(y, L1SB0, ONES, 12) == 0x000);
        asserted(choose(y, L1SB1, ONES, 12) == 0x001);
        asserted(choose(y, L2B00, ONES, 12) == 0x000);
        asserted(choose(y, L2B01, ONES, 12) == 0x001);
        asserted(choose(y, L2B10, ONES, 12) == 0x002);
        asserted(choose(y, L2B11, ONES, 12) == 0x003);
        asserted(choose(y, L2SB00, ONES, 12) == 0x000);
        asserted(choose(y, L2SB01, ONES, 12) == 0x001);
        asserted(choose(y, L2SB10, ONES, 12) == 0x002);
        asserted(choose(y, L2SB11, ONES, 12) == 0x003);
        asserted(choose(y, L1B0, ZEROS, 3) == 0b000);
        asserted(choose(y, L1B1, ZEROS, 3) == 0b001);
        asserted(choose(y, L1SB0, ZEROS, 3) == 0b000);
        asserted(choose(y, L1SB1, ZEROS, 3) == 0b001);
        asserted(choose(y, L2B00, ZEROS, 3) == 0b000);
        asserted(choose(y, L2B01, ZEROS, 3) == 0b001);
        asserted(choose(y, L2B10, ZEROS, 3) == 0b010);
        asserted(choose(y, L2B11, ZEROS, 3) == 0b011);
        asserted(choose(y, L2SB00, ZEROS, 3) == 0b000);
        asserted(choose(y, L2SB01, ZEROS, 3) == 0b001);
        asserted(choose(y, L2SB10, ZEROS, 3) == 0b010);
        asserted(choose(y, L2SB11, ZEROS, 3) == 0b011);
        asserted(choose(y, L1B0, ZEROS, 3) == 0b000);
        asserted(choose(y, L1B1, ZEROS, 3) == 0b001);
        asserted(choose(y, L1SB0, ZEROS, 3) == 0b000);
        asserted(choose(y, L1SB1, ZEROS, 3) == 0b001);
        asserted(choose(y, L2B00, ZEROS, 3) == 0b000);
        asserted(choose(y, L2B01, ZEROS, 3) == 0b001);
        asserted(choose(y, L2B10, ZEROS, 3) == 0b010);
        asserted(choose(y, L2B11, ZEROS, 3) == 0b011);
        asserted(choose(y, L2SB00, ZEROS, 3) == 0b000);
        asserted(choose(y, L2SB01, ZEROS, 3) == 0b001);
        asserted(choose(y, L2SB10, ZEROS, 3) == 0b010);
        asserted(choose(y, L2SB11, ZEROS, 3) == 0b011);
        asserted(choose(y, L1B0, ZEROS, 8) == 0x00);
        asserted(choose(y, L1B1, ZEROS, 8) == 0x01);
        asserted(choose(y, L1SB0, ZEROS, 8) == 0x00);
        asserted(choose(y, L1SB1, ZEROS, 8) == 0x01);
        asserted(choose(y, L2B00, ZEROS, 8) == 0x00);
        asserted(choose(y, L2B01, ZEROS, 8) == 0x01);
        asserted(choose(y, L2B10, ZEROS, 8) == 0x02);
        asserted(choose(y, L2B11, ZEROS, 8) == 0x03);
        asserted(choose(y, L2SB00, ZEROS, 8) == 0x00);
        asserted(choose(y, L2SB01, ZEROS, 8) == 0x01);
        asserted(choose(y, L2SB10, ZEROS, 8) == 0x02);
        asserted(choose(y, L2SB11, ZEROS, 8) == 0x03);
        asserted(choose(y, L1B0, ZEROS, 32) == 0x0000_0000);
        asserted(choose(y, L1B1, ZEROS, 32) == 0x0000_0001);
        asserted(choose(y, L1SB0, ZEROS, 32) == 0x0000_0000);
        asserted(choose(y, L1SB1, ZEROS, 32) == 0x0000_0001);
        asserted(choose(y, L2B00, ZEROS, 32) == 0x0000_0000);
        asserted(choose(y, L2B01, ZEROS, 32) == 0x0000_0001);
        asserted(choose(y, L2B10, ZEROS, 32) == 0x0000_0002);
        asserted(choose(y, L2B11, ZEROS, 32) == 0x0000_0003);
        asserted(choose(y, L2SB00, ZEROS, 32) == 0x0000_0000);
        asserted(choose(y, L2SB01, ZEROS, 32) == 0x0000_0001);
        asserted(choose(y, L2SB10, ZEROS, 32) == 0x0000_0002);
        asserted(choose(y, L2SB11, ZEROS, 32) == 0x0000_0003);
        asserted(choose(y, L1B0, ZEROS, 12) == 0x000);
        asserted(choose(y, L1B1, ZEROS, 12) == 0x001);
        asserted(choose(y, L1SB0, ZEROS, 12) == 0x000);
        asserted(choose(y, L1SB1, ZEROS, 12) == 0x001);
        asserted(choose(y, L2B00, ZEROS, 12) == 0x000);
        asserted(choose(y, L2B01, ZEROS, 12) == 0x001);
        asserted(choose(y, L2B10, ZEROS, 12) == 0x002);
        asserted(choose(y, L2B11, ZEROS, 12) == 0x003);
        asserted(choose(y, L2SB00, ZEROS, 12) == 0x000);
        asserted(choose(y, L2SB01, ZEROS, 12) == 0x001);
        asserted(choose(y, L2SB10, ZEROS, 12) == 0x002);
        asserted(choose(y, L2SB11, ZEROS, 12) == 0x003);
        asserted(choose(y, L1B0, SB0, 3) == 0b000);
        asserted(choose(y, L1B1, SB0, 3) == 0b001);
        asserted(choose(y, L1SB0, SB0, 3) == 0b000);
        asserted(choose(y, L1SB1, SB0, 3) == 0b111);
        asserted(choose(y, L2B00, SB0, 3) == 0b000);
        asserted(choose(y, L2B01, SB0, 3) == 0b001);
        asserted(choose(y, L2B10, SB0, 3) == 0b010);
        asserted(choose(y, L2B11, SB0, 3) == 0b011);
        asserted(choose(y, L2SB00, SB0, 3) == 0b000);
        asserted(choose(y, L2SB01, SB0, 3) == 0b001);
        asserted(choose(y, L2SB10, SB0, 3) == 0b110);
        asserted(choose(y, L2SB11, SB0, 3) == 0b111);
        asserted(choose(y, L1B0, SB0, 3) == 0b000);
        asserted(choose(y, L1B1, SB0, 3) == 0b001);
        asserted(choose(y, L1SB0, SB0, 3) == 0b000);
        asserted(choose(y, L1SB1, SB0, 3) == 0b111);
        asserted(choose(y, L2B00, SB0, 3) == 0b000);
        asserted(choose(y, L2B01, SB0, 3) == 0b001);
        asserted(choose(y, L2B10, SB0, 3) == 0b010);
        asserted(choose(y, L2B11, SB0, 3) == 0b011);
        asserted(choose(y, L2SB00, SB0, 3) == 0b000);
        asserted(choose(y, L2SB01, SB0, 3) == 0b001);
        asserted(choose(y, L2SB10, SB0, 3) == 0b110);
        asserted(choose(y, L2SB11, SB0, 3) == 0b111);
        asserted(choose(y, L1B0, SB0, 8) == 0x00);
        asserted(choose(y, L1B1, SB0, 8) == 0x01);
        asserted(choose(y, L1SB0, SB0, 8) == 0x00);
        asserted(choose(y, L1SB1, SB0, 8) == 0xff);
        asserted(choose(y, L2B00, SB0, 8) == 0x00);
        asserted(choose(y, L2B01, SB0, 8) == 0x01);
        asserted(choose(y, L2B10, SB0, 8) == 0x02);
        asserted(choose(y, L2B11, SB0, 8) == 0x03);
        asserted(choose(y, L2SB00, SB0, 8) == 0x00);
        asserted(choose(y, L2SB01, SB0, 8) == 0x01);
        asserted(choose(y, L2SB10, SB0, 8) == 0xfe);
        asserted(choose(y, L2SB11, SB0, 8) == 0xff);
        asserted(choose(y, L1B0, SB0, 32) == 0x0000_0000);
        asserted(choose(y, L1B1, SB0, 32) == 0x0000_0001);
        asserted(choose(y, L1SB0, SB0, 32) == 0x0000_0000);
        asserted(choose(y, L1SB1, SB0, 32) == 0xffff_ffff);
        asserted(choose(y, L2B00, SB0, 32) == 0x0000_0000);
        asserted(choose(y, L2B01, SB0, 32) == 0x0000_0001);
        asserted(choose(y, L2B10, SB0, 32) == 0x0000_0002);
        asserted(choose(y, L2B11, SB0, 32) == 0x0000_0003);
        asserted(choose(y, L2SB00, SB0, 32) == 0x0000_0000);
        asserted(choose(y, L2SB01, SB0, 32) == 0x0000_0001);
        asserted(choose(y, L2SB10, SB0, 32) == 0xffff_fffe);
        asserted(choose(y, L2SB11, SB0, 32) == 0xffff_ffff);
        asserted(choose(y, L1B0, SB0, 12) == 0x000);
        asserted(choose(y, L1B1, SB0, 12) == 0x001);
        asserted(choose(y, L1SB0, SB0, 12) == 0x000);
        asserted(choose(y, L1SB1, SB0, 12) == 0xfff);
        asserted(choose(y, L2B00, SB0, 12) == 0x000);
        asserted(choose(y, L2B01, SB0, 12) == 0x001);
        asserted(choose(y, L2B10, SB0, 12) == 0x002);
        asserted(choose(y, L2B11, SB0, 12) == 0x003);
        asserted(choose(y, L2SB00, SB0, 12) == 0x000);
        asserted(choose(y, L2SB01, SB0, 12) == 0x001);
        asserted(choose(y, L2SB10, SB0, 12) == 0xffe);
        asserted(choose(y, L2SB11, SB0, 12) == 0xfff);
        asserted(choose(y, L1B0, SB0, 3) == 0b000);
        asserted(choose(y, L1B1, SB0, 3) == 0b001);
        asserted(choose(y, L1SB0, SB0, 3) == 0b000);
        asserted(choose(y, L1SB1, SB0, 3) == 0b111);
        asserted(choose(y, L2B00, SB0, 3) == 0b000);
        asserted(choose(y, L2B01, SB0, 3) == 0b001);
        asserted(choose(y, L2B10, SB0, 3) == 0b010);
        asserted(choose(y, L2B11, SB0, 3) == 0b011);
        asserted(choose(y, L2SB00, SB0, 3) == 0b000);
        asserted(choose(y, L2SB01, SB0, 3) == 0b001);
        asserted(choose(y, L2SB10, SB0, 3) == 0b110);
        asserted(choose(y, L2SB11, SB0, 3) == 0b111);
        asserted(choose(y, L1B0, SB0, 3) == 0b000);
        asserted(choose(y, L1B1, SB0, 3) == 0b001);
        asserted(choose(y, L1SB0, SB0, 3) == 0b000);
        asserted(choose(y, L1SB1, SB0, 3) == 0b111);
        asserted(choose(y, L2B00, SB0, 3) == 0b000);
        asserted(choose(y, L2B01, SB0, 3) == 0b001);
        asserted(choose(y, L2B10, SB0, 3) == 0b010);
        asserted(choose(y, L2B11, SB0, 3) == 0b011);
        asserted(choose(y, L2SB00, SB0, 3) == 0b000);
        asserted(choose(y, L2SB01, SB0, 3) == 0b001);
        asserted(choose(y, L2SB10, SB0, 3) == 0b110);
        asserted(choose(y, L2SB11, SB0, 3) == 0b111);
        asserted(choose(y, L1B0, SB0, 8) == 0x00);
        asserted(choose(y, L1B1, SB0, 8) == 0x01);
        asserted(choose(y, L1SB0, SB0, 8) == 0x00);
        asserted(choose(y, L1SB1, SB0, 8) == 0xff);
        asserted(choose(y, L2B00, SB0, 8) == 0x00);
        asserted(choose(y, L2B01, SB0, 8) == 0x01);
        asserted(choose(y, L2B10, SB0, 8) == 0x02);
        asserted(choose(y, L2B11, SB0, 8) == 0x03);
        asserted(choose(y, L2SB00, SB0, 8) == 0x00);
        asserted(choose(y, L2SB01, SB0, 8) == 0x01);
        asserted(choose(y, L2SB10, SB0, 8) == 0xfe);
        asserted(choose(y, L2SB11, SB0, 8) == 0xff);
        asserted(choose(y, L1B0, SB0, 32) == 0x0000_0000);
        asserted(choose(y, L1B1, SB0, 32) == 0x0000_0001);
        asserted(choose(y, L1SB0, SB0, 32) == 0x0000_0000);
        asserted(choose(y, L1SB1, SB0, 32) == 0xffff_ffff);
        asserted(choose(y, L2B00, SB0, 32) == 0x0000_0000);
        asserted(choose(y, L2B01, SB0, 32) == 0x0000_0001);
        asserted(choose(y, L2B10, SB0, 32) == 0x0000_0002);
        asserted(choose(y, L2B11, SB0, 32) == 0x0000_0003);
        asserted(choose(y, L2SB00, SB0, 32) == 0x0000_0000);
        asserted(choose(y, L2SB01, SB0, 32) == 0x0000_0001);
        asserted(choose(y, L2SB10, SB0, 32) == 0xffff_fffe);
        asserted(choose(y, L2SB11, SB0, 32) == 0xffff_ffff);
        asserted(choose(y, L1B0, SB0, 12) == 0x000);
        asserted(choose(y, L1B1, SB0, 12) == 0x001);
        asserted(choose(y, L1SB0, SB0, 12) == 0x000);
        asserted(choose(y, L1SB1, SB0, 12) == 0xfff);
        asserted(choose(y, L2B00, SB0, 12) == 0x000);
        asserted(choose(y, L2B01, SB0, 12) == 0x001);
        asserted(choose(y, L2B10, SB0, 12) == 0x002);
        asserted(choose(y, L2B11, SB0, 12) == 0x003);
        asserted(choose(y, L2SB00, SB0, 12) == 0x000);
        asserted(choose(y, L2SB01, SB0, 12) == 0x001);
        asserted(choose(y, L2SB10, SB0, 12) == 0xffe);
        asserted(choose(y, L2SB11, SB0, 12) == 0xfff);
        asserted(choose(y, L1B0, SB1, 3) == 0b000);
        asserted(choose(y, L1B1, SB1, 3) == 0b001);
        asserted(choose(y, L1SB0, SB1, 3) == 0b000);
        asserted(choose(y, L1SB1, SB1, 3) == 0b111);
        asserted(choose(y, L2B00, SB1, 3) == 0b000);
        asserted(choose(y, L2B01, SB1, 3) == 0b001);
        asserted(choose(y, L2B10, SB1, 3) == 0b010);
        asserted(choose(y, L2B11, SB1, 3) == 0b011);
        asserted(choose(y, L2SB00, SB1, 3) == 0b000);
        asserted(choose(y, L2SB01, SB1, 3) == 0b001);
        asserted(choose(y, L2SB10, SB1, 3) == 0b110);
        asserted(choose(y, L2SB11, SB1, 3) == 0b111);
        asserted(choose(y, L1B0, SB1, 3) == 0b000);
        asserted(choose(y, L1B1, SB1, 3) == 0b001);
        asserted(choose(y, L1SB0, SB1, 3) == 0b000);
        asserted(choose(y, L1SB1, SB1, 3) == 0b111);
        asserted(choose(y, L2B00, SB1, 3) == 0b000);
        asserted(choose(y, L2B01, SB1, 3) == 0b001);
        asserted(choose(y, L2B10, SB1, 3) == 0b010);
        asserted(choose(y, L2B11, SB1, 3) == 0b011);
        asserted(choose(y, L2SB00, SB1, 3) == 0b000);
        asserted(choose(y, L2SB01, SB1, 3) == 0b001);
        asserted(choose(y, L2SB10, SB1, 3) == 0b110);
        asserted(choose(y, L2SB11, SB1, 3) == 0b111);
        asserted(choose(y, L1B0, SB1, 8) == 0x00);
        asserted(choose(y, L1B1, SB1, 8) == 0x01);
        asserted(choose(y, L1SB0, SB1, 8) == 0x00);
        asserted(choose(y, L1SB1, SB1, 8) == 0xff);
        asserted(choose(y, L2B00, SB1, 8) == 0x00);
        asserted(choose(y, L2B01, SB1, 8) == 0x01);
        asserted(choose(y, L2B10, SB1, 8) == 0x02);
        asserted(choose(y, L2B11, SB1, 8) == 0x03);
        asserted(choose(y, L2SB00, SB1, 8) == 0x00);
        asserted(choose(y, L2SB01, SB1, 8) == 0x01);
        asserted(choose(y, L2SB10, SB1, 8) == 0xfe);
        asserted(choose(y, L2SB11, SB1, 8) == 0xff);
        asserted(choose(y, L1B0, SB1, 32) == 0x0000_0000);
        asserted(choose(y, L1B1, SB1, 32) == 0x0000_0001);
        asserted(choose(y, L1SB0, SB1, 32) == 0x0000_0000);
        asserted(choose(y, L1SB1, SB1, 32) == 0xffff_ffff);
        asserted(choose(y, L2B00, SB1, 32) == 0x0000_0000);
        asserted(choose(y, L2B01, SB1, 32) == 0x0000_0001);
        asserted(choose(y, L2B10, SB1, 32) == 0x0000_0002);
        asserted(choose(y, L2B11, SB1, 32) == 0x0000_0003);
        asserted(choose(y, L2SB00, SB1, 32) == 0x0000_0000);
        asserted(choose(y, L2SB01, SB1, 32) == 0x0000_0001);
        asserted(choose(y, L2SB10, SB1, 32) == 0xffff_fffe);
        asserted(choose(y, L2SB11, SB1, 32) == 0xffff_ffff);
        asserted(choose(y, L1B0, SB1, 12) == 0x000);
        asserted(choose(y, L1B1, SB1, 12) == 0x001);
        asserted(choose(y, L1SB0, SB1, 12) == 0x000);
        asserted(choose(y, L1SB1, SB1, 12) == 0xfff);
        asserted(choose(y, L2B00, SB1, 12) == 0x000);
        asserted(choose(y, L2B01, SB1, 12) == 0x001);
        asserted(choose(y, L2B10, SB1, 12) == 0x002);
        asserted(choose(y, L2B11, SB1, 12) == 0x003);
        asserted(choose(y, L2SB00, SB1, 12) == 0x000);
        asserted(choose(y, L2SB01, SB1, 12) == 0x001);
        asserted(choose(y, L2SB10, SB1, 12) == 0xffe);
        asserted(choose(y, L2SB11, SB1, 12) == 0xfff);
        asserted(choose(y, L1B0, SB1, 3) == 0b000);
        asserted(choose(y, L1B1, SB1, 3) == 0b001);
        asserted(choose(y, L1SB0, SB1, 3) == 0b000);
        asserted(choose(y, L1SB1, SB1, 3) == 0b111);
        asserted(choose(y, L2B00, SB1, 3) == 0b000);
        asserted(choose(y, L2B01, SB1, 3) == 0b001);
        asserted(choose(y, L2B10, SB1, 3) == 0b010);
        asserted(choose(y, L2B11, SB1, 3) == 0b011);
        asserted(choose(y, L2SB00, SB1, 3) == 0b000);
        asserted(choose(y, L2SB01, SB1, 3) == 0b001);
        asserted(choose(y, L2SB10, SB1, 3) == 0b110);
        asserted(choose(y, L2SB11, SB1, 3) == 0b111);
        asserted(choose(y, L1B0, SB1, 3) == 0b000);
        asserted(choose(y, L1B1, SB1, 3) == 0b001);
        asserted(choose(y, L1SB0, SB1, 3) == 0b000);
        asserted(choose(y, L1SB1, SB1, 3) == 0b111);
        asserted(choose(y, L2B00, SB1, 3) == 0b000);
        asserted(choose(y, L2B01, SB1, 3) == 0b001);
        asserted(choose(y, L2B10, SB1, 3) == 0b010);
        asserted(choose(y, L2B11, SB1, 3) == 0b011);
        asserted(choose(y, L2SB00, SB1, 3) == 0b000);
        asserted(choose(y, L2SB01, SB1, 3) == 0b001);
        asserted(choose(y, L2SB10, SB1, 3) == 0b110);
        asserted(choose(y, L2SB11, SB1, 3) == 0b111);
        asserted(choose(y, L1B0, SB1, 8) == 0x00);
        asserted(choose(y, L1B1, SB1, 8) == 0x01);
        asserted(choose(y, L1SB0, SB1, 8) == 0x00);
        asserted(choose(y, L1SB1, SB1, 8) == 0xff);
        asserted(choose(y, L2B00, SB1, 8) == 0x00);
        asserted(choose(y, L2B01, SB1, 8) == 0x01);
        asserted(choose(y, L2B10, SB1, 8) == 0x02);
        asserted(choose(y, L2B11, SB1, 8) == 0x03);
        asserted(choose(y, L2SB00, SB1, 8) == 0x00);
        asserted(choose(y, L2SB01, SB1, 8) == 0x01);
        asserted(choose(y, L2SB10, SB1, 8) == 0xfe);
        asserted(choose(y, L2SB11, SB1, 8) == 0xff);
        asserted(choose(y, L1B0, SB1, 32) == 0x0000_0000);
        asserted(choose(y, L1B1, SB1, 32) == 0x0000_0001);
        asserted(choose(y, L1SB0, SB1, 32) == 0x0000_0000);
        asserted(choose(y, L1SB1, SB1, 32) == 0xffff_ffff);
        asserted(choose(y, L2B00, SB1, 32) == 0x0000_0000);
        asserted(choose(y, L2B01, SB1, 32) == 0x0000_0001);
        asserted(choose(y, L2B10, SB1, 32) == 0x0000_0002);
        asserted(choose(y, L2B11, SB1, 32) == 0x0000_0003);
        asserted(choose(y, L2SB00, SB1, 32) == 0x0000_0000);
        asserted(choose(y, L2SB01, SB1, 32) == 0x0000_0001);
        asserted(choose(y, L2SB10, SB1, 32) == 0xffff_fffe);
        asserted(choose(y, L2SB11, SB1, 32) == 0xffff_ffff);
        asserted(choose(y, L1B0, SB1, 12) == 0x000);
        asserted(choose(y, L1B1, SB1, 12) == 0x001);
        asserted(choose(y, L1SB0, SB1, 12) == 0x000);
        asserted(choose(y, L1SB1, SB1, 12) == 0xfff);
        asserted(choose(y, L2B00, SB1, 12) == 0x000);
        asserted(choose(y, L2B01, SB1, 12) == 0x001);
        asserted(choose(y, L2B10, SB1, 12) == 0x002);
        asserted(choose(y, L2B11, SB1, 12) == 0x003);
        asserted(choose(y, L2SB00, SB1, 12) == 0x000);
        asserted(choose(y, L2SB01, SB1, 12) == 0x001);
        asserted(choose(y, L2SB10, SB1, 12) == 0xffe);
        asserted(choose(y, L2SB11, SB1, 12) == 0xfff);
    }

    holds!(size_cast => [Verilog]);
};

/// `verilog/unbased_unsized.ys`, the design `top` of
/// `verilog/unbased_unsized.sv`: the unbased unsized literals `'0`, `'1`,
/// `'x` and `'z` fill the 64 bits of a continuous assignment, of the input
/// of `pass_through` and of the parameter `VALUE` of `set_param`, and the
/// size cast `3'(...)` fills 3 bits and extends them with zeros; the twenty
/// assertions compare each value with `===`, which reads the four states.
/// Each value reads as its bits, its `x` bits and its `z` bits. `sat -verify
/// -tempinduct -prove-asserts` proves every assertion after `hierarchy -top
/// top`, `proc`, `flatten`, `opt -full` and `async2sync`: the design holds.
const _: () = {
    type Four = (u64, u64, u64);

    const ZERO: Four = (0, 0, 0);
    const ONE: Four = (u64::MAX, 0, 0);
    const UNKNOWN: Four = (0, u64::MAX, 0);
    const FLOATING: Four = (0, 0, u64::MAX);

    #[inline(never)]
    fn pass_through(inp: Four) -> Four {
        inp
    }

    #[inline(never)]
    fn set_param(value: Four) -> Four {
        value
    }

    #[inline(always)]
    fn sized((bits, unknown, floating): Four) -> Four {
        (bits & 0b111, unknown & 0b111, floating & 0b111)
    }

    #[inline(never)]
    fn unbased_unsized() {
        let (l01, l02, l03, l04) = (ZERO, ONE, UNKNOWN, FLOATING);
        let (o01, o02, o03, o04) = (ZERO, ONE, UNKNOWN, FLOATING);
        let o05 = sized(ZERO);
        let o06 = sized(ONE);
        let o07 = sized(UNKNOWN);
        let o08 = sized(FLOATING);
        let o09 = pass_through(ZERO);
        let o10 = pass_through(ONE);
        let o11 = pass_through(UNKNOWN);
        let o12 = pass_through(FLOATING);
        let o13 = set_param(ZERO);
        let o14 = set_param(ONE);
        let o15 = set_param(UNKNOWN);
        let o16 = set_param(FLOATING);
        asserted(o01 == (0, 0, 0));
        asserted(o02 == (u64::MAX, 0, 0));
        asserted(o03 == (0, u64::MAX, 0));
        asserted(o04 == (0, 0, u64::MAX));
        asserted(o05 == (0b000, 0, 0));
        asserted(o06 == (0b111, 0, 0));
        asserted(o07 == (0, 0b111, 0));
        asserted(o08 == (0, 0, 0b111));
        asserted(o09 == (0, 0, 0));
        asserted(o10 == (u64::MAX, 0, 0));
        asserted(o11 == (0, u64::MAX, 0));
        asserted(o12 == (0, 0, u64::MAX));
        asserted(l01 == (0, 0, 0));
        asserted(l02 == (u64::MAX, 0, 0));
        asserted(l03 == (0, u64::MAX, 0));
        asserted(l04 == (0, 0, u64::MAX));
        asserted(o13 == (0, 0, 0));
        asserted(o14 == (u64::MAX, 0, 0));
        asserted(o15 == (0, u64::MAX, 0));
        asserted(o16 == (0, 0, u64::MAX));
    }

    holds!(unbased_unsized => [Verilog]);
};

/// `verilog/unbased_unsized_tern.ys`, `gate` and `gold` of
/// `verilog/unbased_unsized_tern.sv`: four instances of `pass_through
/// #(40)` take `'1`, `inp ? '1 : '0`, `inp ? '1 : 2'b10` and `inp ? '1 :
/// inp` in `gate`, and `ONES = 40'hFF_FFFF_FFFF`, `inp ? ONES : 0`, `inp ?
/// ONES : 2'sb10` and `inp ? ONES : inp` in `gold`, so `'1` fills the 40
/// bits of the port and the unsigned `ONES` reads `2'sb10` with zeros; the
/// 24 bits of each 64-bit output above the port stay undriven in both.
/// `equiv_make gold gate equiv`, `equiv_simple` and `equiv_status -assert`
/// prove the two modules equal: the design holds.
const _: () = {
    const WIDTH: u32 = 40;
    const ONES: u64 = 0xFF_FFFF_FFFF;

    #[inline(never)]
    fn pass_through(inp: u64) -> u64 {
        inp & (u64::MAX >> (64 - WIDTH))
    }

    #[inline(never)]
    fn gate(inp: bool) -> (u64, u64, u64, u64) {
        let fill = u64::MAX;
        (
            pass_through(fill),
            pass_through(if inp { fill } else { 0 }),
            pass_through(if inp { fill } else { 0b10 }),
            pass_through(if inp { fill } else { u64::from(inp) }),
        )
    }

    #[inline(never)]
    fn gold(inp: bool) -> (u64, u64, u64, u64) {
        (
            pass_through(ONES),
            pass_through(if inp { ONES } else { 0 }),
            pass_through(if inp { ONES } else { 0b10 }),
            pass_through(if inp { ONES } else { u64::from(inp) }),
        )
    }

    #[inline(never)]
    fn unbased_unsized_tern(inp: bool) {
        asserted(gold(inp) == gate(inp));
    }

    holds!(unbased_unsized_tern => [Verilog]);
};

/// `verilog/unbased_unsized_shift.ys`, the design `top` of
/// `verilog/unbased_unsized_shift.sv`: `'0`, `'1` and `'x` fill 64 bits and
/// shift left by the constant 8 and by `d`, which `pass_through` takes from
/// the literal 8, and the six assertions compare each value with `===`
/// (`64'hFFFF_FFFF_FFFF_FF00`, `64'hxxxx_xxxx_xxxx_xx00`), so a shift moves
/// the `x` bits with the others. `sat -verify -tempinduct -prove-asserts`
/// proves every assertion after `proc`, `flatten`, `opt -full` and
/// `async2sync`: the design holds.
const _: () = {
    type Four = (u64, u64, u64);

    #[inline(never)]
    fn pass_through(inp: u64) -> u64 {
        inp
    }

    #[inline(always)]
    fn shift((bits, unknown, floating): Four, amount: u64) -> Four {
        let amount = u32::try_from(amount).unwrap_or(u32::MAX);
        (
            bits.checked_shl(amount).unwrap_or(0),
            unknown.checked_shl(amount).unwrap_or(0),
            floating.checked_shl(amount).unwrap_or(0),
        )
    }

    #[inline(never)]
    fn unbased_unsized_shift() {
        let d = pass_through(8);
        let s0c = shift((0, 0, 0), 8);
        let s1c = shift((u64::MAX, 0, 0), 8);
        let sxc = shift((0, u64::MAX, 0), 8);
        let s0d = shift((0, 0, 0), d);
        let s1d = shift((u64::MAX, 0, 0), d);
        let sxd = shift((0, u64::MAX, 0), d);
        asserted(s0c == (0x0000_0000_0000_0000, 0, 0));
        asserted(s1c == (0xFFFF_FFFF_FFFF_FF00, 0, 0));
        asserted(sxc == (0, 0xFFFF_FFFF_FFFF_FF00, 0));
        asserted(s0d == (0x0000_0000_0000_0000, 0, 0));
        asserted(s1d == (0xFFFF_FFFF_FFFF_FF00, 0, 0));
        asserted(sxd == (0, 0xFFFF_FFFF_FFFF_FF00, 0));
    }

    holds!(unbased_unsized_shift => [Verilog]);
};

/// `verilog/unbased_unsized_whitebox.ys`: `top` drives the whitebox `wb
/// #(.W(4))` with `'1`, which fills the 4 bits of its port, and `sat -verify
/// -prove y 4'b1111` proves the output after `hierarchy -top top`,
/// `box_derive -apply_derived_type` and `flatten -wb`: the design holds.
const _: () = {
    const W: u32 = 4;

    #[inline(never)]
    fn wb(a: u8) -> u8 {
        a & (0xFF >> (8 - W))
    }

    #[inline(never)]
    fn top() -> u8 {
        wb(u8::MAX)
    }

    #[inline(never)]
    fn unbased_unsized_whitebox() {
        asserted(top() == 0b1111);
    }

    holds!(unbased_unsized_whitebox => [Verilog]);
};

/// `verilog/atom_type_signedness.ys`, the design `dut`: the enumerations
/// over `integer`, `int`, `shortint` and `byte` hold the negative values
/// `-10`, `-11`, `-12` and `-13`, each signed in its base type, and the four
/// assertions compare them with the negated literals. `sat -verify
/// -tempinduct -prove-asserts` proves every assertion after `hierarchy`,
/// `proc`, `opt` and `async2sync`: the design holds.
const _: () = {
    const U_INTEGER: i32 = -10;
    const U_INT: i32 = -11;
    const U_SHORT_INT: i16 = -12;
    const U_BYTE: i8 = -13;

    #[inline(never)]
    fn dut() {
        asserted(-10 == U_INTEGER);
        asserted(-11 == U_INT);
        asserted(-12 == i32::from(U_SHORT_INT));
        asserted(-13 == i32::from(U_BYTE));
    }

    holds!(dut => [Verilog]);
};

/// `verilog/int_types.ys`, the design `top` of `verilog/int_types.sv`: the
/// 33 `TEST` blocks of the integer atoms `integer`, `int`, `shortint`,
/// `longint` and `byte` (plain, `signed` and `unsigned`) and of the vectors
/// `reg`, `logic` and `bit` (1 and 2 bits, plain, `signed` and `unsigned`),
/// each assigning `-1` to a variable `x`, a `localparam` `y` and the answer
/// of a function `f(-1)`, widening each into 128 bits, and asserting `x ==
/// y`, `a == b`, `a == c` and `(a == -1) == is_signed`, where `-1` negates
/// at the 128 bits of `a`. `sat -verify -tempinduct -prove-asserts` proves
/// every assertion after `hierarchy`, `proc`, `flatten`, `opt -full` and
/// `async2sync`: the design holds.
const _: () = {
    #[inline(always)]
    fn assign(value: i32, width: u32) -> u128 {
        i128::from(value).cast_unsigned()
            & u128::MAX.wrapping_shr(128_u32.wrapping_sub(width))
    }

    #[inline(always)]
    fn extend(bits: u128, width: u32, signed: bool) -> u128 {
        let shift = 128_u32.wrapping_sub(width);
        if signed {
            bits.wrapping_shl(shift)
                .cast_signed()
                .wrapping_shr(shift)
                .cast_unsigned()
        } else {
            bits
        }
    }

    #[inline(always)]
    fn f(x: i32, width: u32) -> u128 {
        assign(x, width)
    }

    #[inline(always)]
    fn check(width: u32, signed: bool, is_signed: bool) {
        let x = assign(-1, width);
        let y = assign(-1, width);
        let a = extend(x, width, signed);
        let b = extend(y, width, signed);
        let c = extend(f(-1, width), width, signed);
        asserted(x == y);
        asserted(a == b);
        asserted(a == c);
        asserted((a == 0_u128.wrapping_sub(1)) == is_signed);
    }

    #[inline(never)]
    fn top() {
        // `TEST_INTEGER_ATOM(integer, 32)`
        check(32, true, true);
        check(32, true, true);
        check(32, false, false);
        // `TEST_INTEGER_ATOM(int, 32)`
        check(32, true, true);
        check(32, true, true);
        check(32, false, false);
        // `TEST_INTEGER_ATOM(shortint, 16)`
        check(16, true, true);
        check(16, true, true);
        check(16, false, false);
        // `TEST_INTEGER_ATOM(longint, 64)`
        check(64, true, true);
        check(64, true, true);
        check(64, false, false);
        // `TEST_INTEGER_ATOM(byte, 8)`
        check(8, true, true);
        check(8, true, true);
        check(8, false, false);
        // `TEST_INTEGER_VECTOR(reg)`
        check(1, false, false);
        check(1, true, true);
        check(1, false, false);
        check(2, false, false);
        check(2, true, true);
        check(2, false, false);
        // `TEST_INTEGER_VECTOR(logic)`
        check(1, false, false);
        check(1, true, true);
        check(1, false, false);
        check(2, false, false);
        check(2, true, true);
        check(2, false, false);
        // `TEST_INTEGER_VECTOR(bit)`
        check(1, false, false);
        check(1, true, true);
        check(1, false, false);
        check(2, false, false);
        check(2, true, true);
        check(2, false, false);
    }

    holds!(top => [Verilog]);
};

/// `verilog/port_int_types.ys`, `gate_a`, `gate_b` and `gold` of
/// `verilog/port_int_types.sv`: the outputs `byte`, `byte unsigned`,
/// `shortint` and `shortint unsigned`, declared in the port list (`gate_a`),
/// in the body (`gate_b`) and as plain vectors (`gold`), take `-1` to `-4`,
/// and each widens into a 32-bit output with its sign or with zeros. Two
/// rounds of `equiv_make`, `equiv_simple` and `equiv_status -assert` prove
/// `gold` equal to `gate_a` and to `gate_b`: the design holds.
const _: () = {
    type Ports = (u8, u8, u16, u16, u32, u32, u32, u32);

    #[inline(always)]
    fn inits() -> Ports {
        let a = (-1_i8).cast_unsigned();
        let b = (-2_i8).cast_unsigned();
        let c = (-3_i16).cast_unsigned();
        let d = (-4_i16).cast_unsigned();
        (
            a,
            b,
            c,
            d,
            i32::from(a.cast_signed()).cast_unsigned(),
            u32::from(b),
            i32::from(c.cast_signed()).cast_unsigned(),
            u32::from(d),
        )
    }

    #[inline(never)]
    fn gate_a() -> Ports {
        inits()
    }

    #[inline(never)]
    fn gate_b() -> Ports {
        inits()
    }

    #[inline(never)]
    fn gold() -> Ports {
        inits()
    }

    #[inline(never)]
    fn port_int_types() {
        asserted(gold() == gate_a());
        asserted(gold() == gate_b());
    }

    holds!(port_int_types => [Verilog]);
};

/// `verilog/param_int_types.ys`, `gate` and `gold` of
/// `verilog/param_int_types.sv`: the parameters of `gate` and the
/// initialized variables of `gold`, `integer a = -1`, `int b = -2`,
/// `shortint c = -3`, `longint d = -4` and `byte e = -5`, concatenate into
/// the 152 low bits of the 1024-bit `out`. `equiv_make gold gate equiv`,
/// `equiv_simple` and `equiv_status -assert` prove the two modules equal
/// after `proc`: the design holds.
const _: () = {
    const A: i32 = -1;
    const B: i32 = -2;
    const C: i16 = -3;
    const D: i64 = -4;
    const E: i8 = -5;

    #[inline(always)]
    fn concatenate(a: i32, b: i32, c: i16, d: i64, e: i8) -> [u64; 16] {
        let e = u64::from(e.cast_unsigned());
        let d = d.cast_unsigned();
        let c = u64::from(c.cast_unsigned());
        let b = u64::from(b.cast_unsigned());
        let a = u64::from(a.cast_unsigned());
        let mut out = [0_u64; 16];
        out[0] = e | d << 8;
        out[1] = d >> 56 | c << 8 | b << 24 | a << 56;
        out[2] = a >> 8;
        out
    }

    #[inline(never)]
    fn gate() -> [u64; 16] {
        concatenate(A, B, C, D, E)
    }

    #[inline(never)]
    fn gold() -> [u64; 16] {
        let (a, b, c, d, e) = (-1, -2, -3, -4, -5);
        concatenate(a, b, c, d, e)
    }

    #[inline(never)]
    fn param_int_types() {
        asserted(gold() == gate());
    }

    holds!(param_int_types => [Verilog]);
};

/// `verilog/incdec.ys`: `expr_postsub_comb` subtracts `sub_val_m2` from the
/// value `var_m2--` answers before its decrement and asserts
/// `out_diff_m2 == in_val_m2 - sub_val_m2`; `top` assigns `++a_pre_inc`,
/// `--a_pre_dec`, `a_post_inc++` and `a_post_dec--` to its outputs and
/// asserts the eight values against `a + 1`, `a - 1` and `a`, every value 8
/// bits. `sat -prove-asserts -verify` proves every assertion after `prep`
/// and `chformal -lower`: the design holds.
const _: () = {
    #[inline(never)]
    fn expr_postsub_comb(in_val_m2: u8, sub_val_m2: u8) -> (u8, u8) {
        let mut var_m2 = in_val_m2;
        let before = var_m2;
        var_m2 = var_m2.wrapping_sub(1);
        let out_diff_m2 = before.wrapping_sub(sub_val_m2);
        let var_out_m2 = var_m2;
        asserted(out_diff_m2 == in_val_m2.wrapping_sub(sub_val_m2));
        (out_diff_m2, var_out_m2)
    }

    #[inline(never)]
    fn top(a: u8) -> (u8, u8, u8, u8) {
        let mut a_pre_inc = a;
        let mut a_pre_dec = a;
        let mut a_post_inc = a;
        let mut a_post_dec = a;
        a_pre_inc = a_pre_inc.wrapping_add(1);
        let pre_inc = a_pre_inc;
        a_pre_dec = a_pre_dec.wrapping_sub(1);
        let pre_dec = a_pre_dec;
        let post_inc = a_post_inc;
        a_post_inc = a_post_inc.wrapping_add(1);
        let post_dec = a_post_dec;
        a_post_dec = a_post_dec.wrapping_sub(1);
        let a_inc = a.wrapping_add(1);
        let a_dec = a.wrapping_sub(1);
        asserted(a_pre_inc == a_inc);
        asserted(a_pre_dec == a_dec);
        asserted(a_post_inc == a_inc);
        asserted(a_post_dec == a_dec);
        asserted(pre_inc == a_inc);
        asserted(pre_dec == a_dec);
        asserted(post_inc == a);
        asserted(post_dec == a);
        (pre_inc, pre_dec, post_inc, post_dec)
    }

    #[inline(never)]
    fn incdec(in_val_m2: u8, sub_val_m2: u8, a: u8) -> u8 {
        let (out_diff_m2, _) = expr_postsub_comb(in_val_m2, sub_val_m2);
        let (pre_inc, ..) = top(a);
        out_diff_m2 ^ pre_inc
    }

    holds!(incdec => [Verilog]);
};

/// `verilog/asgn_expr.ys`, the design `top` of `verilog/asgn_expr.sv`: the
/// increment and decrement statements, the pre- and post-increment
/// expressions, the nested assignment expressions `(y = (z = 99) + 1) + 1`,
/// `(y *= 2)`, `(z >>= 2) * 4` and `(z >>= 1'sb1) * 2`, whose shift amount
/// reads unsigned, and the widths `{1'b1, ++w}` and `{2'b10, w++}` of a
/// `byte`, each followed by the task `check` asserting `x`, `y` and `z`.
/// `sat -verify -prove-asserts` proves every assertion after `proc` and
/// `async2sync`: the design holds.
const _: () = {
    #[inline(always)]
    fn check(state: (i32, i32, i32), a: i32, b: i32, c: i32) {
        asserted(state.0 == a);
        asserted(state.1 == b);
        asserted(state.2 == c);
    }

    #[inline(never)]
    fn top() {
        let (mut x, mut y, mut z) = (0_i32, 0_i32, 0_i32);
        check((x, y, z), 0, 0, 0);

        x = x.wrapping_add(1);
        check((x, y, z), 1, 0, 0);
        y = y.wrapping_add(1);
        check((x, y, z), 1, 1, 0);
        z = z.wrapping_sub(1);
        check((x, y, z), 1, 1, -1);
        z = z.wrapping_sub(1);
        check((x, y, z), 1, 1, -2);

        z = z.wrapping_add(1);
        check((x, y, z), 1, 1, -1);
        z = z.wrapping_add(1);
        check((x, y, z), 1, 1, 0);
        x = x.wrapping_sub(1);
        check((x, y, z), 0, 1, 0);
        y = y.wrapping_sub(1);
        check((x, y, z), 0, 0, 0);

        x = x.wrapping_add(1);
        z = x;
        check((x, y, z), 1, 0, 1);
        x = x.wrapping_add(1);
        z = x;
        check((x, y, z), 2, 0, 2);
        x = x.wrapping_sub(1);
        y = x;
        check((x, y, z), 1, 1, 2);
        x = x.wrapping_sub(1);
        y = x;

        check((x, y, z), 0, 0, 2);
        y = x;
        x = x.wrapping_add(1);
        check((x, y, z), 1, 0, 2);
        y = x;
        x = x.wrapping_sub(1);
        check((x, y, z), 0, 1, 2);

        z = 99;
        y = z.wrapping_add(1);
        x = y.wrapping_add(1);
        check((x, y, z), 101, 100, 99);
        y = y.wrapping_mul(2);
        x = y;
        check((x, y, z), 200, 200, 99);
        z >>= 2;
        x = z.wrapping_mul(4);
        check((x, y, z), 96, 200, 24);
        z >>= 1;
        y = z.wrapping_mul(2);
        check((x, y, z), 96, 24, 12);

        y = 0;
        z = y;
        let mut w = 0_i8;
        w = w.wrapping_add(1);
        x = 1 << 8 | i32::from(w.cast_unsigned());
        check((x, y, z), 257, 0, 0);
        asserted(w == 1);
        x = 0b10 << 8 | i32::from(w.cast_unsigned());
        w = w.wrapping_add(1);
        check((x, y, z), 513, 0, 0);
        asserted(w == 2);
    }

    holds!(top => [Verilog]);
};

/// `verilog/sbvector.ys`: the module `foo` declares the single-bit vector
/// `i1` (`[0:0]`) and the wire `w1`, which Yosys marks `single_bit_vector`,
/// beside the scalars `i2` and `w2`, and answers `o = w1 ^ w2` with `w1 =
/// i1 ^ i2` and `w2 = ~i1`; the `select -assert-count` checks and the
/// `write_verilog` declarations all pass after `hierarchy` and `proc`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn foo(i1: bool, i2: bool) -> bool {
        let w1 = i1 ^ i2;
        let w2 = !i1;
        w1 ^ w2
    }

    #[inline(never)]
    fn sbvector(i1: bool, i2: bool) -> bool {
        foo(i1, i2)
    }

    holds!(sbvector => [Verilog]);
};

/// `verilog/absurd_width.ys` and `verilog/absurd_width_const.ys`: the module
/// `top` replicates `inp` and `1'b1` 1024 times three times over, a value
/// of 1073741824 bits, into its one-bit output. Yosys ends both designs at
/// elaboration (`Expression width 1073741824 exceeds implementation limit of
/// 16777216!`, `logger -expect error`): each design breaks.
const _: () = {
    #[inline(never)]
    fn absurd_width(inp: bool) -> bool {
        let replicated = [if inp { u64::MAX } else { 0 }; 1 << 24];
        replicated[0] & 1 != 0
    }

    #[inline(never)]
    fn absurd_width_const() -> bool {
        let replicated = [u64::MAX; 1 << 24];
        replicated[0] & 1 != 0
    }

    breaks!(absurd_width, absurd_width_const => [Verilog]);
};

/// `various/signext.ys`, `gate` and `gold`: the 33-bit outputs take `'bx`,
/// `1'bx`, `'bz`, `1'bz`, `1'b0`, `'b1` and `-'sb1`, so an unsized `x` or
/// `z` fills every bit, a sized one extends with zeros and the negated
/// signed literal fills ones, against the replications `gold` spells.
/// `miter -equiv -flatten -make_assert -make_outputs gold gate miter` and
/// `sat -verify -prove-asserts -show-ports -enable_undef miter` prove the
/// two modules equal over the four states: the design holds.
const _: () = {
    type Four = (u64, u64, u64);

    const ALL: u64 = (1 << 33) - 1;

    #[inline(never)]
    fn gate() -> [Four; 7] {
        [
            (0, ALL, 0),
            (0, 1, 0),
            (0, 0, ALL),
            (0, 0, 1),
            (0, 0, 0),
            (1, 0, 0),
            ((-1_i64).cast_unsigned() & ALL, 0, 0),
        ]
    }

    #[inline(never)]
    fn gold() -> [Four; 7] {
        [
            (0, ALL, 0),
            (0, 1, 0),
            (0, 0, ALL),
            (0, 0, 1),
            (0, 0, 0),
            (1, 0, 0),
            (ALL, 0, 0),
        ]
    }

    #[inline(never)]
    fn signext() {
        asserted(gold() == gate());
    }

    holds!(signext => [Verilog]);
};

/// `various/port_sign_extend.ys`, `act` and `ref` of
/// `various/port_sign_extend.v`: a value connected to the 4-bit input of
/// `PassThrough` extends with its sign where it is signed (`1'sb1`, a signed
/// wire, `tmp5a ^ tmp5b`, a choice of two signed values, `~tmp7`, a word of
/// the signed memory `tmp8`) and with zeros otherwise, and the signed
/// outputs of `GeneratorSigned1` and `GeneratorSigned2` extend with their
/// signs into the 3-bit wires `yay1` and `yay2`. Three rounds of
/// `equiv_make ref act equiv` and `equiv_status -assert` prove `act` equal to
/// `ref`: the design holds.
const _: () = {
    type Outputs = ([u8; 9], [u8; 4]);

    #[inline(always)]
    fn signed(value: u8, width: u32) -> u8 {
        let shift = 8_u32.wrapping_sub(width);
        value
            .wrapping_shl(shift)
            .cast_signed()
            .wrapping_shr(shift)
            .cast_unsigned()
    }

    #[inline(never)]
    fn generator_signed1() -> u8 {
        1
    }

    #[inline(never)]
    fn generator_unsigned1() -> u8 {
        1
    }

    #[inline(never)]
    fn generator_signed2() -> u8 {
        2
    }

    #[inline(never)]
    fn generator_unsigned2() -> u8 {
        2
    }

    #[inline(never)]
    fn pass_through(a: u8) -> u8 {
        a & 0xF
    }

    #[inline(never)]
    fn act() -> Outputs {
        let o1 = pass_through(0b1);
        let tmp2 = signed(0b1, 1) & 1;
        let o2 = pass_through(tmp2);
        let o3 = pass_through(signed(0b1, 1));
        let tmp4 = signed(0b1, 1);
        let o4 = pass_through(tmp4);
        let (tmp5a, tmp5b) = (0b11, 0b01);
        let o5 = pass_through(signed(tmp5a ^ tmp5b, 2));
        let (tmp6a, tmp6b) = (0b100, 0b001);
        let o6 =
            pass_through(signed(if tmp6a != 0 { tmp6a } else { tmp6b }, 3));
        let tmp7 = 0b011;
        let o7 = pass_through(signed(!tmp7 & 0b111, 3));
        let tmp8 = [0b101_u8; 1];
        let o8 = pass_through(signed(tmp8[0], 3));
        let (tmp9a, tmp9b) = (0b100, 0b11);
        let choice = if false {
            signed(tmp9a, 3)
        } else {
            signed(tmp9b, 2)
        };
        let o9 = pass_through(choice);
        let yay1 = signed(generator_signed1(), 1) & 0b111;
        let nay1 = generator_unsigned1() & 0b111;
        let yay2 = signed(generator_signed2(), 2) & 0b111;
        let nay2 = generator_unsigned2() & 0b111;
        (
            [o1, o2, o3, o4, o5, o6, o7, o8, o9],
            [yay1, nay1, yay2, nay2],
        )
    }

    #[inline(never)]
    fn r#ref() -> Outputs {
        (
            [
                0b0001, 0b0001, 0b1111, 0b1111, 0b1110, 0b1100, 0b1100, 0b1101,
                0b1111,
            ],
            [0b111, 0b001, 0b110, 0b010],
        )
    }

    #[inline(never)]
    fn port_sign_extend() {
        asserted(r#ref() == act());
    }

    holds!(port_sign_extend => [Verilog]);
};

/// `various/countbits.ys`, the design `top` of `various/countbits.sv`: the
/// concurrent and immediate assertions over `$countbits` of the four-state
/// literals `15'b011xxxxzzzzzzzz` and `15'bz1x10xzxzzxzzzz` with one to four
/// of the states `'0`, `'1`, `'x` and `'z`, of the integer `0`, of `80'b0`
/// and of `80'bx0`, whose leading `x` fills 79 bits; `$countbits` answers
/// an `int`, so its mask with `1'b1`, `2'b11` and `4'b1111` reads the count;
/// `$countones`, `$isunknown`, `$onehot` and `$onehot0` of 8-bit literals
/// and of the variables `test1` and `test5`. Each literal reads as its ones,
/// its `x` bits and its `z` bits over its width. `sat -verify -tempinduct
/// -prove-asserts` proves every assertion after `hierarchy`, `proc`,
/// `flatten`, `opt -full` and `async2sync`: the design holds.
const _: () = {
    type Four = (u128, u128, u128, u32);

    const ZERO: u8 = 1;
    const ONE: u8 = 2;
    const UNKNOWN: u8 = 4;
    const FLOATING: u8 = 8;

    const WIDE: Four = (0b011 << 12, 0b1111 << 8, 0xFF, 15);
    const MIXED: Four =
        (0b010100000000000, 0b001001010010000, 0b100000101101111, 15);

    #[inline(always)]
    fn countbits((ones, unknown, floating, width): Four, states: u8) -> u32 {
        let all = u128::MAX.wrapping_shr(128_u32.wrapping_sub(width));
        let zeros = all & !ones & !unknown & !floating;
        let mut count = 0_u32;
        if states & ZERO != 0 {
            count = count.wrapping_add(zeros.count_ones());
        }
        if states & ONE != 0 {
            count = count.wrapping_add(ones.count_ones());
        }
        if states & UNKNOWN != 0 {
            count = count.wrapping_add(unknown.count_ones());
        }
        if states & FLOATING != 0 {
            count = count.wrapping_add(floating.count_ones());
        }
        count
    }

    #[inline(always)]
    fn known(value: u128, width: u32) -> Four {
        (value, 0, 0, width)
    }

    #[inline(always)]
    fn isunknown((_, unknown, floating, _): Four) -> bool {
        unknown | floating != 0
    }

    #[inline(always)]
    fn onehot(value: u8) -> bool {
        value.count_ones() == 1
    }

    #[inline(always)]
    fn onehot0(value: u8) -> bool {
        value.count_ones() <= 1
    }

    #[inline(never)]
    fn top() {
        asserted(countbits(WIDE, ZERO) == 1);
        asserted(countbits(WIDE, ONE) == 2);
        asserted(countbits(WIDE, UNKNOWN) == 4);
        asserted(countbits(WIDE, FLOATING) == 8);
        asserted(countbits(WIDE, ZERO | ONE) == 3);
        asserted(countbits(WIDE, ONE | ONE | ZERO) == 3);
        asserted(countbits(WIDE, ZERO | UNKNOWN) == 5);
        asserted(countbits(WIDE, ZERO | FLOATING) == 9);
        asserted(countbits(MIXED, ZERO | FLOATING) == 9);
        asserted(countbits(WIDE, UNKNOWN | FLOATING) == 12);
        asserted(countbits(WIDE, ONE | FLOATING) == 10);
        asserted(countbits(WIDE, ONE | UNKNOWN | FLOATING) == 14);
        asserted(countbits(WIDE, ONE | UNKNOWN | FLOATING | ZERO) == 15);

        asserted(countbits(known(0, 32), ZERO) == 32);
        asserted(countbits(known(0, 32), ONE) == 0);
        asserted(countbits(known(0, 80), ZERO) == 80);
        asserted(countbits((0, ((1 << 80) - 1) & !1, 0, 80), UNKNOWN) == 79);

        let one = countbits(known(0b100, 3), ONE) & 0b1;
        let two = countbits(known(0b111, 3), ONE) & 0b11;
        let four = countbits(known(0b111, 3), ONE) & 0b1111;
        asserted(one == 1);
        asserted(two == 3);
        asserted(four == 3);

        asserted(0x00_u8.count_ones() == 0);
        asserted(0xff_u8.count_ones() == 8);
        asserted(0xa5_u8.count_ones() == 4);
        asserted(0x13_u8.count_ones() == 3);

        let test1 = 0b1_u8;
        let test5 = 0b10101_u8;
        asserted(test1.count_ones() == 1);
        asserted(test5.count_ones() == 3);

        asserted(!isunknown(known(0x00, 8)));
        asserted(!isunknown(known(0xff, 8)));
        asserted(isunknown((0x0, 0xf0, 0, 8)));
        asserted(isunknown((0x10, 0, 0x0f, 8)));
        asserted(isunknown((0, 0xf0, 0x0f, 8)));

        asserted(!onehot(0x00));
        asserted(!onehot(0xff));
        asserted(onehot(0x01));
        asserted(onehot(0x80));
        asserted(!onehot(0x81));
        asserted(onehot(0x20));

        asserted(onehot0(0x00));
        asserted(!onehot0(0xff));
        asserted(onehot0(0x01));
        asserted(onehot0(0x80));
        asserted(!onehot0(0x81));
        asserted(onehot0(0x20));
    }

    holds!(top => [Verilog]);
};

/// `various/constmsk_test.ys`, the module `test` of
/// `various/constmsk_test.v`: `Y1 = |{A[3], 1'b0, A[1]}` and `Y2 =
/// |{A[2], 1'b1, A[0]}`, each widened into 4 bits. The copy `gate` maps both
/// `$reduce_or` cells through `constmsk_testmap.v`, which reads the
/// constant mask of `A`: the reduction with a constant one answers 1 and the
/// other reduces its two varying bits. The `select -assert-count` checks
/// pass, and `miter -equiv -flatten gold gate miter` with `sat -verify
/// -prove trigger 0 miter` proves the two modules equal: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8) -> (u8, u8) {
        let y1 = u8::from(((a >> 3) & 1) << 2 | ((a >> 1) & 1) != 0);
        let y2 = u8::from(((a >> 2) & 1) << 2 | 1 << 1 | (a & 1) != 0);
        (y1, y2)
    }

    #[inline(never)]
    fn gate(a: u8) -> (u8, u8) {
        let tmp = ((a >> 3) & 1) << 1 | ((a >> 1) & 1);
        (u8::from(tmp != 0), 1)
    }

    #[inline(never)]
    fn constmsk_test(a: u8) {
        asserted(test(a) == gate(a));
    }

    holds!(constmsk_test => [Verilog]);
};

/// `verilog/reset_auto_counter.ys`, `arithmetic`: the 8-bit sum `_2_ = _0_ +
/// _1_` over ports whose names take the form of the names Yosys gives its
/// own wires; after `hierarchy` and `techmap`, `write_verilog` names its
/// wires apart from them (`! ! grep -qE '_0+0_'`, `'_0+1_'`, `'_0+2_'`): the
/// design holds.
const _: () = {
    #[inline(never)]
    fn arithmetic(_0_: u8, _1_: u8) -> u8 {
        _0_.wrapping_add(_1_)
    }

    #[inline(never)]
    fn reset_auto_counter(_0_: u8, _1_: u8) -> u8 {
        arithmetic(_0_, _1_)
    }

    holds!(reset_auto_counter => [Verilog]);
};
