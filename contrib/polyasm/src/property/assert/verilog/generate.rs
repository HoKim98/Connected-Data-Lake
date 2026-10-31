//! Generate blocks and elaboration loops: the `for`, `while` and `repeat`
//! loops Yosys unrolls at elaboration in `initial` blocks, functions and
//! processes, the `generate` loops, conditions and `case` constructs with
//! their named and unnamed blocks, the names Yosys gives each block and the
//! scopes a hierarchical name resolves through, and the loop and block
//! declarations and labels Yosys ends with an error, each design the
//! straight run of rows or the loop the machine spells over the same index
//! and bounds.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/forgen01.v`: `uut_forgen01`.
//! - `simple/forgen02.v`: `uut_forgen02`.
//! - `simple/forloops.v`: `forloops01`, `forloops02`.
//! - `simple/generate.v`: `gen_test1` to `gen_test9`.
//! - `simple/genblk_collide.v`: `genblock_collide_top1`,
//!   `genblock_collide_top2`.
//! - `simple/genblk_dive.v`: `genblk_dive_top`.
//! - `simple/genblk_order.v`: `genblk_order_top`.
//! - `simple/genblk_port_shadow.v`: `genblock_port_shadow_top`.
//! - `simple/named_genblk.v`: `named_genblk_top`.
//! - `simple/nested_genblk_resolve.v`: `nested_genblk_resolve_top`.
//! - `simple/loops.v`: `aes`.
//! - `simple/local_loop_var.sv`: `local_loop_top`.
//! - `simple/loop_prefix_case.v`: `loop_prefix_case_top`.
//! - `simple/loop_var_shadow.v`: `loop_var_shadow_top`.
//! - `simple/repwhile.v`: `repwhile_test001`.
//! - `verilog/genvar_loop_decl_1.ys`, `verilog/genvar_loop_decl_2.ys`,
//!   `verilog/genvar_loop_decl_3.ys`: `gate`, `gold`.
//! - `verilog/genblk_case.ys` (`genblk_case.v`): `top`.
//! - `verilog/genblk_port_decl.ys`: `top`.
//! - `verilog/genblk_wire.ys` (`genblk_wire.sv`): `gold`, `gate`.
//! - `verilog/unnamed_genblk.ys` (`unnamed_genblk.sv`): `top`.
//! - `verilog/for_decl_no_init.ys`, `verilog/for_decl_no_sv.ys`: `top`.
//! - `verilog/for_decl_shadow.ys` (`for_decl_shadow.sv`): `gate`, `gold`.
//! - `verilog/for_loop_signed_index.ys`: `signed_index`,
//!   `signed_index_after_step`, `unsigned_index`.
//! - `verilog/genfor_decl_no_init.ys`, `verilog/genfor_decl_no_sv.ys`: `top`.
//! - `verilog/gen_block_end_label_only.ys`,
//!   `verilog/gen_block_end_label_wrong.ys`: `top`.
//! - `verilog/block_labels.ys`: `foo`, `foo2`, `foo3`.
//! - `verilog/block_end_label_only.ys`, `verilog/block_end_label_wrong.ys`:
//!   `top`.
//! - `verilog/unnamed_block.ys`: its three designs `top`.
//! - `various/gen_if_null.ys` (`gen_if_null.v`): `test`.
//! - `simple/unnamed_block_decl.sv`: `unnamed_block_decl`.
//! - `simple/matching_end_labels.sv`: `matching_end_labels_top`.
//! - `simple/const_branch_finish.v`: `case_branch_finish_top`.
//! - `verilog/bug656.ys` (`bug656.v`): `top`.
//! - `verilog/prefix.ys` (`prefix.sv`): `top`.
//! - `verilog/hidden_decl.ys`: `top1`.
//! - `verilog/bug2493.ys`: `top1`.
//!
//! A generate block reads as a Rust block and each of its wires as a binding
//! of that block, named with the path of its block (`genblk1[0].x` reads
//! `genblk1_0_x`) where a name reaches into the block from outside it; a
//! wire left undriven reads as zero. A module of an empty port list reads
//! as a body of empty parameters and the unit answer, its wires standing as
//! bindings. The
//! `select -assert-count` checks of a script read the names elaboration
//! gives, which a Rust body leaves out, so each stands in the doc of its
//! block, and every one of them passes in every script here.

use super::*;

/// `simple/forgen01.v:4`, `uut_forgen01`: an `initial` loop over `i` from 0
/// to 31 sets `lut[i] = i > 1` and clears it where an inner loop over `j`
/// from 2 while `j*j <= i` finds `i % j == 0`, so `lut` marks the primes
/// below 32 (`32'd2693408940`), and `y = lut[a]` reads it at the 5-bit `a`.
/// `simple/forgen02.v:1`, `uut_forgen02` (`WIDTH = 8`): the `generate` loop
/// `adder` writes one full adder a bit, `D[1:0] = { a[i], b[i] }`, `D[2]`
/// taking `cin` in the block `chain` of `i == 0` and `carry[i-1]` in the
/// block `chain` of every later `i`, `y[i] = ^D` and `carry[i] = &D[1:0] |
/// (^D[1:0] & D[2])`, and `cout = carry[WIDTH-1]`. Yosys synthesizes both
/// modules and the netlists simulate as the source does: each design holds.
const _: () = {
    const WIDTH: u32 = 8;

    #[inline(never)]
    fn uut_forgen01(a: u8) -> bool {
        let mut lut = 0_u32;
        let mut i = 0_u32;
        while i < 32 {
            lut = (lut & !1_u32.wrapping_shl(i))
                | u32::from(i > 1).wrapping_shl(i);
            let mut j = 2_u32;
            while j.wrapping_mul(j) <= i {
                if i.checked_rem(j).unwrap_or(0) == 0 {
                    lut &= !1_u32.wrapping_shl(i);
                }
                j = j.wrapping_add(1);
            }
            i = i.wrapping_add(1);
        }
        lut.wrapping_shr(u32::from(a & 0x1F)) & 1 != 0
    }

    #[inline(never)]
    fn uut_forgen02(a: u8, b: u8, cin: bool) -> (u8, bool) {
        let mut y = 0_u8;
        let mut carry = 0_u8;
        let mut i = 0_u32;
        while i < WIDTH {
            let d0 = b.wrapping_shr(i) & 1;
            let d1 = a.wrapping_shr(i) & 1;
            let d2 = if i == 0 {
                u8::from(cin)
            } else {
                carry.wrapping_shr(i.wrapping_sub(1)) & 1
            };
            y |= (d0 ^ d1 ^ d2).wrapping_shl(i);
            carry |= ((d1 & d0) | ((d1 ^ d0) & d2)).wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        (y, carry.wrapping_shr(WIDTH - 1) & 1 != 0)
    }

    holds!(uut_forgen01, uut_forgen02 => [Verilog]);
};

/// `simple/forloops.v:1`, `forloops01`: the clocked loop over the `integer
/// k` from 0 to 1 writes `p[2*k +: 2] = {a, b} ^ {2{k}}`, the low 2 bits of
/// the replication standing for `k`, and `x <= k + {a, b}` reads the `k = 2`
/// the loop leaves; the combinational loop over `k` from 0 to 3 writes `q[k]
/// = {~a, ~b, a, b} >> k[1:0]`, and `y = k - {a, b}` reads `k = 4`.
/// `simple/forloops.v:15`, `forloops02`: the same `q`, and `x = k + {a, b}`
/// and `y = k - {a, b}` read the `k = 4` the loop of the first process
/// leaves. Yosys synthesizes both modules (`p <= { a, ~b, a, b }`, `x = {
/// 2'h1, a, b }`) and the netlists simulate as the source does: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn forloops01(a: bool, b: bool) -> (u8, u8, u8, u8) {
        let ab = (u8::from(a) << 1) | u8::from(b);
        let mut p = 0_u8;
        let mut k = 0_u8;
        while k < 2 {
            let shift = u32::from(k.wrapping_mul(2));
            p = (p & !3_u8.wrapping_shl(shift))
                | ((ab ^ k) & 3).wrapping_shl(shift);
            k = k.wrapping_add(1);
        }
        let x = k.wrapping_add(ab) & 0xF;
        let word = ((!ab & 3) << 2) | ab;
        let mut q = 0_u8;
        let mut k = 0_u8;
        while k < 4 {
            let bit = word.wrapping_shr(u32::from(k & 3)) & 1;
            q = (q & !1_u8.wrapping_shl(u32::from(k)))
                | bit.wrapping_shl(u32::from(k));
            k = k.wrapping_add(1);
        }
        let y = k.wrapping_sub(ab) & 0xF;
        (p, q, x, y)
    }

    #[inline(never)]
    fn forloops02(a: bool, b: bool) -> (u8, u8, u8) {
        let ab = (u8::from(a) << 1) | u8::from(b);
        let word = ((!ab & 3) << 2) | ab;
        let mut q = 0_u8;
        let mut k = 0_u8;
        while k < 4 {
            let bit = word.wrapping_shr(u32::from(k & 3)) & 1;
            q = (q & !1_u8.wrapping_shl(u32::from(k)))
                | bit.wrapping_shl(u32::from(k));
            k = k.wrapping_add(1);
        }
        let x = k.wrapping_add(ab) & 0xF;
        let y = k.wrapping_sub(ab) & 0xF;
        (q, x, y)
    }

    holds!(forloops01, forloops02 => [Verilog]);
};

/// `simple/generate.v:2`, `gen_test1`: the `generate` loop `gen1` writes
/// `and_wire = a[i] & b[i]` and `or_wire = a[i] | b[i]` and places them into
/// `tmp1[i]` and `tmp1[i+8]` by the parity of `i` (`gen2true`,
/// `gen2false`); the loop `gen3` gathers `tmp2[j] = tmp1[i+2*j]` for `j`
/// from 0 to 4 (`gen4`) and clocks `y[i] <= ^tmp2`.
/// `simple/generate.v:43`, `gen_test2`: the clocked loop over `i` from 0 to
/// 7 sets `carry[i+1]` where the `casez` items `3'b?11`, `3'b1?1`, `3'b11?`
/// match `{a[i], b[i], carry[i]}`, writes `y[i] = a[i] ^ b[i] ^ carry[i]`
/// and `y[8] = carry[8]`. Yosys synthesizes both modules and the netlists
/// simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn gen_test1(a: u8, b: u8) -> u8 {
        let mut tmp1 = 0_u16;
        let mut i = 0_u32;
        while i < 8 {
            let and_wire = u16::from(a.wrapping_shr(i) & b.wrapping_shr(i) & 1);
            let or_wire =
                u16::from((a.wrapping_shr(i) | b.wrapping_shr(i)) & 1);
            if i.checked_rem(2).unwrap_or(0) == 0 {
                tmp1 |= and_wire.wrapping_shl(i);
                tmp1 |= or_wire.wrapping_shl(i.wrapping_add(8));
            } else {
                tmp1 |= or_wire.wrapping_shl(i);
                tmp1 |= and_wire.wrapping_shl(i.wrapping_add(8));
            }
            i = i.wrapping_add(1);
        }
        let mut y = 0_u8;
        let mut i = 0_u32;
        while i < 8 {
            let mut tmp2 = 0_u8;
            let mut j = 0_u32;
            while j <= 4 {
                let tmpbuf =
                    tmp1.wrapping_shr(i.wrapping_add(j.wrapping_mul(2))) & 1;
                tmp2 |= u8::from(tmpbuf != 0).wrapping_shl(j);
                j = j.wrapping_add(1);
            }
            y |= u8::from(tmp2.count_ones() & 1 != 0).wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        y
    }

    #[inline(never)]
    fn gen_test2(a: u8, b: u8) -> u16 {
        let mut carry = 0_u16;
        let mut y = 0_u16;
        let mut i = 0_u32;
        while i < 8 {
            let bits = (u16::from(a.wrapping_shr(i) & 1) << 2)
                | (u16::from(b.wrapping_shr(i) & 1) << 1)
                | (carry.wrapping_shr(i) & 1);
            let next: u16 = match bits {
                0b011 | 0b111 | 0b101 | 0b110 => 1,
                _ => 0,
            };
            carry = (carry & !1_u16.wrapping_shl(i.wrapping_add(1)))
                | next.wrapping_shl(i.wrapping_add(1));
            let bit = u16::from(a.wrapping_shr(i) & 1)
                ^ u16::from(b.wrapping_shr(i) & 1)
                ^ (carry.wrapping_shr(i) & 1);
            y |= bit.wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        y | ((carry.wrapping_shr(8) & 1) << 8)
    }

    holds!(gen_test1, gen_test2 => [Verilog]);
};

/// `simple/generate.v:70`, `gen_test3`: one loop assigns `y[i] = sel ? a[i]
/// : b[i]` and `z[i] = sel ? b[i] : a[i]` for `i` 0 and 1, and a second loop
/// over `i` 0 and 1 places `sel ? a[2] : b[2]` into `y[2]` under `if (i ==
/// 0)` and into `z[2]` under its `else`, and `sel ? a[3] : b[3]` into `y[3]`
/// under the item `0` and into `z[3]` under the `default` of `case (i)`.
/// `simple/generate.v:97`, `gen_test4`: the loop `foo` over `i` from 0 to 2
/// writes `temp = a[0]` and then `foo[PREV].temp & a[i]` (`PREV = i - 1`)
/// into `b[i]`, and `b[3]` stays undriven. Yosys synthesizes both modules and
/// the netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(always)]
    fn bit(value: u8, index: u32) -> u8 {
        value.wrapping_shr(index) & 1
    }

    #[inline(never)]
    fn gen_test3(a: u8, b: u8, sel: bool) -> (u8, u8) {
        let mut y = 0_u8;
        let mut z = 0_u8;
        let mut i = 0_u32;
        while i < 2 {
            y |= (if sel { bit(a, i) } else { bit(b, i) }).wrapping_shl(i);
            z |= (if sel { bit(b, i) } else { bit(a, i) }).wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        let mut i = 0_u32;
        while i < 2 {
            if i == 0 {
                y |= (if sel { bit(a, 2) } else { bit(b, 2) }) << 2;
            } else {
                z |= (if sel { bit(a, 2) } else { bit(b, 2) }) << 2;
            }
            match i {
                0 => y |= (if sel { bit(a, 3) } else { bit(b, 3) }) << 3,
                _ => z |= (if sel { bit(a, 3) } else { bit(b, 3) }) << 3,
            }
            i = i.wrapping_add(1);
        }
        (y, z)
    }

    #[inline(never)]
    fn gen_test4(a: u8) -> u8 {
        let mut b = 0_u8;
        let mut temp = 0_u8;
        let mut i = 0_u32;
        while i < 3 {
            temp = if i == 0 { bit(a, 0) } else { temp & bit(a, i) };
            b |= temp.wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        b
    }

    holds!(gen_test3, gen_test4 => [Verilog]);
};

/// `simple/generate.v:118`, `gen_test5` (`WIDTH = 256`, `CHUNK = 4`): the
/// loop `steps` over `step` from 1 by factors of `CHUNK` to `WIDTH` builds a
/// tree of `DIM = WIDTH / step` blocks `outer`, each folding `CHUNK` blocks
/// `inner` of the step `PREV = step / CHUNK` from `LAST_START = i * CHUNK`
/// with `&` (the first step reading `input_bits[i]`), and `out =
/// steps[WIDTH].outer[0].val` answers the 256-bit conjunction.
/// `simple/generate.v:154`, `gen_test6`: the loop over `i` from 3 down to 0
/// writes `o[i] = 1'b0`. Yosys synthesizes both modules and the netlists
/// simulate as the source does: each design holds.
const _: () = {
    const WIDTH: u16 = 256;
    const CHUNK: u16 = 4;

    #[inline(never)]
    fn gen_test5(input_bits: [u64; 4]) -> bool {
        let mut val = [false; 256];
        let mut step = 1_u16;
        while step <= WIDTH {
            let prev = val;
            let dim = WIDTH.checked_div(step).unwrap_or(0);
            let mut i = 0_u16;
            while i < dim {
                let last_start = i.wrapping_mul(CHUNK);
                let mut temp = false;
                let mut j = 0_u16;
                while j < CHUNK {
                    temp = if step == 1 {
                        input_bits[usize::from(i / 64)]
                            .wrapping_shr(u32::from(i % 64))
                            & 1
                            != 0
                    } else if j == 0 {
                        prev[usize::from(last_start)]
                    } else {
                        temp & prev[usize::from(last_start.wrapping_add(j))]
                    };
                    j = j.wrapping_add(1);
                }
                val[usize::from(i)] = temp;
                i = i.wrapping_add(1);
            }
            step = step.wrapping_mul(CHUNK);
        }
        val[0]
    }

    #[inline(never)]
    fn gen_test6() -> u8 {
        let mut o = 0_u8;
        let mut i = 3_i32;
        while i >= 0 {
            o &= !1_u8.wrapping_shl(i.cast_unsigned());
            i = i.wrapping_sub(1);
        }
        o
    }

    holds!(gen_test5, gen_test6 => [Verilog]);
};

/// `simple/generate.v:165`, `gen_test7`: the block `cond` holds the `initial`
/// block `init` and the process `proc`, each with its own `reg signed
/// [31:0] x` (`2 ** 2` and `2 ** 1`) written into `out1`, `cond.sub_out1`,
/// `out2` and `cond.sub_out2` (3 bits each), and the loop over the genvar
/// `x` sets `out3` and `cond.sub_out3` to `3'b111`.
/// `simple/generate.v:207`, `gen_test8`: the wire `x = 2'b11`, `A.B.x =
/// 2'b00`, `A.C.x = 2'b01` and `A.x = B.x ^ 2'b11 ^ C.x`, each block
/// resolving `x` to its own wire. `simple/generate.v:266`, `gen_test9`: `w =
/// 2'b11`, `A.B.y = 2'b00`, `A.C.z = 2'b01` and `A.x = B.y ^ 2'b11 ^ C.z`.
/// The source keeps the `assert property` lines of `gen_test7` to
/// `gen_test9` under `ifdef VERIFY`, which it leaves undefined. Yosys
/// synthesizes the modules and the netlists simulate as the source does:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn gen_test7() {
        let init_x = 2_i32.wrapping_pow(2);
        let _out1 = low(u64::from(init_x.cast_unsigned()), 3);
        let _cond_sub_out1 = low(u64::from(init_x.cast_unsigned()), 3);
        let proc_x = 2_i32.wrapping_pow(1);
        let _out2 = low(u64::from(proc_x.cast_unsigned()), 3);
        let _cond_sub_out2 = low(u64::from(proc_x.cast_unsigned()), 3);
        let mut out3 = 0_u8;
        let mut cond_sub_out3 = 0_u8;
        let mut x = 0_u32;
        while x < 3 {
            out3 |= 1_u8.wrapping_shl(x);
            cond_sub_out3 |= 1_u8.wrapping_shl(x);
            x = x.wrapping_add(1);
        }
        let _ = (out3, cond_sub_out3);
    }

    #[inline(never)]
    fn gen_test8() {
        let _x = 0b11_u8;
        let a_b_x = 0b00_u8;
        let a_c_x = 0b01_u8;
        let _a_x = a_b_x ^ 0b11 ^ a_c_x;
    }

    #[inline(never)]
    fn gen_test9() {
        let _w = 0b11_u8;
        let a_b_y = 0b00_u8;
        let a_c_z = 0b01_u8;
        let _a_x = a_b_y ^ 0b11 ^ a_c_z;
    }

    holds!(gen_test8, gen_test9 => [Verilog]);
    pending!(gen_test7 => [Verilog]);
};

/// The hierarchical names of generate blocks (IEEE 1800-2017 27.6), each
/// module of outputs alone or of an empty port list:
/// `simple/genblk_collide.v:3`,
/// `genblock_collide_top1`, assigns `bar.x = 1` from the block `foo`, and
/// `simple/genblk_collide.v:15`, `genblock_collide_top2`, assigns `x = 1`
/// from the block `foo` of the loop `foo` within the block `foo`, each name
/// resolving to the wire of the nearest scope; `simple/genblk_dive.v:2`,
/// `genblk_dive_top`, drives `Z.A.B.x = 0` and copies it through
/// `Z.A.B.C.x` and `Z.A.x` into `x`; `simple/genblk_order.v:2`,
/// `genblk_order_top`, answers `foo.x` from the inner and from the outer
/// block `foo`, both resolving to the inner wire `1`;
/// `simple/genblk_port_shadow.v:1`, `genblock_port_shadow_top`, answers
/// `blk.x = 0` through the port `x` declared after the block;
/// `simple/named_genblk.v:2`, `named_genblk_top`, drives the wires of the
/// unnamed `genblk1`, its block `foo`, the block `bar` and its block `baz`;
/// `simple/nested_genblk_resolve.v:2`, `nested_genblk_resolve_top`, drives
/// `genblk1.x = 1` from the loop within it. Yosys synthesizes the modules
/// and the netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn genblock_collide_top1() {
        let _foo_bar_x = true;
        let _foo_y = false;
    }

    #[inline(never)]
    fn genblock_collide_top2() {
        let mut foo_x = false;
        let mut i = 0_u32;
        while i < 1 {
            foo_x = true;
            i = i.wrapping_add(1);
        }
        let _ = foo_x;
    }

    #[inline(never)]
    fn genblk_dive_top() -> bool {
        let z_a_b_x = false;
        let z_a_b_c_x = z_a_b_x;
        let _z_a_b_c_z = z_a_b_c_x;
        let z_a_x = z_a_b_c_x;
        z_a_x
    }

    #[inline(never)]
    fn genblk_order_top() -> (bool, bool) {
        let _outer_foo_x = false;
        let outer_foo_foo_x = true;
        let out1 = outer_foo_foo_x;
        let out2 = outer_foo_foo_x;
        (out1, out2)
    }

    #[inline(never)]
    fn genblock_port_shadow_top() -> bool {
        let blk_x = false;
        blk_x
    }

    #[inline(never)]
    fn named_genblk_top() {
        let _genblk1_t = true;
        let _genblk1_foo_x = true;
        let _genblk1_u = true;
        let _bar_x = true;
        let _bar_y = true;
        let _bar_baz_x = true;
        let _bar_baz_z = true;
    }

    #[inline(never)]
    fn nested_genblk_resolve_top() {
        let mut genblk1_x = false;
        let mut i = 0_u32;
        while i < 1 {
            genblk1_x = true;
            i = i.wrapping_add(1);
        }
        let _ = genblk1_x;
    }

    holds!(
        genblock_collide_top1,
        genblock_collide_top2,
        genblk_dive_top,
        genblk_order_top,
        genblock_port_shadow_top,
        named_genblk_top,
        nested_genblk_resolve_top
        => [Verilog]
    );
};

/// `simple/loops.v:6`, `aes` (from the `systemcaes` core of IWLS 2005): one
/// `always @*` process over 4-bit ports writes every output first, chooses
/// `keysched_last_key_i` by `addroundkey_round`, and then takes one of four
/// branches, two of them through the temporaries `data_var` and
/// `round_key_var`, which each branch writes before it reads them, so the
/// latches the source names drop out. Yosys synthesizes the module and the
/// netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn aes(
        inputs: [u8; 6],
        addroundkey_start_i: bool,
        keysched_ready_o: bool,
    ) -> ([u8; 5], bool, bool) {
        let [
            addroundkey_data_i,
            addroundkey_data_reg,
            addroundkey_round,
            key_i,
            keysched_new_key_o,
            round,
        ] = inputs;
        let addroundkey_data_i = addroundkey_data_i & 0xF;
        let addroundkey_data_reg = addroundkey_data_reg & 0xF;
        let addroundkey_round = addroundkey_round & 0xF;
        let key_i = key_i & 0xF;
        let keysched_new_key_o = keysched_new_key_o & 0xF;
        let round = round & 0xF;
        let mut keysched_start_i = false;
        let mut keysched_round_i = addroundkey_round;
        let mut round_data_var = addroundkey_data_reg;
        let mut next_addroundkey_data_reg = addroundkey_data_reg;
        let mut next_addroundkey_ready_o = false;
        let mut next_addroundkey_round = addroundkey_round;
        let mut keysched_last_key_i =
            if addroundkey_round == 1 || addroundkey_round == 0 {
                key_i
            } else {
                keysched_new_key_o
            };
        if round == 0 && addroundkey_start_i {
            let data_var = addroundkey_data_i;
            let round_key_var = key_i;
            round_data_var = round_key_var ^ data_var;
            next_addroundkey_data_reg = round_data_var;
            next_addroundkey_ready_o = true;
        } else if addroundkey_start_i && round != 0 {
            keysched_last_key_i = key_i;
            keysched_start_i = true;
            keysched_round_i = 1;
            next_addroundkey_round = 1;
        } else if addroundkey_round != round && keysched_ready_o {
            next_addroundkey_round = addroundkey_round.wrapping_add(1) & 0xF;
            keysched_last_key_i = keysched_new_key_o;
            keysched_start_i = true;
            keysched_round_i = addroundkey_round.wrapping_add(1) & 0xF;
        } else if addroundkey_round == round && keysched_ready_o {
            let data_var = addroundkey_data_i;
            let round_key_var = keysched_new_key_o;
            round_data_var = round_key_var ^ data_var;
            next_addroundkey_data_reg = round_data_var;
            next_addroundkey_ready_o = true;
            next_addroundkey_round = 0;
        }
        (
            [
                keysched_last_key_i,
                keysched_round_i,
                next_addroundkey_data_reg,
                next_addroundkey_round,
                round_data_var,
            ],
            keysched_start_i,
            next_addroundkey_ready_o,
        )
    }

    holds!(aes => [Verilog]);
};

/// `simple/local_loop_var.sv:1`, `local_loop_top`: an `initial` block
/// declares `integer i` and loops it from 0 to 4, `out = 1` at `i == 0` and
/// `out += 2 ** i` after it, so the `integer out` answers `32'd31`.
/// `simple/loop_prefix_case.v:1`, `loop_prefix_case_top`: the loop `blk`
/// declares `wire [i:i] z = x` for `i = 0`, and the `case` over `blk[I -
/// 1].z` (`I = 1`) answers `y = 0` for `1` and `y = 1` for `0`.
/// `simple/loop_var_shadow.v:1`, `loop_var_shadow_top`: the block `blk` of
/// the loop `loop` declares `localparam i = j + 1` over the `localparam j = i
/// + 1` of the genvar, shadowing it, and `wire [i:0] x = 1'sb1`, so `out =
/// {loop[0].blk.x, loop[1].blk.x}` answers the 3 and 4 ones `64'h7f`. Yosys
/// synthesizes the modules and the netlists simulate as the source does:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn local_loop_top() -> u32 {
        let mut out = 0_i32;
        let mut i = 0_i32;
        while i < 5 {
            if i == 0 {
                out = 1;
            } else {
                out = out.wrapping_add(2_i32.wrapping_pow(i.cast_unsigned()));
            }
            i = i.wrapping_add(1);
        }
        out.cast_unsigned()
    }

    #[inline(never)]
    fn loop_prefix_case_top(x: bool) -> bool {
        const I: usize = 1;
        let mut blk_z = [false; 1];
        let mut i = 0_usize;
        while i < 1 {
            blk_z[i] = x;
            i = i.wrapping_add(1);
        }
        match blk_z[I - 1] {
            true => false,
            false => true,
        }
    }

    #[inline(never)]
    fn loop_var_shadow_top() -> u64 {
        let mut out = 0_u64;
        let mut i = 0_u32;
        while i < 2 {
            let j = i.wrapping_add(1);
            {
                let i = j.wrapping_add(1);
                let x = low(sext(1, 1), i.wrapping_add(1));
                out = out.wrapping_shl(i.wrapping_add(1)) | x;
            }
            i = i.wrapping_add(1);
        }
        out
    }

    holds!(loop_prefix_case_top, loop_var_shadow_top => [Verilog]);
    pending!(local_loop_top => [Verilog]);
};

/// `simple/repwhile.v:1`, `repwhile_test001`: the function `mylog2` counts
/// the shifts a `while (value > 0)` loop takes to clear its 32-bit input
/// into an 8-bit answer, and `myexp2` shifts `1` left `value` times through
/// `repeat (value)` into 32 bits, the shifts past bit 31 answering zero; an
/// `initial` loop fills the 64 words of `y_table` and `x_table` with them,
/// and `y` and `x` read the tables at the 6-bit `a`. Yosys synthesizes the
/// module and the netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(always)]
    fn mylog2(value: u32) -> u8 {
        let mut value = value;
        let mut answer = 0_u8;
        while value > 0 {
            value >>= 1;
            answer = answer.wrapping_add(1);
        }
        answer
    }

    #[inline(always)]
    fn myexp2(value: u8) -> u32 {
        let mut answer = 1_u32;
        let mut count = value;
        while count > 0 {
            answer <<= 1;
            count = count.wrapping_sub(1);
        }
        answer
    }

    #[inline(never)]
    fn repwhile_test001(a: u8) -> (u8, u32) {
        let mut y_table = [0_u8; 64];
        let mut x_table = [0_u32; 64];
        let mut i = 0_u8;
        while i < 64 {
            y_table[usize::from(i)] = mylog2(u32::from(i));
            x_table[usize::from(i)] = myexp2(i);
            i = i.wrapping_add(1);
        }
        let a = usize::from(a & 0x3F);
        (y_table[a], x_table[a])
    }

    holds!(repwhile_test001 => [Verilog]);
};

/// `verilog/genvar_loop_decl_1.ys`, `gate` and `gold` of
/// `verilog/genvar_loop_decl_1.sv`: the loop of the genvar `i`, declared in
/// the loop header (`gate`) and before it (`gold`), declares `wire [i:0] x
/// = '1` in `genblk1[0]` and `genblk1[1]`, and `a = {1'b0, genblk1[0].x,
/// 1'b0, genblk1[1].x, 1'b0}` fills the 33 bits of the output with zeros
/// above them. The `select -assert-count` checks find `genblk1[0].x` and
/// `genblk1[1].x` and miss `genblk1[2].x` in both, and `equiv_make gold
/// gate equiv`, `equiv_simple` and `equiv_status -assert` prove the two
/// modules equal after `proc`: the design holds.
const _: () = {
    #[inline(always)]
    fn genblk1() -> u64 {
        let mut a = 0_u64;
        let mut i = 0_u32;
        while i < 2 {
            let x = low(u64::MAX, i.wrapping_add(1));
            a = (a << 1).wrapping_shl(i.wrapping_add(1)) | x;
            i = i.wrapping_add(1);
        }
        a << 1
    }

    #[inline(never)]
    fn gate() -> u64 {
        genblk1()
    }

    #[inline(never)]
    fn gold() -> u64 {
        genblk1()
    }

    #[inline(never)]
    fn genvar_loop_decl_1() {
        asserted(gold() == gate());
    }

    holds!(genvar_loop_decl_1 => [Verilog]);
};

/// `verilog/genvar_loop_decl_2.ys`, `gate` and `gold` of
/// `verilog/genvar_loop_decl_2.sv`: the loop `blk` over the genvar `x`
/// declared in the loop header, which shadows the wire `x` of the module
/// within the loop (`gate`), or over the genvar `z` (`gold`), declares `wire
/// [w:0] x` in `blk[0].sub` (`w = 0`); `x = 2` and `blk[0].sub.x = '1`
/// assign the two wires, and `out = {1'bx, x, blk[0].sub.x}` fills the 10
/// bits of the output. `equiv_make gold gate equiv`, `equiv_simple` and
/// `equiv_status -assert` prove the two modules equal after `proc`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn gate() -> u16 {
        let x = 2_u16 & 0xF;
        let mut blk_0_sub_x = 0_u16;
        let mut genvar_x = 0_u32;
        while genvar_x < 2 {
            let w = genvar_x;
            if genvar_x == 0 {
                blk_0_sub_x =
                    u16::from(low(u64::MAX, w.wrapping_add(1)) & 1 != 0);
            }
            genvar_x = genvar_x.wrapping_add(1);
        }
        (x << 1) | blk_0_sub_x
    }

    #[inline(never)]
    fn gold() -> u16 {
        let x = 2_u16 & 0xF;
        let mut blk_0_sub_x = 0_u16;
        let mut z = 0_u32;
        while z < 2 {
            let w = z;
            if z == 0 {
                blk_0_sub_x =
                    u16::from(low(u64::MAX, w.wrapping_add(1)) & 1 != 0);
            }
            z = z.wrapping_add(1);
        }
        (x << 1) | blk_0_sub_x
    }

    #[inline(never)]
    fn genvar_loop_decl_2() {
        asserted(gold() == gate());
    }

    holds!(genvar_loop_decl_2 => [Verilog]);
};

/// `verilog/genvar_loop_decl_3.ys`, `gate` and `gold` of
/// `verilog/genvar_loop_decl_3.sv`: the block `gen` declares `integer x, y`,
/// the loop over the genvar `x` declared in its header (`gate`) or over `z`
/// (`gold`) writes `gen.x = 10` in its `initial` block for the first index,
/// and `gen.y = x + 1`; the 16-bit outputs take `x = gen.x` and `y = gen.y`.
/// `equiv_make gold gate equiv`, `equiv_simple` and `equiv_status -assert`
/// prove the two modules equal after `proc`: the design holds.
const _: () = {
    #[inline(always)]
    fn word(value: i32) -> u16 {
        let [low, high, ..] = value.cast_unsigned().to_le_bytes();
        u16::from_le_bytes([low, high])
    }

    #[inline(never)]
    fn gate() -> (u16, u16) {
        let mut gen_x = 0_i32;
        let mut x = 0_u32;
        while x < 2 {
            if x == 0 {
                gen_x = 10;
            }
            x = x.wrapping_add(1);
        }
        let gen_y = gen_x.wrapping_add(1);
        (word(gen_x), word(gen_y))
    }

    #[inline(never)]
    fn gold() -> (u16, u16) {
        let mut gen_x = 0_i32;
        let mut z = 0_u32;
        while z < 2 {
            if z == 0 {
                gen_x = 10;
            }
            z = z.wrapping_add(1);
        }
        let gen_y = gen_x.wrapping_add(1);
        (word(gen_x), word(gen_y))
    }

    #[inline(never)]
    fn genvar_loop_decl_3() {
        asserted(gold() == gate());
    }

    holds!(genvar_loop_decl_3 => [Verilog]);
};

/// `verilog/genblk_case.ys` (`genblk_case.v`), `top` (`YES = 1`): six
/// `generate` constructs, `if (YES)`, `if (!YES)`, `case (YES)`, `case
/// (!YES)` and the first two again, each declaring the wire `y` on the
/// branch `YES` selects and `n` on the other, which Yosys names `genblk1` to
/// `genblk6`; the twelve `select -assert-count` checks find each `y` and
/// miss each `n`: the design holds.
const _: () = {
    const YES: u32 = 1;

    #[inline(never)]
    fn top() {
        if YES != 0 {
            let _genblk1_y = false;
        } else {
            let _genblk1_n = false;
        }
        if YES == 0 {
            let _genblk2_n = false;
        } else {
            let _genblk2_y = false;
        }
        match YES {
            1 => {
                let _genblk3_y = false;
            }
            0 => {
                let _genblk3_n = false;
            }
            _ => {}
        }
        match u32::from(YES == 0) {
            0 => {
                let _genblk4_y = false;
            }
            1 => {
                let _genblk4_n = false;
            }
            _ => {}
        }
        if YES != 0 {
            let _genblk5_y = false;
        } else {
            let _genblk5_n = false;
        }
        if YES == 0 {
            let _genblk6_n = false;
        } else {
            let _genblk6_y = false;
        }
    }

    holds!(top => [Verilog]);
};

/// `verilog/genblk_port_decl.ys`, `top`: the block `blk` of `if (1)`
/// declares the output port `x` and assigns it `1`. Yosys ends the design at
/// the declaration (`Cannot declare module port `\x' within a generate
/// block.`, `logger -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn genblk_port_decl() -> bool {
        if 1 != 0 {
            ended();
        }
        true
    }

    breaks!(genblk_port_decl => [Verilog]);
};

/// `verilog/genblk_wire.ys`, `gold` and `gate` of `verilog/genblk_wire.sv`:
/// the loop over `i` from 0 to 1 copies `b[i]` into `a[i]` through the wire
/// `x` of each block, declared in `gold` and implicit in `gate` (`logger
/// -expect warning "Identifier `\genblk1[0].x' is implicitly declared."` and
/// its `genblk1[1]` twin, both found by `logger -check-expected`). The
/// `select -assert-count` checks find `genblk1[0].x` and `genblk1[1].x` and
/// miss `genblk1[2].x`, and `equiv_make gold gate equiv`, `equiv_simple` and
/// `equiv_status -assert` prove the two modules equal after `proc`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn gold(b: u8) -> u8 {
        let mut a = 0_u8;
        let mut i = 0_u32;
        while i < 2 {
            let x = b.wrapping_shr(i) & 1;
            a |= x.wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        a
    }

    #[inline(never)]
    fn gate(b: u8) -> u8 {
        let mut a = 0_u8;
        let mut i = 0_u32;
        while i < 2 {
            let x = b.wrapping_shr(i) & 1;
            a |= x.wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        a
    }

    #[inline(never)]
    fn genblk_wire(b: u8) {
        asserted(gold(b & 3) == gate(b & 3));
    }

    holds!(genblk_wire => [Verilog]);
};

/// `verilog/unnamed_genblk.ys` (`unnamed_genblk.sv`, IEEE 1800-2017 27.6),
/// `top` (`genblk2 = 0`): the unnamed blocks take `genblk1`, `genblk02`
/// (since the parameter holds the name `genblk2`), `g1[0].genblk1`,
/// `genblk4[0].genblk1` and `genblk5`, each declaring the `logic a` or `b`
/// its condition selects; the `select -assert-count` checks miss
/// `genblk1.a` and find `genblk02.b`, `g1[0].genblk1.a`,
/// `genblk4[0].genblk1.a` and `genblk5.a`: the design holds.
const _: () = {
    const GENBLK2: u32 = 0;

    #[inline(never)]
    fn top() {
        if GENBLK2 != 0 {
            let _genblk1_a = false;
        } else {
            let _genblk1_b = false;
        }
        if GENBLK2 != 0 {
            let _genblk02_a = false;
        } else {
            let _genblk02_b = false;
        }
        let mut i = 0_u32;
        while i < 1 {
            let _g1_genblk1_a = false;
            i = i.wrapping_add(1);
        }
        let mut i = 0_u32;
        while i < 1 {
            let _genblk4_genblk1_a = false;
            i = i.wrapping_add(1);
        }
        let _genblk5_a = false;
    }

    holds!(top => [Verilog]);
};

/// `verilog/for_decl_no_init.ys`, `top`: the loop `for (integer i; i < 10; i
/// = i + 1)` declares its variable and leaves its initial value out. Yosys
/// ends the
/// design at the declaration (`For loop variable declaration is missing
/// initialization!`, `logger -expect error`): the design breaks.
/// `verilog/for_decl_no_sv.ys`, `top`: the loop `for (integer i = 1; i < 10;
/// i = i + 1)` declares its variable in its header outside SystemVerilog
/// mode. Yosys ends the design at the declaration (`For loop inline variable
/// declaration is only supported in SystemVerilog mode!`, `logger -expect
/// error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn for_decl_no_init() -> u64 {
        let mut z = 0_u64;
        let mut i = ended();
        while i < 10 {
            z = i;
            i = i.wrapping_add(1);
        }
        z
    }

    #[inline(never)]
    fn for_decl_no_sv() -> u64 {
        let mut z = 0_u64;
        let mut i = ended().wrapping_add(1);
        while i < 10 {
            z = i;
            i = i.wrapping_add(1);
        }
        z
    }

    breaks!(for_decl_no_init, for_decl_no_sv => [Verilog]);
};

/// `verilog/for_decl_shadow.ys`, `gate` and `gold` of
/// `verilog/for_decl_shadow.sv`: the block `gen` declares `integer x`, and an
/// `initial` loop over `x` from 5 to 9, declared in its header and
/// shadowing `gen.x` (`gate`), or over `integer z` (`gold`), writes `gen.x =
/// 0` at 5 and `gen.x += 2 ** x` after it, and `x = x * 2` past the loop
/// doubles `gen.x` into `1920`; the 16-bit output takes `gen.x`.
/// `equiv_make gold gate equiv`, `equiv_simple` and `equiv_status -assert`
/// prove the two modules equal after `hierarchy` and `proc`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn gate() -> u16 {
        let mut gen_x = 0_i32;
        {
            let mut x = 5_i32;
            while x < 10 {
                if x == 5 {
                    gen_x = 0;
                } else {
                    gen_x = gen_x
                        .wrapping_add(2_i32.wrapping_pow(x.cast_unsigned()));
                }
                x = x.wrapping_add(1);
            }
        }
        gen_x = gen_x.wrapping_mul(2);
        u16::from_le_bytes([
            gen_x.cast_unsigned().to_le_bytes()[0],
            gen_x.cast_unsigned().to_le_bytes()[1],
        ])
    }

    #[inline(never)]
    fn gold() -> u16 {
        let mut x = 0_i32;
        let mut z = 5_i32;
        while z < 10 {
            if z == 5 {
                x = 0;
            } else {
                x = x.wrapping_add(2_i32.wrapping_pow(z.cast_unsigned()));
            }
            z = z.wrapping_add(1);
        }
        x = x.wrapping_mul(2);
        u16::from_le_bytes([
            x.cast_unsigned().to_le_bytes()[0],
            x.cast_unsigned().to_le_bytes()[1],
        ])
    }

    #[inline(never)]
    fn for_decl_shadow() {
        asserted(gold() == gate());
    }

    pending!(for_decl_shadow => [Verilog]);
};

/// `verilog/for_loop_signed_index.ys`, `signed_index`: the `reg signed i`
/// (one bit) loops from `1'h0` while `i < 1'h1`, an unsigned comparison
/// that admits `i = 0` alone, and `y = a <= i` compares the signed `a` with
/// the signed `i`, so `a = 1` (`-1`) answers `1`; the loop variable keeps
/// its declared signedness through the unrolled constant (YosysHQ/yosys
/// regression). `sat -set a 1 -prove y 1 -verify` proves the output after
/// `hierarchy -top signed_index` and `proc`: the design holds.
const _: () = {
    #[inline(never)]
    fn signed_index(a: bool) -> bool {
        let mut y = false;
        let mut i = 0_u64;
        while low(i, 1) < 1 {
            y = sext(u64::from(a), 1).cast_signed() <= sext(i, 1).cast_signed();
            i = low(i.wrapping_add(1), 1);
        }
        y
    }

    #[inline(never)]
    fn for_loop_signed_index() {
        asserted(signed_index(true));
    }

    holds!(for_loop_signed_index => [Verilog]);
};

/// `verilog/for_loop_signed_index.ys`, `signed_index_after_step`: `y =
/// 1'b0`, and the `reg signed [1:0] i` loops from `-2'sd1` while `i <
/// 2'sd1`, a signed comparison, stepping through `i + 1'h1`, so `y = a <= i`
/// takes its last value at `i = 0` after the step recomputes `i`, and `a =
/// 1` answers `1`. `sat -set a 1 -prove y 1 -verify` proves the output after
/// `hierarchy -top signed_index_after_step` and `proc`: the design holds.
const _: () = {
    #[inline(never)]
    fn signed_index_after_step(a: bool) -> bool {
        let mut y = false;
        let mut i = low(sext(1, 2).wrapping_neg(), 2);
        while sext(i, 2).cast_signed() < 1 {
            y = sext(u64::from(a), 1).cast_signed() <= sext(i, 2).cast_signed();
            i = low(i.wrapping_add(1), 2);
        }
        y
    }

    #[inline(never)]
    fn for_loop_signed_index() {
        asserted(signed_index_after_step(true));
    }

    holds!(for_loop_signed_index => [Verilog]);
};

/// `verilog/for_loop_signed_index.ys`, `unsigned_index`: the unsigned `reg
/// i` loops from `1'h0` while `i < 1'h1`, and `y = a <= i` compares the
/// signed `a` with the unsigned `i` unsigned, so `a = 1` answers `0`. `sat
/// -set a 1 -prove y 0 -verify` proves the output after `hierarchy -top
/// unsigned_index` and `proc`: the design holds.
const _: () = {
    #[inline(never)]
    fn unsigned_index(a: bool) -> bool {
        let mut y = false;
        let mut i = 0_u64;
        while low(i, 1) < 1 {
            y = u64::from(a) <= i;
            i = low(i.wrapping_add(1), 1);
        }
        y
    }

    #[inline(never)]
    fn for_loop_signed_index() {
        asserted(!unsigned_index(true));
    }

    holds!(for_loop_signed_index => [Verilog]);
};

/// `verilog/genfor_decl_no_init.ys`, `top`: the generate loop `for (genvar
/// i; i < 10; i = i + 1)` declares its genvar and leaves its initial value
/// out.
/// Yosys ends the design at the declaration (`Generate for loop variable
/// declaration is missing initialization!`, `logger -expect error`): the
/// design breaks. `verilog/genfor_decl_no_sv.ys`, `top`: the generate loop
/// `for (genvar i = 1; i < 10; i = i + 1)` declares its genvar in its header
/// outside SystemVerilog mode. Yosys ends the design at the declaration
/// (`Generate for loop inline variable declaration is only supported in
/// SystemVerilog mode!`, `logger -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn genfor_decl_no_init() {
        let mut i = ended();
        while i < 10 {
            let _x = false;
            i = i.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn genfor_decl_no_sv() {
        let mut i = ended().wrapping_add(1);
        while i < 10 {
            let _x = false;
            i = i.wrapping_add(1);
        }
    }

    breaks!(genfor_decl_no_init, genfor_decl_no_sv => [Verilog]);
};

/// `verilog/gen_block_end_label_only.ys`, `top`: the block of the generate
/// `if (1)` closes with `end : incorrect_name` and opens with a bare
/// `begin`.
/// Yosys ends the design at the label (`Begin label missing where end label
/// (incorrect_name) was given.`, `logger -expect error`): the design breaks.
/// `verilog/gen_block_end_label_wrong.ys`, `top`: the block opens with
/// `begin : correct_name` and closes with `end : incorrect_name`. Yosys ends
/// the design at the label (`Begin label (correct_name) and end label
/// (incorrect_name) don't match.`, `logger -expect error`): the design
/// breaks.
const _: () = {
    #[inline(never)]
    fn gen_block_end_label_only() {
        if 1 != 0 {
            ended();
        }
    }

    #[inline(never)]
    fn gen_block_end_label_wrong() {
        if 1 != 0 {
            ended();
        }
    }

    breaks!(gen_block_end_label_only, gen_block_end_label_wrong => [Verilog]);
};

/// `verilog/block_labels.ys`, `foo` and `foo2`: the generate loop over the
/// genvar `a` from 0 to 9 opens its block with `begin : a`, the name of its
/// genvar, and closes it with `end : a` (`foo`) or with a plain `end`
/// (`foo2`); Yosys reads both: each design holds.
const _: () = {
    #[inline(never)]
    fn foo() {
        let mut a = 0_u32;
        while a < 10 {
            a = a.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn foo2() {
        let mut a = 0_u32;
        while a < 10 {
            a = a.wrapping_add(1);
        }
    }

    holds!(foo, foo2 => [Verilog]);
};

/// `verilog/block_labels.ys`, `foo3`: the same loop closes its block `a`
/// with `end : b`. Yosys ends the design at the label (`Begin label (a) and
/// end label (b) don't match.`, `logger -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn foo3() {
        let mut a = 0_u32;
        while a < 10 {
            ended();
            a = a.wrapping_add(1);
        }
    }

    breaks!(foo3 => [Verilog]);
};

/// `verilog/block_end_label_only.ys`, `top`: the `initial` block closes with
/// `end : incorrect_name` and opens with a bare `begin`. Yosys ends the
/// design at
/// the label (`Begin label missing where end label (incorrect_name) was
/// given.`, `logger -expect error`): the design breaks.
/// `verilog/block_end_label_wrong.ys`, `top`: the `initial` block opens with
/// `begin : correct_name` and closes with `end : incorrect_name`. Yosys ends
/// the design at the label (`Begin label (correct_name) and end label
/// (incorrect_name) don't match.`, `logger -expect error`): the design
/// breaks.
const _: () = {
    #[inline(never)]
    fn block_end_label_only() {
        ended();
    }

    #[inline(never)]
    fn block_end_label_wrong() {
        ended();
    }

    breaks!(block_end_label_only, block_end_label_wrong => [Verilog]);
};

/// `verilog/unnamed_block.ys`, its first two designs `top`: the `initial`
/// block `blk` declares `integer x` under its name in Verilog mode, and an
/// unnamed `initial` block declares `integer x` in SystemVerilog mode
/// (`read_verilog -sv`); Yosys reads both: each design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let _blk_x = 0_i32;
    }

    holds!(top => [Verilog]);
};

/// `verilog/unnamed_block.ys`, its third design `top`: an unnamed `initial`
/// block declares `integer x` in Verilog mode. Yosys ends the design at the
/// declaration (`Local declaration in unnamed block is only supported in
/// SystemVerilog mode!`, `logger -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn top() {
        let _x = ended();
    }

    breaks!(top => [Verilog]);
};

/// `various/gen_if_null.ys` (`gen_if_null.v`), `test` (`OFF = 0`): the
/// generate conditions with null branches, `if (OFF) ; else wire x;`, `if
/// (!OFF) wire y; else ;`, `if (OFF) ; else ;` and `if (OFF) ;`, name the
/// blocks of `x` and `y` `genblk1` and `genblk2`, and the module-level wire
/// `z` follows them; `genblk1.x`, `genblk2.y` and `z` take `0`, and the
/// `select -assert-count 1` checks find all three: the design holds.
const _: () = {
    const OFF: u32 = 0;

    #[inline(never)]
    fn test() {
        if OFF != 0 {
        } else {
            let _genblk1_x = false;
        }
        if OFF == 0 {
            let _genblk2_y = false;
        }
        let _z = false;
    }

    holds!(test => [Verilog]);
};

/// `simple/unnamed_block_decl.sv:1`, `unnamed_block_decl`: the nested
/// unnamed blocks of an `initial` block declare `integer x = 1`, `y = x +
/// 1`, and an inner `integer z = y + 1` that shadows the output `z` and
/// writes `y = z + 1`, so the output takes `z = y + 1 = 5`.
/// `simple/matching_end_labels.sv:1`, `matching_end_labels_top`: the
/// procedural blocks `blk1` and `blk2` and the generate blocks `blk3` and
/// `blk4`, two of them closing with their labels, each declare a one-bit
/// `reg x` that takes `1`, `2`, `3` and `4`, and the 8-bit outputs read
/// `1`, `0`, `1` and `0` through the hierarchical names. Yosys synthesizes
/// both modules and the netlists simulate as the source does: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn unnamed_block_decl() -> u32 {
        let z;
        {
            let x = 1_i32;
            let mut y = x.wrapping_add(1);
            {
                let z = y.wrapping_add(1);
                y = z.wrapping_add(1);
            }
            z = y.wrapping_add(1);
        }
        z.cast_unsigned()
    }

    #[inline(never)]
    fn matching_end_labels_top() -> [u8; 4] {
        let blk1_x = low(1, 1);
        let blk2_x = low(2, 1);
        let blk3_x = low(3, 1);
        let blk4_x = low(4, 1);
        [
            blk1_x.to_le_bytes()[0],
            blk2_x.to_le_bytes()[0],
            blk3_x.to_le_bytes()[0],
            blk4_x.to_le_bytes()[0],
        ]
    }

    holds!(unnamed_block_decl, matching_end_labels_top => [Verilog]);
};

/// `simple/const_branch_finish.v:7`, `case_branch_finish_top` (`WIDTH =
/// 32`): `CONSTANT_CHECK`, `if (WIDTH === 'bx) begin $display("FAIL");
/// $finish; end`, stands in an `initial` block, a procedural `if`, `case`
/// and loop, and generate `if`, `case` and loop blocks, each over the
/// constant `WIDTH`, which differs from `'bx`, so no `$finish` runs. Yosys
/// synthesizes the module and the netlist simulates as the source does:
/// the design holds.
const _: () = {
    const WIDTH: u32 = 32;
    const WIDTH_IS_X: bool = false;

    #[inline(always)]
    fn constant_check() {
        if WIDTH_IS_X {
            ended();
        }
    }

    #[inline(never)]
    fn case_branch_finish_top() {
        constant_check();
        if WIDTH == 32 {
            constant_check();
        }
        if let 32 = WIDTH {
            constant_check();
        }
        let mut j = 0_u32;
        while j < 2 {
            constant_check();
            j = j.wrapping_add(1);
        }
        if WIDTH == 32 {
            constant_check();
        }
        if let 32 = WIDTH {
            constant_check();
        }
        let mut i = 0_u32;
        while i < 2 {
            constant_check();
            i = i.wrapping_add(1);
        }
    }

    holds!(case_branch_finish_top => [Verilog]);
};

/// `verilog/bug656.ys` (`bug656.v`), `top` (`WIDTH = 6`): the generate loop
/// over `g` answers `z_o[g] = a_i[g] && b_i[g]` for `g` up to 2 and, through
/// the wire `tmp` of the block `genblk1[g].genblk1`, `a_i[g] || b_i[g]`
/// above it; the `select` checks find the three ports, miss `tmp` in the
/// blocks 0 to 2 and find it in the blocks 3 to 5: the design holds.
const _: () = {
    const WIDTH: u32 = 6;

    #[inline(never)]
    fn top(a_i: u8, b_i: u8) -> u8 {
        let mut z_o = 0_u8;
        let mut g = 0_u32;
        while g < WIDTH {
            let a = a_i.wrapping_shr(g) & 1;
            let b = b_i.wrapping_shr(g) & 1;
            if g > 2 {
                let tmp = a | b;
                z_o |= tmp.wrapping_shl(g);
            } else {
                z_o |= (a & b).wrapping_shl(g);
            }
            g = g.wrapping_add(1);
        }
        z_o
    }

    holds!(top => [Verilog]);
};

/// `verilog/prefix.ys` (`prefix.sv`), `top`: the block `blk1` declares
/// `integer a = 1`, its loop `blk2` over `i` declares `integer b = i`, and
/// the inner loop `blk3` over `j` declares `integer c = j` with `localparam
/// x = i` and `y = j`; the processes at each level assert every value
/// through every prefix that names it, the bare name, the block path, the
/// path from `top` and the indices `i`, `j`, `x` and `y`, and the bits
/// `c[0]`, `c[1]` and `c[j]`. `sat -verify -seq 1 -prove-asserts -show-all`
/// proves every assertion after `hierarchy`, `proc` and `async2sync`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let blk1_a = 1_i32;
        let mut blk2_b = [0_i32; 2];
        let mut blk3_c = [[0_i32; 2]; 2];
        let mut i = 0_usize;
        while i < 2 {
            blk2_b[i] = i32::from(i == 1);
            let mut j = 0_usize;
            while j < 2 {
                blk3_c[i][j] = i32::from(j == 1);
                j = j.wrapping_add(1);
            }
            i = i.wrapping_add(1);
        }
        let mut i = 0_usize;
        while i < 2 {
            let iv = i32::from(i == 1);
            let mut j = 0_usize;
            while j < 2 {
                let jv = i32::from(j == 1);
                let (x, y) = (i, j);
                let c = blk3_c[i][j];
                asserted(1 == blk1_a);
                asserted(1 == blk1_a);
                asserted(1 == blk1_a);
                asserted(iv == blk2_b[i]);
                asserted(iv == blk2_b[i]);
                asserted(iv == blk2_b[i]);
                asserted(iv == blk2_b[i]);
                asserted(iv == blk2_b[x]);
                asserted(iv == blk2_b[x]);
                asserted(iv == blk2_b[x]);
                asserted(jv == c);
                asserted(jv == blk3_c[i][j]);
                asserted(jv == blk3_c[x][j]);
                asserted(jv == blk3_c[x][j]);
                asserted(jv == blk3_c[x][j]);
                asserted(jv == c);
                asserted(jv == blk3_c[i][y]);
                asserted(jv == blk3_c[x][y]);
                asserted(jv == blk3_c[x][y]);
                asserted(jv == blk3_c[x][y]);
                asserted(jv == blk3_c[x][y] & 1);
                asserted(0 == (blk3_c[x][y] >> 1) & 1);
                asserted(
                    0 == blk3_c[x][y].wrapping_shr(jv.cast_unsigned()) & 1,
                );
                j = j.wrapping_add(1);
            }
            asserted(1 == blk1_a);
            asserted(iv == blk2_b[i]);
            asserted(0 == blk3_c[i][0]);
            asserted(1 == blk3_c[i][1]);
            i = i.wrapping_add(1);
        }
        asserted(1 == blk1_a);
        asserted(0 == blk2_b[0]);
        asserted(1 == blk2_b[1]);
        asserted(0 == blk3_c[0][0]);
        asserted(1 == blk3_c[0][1]);
        asserted(0 == blk3_c[1][0]);
        asserted(1 == blk3_c[1][1]);
    }

    holds!(top => [Verilog]);
};

/// `verilog/hidden_decl.ys`, `top1`: under `` `default_nettype none ``,
/// `assign x = y` reads the `y` that the block `genblk1` declares, a name
/// the scope of the module leaves unresolved. Yosys ends the design at the
/// assignment (`Identifier `\y' is implicitly declared and `default_nettype
/// is set to none`, `logger -expect error`). `verilog/bug2493.ys`, `top1`:
/// `assign x = y` within `genblk1` reads the instance `y` of `mod` as a
/// wire. Yosys ends the design at the assignment (`Failed to detect width
/// for identifier \genblk1.y!`, `logger -expect error`): each design breaks.
const _: () = {
    #[inline(never)]
    fn hidden_decl() -> bool {
        if 1 != 0 {
            let _genblk1_y = false;
        }
        ended() != 0
    }

    #[inline(never)]
    fn bug2493() -> bool {
        if 1 != 0 {
            return ended() != 0;
        }
        false
    }

    breaks!(hidden_decl, bug2493 => [Verilog]);
};
