//! Functions and tasks: the constant functions Yosys evaluates at
//! elaboration, the functions and tasks it inlines into processes and
//! continuous assignments, their input, output and `inout` arguments, the
//! automatic variables, the recursion over constant arguments, the scopes a
//! function name and its declarations resolve through, the system functions
//! and tasks, and the declarations Yosys ends with an error, each design a
//! straight run of rows or a call the machine spells within its return
//! stack.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/func_block.v`: `func_block_top`.
//! - `simple/func_recurse.v`: `func_recurse_top`.
//! - `simple/func_width_scope.v`: `func_width_scope_top`.
//! - `simple/const_fold_func.v`: `const_fold_func_top`.
//! - `simple/const_func_shadow.v`: `const_func_shadow_top`.
//! - `simple/module_scope_func.v`: `module_scope_func_top`.
//! - `simple/task_func.v`: `task_func_test01` to `task_func_test05`.
//! - `verilog/fcall_smoke.ys`: `smoke_initstate`.
//! - `verilog/func_arg_mismatch_1.ys` to `verilog/func_arg_mismatch_4.ys`:
//!   `top`.
//! - `verilog/func_task_arg_copying.ys` (YosysHQ/yosys issue 5157):
//!   `stmt_if_task` and its three designs `top`.
//! - `verilog/func_tern_hint.ys` (`func_tern_hint.sv`): `top`.
//! - `verilog/func_typename_ret.ys` (`func_typename_ret.sv`): `gate`, `gold`.
//! - `verilog/func_upto.ys` (`func_upto.sv`): `evil`, `top`.
//! - `verilog/void_func.ys`: `top_func`, `top_task`, `top_inline`.
//! - `verilog/automatic_lifetime.ys`: `t1` to `t5`.
//! - `verilog/task_attr.ys`: its two designs `top`.
//! - `verilog/package_task_func.ys` (`package_task_func.sv`): `P`, `top`.
//! - `various/const_func_block_var.ys` (`const_func_block_var.v`): `top`.
//! - `various/const_func.ys` (`const_func.sv`): `Example`, `top`.
//! - `various/const_arg_loop.ys` (`const_arg_loop.sv`): `top`.
//! - `various/func_port_implied_dir.ys` (`func_port_implied_dir.sv`): `gate`,
//!   `gold`.
//! - `various/fib.ys` (`fib.v`), `various/fib_tern.ys` (`fib_tern.v`): `gate`,
//!   `gold`.
//! - `various/attrib07_func_call.ys` (`attrib07_func_call.v`): `foo`.
//! - `various/elab_sys_tasks.ys` (`elab_sys_tasks.sv`): `test`.
//! - `verilog/bug2042.ys`: `Task_Test_Top`.
//! - `verilog/bug2042-sv.ys`: its three designs `Task_Test_Top`.
//! - `simple/string_format.v`: `string_format_top`.
//!
//! A Verilog function reads as a Rust function under its own name, a
//! `const fn` where Yosys evaluates it at elaboration (a `while` loop, a call
//! in a constant expression, the width of a declaration), and a task as a
//! Rust function whose `output` and `inout` arguments read as `&mut`
//! bindings; an `output` argument enters the task undefined, so a task that
//! reads it before it writes it reads `x`. A call with constant arguments in
//! a constant expression (`localparam`, a declaration width, an `initial`
//! value) reads as a `const` item. A function a generate block declares
//! reads as an item of the Rust block of that generate block, which shadows
//! the item of the module within it. An elaboration task (`$info`,
//! `$warning`) leaves the signal values unchanged. A conditional `$error`
//! uses the original condition in a Rust assertion.

use super::*;

/// `simple/func_block.v:3`, `func_block_top`: the automatic functions
/// `func1` and `func2` loop the `reg [31:0] idx` from 0 to 31 through the
/// named block `blk` and write `func1[idx] = (idx & 1'b1) ^ inp[idx]`, so
/// every odd bit of the 32-bit `inp` inverts; `func3` declares `localparam A
/// = 32 - 1` and `parameter B = 1 - 0` and copies `inp[A:B]`, leaving bit 0
/// undefined. Yosys synthesizes the module and the netlist simulates as the
/// source does: the design holds.
const _: () = {
    #[inline(always)]
    fn func1(inp: u32) -> u32 {
        let mut func1 = 0_u32;
        let mut idx = 0_u32;
        while idx < 32 {
            let bit = ((idx & 1) ^ inp.wrapping_shr(idx)) & 1;
            func1 = (func1 & !1_u32.wrapping_shl(idx)) | bit.wrapping_shl(idx);
            idx = idx.wrapping_add(1);
        }
        func1
    }

    #[inline(always)]
    fn func2(inp: u32) -> u32 {
        let mut func2 = 0_u32;
        let mut idx = 0_u32;
        while idx < 32 {
            let bit = ((idx & 1) ^ inp.wrapping_shr(idx)) & 1;
            func2 = (func2 & !1_u32.wrapping_shl(idx)) | bit.wrapping_shl(idx);
            idx = idx.wrapping_add(1);
        }
        func2
    }

    #[inline(always)]
    fn func3(inp: u32) -> u32 {
        const A: u32 = 32 - 1;
        const B: u32 = 1;
        inp & (u32::MAX >> (31 - A)) & (u32::MAX << B)
    }

    #[inline(never)]
    fn func_block_top(inp: u32) -> (u32, u32, u32) {
        (func1(inp), func2(inp), func3(inp))
    }

    holds!(func_block_top => [Verilog]);
};

/// `simple/func_recurse.v:1`, `func_recurse_top`: the automatic functions
/// `pow_a` and `pow_b` answer `1` and, for `exp > 0`, `base * pow(base, exp
/// - 1)` at 4 bits; `out1 = pow_a(inp, 3)` recurses over the constant `3`
/// into `inp * inp * inp`, and `out2 = pow_b(2, 2)` answers `4'h4`. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn pow_a(base: u8, exp: u8) -> u8 {
        let mut answer = 1_u8;
        if exp & 0xF > 0 {
            answer = (base & 0xF)
                .wrapping_mul(pow_a(base, (exp & 0xF).wrapping_sub(1)))
                & 0xF;
        }
        answer
    }

    #[inline(never)]
    fn pow_b(base: u8, exp: u8) -> u8 {
        let mut answer = 1_u8;
        if exp & 0xF > 0 {
            answer = (base & 0xF)
                .wrapping_mul(pow_b(base, (exp & 0xF).wrapping_sub(1)))
                & 0xF;
        }
        answer
    }

    #[inline(never)]
    fn func_recurse_top(inp: u8) -> (u8, u8) {
        (pow_a(inp & 0xF, 3), pow_b(2, 2))
    }

    holds!(func_recurse_top => [Verilog]);
};

/// `simple/func_width_scope.v:1`, `func_width_scope_top`: the functions
/// `func1` (`WIDTH_A = 5`), `blk.func2` (the `WIDTH_A = 6` of `blk`) and
/// `blk.func3` (`WIDTH_B = 7`) invert their inputs at their own widths, so
/// the wires `xc`, `blk.yc` and `blk.zc` take the widths `func1(0)`,
/// `func2(0)` and `func3(0)`, 31, 63 and 127 bits of `1'sb1`, and `xn`,
/// `blk.yn` and `blk.zn` invert the signed one-bit `inp` extended with its
/// sign; the 1024-bit `out1 = {xc, 1'b0, blk.yc, 1'b0, blk.zc}` and `out2 =
/// {xn, 1'b0, blk.yn, 1'b0, blk.zn}` fill with zeros above them. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    const WIDTH_A: u32 = 5;

    const fn func1(inp: u8) -> u8 {
        !inp & ((1 << WIDTH_A) - 1)
    }

    #[inline(always)]
    fn place(words: &mut [u64; 16], offset: u16, width: u16, value: u64) {
        let mut k = 0_u16;
        while k < width {
            let position = offset.wrapping_add(k);
            let bit = if k < 64 {
                value.wrapping_shr(u32::from(k)) & 1
            } else {
                value >> 63
            };
            let word = usize::from(position / 64);
            let shift = u32::from(position % 64);
            words[word] =
                (words[word] & !1_u64.wrapping_shl(shift)) | (bit << shift);
            k = k.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn func_width_scope_top(inp: bool) -> ([u64; 16], [u64; 16]) {
        let wide_inp = sext(u64::from(inp), 1);
        let xc_width = u16::from(func1(0));
        let xc = u64::MAX;
        let xn = u64::from(func1(low(wide_inp, WIDTH_A).to_le_bytes()[0]));
        let (yc_width, yc, yn, zc_width, zc, zn) = {
            const WIDTH_A: u32 = 6;

            const fn func2(inp: u8) -> u8 {
                !inp & ((1 << WIDTH_A) - 1)
            }

            const WIDTH_B: u32 = 7;

            const fn func3(inp: u8) -> u8 {
                !inp & ((1 << WIDTH_B) - 1)
            }

            (
                u16::from(func2(0)),
                u64::MAX,
                u64::from(func2(low(wide_inp, WIDTH_A).to_le_bytes()[0])),
                u16::from(func3(0)),
                u64::MAX,
                u64::from(func3(low(wide_inp, WIDTH_B).to_le_bytes()[0])),
            )
        };
        let mut out1 = [0_u64; 16];
        place(&mut out1, 0, zc_width, zc);
        let gap = zc_width;
        place(&mut out1, gap, 1, 0);
        place(&mut out1, gap.wrapping_add(1), yc_width, yc);
        let gap = gap.wrapping_add(1).wrapping_add(yc_width);
        place(&mut out1, gap, 1, 0);
        place(&mut out1, gap.wrapping_add(1), xc_width, xc);
        let mut out2 = [0_u64; 16];
        place(&mut out2, 0, 7, zn);
        place(&mut out2, 7, 1, 0);
        place(&mut out2, 8, 6, yn);
        place(&mut out2, 14, 1, 0);
        place(&mut out2, 15, 5, xn);
        (out1, out2)
    }

    holds!(func_width_scope_top => [Verilog]);
};

/// `simple/const_fold_func.v:1`, `const_fold_func_top`: `flip` inverts 4
/// bits and `help` calls it; `loop` runs a `while` loop, which Yosys
/// evaluates at elaboration alone, and `help_mul` multiplies its input by
/// `loop(2)`, which answers `1`; `pow_flip_a(flip(inp), 3)` recurses over the
/// constant exponent with `flip(base)` at each step; `pow_flip_b(2, 2)`
/// evaluates at elaboration into `4'ha` and writes `out6[exp] = base & 1` at
/// each step, leaving `out6[3]` undefined (`4'bx010`). Yosys synthesizes the
/// module and the netlist simulates as the source does: the design holds.
const _: () = {
    const fn flip(inp: u8) -> u8 {
        !inp & 0xF
    }

    const fn help(inp: u8) -> u8 {
        flip(inp)
    }

    const fn r#loop(inp: u8) -> u8 {
        let mut val = inp & 0xF;
        let mut answer = 1_u8;
        while val != inp & 0xF {
            answer = answer.wrapping_mul(2) & 0xF;
            val = val.wrapping_add(1) & 0xF;
        }
        answer
    }

    const LOOP_2: u8 = r#loop(2);

    #[inline(always)]
    fn help_mul(inp: u8) -> u8 {
        (inp & 0xF).wrapping_mul(LOOP_2) & 0xF
    }

    #[inline(never)]
    fn pow_flip_a(base: u8, exp: u8) -> u8 {
        let mut answer = 1_u8;
        if exp & 0xF > 0 {
            answer = (base & 0xF).wrapping_mul(pow_flip_a(
                flip(base),
                (exp & 0xF).wrapping_sub(1),
            )) & 0xF;
        }
        answer
    }

    const fn pow_flip_b(base: u8, exp: u8, out6: &mut u8) -> u8 {
        let exp = exp & 0xF;
        *out6 = (*out6 & !(1 << exp)) | ((base & 1) << exp);
        let mut answer = 1_u8;
        if exp > 0 {
            answer = (base & 0xF).wrapping_mul(pow_flip_b(
                flip(base),
                exp.wrapping_sub(1),
                out6,
            )) & 0xF;
        }
        answer
    }

    const OUT5_OUT6: (u8, u8) = {
        let mut out6 = 0_u8;
        let out5 = pow_flip_b(2, 2, &mut out6);
        (out5, out6)
    };

    #[inline(never)]
    fn const_fold_func_top(inp: u8) -> [u8; 6] {
        let inp = inp & 0xF;
        let out1 = flip(flip(inp));
        let out2 = help(flip(inp));
        let out3 = help_mul(inp);
        let out4 = pow_flip_a(flip(inp), 3);
        let (out5, out6) = OUT5_OUT6;
        [out1, out2, out3, out4, out5, out6]
    }

    holds!(const_fold_func_top => [Verilog]);
};

/// `simple/const_func_shadow.v:1`, `const_func_shadow_top`: the constant
/// function `func` writes `x = x * (y + 1)` and then, through the blocks
/// `foo`, `bar` and `blah`, each declaring a `reg [2:0]` that shadows `x` or
/// `y`, the four 3-bit fields of its 12-bit answer, so the outputs take the
/// widths `func(2, 3)`, `func(1, 3)`, `func(3, 1)` and `func(5, 2)`, 83,
/// 2423, 3521 and 3594 bits, and each takes `1'sb1` in every bit. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    const fn func(x: usize, y: usize) -> usize {
        let mut x = x & 7;
        let y = y & 7;
        let mut answer = 0_usize;
        x = x.wrapping_mul(y.wrapping_add(1)) & 7;
        {
            let y = x.wrapping_add(1) & 7;
            {
                let x = y.wrapping_add(1) & 7;
                {
                    let y = x.wrapping_add(1) & 7;
                    answer |= y;
                }
                answer |= x << 3;
            }
            answer |= y << 6;
        }
        answer |= x << 9;
        answer
    }

    const W: usize = func(2, 3);
    const X: usize = func(1, 3);
    const Y: usize = func(3, 1);
    const Z: usize = func(5, 2);

    #[inline(always)]
    fn ones<const N: usize>(width: usize) -> [u64; N] {
        let mut words = [0_u64; N];
        let mut k = 0_usize;
        while k < N {
            let rest = width.saturating_sub(k.wrapping_mul(64));
            words[k] = if rest >= 64 {
                u64::MAX
            } else if rest == 0 {
                0
            } else {
                low(u64::MAX, u32::from(rest.to_le_bytes()[0]))
            };
            k = k.wrapping_add(1);
        }
        words
    }

    #[inline(never)]
    fn const_func_shadow_top() -> (
        [u64; W.div_ceil(64)],
        [u64; X.div_ceil(64)],
        [u64; Y.div_ceil(64)],
        [u64; Z.div_ceil(64)],
    ) {
        (ones(W), ones(X), ones(Y), ones(Z))
    }

    holds!(const_func_shadow_top => [Verilog]);
};

/// `simple/module_scope_func.v:4`, `module_scope_func_top`: the function
/// `incr` answers `value + 1` and the task `send` writes `55`; the block
/// `blk` declares its own `incr` (`value * 2`) and `send` (`66`), which
/// shadow them within it, while `module_scope_func_top.incr` and
/// `module_scope_func_top.send` name the items of the module from anywhere:
/// `out1`, `out4` take `inp + 1`, `out2 = C = 11`, `out5 = D = 21`, `out3`,
/// `out6` take `55`, `out7 = inp * 2`, `out8 = E = 60` and `out9 = 66`.
/// Yosys synthesizes the module and the netlist simulates as the source
/// does: the design holds.
const _: () = {
    const fn incr(value: i32) -> i32 {
        value.wrapping_add(1)
    }

    #[inline(always)]
    fn send(out: &mut i32) {
        *out = 55;
    }

    const C: i32 = incr(10);

    #[inline(never)]
    fn module_scope_func_top(inp: bool) -> ([u32; 6], [u32; 3]) {
        let out1 = incr(i32::from(inp));
        let out2 = C;
        let mut out3 = 0_i32;
        send(&mut out3);
        let out4 = incr(i32::from(inp));
        const D: i32 = incr(20);
        let out5 = D;
        let mut out6 = 0_i32;
        send(&mut out6);
        let (out7, out8, out9) = {
            const fn incr(value: i32) -> i32 {
                value.wrapping_mul(2)
            }

            fn send(out: &mut i32) {
                *out = 66;
            }

            const E: i32 = incr(30);
            let mut out9 = 0_i32;
            send(&mut out9);
            (incr(i32::from(inp)), E, out9)
        };
        (
            [
                out1.cast_unsigned(),
                out2.cast_unsigned(),
                out4.cast_unsigned(),
                out5.cast_unsigned(),
                out7.cast_unsigned(),
                out8.cast_unsigned(),
            ],
            [
                out3.cast_unsigned(),
                out6.cast_unsigned(),
                out9.cast_unsigned(),
            ],
        )
    }

    holds!(module_scope_func_top => [Verilog]);
};

/// `simple/task_func.v:2`, `task_func_test01`, and `simple/task_func.v:38`,
/// `task_func_test02`, the same design with ANSI argument lists: one clocked
/// process writes `x`, `y` and `z` through `sum_shift`, which sums `s1 + (s2
/// << 2) + (s3 << 4)` at 8 bits over 4-bit inputs, and `w` through the task
/// `reset_w` and three calls of `add_to`, whose `output out` enters the task
/// undefined, so `out = out + in` answers `x` (`assign w = 8'hxx`). Yosys
/// synthesizes both modules and the netlists simulate as the source does:
/// each design holds.
const _: () = {
    #[inline(always)]
    fn sum_shift(s1: u8, s2: u8, s3: u8) -> u8 {
        (s1 & 0xF)
            .wrapping_add((s2 & 0xF) << 2)
            .wrapping_add((s3 & 0xF) << 4)
    }

    #[inline(always)]
    fn reset_w(w: &mut u8) {
        *w = 0;
    }

    #[inline(always)]
    fn add_to(out: &mut u8, _in: u8) {
        *out = 0;
    }

    #[inline(always)]
    fn step(a: u8, b: u8, c: u8) -> (u8, u8, u8, u8) {
        let x = sum_shift(a, b, c);
        let y = sum_shift(a >> 4, b >> 2, c);
        let z = sum_shift(a & 1, (b >> 4) & 3, c >> 5) ^ sum_shift(1, 2, 3);
        let mut w = 0_u8;
        reset_w(&mut w);
        add_to(&mut w, x);
        add_to(&mut w, y);
        add_to(&mut w, z);
        (x, y, z, w)
    }

    #[inline(never)]
    fn task_func_test01(a: u8, b: u8, c: u8) -> (u8, u8, u8, u8) {
        step(a, b, c)
    }

    #[inline(never)]
    fn task_func_test02(a: u8, b: u8, c: u8) -> (u8, u8, u8, u8) {
        step(a, b, c)
    }

    holds!(task_func_test01, task_func_test02 => [Verilog]);
};

/// `simple/task_func.v:71`, `task_func_test03`: the function `test`
/// declares `integer i` in its block `TEST` and writes `test[i] = a[i] &
/// b[i]` for `i` from 0 to 7. `simple/task_func.v:86`, `task_func_test04`
/// (`p = 23`, `px = 42`): `test1` adds its own `parameter p = 42`, `test2`
/// adds `p2 = p + 42`, `test3` adds the `p` of the module and `test4` adds
/// `p4 = p3 ^ px` over its own `px = p + 13` and `p3 = px - 37`
/// (`32'd4294967259`). `simple/task_func.v:127`, `task_func_test05`
/// (YosysHQ/yosys issue 857): the task `myTask` copies its input into its
/// output in a clocked process. Yosys synthesizes the modules and the
/// netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn task_func_test03(din_a: u8, din_b: u8) -> u8 {
        let mut test = 0_u8;
        let mut i = 0_u32;
        while i <= 7 {
            let bit = din_a.wrapping_shr(i) & din_b.wrapping_shr(i) & 1;
            test = (test & !1_u8.wrapping_shl(i)) | bit.wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        test
    }

    const P: i32 = 23;
    const PX: i32 = 42;

    #[inline(always)]
    fn test1(i: u8) -> u8 {
        const P: i32 = 42;
        i.wrapping_add(P.cast_unsigned().to_le_bytes()[0])
    }

    #[inline(always)]
    fn test2(i: u8) -> u8 {
        const P2: i32 = P + 42;
        i.wrapping_add(P2.cast_unsigned().to_le_bytes()[0])
    }

    #[inline(always)]
    fn test3(i: u8) -> u8 {
        i.wrapping_add(P.cast_unsigned().to_le_bytes()[0])
    }

    #[inline(always)]
    fn test4(i: u8) -> u8 {
        const PX: i32 = P + 13;
        const P3: i32 = PX - 37;
        const P4: i32 = P3 ^ PX;
        i.wrapping_add(P4.cast_unsigned().to_le_bytes()[0])
    }

    #[inline(never)]
    fn task_func_test04(r#in: u8) -> (u8, u8, u8, u8) {
        let _ = PX;
        (test1(r#in), test2(r#in), test3(r#in), test4(r#in))
    }

    #[inline(always)]
    fn my_task(out: &mut bool, r#in: bool) {
        *out = r#in;
    }

    #[inline(never)]
    fn task_func_test05(data_in: bool) -> bool {
        let mut data_out = false;
        my_task(&mut data_out, data_in);
        data_out
    }

    holds!(task_func_test03, task_func_test04, task_func_test05 => [Verilog]);
};

/// `verilog/fcall_smoke.ys`, `smoke_initstate`: one clocked process states
/// `assert property` over the system functions `$stable(a)`, `$changed(a)`,
/// `$rose(a)` and `$fell(a)`, which read `a` against its value one edge
/// earlier, and `assume(resetn == !$initstate)`; the script reads the design
/// (`read_verilog -sv`) and stops there, its cells standing unproven: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn smoke_initstate(
        resetn: bool,
        a: bool,
        past_a: bool,
        initstate: bool,
    ) -> bool {
        let _stable = a == past_a;
        let _changed = a != past_a;
        let _rose = a && !past_a;
        let _fell = !a && past_a;
        let _assumed = resetn == !initstate;
        a
    }

    holds!(smoke_initstate => [Verilog]);
};

/// `verilog/func_arg_mismatch_1.ys` and `verilog/func_arg_mismatch_3.ys`,
/// `top`: the automatic function `f` declares `input [0:0] inp` (`[1:0]`
/// in the second) and then `integer inp`, and `initial x = f(y)` calls it
/// over the variable `y`. Yosys ends each design at the second declaration
/// (`Incompatible re-declaration of wire`, `logger -expect error`):
/// `verilog/func_arg_mismatch_2.ys` and `verilog/func_arg_mismatch_4.ys`
/// call `f(0)`, which Yosys evaluates at elaboration and ends at the same
/// place (`Incompatible re-declaration of constant function wire`, `logger
/// -expect error`): each design breaks.
const _: () = {
    #[inline(always)]
    fn f(inp: u64) -> u64 {
        ended();
        inp
    }

    #[inline(never)]
    fn func_arg_mismatch_1(y: u64) -> u64 {
        f(low(y, 1))
    }

    #[inline(never)]
    fn func_arg_mismatch_2() -> u64 {
        f(0)
    }

    #[inline(never)]
    fn func_arg_mismatch_3(y: u64) -> u64 {
        f(low(y, 2))
    }

    #[inline(never)]
    fn func_arg_mismatch_4() -> u64 {
        f(0)
    }

    breaks!(
        func_arg_mismatch_1,
        func_arg_mismatch_2,
        func_arg_mismatch_3,
        func_arg_mismatch_4
        => [Verilog]
    );
};

/// `verilog/func_task_arg_copying.ys` (YosysHQ/yosys issue 5157),
/// `stmt_if_task`: the `always_comb` process copies `in_val_m6` into `var_m6`
/// and passes it to the automatic task `update_conditional_m6` as an `inout`
/// argument, which increments or decrements it by `condition_m6`, and
/// `always_comb assert(out_val_m6 == (condition_m6 ? m6_inc : m6_dec))`
/// states the result. `sat -prove-asserts -verify` proves the assertion
/// after `prep` and `chformal -lower`: the design holds.
const _: () = {
    #[inline(always)]
    fn update_conditional_m6(cond: bool, val: &mut u8) {
        if cond {
            *val = val.wrapping_add(1);
        } else {
            *val = val.wrapping_sub(1);
        }
    }

    #[inline(never)]
    fn stmt_if_task(in_val_m6: u8, condition_m6: bool) -> u8 {
        let mut var_m6 = in_val_m6;
        update_conditional_m6(condition_m6, &mut var_m6);
        let out_val_m6 = var_m6;
        let m6_inc = in_val_m6.wrapping_add(1);
        let m6_dec = in_val_m6.wrapping_sub(1);
        asserted(out_val_m6 == if condition_m6 { m6_inc } else { m6_dec });
        out_val_m6
    }

    holds!(stmt_if_task => [Verilog]);
};

/// `verilog/func_task_arg_copying.ys`, its first design `top`: `out = 0` and
/// then the automatic task `set_to_5` writes `5` through its `inout`
/// argument, and `always_comb assert(out == 5)`. `sat -prove-asserts
/// -verify` proves the assertion after `prep` and `chformal -lower`: the
/// design holds.
const _: () = {
    #[inline(always)]
    fn set_to_5(val: &mut u8) {
        *val = 5;
    }

    #[inline(never)]
    fn top() -> u8 {
        let mut out = 0_u8;
        set_to_5(&mut out);
        asserted(out == 5);
        out
    }

    holds!(top => [Verilog]);
};

/// `verilog/func_task_arg_copying.ys`, its second design `top`: `a = 5`, `b =
/// 4`, `c = 8`, and the automatic task `modify(a, b, c)` asserts `t_in == 5`
/// and `t_inout == 8`, writes `6` into its own copy `t_in`, `7` into the
/// `output` `t_out` and `9` into the `inout` `t_inout`, so `a == 5`, `b ==
/// 7` and `c == 9` hold after the call. `sat -prove-asserts -verify` proves
/// every assertion after `prep` and `chformal -lower`: the design holds.
const _: () = {
    #[inline(always)]
    fn modify(t_in: u8, t_out: &mut u8, t_inout: &mut u8) {
        let mut t_in = t_in;
        asserted(t_in == 5);
        t_in = 6;
        let _ = t_in;
        *t_out = 7;
        asserted(*t_inout == 8);
        *t_inout = 9;
    }

    #[inline(never)]
    fn top() -> (u8, u8, u8) {
        let a = 5_u8;
        let mut b = 4_u8;
        let mut c = 8_u8;
        modify(a, &mut b, &mut c);
        asserted(a == 5);
        asserted(b == 7);
        asserted(c == 9);
        (a, b, c)
    }

    holds!(top => [Verilog]);
};

/// `verilog/func_task_arg_copying.ys`, its third design `top`: the function
/// `modify` with the same `input`, `output` and `inout` arguments answers
/// `10` into `result`, and the assertions add `result == 10`. `sat
/// -prove-asserts -verify` proves every assertion after `prep` and `chformal
/// -lower`: the design holds.
const _: () = {
    #[inline(always)]
    fn modify(t_in: u8, t_out: &mut u8, t_inout: &mut u8) -> u8 {
        let mut t_in = t_in;
        asserted(t_in == 5);
        t_in = 6;
        let _ = t_in;
        *t_out = 7;
        asserted(*t_inout == 8);
        *t_inout = 9;
        10
    }

    #[inline(never)]
    fn top() -> (u8, u8, u8) {
        let a = 5_u8;
        let mut b = 4_u8;
        let mut c = 8_u8;
        let result = modify(a, &mut b, &mut c);
        asserted(a == 5);
        asserted(b == 7);
        asserted(c == 9);
        asserted(result == 10);
        (a, b, c)
    }

    holds!(top => [Verilog]);
};

/// `verilog/func_tern_hint.ys` (`func_tern_hint.sv`), `top`: within the
/// self-determined concatenation of `func`, the conditional `inp == 0 ? -1
/// : func(inp - 1)` takes the 32 bits of `-1` and the unsigned sign of the
/// 31-bit `func`, so `>> 2` shifts in zeros and `A` to `D` take
/// `31'h3F_FFFFFF` to `31'h00_FFFFFF`; in `dunk`, the unsigned `4'hF` keeps
/// the conditional unsigned, so `== -1` compares `15` with `32'hFFFFFFFF`
/// and `X` and `Y` take `0`, and `case (1'b1)` misses the item `dunk(0)`
/// and takes `default: x = 1`. `sat -verify -seq 1 -prove-asserts
/// -show-all` proves the seven assertions after `proc`, `opt` and
/// `async2sync`: the design holds.
const _: () = {
    const fn func(inp: i32) -> u32 {
        let ternary = if inp == 0 {
            (-1_i32).cast_unsigned()
        } else {
            func(inp.wrapping_sub(1))
        };
        (ternary >> 2) & 0x7FFF_FFFF
    }

    const fn dunk(inp: i32) -> u8 {
        let ternary = if inp == 0 {
            0xF_u8
        } else {
            dunk(inp.wrapping_sub(1))
        };
        let wide = u32::from_be_bytes([0, 0, 0, ternary]);
        if wide == (-1_i32).cast_unsigned() {
            1
        } else {
            0
        }
    }

    const A: u32 = func(0);
    const B: u32 = func(1);
    const C: u32 = func(2);
    const D: u32 = func(3);
    const X: u8 = dunk(0);
    const Y: u8 = dunk(1);

    #[inline(never)]
    fn top() {
        asserted(A == 0x3F_FFFFFF);
        asserted(B == 0x0F_FFFFFF);
        asserted(C == 0x03_FFFFFF);
        asserted(D == 0x00_FFFFFF);
        asserted(X == 0);
        asserted(Y == 0);
        let x: u8 = match 1_u8 {
            item if item == dunk(0) => 0,
            _ => 1,
        };
        asserted(x != 0);
    }

    holds!(top => [Verilog]);
};

/// `verilog/func_typename_ret.ys`, `gate` and `gold` of
/// `verilog/func_typename_ret.sv`: `func1` answers the typedef `T` (`logic
/// [1:0]`) and `func2` the package type `P::S` (`logic [3:0]`) in `gate`,
/// the plain ranges `[1:0]` and `[3:0]` in `gold`, each over the signed
/// one-bit `inp = 1`, which extends with its sign; the 32-bit outputs take
/// `3` and `15`. `equiv_make gold gate equiv`, `equiv_simple` and
/// `equiv_status -assert` prove the two modules equal after `proc`: the
/// design holds.
const _: () = {
    #[inline(always)]
    fn widen(inp: u64, width: u32) -> u32 {
        low(sext(inp, 1), width).to_le_bytes()[0].into()
    }

    #[inline(never)]
    fn gate() -> (u32, u32) {
        (widen(1, 2), widen(1, 4))
    }

    #[inline(never)]
    fn gold() -> (u32, u32) {
        (widen(1, 2), widen(1, 4))
    }

    #[inline(never)]
    fn func_typename_ret() {
        asserted(gold() == gate());
    }

    holds!(func_typename_ret => [Verilog]);
};

/// `verilog/func_upto.ys` (`func_upto.sv`), `top`: the six nested generate
/// loops instantiate `evil` for every `HI` below 3, `LO` up to `HI`, `SPAN`
/// from 1 to the width `HI - LO + 1`, every `A_VAL` and `B_VAL` of that
/// width and every `SWAPS` below 8; `evil` declares `D`, `E` and the answer
/// `F` of the function `F` in descending or ascending ranges by the bits of
/// `SWAPS`, copies `A_VAL` and `B_VAL` into them by position, and writes
/// `F[i] = D[i] && E[i]` (or `F[i+:SPAN] = D[i+:SPAN] && E[i+:SPAN]`) for `i`
/// from `LO` while `i + SPAN < HI`, once in the `initial` block `blk`
/// (`C_WIRE`), once through the function (`C_FUNC`) and once as the constant
/// `C_CONST`, and asserts `C_CONST == C_WIRE` and `C_CONST == C_FUNC`. `sat
/// -verify -seq 1 -prove-asserts -enable_undef` proves every assertion after
/// `hierarchy -top top`, `proc`, `flatten`, `opt -full` and `async2sync`: the
/// design holds.
const _: () = {
    /// The index at `position` from the least significant bit of a range
    /// `[left:right]`.
    #[inline(always)]
    fn index(left: u32, right: u32, position: u32) -> u32 {
        if left >= right {
            right.wrapping_add(position)
        } else {
            right.wrapping_sub(position)
        }
    }

    /// The bits at the indices of `[left:right]` that a positional copy of
    /// the bits at the indices of `[from_left:from_right]` writes.
    #[inline(always)]
    fn copy(bits: u64, from: (u32, u32), to: (u32, u32), width: u32) -> u64 {
        let mut copied = 0_u64;
        let mut position = 0_u32;
        while position < width {
            let bit = bits.wrapping_shr(index(from.0, from.1, position)) & 1;
            copied |= bit.wrapping_shl(index(to.0, to.1, position));
            position = position.wrapping_add(1);
        }
        copied
    }

    #[inline(always)]
    fn f(params: (u32, u32, u32), f_range: (u32, u32), d: u64, e: u64) -> u64 {
        let (hi, lo, span) = params;
        let mut answer = 0_u64;
        let mut i = lo;
        while i.wrapping_add(span) < hi {
            if span == 1 {
                let bit = d.wrapping_shr(i) & e.wrapping_shr(i) & 1;
                answer =
                    (answer & !1_u64.wrapping_shl(i)) | bit.wrapping_shl(i);
            } else {
                let mask = low(u64::MAX, span).wrapping_shl(i);
                let bit = u64::from(d & mask != 0 && e & mask != 0);
                let least = if f_range.0 >= f_range.1 {
                    i
                } else {
                    i.wrapping_add(span).wrapping_sub(1)
                };
                answer = (answer & !mask) | bit.wrapping_shl(least);
            }
            i = i.wrapping_add(span);
        }
        answer
    }

    /// The range `[LEFT:RIGHT]` the bit `swap` of `SWAPS` chooses: `[HI:LO]`
    /// where it clears and `[LO:HI]` where it sets.
    #[inline(always)]
    fn range(swaps: u32, swap: u32, hi: u32, lo: u32) -> (u32, u32) {
        if swaps.wrapping_shr(swap) & 1 == 0 {
            (hi, lo)
        } else {
            (lo, hi)
        }
    }

    #[inline(always)]
    fn evil(params: (u32, u32, u32), a_val: u64, b_val: u64, swaps: u32) {
        let (hi, lo, _) = params;
        let width = hi.wrapping_sub(lo).wrapping_add(1);
        let (d_range, e_range, f_range) = (
            range(swaps, 0, hi, lo),
            range(swaps, 1, hi, lo),
            range(swaps, 2, hi, lo),
        );
        let a_wire = low(a_val, width).wrapping_shl(lo);
        let b_wire = low(b_val, width).wrapping_shl(lo);
        let c_const = copy(
            f(
                params,
                f_range,
                copy(a_wire, (hi, lo), d_range, width),
                copy(b_wire, (hi, lo), e_range, width),
            ),
            f_range,
            (hi, lo),
            width,
        );
        let d = copy(a_wire, (hi, lo), d_range, width);
        let e = copy(b_wire, (hi, lo), e_range, width);
        let f_wire = f(params, f_range, d, e);
        let c_wire = copy(f_wire, f_range, (hi, lo), width);
        let c_func = copy(f(params, f_range, d, e), f_range, (hi, lo), width);
        asserted(c_const == c_wire);
        asserted(c_const == c_func);
    }

    #[inline(never)]
    fn top() {
        let mut hi = 0_u32;
        while hi < 3 {
            let mut lo = 0_u32;
            while lo <= hi {
                let mut span = 1_u32;
                while span <= hi.wrapping_sub(lo).wrapping_add(1) {
                    let count =
                        1_u64.wrapping_shl(hi.wrapping_sub(lo).wrapping_add(1));
                    let mut a_val = 0_u64;
                    while a_val < count {
                        let mut b_val = 0_u64;
                        while b_val < count {
                            let mut swaps = 0_u32;
                            while swaps < 8 {
                                evil((hi, lo, span), a_val, b_val, swaps);
                                swaps = swaps.wrapping_add(1);
                            }
                            b_val = b_val.wrapping_add(1);
                        }
                        a_val = a_val.wrapping_add(1);
                    }
                    span = span.wrapping_add(1);
                }
                lo = lo.wrapping_add(1);
            }
            hi = hi.wrapping_add(1);
        }
    }

    holds!(top => [Verilog]);
};

/// `verilog/void_func.ys`: `top_inline` writes `b = 0`, `b += a` and `b += a`
/// in one `always_comb` process; `top_func` and `top_task` write the same
/// through the automatic `void` functions and the tasks `clear_b` and
/// `increment_b`, which write the output `b` of the module. `miter -equiv
/// -flatten -make_assert` and `sat -verify -prove-asserts` prove
/// `top_inline` equal to `top_task` and to `top_func` after `prep`: the
/// design holds.
const _: () = {
    #[inline(always)]
    fn clear_b(b: &mut u8) {
        *b = 0;
    }

    #[inline(always)]
    fn increment_b(b: &mut u8, a: u8) {
        *b = b.wrapping_add(a);
    }

    #[inline(never)]
    fn top_func(a: u8) -> u8 {
        let mut b = 0_u8;
        clear_b(&mut b);
        increment_b(&mut b, a);
        increment_b(&mut b, a);
        b
    }

    #[inline(never)]
    fn top_task(a: u8) -> u8 {
        let mut b = 0_u8;
        clear_b(&mut b);
        increment_b(&mut b, a);
        increment_b(&mut b, a);
        b
    }

    #[inline(never)]
    fn top_inline(a: u8) -> u8 {
        let mut b = 0_u8;
        b = b.wrapping_add(a);
        b = b.wrapping_add(a);
        b
    }

    #[inline(never)]
    fn void_func(a: u8) {
        asserted(top_inline(a) == top_task(a));
        asserted(top_inline(a) == top_func(a));
    }

    holds!(void_func => [Verilog]);
};

/// `verilog/automatic_lifetime.ys`, `t1`: the `automatic reg tmp` of the
/// block `blk` takes `a ^ b` and then `tmp & a` under `c`, and `y = tmp`;
/// `t2`: the automatic `sum = {1'b0, a} + {1'b0, b}` and `pick = sel ?
/// sum[3:0] : (a & b)` answer `y = pick` and `co = sum[4]`; `t4`: the
/// automatic `integer acc` takes `$signed(a) - $signed(b)` under `sub` and
/// the sum otherwise, and `y = acc[7:0]`. Each design asserts its outputs
/// against the direct expression (`y === (c ? ((a ^ b) & a) : (a ^ b))`, `y
/// === (sel ? ((a + b) & 4'hf) : (a & b))`, `co === (((5'(a) + 5'(b)) >> 4)
/// & 1'b1)`, `y === (sub ? (a - b) : (a + b))`); `select -assert-none t:$dff
/// t:$dlatch` finds no state for the automatic variables, and `sat -verify
/// -prove-asserts -show-all` proves every assertion after `proc`,
/// `opt_clean` and `async2sync`: each design holds.
const _: () = {
    #[inline(never)]
    fn t1(a: bool, b: bool, c: bool) -> bool {
        let mut tmp = a ^ b;
        if c {
            tmp &= a;
        }
        let y = tmp;
        asserted(y == if c { (a ^ b) & a } else { a ^ b });
        y
    }

    #[inline(never)]
    fn t2(a: u8, b: u8, sel: bool) -> (u8, bool) {
        let (a, b) = (a & 0xF, b & 0xF);
        let sum = a.wrapping_add(b) & 0x1F;
        let pick = if sel { sum & 0xF } else { a & b };
        let y = pick;
        let co = (sum >> 4) & 1 != 0;
        asserted(y == if sel { a.wrapping_add(b) & 0xF } else { a & b });
        asserted(co == (((a.wrapping_add(b) & 0x1F) >> 4) & 1 != 0));
        (y, co)
    }

    #[inline(never)]
    fn t4(a: u8, b: u8, sub: bool) -> u8 {
        let acc = if sub {
            i32::from(a.cast_signed()).wrapping_sub(i32::from(b.cast_signed()))
        } else {
            i32::from(a.cast_signed()).wrapping_add(i32::from(b.cast_signed()))
        };
        let y = acc.cast_unsigned().to_le_bytes()[0];
        asserted(
            y == if sub {
                a.wrapping_sub(b)
            } else {
                a.wrapping_add(b)
            },
        );
        y
    }

    holds!(t1, t2, t4 => [Verilog]);
};

/// `verilog/automatic_lifetime.ys`, `t3`: the automatic `tmp = data ^ 8'hA5`
/// of the clocked block `compute` feeds `result <= tmp`, and `8'h00` under
/// `rst`; `select -assert-count 1 t:$dff` finds the one flip-flop of
/// `result` and `select -assert-none t:$dlatch` no latch after `proc` and
/// `opt_clean`. `t5`: the automatic `tmp` takes `d` under `en` and holds `x`
/// otherwise, and `q = tmp`; `select -assert-none t:$dff t:$dlatch` finds no
/// state for it: each design holds.
const _: () = {
    #[inline(never)]
    fn t3(rst: bool, data: u8) -> u8 {
        let tmp = data ^ 0xA5;
        if rst { 0x00 } else { tmp }
    }

    #[inline(never)]
    fn t5(en: bool, d: bool) -> bool {
        let mut tmp = false;
        if en {
            tmp = d;
        }
        tmp
    }

    holds!(t3, t5 => [Verilog]);
};

/// `verilog/task_attr.ys`, its first design `top`: the empty task `foo`,
/// enabled under the attribute `(* foo *)` in an `always @*` process, and an
/// `initial` block whose `if (0)` guards `$info("bar")`; `select
/// -assert-none a:* a:src %d` finds no attribute but `src` after
/// `read_verilog`: the design holds.
const _: () = {
    #[inline(always)]
    fn foo() {}

    #[inline(never)]
    fn top() {
        foo();
    }

    holds!(top => [Verilog]);
};

/// `verilog/task_attr.ys`, its second design `top`: the task enable `foo (*
/// foo *);` places the attribute after the task name. Yosys ends the design
/// at the attribute (`syntax error, unexpected ';', expecting ATTR_BEGIN or
/// TOK_INCREMENT or TOK_DECREMENT`, `logger -expect error`): the design
/// breaks.
const _: () = {
    #[inline(always)]
    fn foo() {}

    #[inline(never)]
    fn top() {
        foo();
        ended();
    }

    breaks!(top => [Verilog]);
};

/// `verilog/package_task_func.ys` (`package_task_func.sv`), `top`: the
/// package `P` holds `Y = 2`, `X = Y + 1`, the task `t` writing `Y`, the
/// function `f` answering `i * X`, the recursive function `g` answering `1`
/// for `0` and `Y * g(i - 1)` above it, and `Z = g(4)`; `top` takes `a`
/// from `P::t(a)`, `b = P::f(3)`, `c = P::g(3)` and `d = P::Z`, and asserts
/// `a == 2`, `b == 9`, `c == 8` and `d == 16`. `sat -verify -seq 1
/// -prove-asserts -show-all` proves every assertion after `proc`, `opt
/// -full` and `async2sync`: the design holds.
const _: () = {
    const Y: i32 = 2;
    const X: i32 = Y + 1;

    #[inline(always)]
    fn t(x: &mut i32) {
        *x = Y;
    }

    const fn f(i: i32) -> i32 {
        i.wrapping_mul(X)
    }

    const fn g(i: i32) -> i32 {
        if i == 0 {
            1
        } else {
            Y.wrapping_mul(g(i.wrapping_sub(1)))
        }
    }

    const Z: i32 = g(4);

    #[inline(never)]
    fn top() {
        let mut a = 0_i32;
        t(&mut a);
        const B: i32 = f(3);
        const C: i32 = g(3);
        let d = Z;
        asserted(a == 2);
        asserted(B == 9);
        asserted(C == 8);
        asserted(d == 16);
    }

    holds!(top => [Verilog]);
};

/// `various/const_func_block_var.ys` (`const_func_block_var.v`), `top`: the
/// constant function `operation` loops the `integer i` of its block `op_i`
/// while `i * mult < 2` and, within the block `op_j` of each step, the
/// `integer j` from `i` while `j < i * other_mult`, adding `incr` to `num`,
/// and then doubles `num`, so `res = operation(4)` answers `10` into the
/// 32-bit `out`; the script reads the design: the design holds.
const _: () = {
    const fn operation(num: i32) -> i32 {
        const INCR: i32 = 1;
        const MULT: i32 = 1;
        let mut num = num;
        let mut i = 0_i32;
        while i.wrapping_mul(MULT) < 2 {
            const OTHER_MULT: i32 = 2;
            let mut j = i;
            while j < i.wrapping_mul(OTHER_MULT) {
                num = num.wrapping_add(INCR);
                j = j.wrapping_add(INCR);
            }
            i = i.wrapping_add(INCR);
        }
        num = num.wrapping_mul(2);
        num
    }

    const RES: i32 = operation(4);

    #[inline(never)]
    fn top() -> u32 {
        RES.cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `various/const_func.ys` (`const_func.sv`): `Example` compares
/// `flip(OUTPUT)` with `flip("BAR")` and the items `flip("FOO")`,
/// `flip("BAR")`, `flip("BAZ")` in a generate `if` and `case` to drive
/// `outA` and `outB`, and loops `i` and `j` while `!= flip(flip(OUTPUT[15:8]))`
/// to set `outC` and clear `outD` where `i + 1 == flip(flip("O"))`; `top`
/// instantiates it with the default `"FOO"`, `"FOO"`, `"BAR"` and `"BAZ"`,
/// takes `Y = $floor(W / X)` and `Z = negate($floor(W / X))` (`W = 10`, `X =
/// 3`), and asserts the sixteen outputs, `Y == 3` and `Z == ~3`. `sat
/// -verify -tempinduct -prove-asserts -show-all` proves every assertion after
/// `hierarchy`, `proc`, `flatten`, `opt -full` and `async2sync`: the design
/// holds.
const _: () = {
    const FOO: u32 = u32::from_be_bytes([0, b'F', b'O', b'O']);
    const BAR: u32 = u32::from_be_bytes([0, b'B', b'A', b'R']);
    const BAZ: u32 = u32::from_be_bytes([0, b'B', b'A', b'Z']);
    const HI: u32 = u32::from_be_bytes([0, 0, b'H', b'I']);
    const O: u32 = u32::from_be_bytes([0, 0, 0, b'O']);

    const fn flip(inp: u32) -> u32 {
        !inp & 0xFF_FFFF
    }

    #[inline(always)]
    fn example<const OUTPUT: u32>() -> (u32, u32, bool, bool) {
        let out_a = if flip(OUTPUT) == flip(BAR) { OUTPUT } else { 0 };
        let mut out_b = 0_u32;
        if flip(OUTPUT) == flip(FOO) {
            out_b = OUTPUT;
        } else if flip(OUTPUT) == flip(BAR) {
            out_b = 0;
        } else if flip(OUTPUT) == flip(BAZ) {
            out_b = HI;
        }
        let bound = flip(flip((OUTPUT >> 8) & 0xFF));
        let mut out_c = false;
        let mut i = 0_u32;
        while i != bound {
            if i.wrapping_add(1) == flip(flip(O)) {
                out_c = true;
            }
            i = i.wrapping_add(1);
        }
        let mut out_d = true;
        let mut j = 0_u32;
        while j != bound {
            if j.wrapping_add(1) == flip(flip(O)) {
                out_d = false;
            }
            j = j.wrapping_add(1);
        }
        (out_a, out_b, out_c, out_d)
    }

    const fn negate(inp: i32) -> i32 {
        !inp
    }

    const W: i32 = 10;
    const X: i32 = 3;
    const Y: i32 = W / X;
    const Z: i32 = negate(W / X);

    #[inline(never)]
    fn top() {
        let (a1, b1, c1, d1) = example::<FOO>();
        let (a2, b2, c2, d2) = example::<FOO>();
        let (a3, b3, c3, d3) = example::<BAR>();
        let (a4, b4, c4, d4) = example::<BAZ>();
        asserted(a1 == 0);
        asserted(a2 == 0);
        asserted(a3 == BAR);
        asserted(a4 == 0);
        asserted(b1 == FOO);
        asserted(b2 == FOO);
        asserted(b3 == 0);
        asserted(b4 == HI);
        asserted(c1);
        asserted(c2);
        asserted(!c3);
        asserted(!c4);
        asserted(!d1);
        asserted(!d2);
        asserted(d3);
        asserted(d4);
        asserted(Y == 3);
        asserted(Z == !3);
    }

    holds!(top => [Verilog]);
};

/// `various/const_arg_loop.ys` (`const_arg_loop.sv`), `top` (`a = 2`, `A =
/// 3`): `operation1` and `operation3` loop their 5-bit input `rounds`, which
/// the `integer rounds` of the block `shadow` leaves untouched, doubling
/// `num` into `16`, also through `pass_through(A)`; `operation2` flips
/// `inp[0]` of its own copy into `2` and answers `4`; `operation4` answers
/// `{a, b}`, and `operation5`, whose `input x` the `integer x` redeclares,
/// answers `64`. The assertions state each value, and `sat -verify
/// -tempinduct -prove-asserts -show-all` proves them after `hierarchy`,
/// `proc`, `opt -full` and `async2sync`: the design holds.
const _: () = {
    #[inline(always)]
    fn operation1(rounds: u32, num: i32) -> u32 {
        let rounds = rounds & 0x1F;
        let mut num = num;
        {
            let rounds = 0_i32;
            let _ = rounds;
        }
        let mut i = 0_u32;
        while i < rounds {
            num = num.wrapping_mul(2);
            i = i.wrapping_add(1);
        }
        num.cast_unsigned()
    }

    #[inline(always)]
    fn pass_through(inp: u32) -> u32 {
        inp
    }

    #[inline(always)]
    fn operation2(inp: u32, num: i32) -> u32 {
        let mut inp = inp & 0x1F;
        inp = (inp & !1) | ((inp & 1) ^ 1);
        num.cast_unsigned().wrapping_mul(inp)
    }

    #[inline(always)]
    fn operation3(rounds: u32, num: i32) -> u32 {
        let rounds: u32 = rounds & 0x1F;
        let mut num = num;
        {
            let rounds = 0_i32;
            let _ = rounds;
        }
        let mut i = 0_u32;
        while i < rounds {
            num = num.wrapping_mul(2);
            i = i.wrapping_add(1);
        }
        num.cast_unsigned()
    }

    #[inline(always)]
    fn operation4(a: u32, b: bool) -> u32 {
        ((a & 0xFFFF) << 1) | u32::from(b)
    }

    #[inline(always)]
    fn operation5(x: i32) -> i32 {
        x
    }

    const A: u32 = 3;

    #[inline(never)]
    fn top() {
        let a = 2_u32;
        let x1 = operation1(A, a.cast_signed());
        let x1b = operation1(pass_through(A), a.cast_signed());
        let x2 = operation2(A, a.cast_signed());
        let x3 = operation3(A, a.cast_signed());
        let x4 = operation4(a, false);
        let x5 = operation5(64);
        asserted(a == 2);
        asserted(A == 3);
        asserted(x1 == 16);
        asserted(x1b == 16);
        asserted(x2 == 4);
        asserted(x3 == 16);
        asserted(x4 == a << 1);
        asserted(x5 == 64);
    }

    holds!(top => [Verilog]);
};

/// `various/func_port_implied_dir.ys`, `gate` and `gold` of
/// `various/func_port_implied_dir.sv`: in `gate`, `bar(4)` answers `2 ** a`
/// into `w`, and `foo(1, 2, y, z)` takes `b` as an input and `d` as an
/// output by the direction of the argument before each, writing `y = 42`,
/// `z = 51` and `x = a + b + 1`; `gold` declares `w = 16`, `x = 4`, `y = 42`,
/// `z = 51`. `equiv_make gold gate equiv`, `equiv_simple` and `equiv_status
/// -assert` prove the two modules equal after `hierarchy` and `proc`: the
/// design holds.
const _: () = {
    #[inline(always)]
    fn bar(a: i32) -> i32 {
        2_i32.wrapping_pow(a.cast_unsigned())
    }

    #[inline(always)]
    fn foo(a: i32, b: i32, c: &mut i32, d: &mut i32) -> i32 {
        *c = 42;
        *d = 51;
        a.wrapping_add(b).wrapping_add(1)
    }

    #[inline(never)]
    fn gate() -> [i32; 4] {
        let w = bar(4);
        let mut y = 0_i32;
        let mut z = 0_i32;
        let x = foo(1, 2, &mut y, &mut z);
        [w, x, y, z]
    }

    #[inline(never)]
    fn gold() -> [i32; 4] {
        [16, 4, 42, 51]
    }

    #[inline(never)]
    fn func_port_implied_dir() {
        asserted(gold() == gate());
    }

    holds!(func_port_implied_dir => [Verilog]);
};

/// `various/fib.ys` (`fib.v`): in `gate`, the recursive automatic function
/// `fib` answers `0`, `1` and `fib(k - 1) + fib(k - 2)` through `if`
/// branches, and `fib_wrap(k, o)` writes `o = off + fib(k)` for `k` from 0
/// to 9 into `fib0` to `fib9`, its own answer left undefined; `gold`
/// declares `fibk = off + 0` to `off + 34`. `equiv_make gold gate equiv`,
/// `equiv_simple` and `equiv_status -assert` prove the two modules equal
/// after `hierarchy` and `proc`: the design holds.
const _: () = {
    #[inline(never)]
    fn gate(off: u32) -> [u32; 10] {
        fn fib(k: i32) -> i32 {
            if k == 0 {
                0
            } else if k == 1 {
                1
            } else {
                fib(k.wrapping_sub(1)).wrapping_add(fib(k.wrapping_sub(2)))
            }
        }

        fn fib_wrap(off: u32, k: i32, o: &mut u32) {
            *o = off.wrapping_add(fib(k).cast_unsigned());
        }

        let mut fibs = [0_u32; 10];
        let mut k = 0_i32;
        while k < 10 {
            fib_wrap(
                off,
                k,
                &mut fibs[usize::from(k.cast_unsigned().to_le_bytes()[0])],
            );
            k = k.wrapping_add(1);
        }
        fibs
    }

    #[inline(never)]
    fn gold(off: u32) -> [u32; 10] {
        [
            off.wrapping_add(0),
            off.wrapping_add(1),
            off.wrapping_add(1),
            off.wrapping_add(2),
            off.wrapping_add(3),
            off.wrapping_add(5),
            off.wrapping_add(8),
            off.wrapping_add(13),
            off.wrapping_add(21),
            off.wrapping_add(34),
        ]
    }

    #[inline(never)]
    fn fib(off: u32) {
        asserted(gold(off) == gate(off));
    }

    holds!(fib => [Verilog]);
};

/// `various/fib_tern.ys` (`fib_tern.v`): the design of `fib.v` whose `fib`
/// answers through the nested conditional `k == 0 ? 0 : k == 1 ? 1 : fib(k
/// - 1) + fib(k - 2)`, beside the unused function `blah`. `equiv_make gold
/// gate equiv`, `equiv_simple` and `equiv_status -assert` prove the two
/// modules equal after `hierarchy` and `proc`: the design holds.
const _: () = {
    #[inline(never)]
    fn gate(off: u32) -> [u32; 10] {
        fn blah(x: bool) -> bool {
            x
        }

        fn fib(k: i32) -> i32 {
            if k == 0 {
                0
            } else if k == 1 {
                1
            } else {
                fib(k.wrapping_sub(1)).wrapping_add(fib(k.wrapping_sub(2)))
            }
        }

        let _ = blah;
        fn fib_wrap(off: u32, k: i32, o: &mut u32) {
            *o = off.wrapping_add(fib(k).cast_unsigned());
        }

        let mut fibs = [0_u32; 10];
        let mut k = 0_i32;
        while k < 10 {
            fib_wrap(
                off,
                k,
                &mut fibs[usize::from(k.cast_unsigned().to_le_bytes()[0])],
            );
            k = k.wrapping_add(1);
        }
        fibs
    }

    #[inline(never)]
    fn gold(off: u32) -> [u32; 10] {
        [
            off.wrapping_add(0),
            off.wrapping_add(1),
            off.wrapping_add(1),
            off.wrapping_add(2),
            off.wrapping_add(3),
            off.wrapping_add(5),
            off.wrapping_add(8),
            off.wrapping_add(13),
            off.wrapping_add(21),
            off.wrapping_add(34),
        ]
    }

    #[inline(never)]
    fn fib_tern(off: u32) {
        asserted(gold(off) == gate(off));
    }

    holds!(fib_tern => [Verilog]);
};

/// `various/attrib07_func_call.ys` (`attrib07_func_call.v`), `foo`: the
/// function `do_add`, declared outside every module, sums its two 8-bit
/// inputs, and the clocked `out` takes `0` under `rst` and the call `do_add
/// (* combinational_adder *) (inp_a, inp_b)` otherwise, its attribute
/// standing between the name and the arguments; the script reads the
/// design: the design holds.
const _: () = {
    #[inline(always)]
    fn do_add(inp_a: u8, inp_b: u8) -> u8 {
        inp_a.wrapping_add(inp_b)
    }

    #[inline(never)]
    fn foo(rst: bool, inp_a: u8, inp_b: u8) -> u8 {
        if rst { 0 } else { do_add(inp_a, inp_b) }
    }

    holds!(foo => [Verilog]);
};

/// `various/elab_sys_tasks.ys` (`elab_sys_tasks.sv`), `test` (`X = 1`): the
/// elaboration tasks `$info` and `$warning` under generate conditions and
/// `case` items and in a generate loop over `i` from 0 to 2, and `$error("X
/// is not 1")` under the `else` that `X == 1` rules out; Yosys reads the
/// design and logs each message: the design holds.
const _: () = {
    const X: u32 = 1;

    #[inline(never)]
    fn test() {
        assert!(X == 1);
        let mut i = 0_u32;
        while i < 3 {
            i = i.wrapping_add(1);
        }
    }

    holds!(test => [Verilog]);
};

/// `verilog/bug2042-sv.ys`, its first design `Task_Test_Top`: the task
/// `SomeTaskName(a)`, whose argument takes the default direction `input` in
/// SystemVerilog mode, writes `b = ~a` from an `always @*` process, and
/// `assert property (b == ~a)`; its second design: `SomeTaskName(x, output
/// y, z)`, where `z` keeps the direction `output` of the argument before
/// it, writes `b = ~a` and `c = a`, and asserts both. `sat -verify
/// -prove-asserts` proves the assertions after `proc` and `async2sync`:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn task_test_top_input(a: bool) -> bool {
        #[inline(always)]
        fn some_task_name(a: bool, b: &mut bool) {
            *b = !a;
        }

        let mut b = false;
        some_task_name(a, &mut b);
        asserted(b == !a);
        b
    }

    #[inline(never)]
    fn task_test_top_outputs(a: bool) -> (bool, bool) {
        #[inline(always)]
        fn some_task_name(x: bool, y: &mut bool, z: &mut bool) {
            *y = !x;
            *z = x;
        }

        let (mut b, mut c) = (false, false);
        some_task_name(a, &mut b, &mut c);
        asserted(b == !a);
        asserted(c == a);
        (b, c)
    }

    holds!(task_test_top_input, task_test_top_outputs => [Verilog]);
};

/// `verilog/bug2042.ys`, `Task_Test_Top`: `task SomeTaskName(a)` declares
/// its argument and leaves its direction out outside SystemVerilog mode.
/// Yosys ends
/// the design at the declaration (`task/function argument direction
/// missing`, `logger -expect error`). `verilog/bug2042-sv.ys`, its third
/// design: the same task header, its closing `;` left out, in SystemVerilog
/// mode. Yosys ends the design at `endtask` (`syntax error, unexpected
/// TOK_ENDTASK, expecting ';'`, `logger -expect error`): each design breaks.
const _: () = {
    #[inline(never)]
    fn bug2042() {
        ended();
    }

    #[inline(never)]
    fn bug2042_sv() {
        ended();
    }

    breaks!(bug2042, bug2042_sv => [Verilog]);
};

/// `simple/string_format.v:1`, `string_format_top`: a module of zero ports
/// whose `initial` block displays the parameter `STR = "something
/// interesting"` through `$display("A: %s", STR)` and `$display("B: %0s",
/// STR)`, simulation tasks Yosys reads as nothing. Yosys synthesizes the
/// module and the netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn string_format_top() {
        const STR: &[u8] = b"something interesting";
        let _ = STR;
    }

    holds!(string_format_top => [Verilog]);
};
