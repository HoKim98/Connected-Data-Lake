//! The preprocessor: the conditional compilation of `` `ifdef``,
//! `` `ifndef``, `` `elsif``, `` `else`` and `` `endif``, the macros of
//! `` `define`` with their arguments, default arguments, token pasting and
//! comments, `` `undef``, `` `include``, `` `resetall`` and the lexical forms
//! of constants and escaped names, each design the module the expansion
//! leaves, which the machine spells as any other module.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/ifdef_1.v`: `ifdef_1_top`.
//! - `simple/ifdef_2.v`: `ifdef_2_top`.
//! - `simple/macros.v`: `test_def`, `test_ifdef`, `test_comment_in_macro`.
//! - `simple/macro_arg_spaces.sv`: `macro_arg_spaces_top`.
//! - `simple/macro_arg_surrounding_spaces.v`:
//!   `macr_arg_surrounding_spaces_top`.
//! - `verilog/ifdef_nest.ys`, which reads zero modules, and
//!   `verilog/ifdef_unterminated.ys`.
//! - `verilog/include_self.ys` (`include_self.v`): `top`.
//! - `verilog/local_include.sh` (`local_include.v`): `top` before and after
//!   `temp_foo.v` stands beside it.
//! - `verilog/macro_arg_tromp.ys` (`macro_arg_tromp.sv`, YosysHQ/yosys issue
//!   2867): `pad_msg1`, `pad_msg2`, `top`.
//! - `verilog/macro_comments.ys`: `top`.
//! - `verilog/macro_unapplied.ys`: its two designs `top`;
//!   `verilog/macro_unapplied_newline.ys`.
//! - `verilog/constparser_f.ys`, `verilog/constparser_f_file.ys`
//!   (`constparser_f_file.sv`), `verilog/constparser_g.ys`: `test`.
//! - `verilog/doubleslash.ys`: `doubleslash`.
//! - `verilog/default_nettype_resetall.ys`: `explicit_nets`,
//!   `implicit_after_resetall`.
//! - `verilog/unmatched_else.ys`, `verilog/unmatched_elsif.ys`,
//!   `verilog/unmatched_endif.ys`: `top`; `verilog/unmatched_endif_2.ys`.
//! - `various/sv_defines.ys`: `top`; `various/sv_defines_dup.ys`,
//!   `various/sv_defines_mismatch.ys`, `various/sv_defines_too_few.ys`.
//! - `verific/setenv.ys` (`verific/setenv.flist`, `verific/case.sv`): `top`.
//!
//! A conditional reads as the branch its macros select at its place in the
//! source, and a macro as the text it expands to. A script whose source
//! holds zero modules and that Yosys ends as it reads the source reads as a
//! body under the name of the script that calls [`ended`].

use super::*;

/// `simple/ifdef_1.v:1`, `ifdef_1_top`: nested conditionals that define
/// `COND_4`, `COND_3`, `COND_2` and `COND_1` in turn and declare `o4`, `o3`,
/// `o2` and `o1` on the branches they select, every other branch holding the
/// macro `FAIL`, which declares the input `not_a_port` outside the port
/// list; the four outputs stay undriven. Yosys synthesizes the module and
/// the netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn ifdef_1_top() -> (bool, bool, bool, bool) {
        (false, false, false, false)
    }

    holds!(ifdef_1_top => [Verilog]);
};

/// `simple/ifdef_2.v:1`, `ifdef_2_top`: with `COND_1` to `COND_3` defined,
/// the first branch declares `o2` and the others, which declare inputs
/// outside the port list, stay out; `o1`, `o2` and `o3` stay undriven. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn ifdef_2_top() -> (bool, bool, bool) {
        (false, false, false)
    }

    holds!(ifdef_2_top => [Verilog]);
};

/// `simple/macros.v`: `test_def` (`:2`) selects `a[`sel_bits(16, 8)]`,
/// which expands to `a[((16)+(8)-1) : (16)]`; `test_ifdef` (`:17`) shifts
/// one bit of `a` into `y` per selected branch, twelve under the undefined
/// `X` and twelve under the defined `X`, each branch picking `a[0]`, `a[1]`
/// or `a[2]` by the state of `A` and `B` at its place; and
/// `test_comment_in_macro` (`:189`) answers `din_a | `SIZE'ha` with `SIZE`
/// 4, the comment after the macro body staying out of the expansion. Yosys
/// synthesizes each module and the netlist simulates as the source does:
/// each design holds.
const _: () = {
    const SIZE: u32 = 4;

    #[inline(never)]
    fn test_def(a: u32) -> u8 {
        (a >> 16) as u8
    }

    #[inline(never)]
    fn test_ifdef(a: u8) -> u32 {
        let a0 = u32::from(a & 1);
        let a1 = u32::from(a >> 1 & 1);
        let a2 = u32::from(a >> 2 & 1);
        let mut y = 0_u32;
        // `X` undefined
        y = y << 1 | a2;
        y = y << 1 | a1;
        y = y << 1 | a0;
        y = y << 1 | a0;
        y = y << 1 | a0;
        y = y << 1 | a0;
        y = y << 1 | a2;
        y = y << 1 | a1;
        y = y << 1 | a2;
        y = y << 1 | a0;
        y = y << 1 | a0;
        y = y << 1 | a2;
        // `X` defined
        y = y << 1 | a2;
        y = y << 1 | a1;
        y = y << 1 | a0;
        y = y << 1 | a0;
        y = y << 1 | a0;
        y = y << 1 | a0;
        y = y << 1 | a2;
        y = y << 1 | a1;
        y = y << 1 | a2;
        y = y << 1 | a0;
        y = y << 1 | a0;
        y = y << 1 | a2;
        y
    }

    #[inline(never)]
    fn test_comment_in_macro(din_a: u8) -> u8 {
        ((din_a & 0xF) | 0xa) & ((1 << SIZE) - 1)
    }

    holds!(test_def, test_ifdef, test_comment_in_macro => [Verilog]);
};

/// `simple/macro_arg_spaces.sv:1`, `macro_arg_spaces_top`: the macros
/// `BAR(a)` and `FOO(a = function automatic [31:0] f)` open the functions
/// `a`, `f` (the default argument) and `b`, which answer `i * 2`, `i * 3`
/// and `i * 5`; `x`, `y` and `z` call them. Yosys synthesizes the module and
/// the netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(always)]
    fn a(i: u32) -> u32 {
        i.wrapping_mul(2)
    }

    #[inline(always)]
    fn f(i: u32) -> u32 {
        i.wrapping_mul(3)
    }

    #[inline(always)]
    fn b(i: u32) -> u32 {
        i.wrapping_mul(5)
    }

    #[inline(never)]
    fn macro_arg_spaces_top(i: u32) -> (u32, u32, u32) {
        (a(i), f(i), b(i))
    }

    holds!(macro_arg_spaces_top => [Verilog]);
};

/// `simple/macro_arg_surrounding_spaces.v:1`,
/// `macr_arg_surrounding_spaces_top`: `MACRO(dummy, x)` pastes `IDENT_`,
/// its argument and `_` into the names of the outputs `IDENT_W_` to
/// `IDENT_C_`, its argument surrounded by spaces and tabs; the eight
/// outputs stay undriven. Yosys synthesizes the module and the netlist
/// simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn macr_arg_surrounding_spaces_top() -> [bool; 8] {
        [false; 8]
    }

    holds!(macr_arg_surrounding_spaces_top => [Verilog]);
};

/// `verilog/ifdef_unterminated.ys`: the source opens `` `ifndef a`` and
/// ends before its `` `endif``, and holds zero modules. Yosys ends the read
/// (`Unterminated preprocessor conditional!`, `logger -expect error`): the
/// design breaks. `verilog/ifdef_nest.ys` reads nested conditionals that
/// hold zero modules, and the read passes.
const _: () = {
    #[inline(never)]
    fn ifdef_unterminated() {
        ended();
    }

    breaks!(ifdef_unterminated => [Verilog]);
};

/// `verilog/include_self.ys` (`include_self.v`): the file includes itself
/// five times, each pass defining the next of `GUARD_0` to `GUARD_5`, and
/// the pass under `GUARD_5` declares `top` with its one wire `x`; `select
/// -assert-count 1 top/x` finds the wire: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let _x = false;
    }

    holds!(top => [Verilog]);
};

/// `verilog/local_include.sh` (`local_include.v`), its first run: `top`
/// instantiates `foo` from the file `temp_foo.v` it includes, which stands
/// nowhere. Yosys ends the read (`logger -expect error temp_foo.v`): the
/// design breaks.
const _: () = {
    #[inline(never)]
    fn top(_x: bool) -> bool {
        ended() != 0
    }

    breaks!(top => [Verilog]);
};

/// `verilog/local_include.sh` (`local_include.v`), its other four runs:
/// `temp_foo.v` declares `foo`, `assign b = a`, beside the source, in the
/// working directory and below a relative and an absolute path, and `top`
/// connects `x` and `y` to it; `hierarchy` elaborates each: the design
/// holds.
const _: () = {
    #[inline(always)]
    fn foo(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn top(x: bool) -> bool {
        foo(x)
    }

    holds!(top => [Verilog]);
};

/// `verilog/macro_arg_tromp.ys` (`macro_arg_tromp.sv`, YosysHQ/yosys issue
/// 2867): `pad_msg1` and `pad_msg2` size their ports with
/// `` `MIN(512*`CEIL_DIV(64, 512), 64)``, nested macros that expand to 64,
/// and `top` answers `` `add(`add(3)A)A``, which expands to `3 + A + A`;
/// `logger -expect-no-warnings` reads the source with zero warnings: each
/// design holds.
const _: () = {
    const fn min(x: u64, y: u64) -> u64 {
        if x < y { x } else { y }
    }

    const fn ceil_div(x: u64, y: u64) -> u64 {
        x / y + min(x % y, 1)
    }

    const WIDTH: u64 = min(512 * ceil_div(64, 512), 64);

    #[inline(never)]
    fn pad_msg1(x: u64) -> u64 {
        x & u64::MAX >> (64 - WIDTH)
    }

    #[inline(never)]
    fn pad_msg2(x: u64) -> u64 {
        x & u64::MAX >> (64 - WIDTH)
    }

    #[inline(never)]
    fn top(a: u8) -> u8 {
        3_u8.wrapping_add(a).wrapping_add(a) & 0xF
    }

    holds!(pad_msg1, pad_msg2, top => [Verilog]);
};

/// `verilog/macro_comments.ys`: `MACRO(dummy, x)` and `MACRO_FIRST(x,
/// dummy)` paste the names `IDENT_Q1_` to `IDENT_Q7_` of the outputs of
/// `top` from arguments beside block comments, line comments and line
/// breaks, and the wire `after` keeps its source line (`select
/// -assert-count 1 w:after a:src=*:24.* %i`); the seven outputs stay
/// undriven: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> [bool; 7] {
        let _after = false;
        [false; 7]
    }

    holds!(top => [Verilog]);
};

/// `verilog/macro_unapplied.ys`, its first design `top`: the macro
/// `MACRO(a = 1, b = 2)` applied as `` `MACRO()`` expands to an `initial`
/// block that displays its two default arguments; `logger
/// -expect-no-warnings` reads it with zero warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {}

    holds!(top => [Verilog]);
};

/// `verilog/macro_unapplied.ys`, its second design `top`, and
/// `verilog/macro_unapplied_newline.ys`: the macro applied as `` `MACRO;``
/// and as `` `foo`` before a line break, each bare where its arguments
/// take a parenthesis. Yosys ends each read (`Expected to find '(' to begin
/// macro arguments for 'MACRO', but instead found ';'`, `... for 'foo', but
/// instead found '\x0a'`, `logger -expect error`): each design breaks.
const _: () = {
    #[inline(never)]
    fn top() {
        ended();
    }

    #[inline(never)]
    fn macro_unapplied_newline() {
        ended();
    }

    breaks!(top, macro_unapplied_newline => [Verilog]);
};

/// `verilog/constparser_f.ys`, `verilog/constparser_f_file.ys`
/// (`constparser_f_file.sv`) and `verilog/constparser_g.ys`, the design
/// `test`: the signed 3-bit output `y` takes the initial value `1'bf`, a
/// binary constant of the digit `f`, and `1'bg`, of the letter `g`. Yosys
/// ends each read (`Digit larger than 1 used in in base-2 constant.`,
/// `syntax error, unexpected invalid token, expecting TOK_BASED_CONSTVAL`,
/// `logger -expect prefix-error`): each design breaks.
const _: () = {
    #[inline(never)]
    fn constparser_f() -> u8 {
        ended() as u8 & 0b111
    }

    #[inline(never)]
    fn constparser_f_file() -> u8 {
        ended() as u8 & 0b111
    }

    #[inline(never)]
    fn constparser_g() -> u8 {
        ended() as u8 & 0b111
    }

    breaks!(constparser_f, constparser_f_file, constparser_g => [Verilog]);
};

/// `verilog/doubleslash.ys`: `doubleslash` drives the escaped wire `\a//b`
/// with `a & b` and answers `z = ~\a//b`, its name holding `//`;
/// `hierarchy`, `proc`, `opt -full`, `write_verilog` and a second
/// `read_verilog` read the written design back: the design holds.
const _: () = {
    #[inline(never)]
    fn doubleslash(a: bool, b: bool) -> bool {
        let a_b = a & b;
        !a_b
    }

    holds!(doubleslash => [Verilog]);
};

/// `verilog/default_nettype_resetall.ys`: `explicit_nets` under
/// `` `default_nettype none`` passes `i`, and `implicit_after_resetall`,
/// after `` `resetall`` restores the implicit `wire`, drives the implicit
/// net `w` from `i`; `hierarchy -top implicit_after_resetall` and `select
/// -assert-count 1 implicit_after_resetall/w:w` find the net: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn explicit_nets(i: bool) -> bool {
        i
    }

    #[inline(never)]
    fn implicit_after_resetall(i: bool) -> bool {
        let w = i;
        w
    }

    holds!(explicit_nets, implicit_after_resetall => [Verilog]);
};

/// `verilog/unmatched_else.ys`, `verilog/unmatched_elsif.ys` and
/// `verilog/unmatched_endif.ys`, the design `top`, and
/// `verilog/unmatched_endif_2.ys`: `` `else``, `` `elsif`` and `` `endif``
/// outside every conditional, and an `` `endif`` after a closed conditional.
/// Yosys ends each read (`Found `else outside of macro conditional
/// branch!`, `Found `elsif ...`, `Found `endif ...`, `logger -expect
/// error`): each design breaks.
const _: () = {
    #[inline(never)]
    fn unmatched_else() {
        ended();
    }

    #[inline(never)]
    fn unmatched_elsif() {
        ended();
    }

    #[inline(never)]
    fn unmatched_endif() {
        ended();
    }

    #[inline(never)]
    fn unmatched_endif_2() {
        ended();
    }

    breaks!(
        unmatched_else,
        unmatched_elsif,
        unmatched_endif,
        unmatched_endif_2
        => [Verilog]
    );
};

/// `various/sv_defines.ys`, the design `top`: the localparams `a` to `i`
/// take macros of an empty argument list, of one argument, of default
/// arguments, of a default holding a comma within braces and of an empty
/// first argument, 123, 133, 133, 124, 3, 25, 3, 3 and 2, and a generate
/// `if` calls `$error` for each value the expansion misses; every value
/// matches: the design holds.
const _: () = {
    const A: u32 = 123;
    const B: u32 = 123 + 10;
    const C: u32 = 123 + 10;
    const D: u32 = 123 + 1;
    const E: u32 = 1 + 2;
    const F: u32 = 1 + (1 + 23);
    const G: u32 = 1 + 2;
    const H: u32 = 3;
    const I: u32 = 1 + 1;

    #[inline(never)]
    fn top() {
        if A != 123 {
            ended();
        }
        if B != 133 {
            ended();
        }
        if C != 133 {
            ended();
        }
        if D != 124 {
            ended();
        }
        if E != 3 {
            ended();
        }
        if F != 25 {
            ended();
        }
        if G != 3 {
            ended();
        }
        if H != 3 {
            ended();
        }
        if I != 2 {
            ended();
        }
    }

    holds!(top => [Verilog]);
};

/// `various/sv_defines_dup.ys`, `various/sv_defines_mismatch.ys` and
/// `various/sv_defines_too_few.ys`: a macro of two arguments named `x`, a
/// default argument `[1,2}` of mismatched brackets, and `` `foo()`` for a
/// macro whose second argument takes its value from the call alone. Yosys ends
/// each read (`Duplicate macro arguments with name `x'`, `Mismatched brackets
/// in macro argument: [ and }.`, `Cannot expand macro `foo by giving only 1
/// argument (argument 2 has no default).`, `logger -expect error`): each
/// design breaks.
const _: () = {
    #[inline(never)]
    fn sv_defines_dup() {
        ended();
    }

    #[inline(never)]
    fn sv_defines_mismatch() {
        ended();
    }

    #[inline(never)]
    fn sv_defines_too_few() {
        ended();
    }

    breaks!(
        sv_defines_dup,
        sv_defines_mismatch,
        sv_defines_too_few
        => [Verilog]
    );
};

/// `verific/setenv.ys`, the design `top` of `verific/case.sv`: `setenv
/// filename case.sv` sets the variable the line `${filename}` of
/// `verific/setenv.flist` expands to, and `verific -f -sv setenv.flist` reads
/// `case.sv`: on `posedge clk`, `o` takes `2'b01` for `currentstate` 1, 2 and
/// 3, `2'b10` for 4, `2'b11` for 5, 6 and 7, and `2'b00` for every other value
/// of the 6-bit `currentstate`. `verific -import top` leaves the module
/// (`select -assert-mod-count 1 top`): the design holds.
const _: () = {
    #[inline(never)]
    fn setenv(currentstate: u8) -> u8 {
        match currentstate & 0x3F {
            1 | 2 | 3 => 0b01,
            4 => 0b10,
            5 | 6 | 7 => 0b11,
            _ => 0b00,
        }
    }

    holds!(setenv => [Verilog]);
};
