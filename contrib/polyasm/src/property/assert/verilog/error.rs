//! Errors: the declarations, expressions and names Yosys ends with an error
//! as it reads a design, the packed dimensions of `integer`, the dimensions
//! of one bound, the unpacked dimensions of ports, the end labels beside
//! other begin labels and module names, the casts of unsized constants, the
//! port defaults, the parameter types, the assignments within expressions
//! outside procedures and outside SystemVerilog, and the names a design
//! declares twice as a signal, a memory, a cell, an assertion and an
//! interface port, each design the body that spells the same construct with
//! [`ended`] at its place, and its twin Yosys reads beside it.
//!
//! The family gathers, below `tests`:
//!
//! - `errors/syntax_err01.v` to `errors/syntax_err13.v`: the module `a` of
//!   each, read under the name of its file.
//! - `verilog/conflict_assert.ys`, `verilog/conflict_cell_memory.ys`,
//!   `verilog/conflict_interface_port.ys`, `verilog/conflict_memory_wire.ys`,
//!   `verilog/conflict_pwire.ys`, `verilog/conflict_wire_memory.ys`: `top` and
//!   the modules beside it.
//! - `verilog/asgn_expr_not_proc_1.ys` to `verilog/asgn_expr_not_proc_5.ys`,
//!   `verilog/asgn_expr_not_sv_1.ys` to `verilog/asgn_expr_not_sv_4.ys`: `top`,
//!   the last script reading one design under `-sv` and the same design as
//!   plain Verilog.
//! - `verilog/module_end_label.ys`: its two designs `correct_name`.
//! - `various/bug1745.ys`: `inverter`; `various/integer_range_bad_syntax.ys`:
//!   `test_integer_range`; `various/integer_real_bad_syntax.ys`:
//!   `test_integer_real`; `various/signed.ys`: its third design `test_signed`;
//!   `various/constcomment.ys`: `top2`.
//!
//! `tests/Makefile` runs every directory but `errors`, `lut`, `pyosys`,
//! `smv`, `sva`, `tools`, `unit` and `vloghtb`; each design of `errors`
//! takes the verdict `read_verilog` gives it, the error line standing in
//! its doc.

use super::*;

/// `errors/syntax_err01.v`, `errors/syntax_err02.v`: the module `a`
/// declares `integer [31:0]w` and a task `to` of the argument `input integer
/// [3:0]x`. `read_verilog` ends each (`integer/genvar types cannot have
/// packed dimensions.`): each design breaks.
const _: () = {
    #[inline(never)]
    fn syntax_err01() {
        ended();
    }

    #[inline(never)]
    fn syntax_err02() {
        ended();
    }

    breaks!(syntax_err01, syntax_err02 => [Verilog]);
};

/// `errors/syntax_err03.v`, `errors/syntax_err04.v`: a task argument `input
/// [3]x` and a wire `wire [3]x`, each a packed dimension of one bound.
/// `read_verilog` ends each (`wire/reg/logic packed dimension must be of the
/// form: [<expr>:<expr>], [<expr>+:<expr>], or [<expr>-:<expr>]`): each
/// design breaks.
const _: () = {
    #[inline(never)]
    fn syntax_err03() {
        ended();
    }

    #[inline(never)]
    fn syntax_err04() {
        ended();
    }

    breaks!(syntax_err03, syntax_err04 => [Verilog]);
};

/// `errors/syntax_err05.v`: the port `input x[2:0]` of an unpacked
/// dimension. `read_verilog` ends it (`input/output/inout ports cannot have
/// unpacked dimensions.`): the design breaks.
const _: () = {
    #[inline(never)]
    fn syntax_err05() {
        ended();
    }

    breaks!(syntax_err05 => [Verilog]);
};

/// `errors/syntax_err06.v`: an `initial` block `begin : label1` closed by
/// `end: label2`. `read_verilog` ends it (`Begin label (label1) and end
/// label (label2) don't match.`): the design breaks.
const _: () = {
    #[inline(never)]
    fn syntax_err06() {
        ended();
    }

    breaks!(syntax_err06 => [Verilog]);
};

/// `errors/syntax_err07.v`, `errors/syntax_err08.v`: `assign y = (4)55` and
/// `assign y = x 55`, casts of the unsized constant 55. `read_verilog` ends
/// each (`Cast operation must be applied on sized constants e.g.
/// (<expr>)<constval> , while 55 is not a sized constant.`, `Cast operation
/// must be applied on sized constants, e.g. <ID>'d0, while 55 is not a sized
/// constant.`): each design breaks.
const _: () = {
    #[inline(never)]
    fn syntax_err07() {
        let _y = ended() as u8 & 0xF;
    }

    #[inline(never)]
    fn syntax_err08(x: u8) {
        let _x = x & 0x3F;
        let _y = ended() as u8 & 0xF;
    }

    breaks!(syntax_err07, syntax_err08 => [Verilog]);
};

/// `errors/syntax_err09.v`: the port `input wire x = 1'b0`, a default value
/// `read_verilog` keeps as the attribute `defaultvalue` of the port, which
/// the module leaves unread. `read_verilog` reads the design: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn syntax_err09(_x: bool) {}

    holds!(syntax_err09 => [Verilog]);
};

/// `errors/syntax_err10.v`, `errors/syntax_err11.v`: `parameter integer
/// [2:0]x=0` and `parameter integer real x=0`. `read_verilog` ends each
/// (`syntax error, unexpected '[', expecting TOK_ID or TOK_SIGNED or
/// TOK_UNSIGNED`, `syntax error, unexpected TOK_REAL, ...`): each design
/// breaks.
const _: () = {
    #[inline(never)]
    fn syntax_err10() {
        ended();
    }

    #[inline(never)]
    fn syntax_err11() {
        ended();
    }

    breaks!(syntax_err10, syntax_err11 => [Verilog]);
};

/// `errors/syntax_err12.v`: the port `iface x = 1'b0` of the interface
/// `iface`, a default value on an interface port. `read_verilog` ends it
/// (`syntax error, unexpected TOK_ID`; under `-sv`, `SystemVerilog interface
/// in module port list cannot have a default value.`): the design breaks.
const _: () = {
    #[inline(never)]
    fn syntax_err12() {
        ended();
    }

    breaks!(syntax_err12 => [Verilog]);
};

/// `errors/syntax_err13.v`: the header `module a #(p = 0) ();`, a parameter
/// port written bare of the `parameter` keyword. `read_verilog` ends it (`In
/// pure Verilog (not SystemVerilog), parameter/localparam with an initializer
/// must use the parameter/localparam keyword`): the design breaks.
const _: () = {
    #[inline(never)]
    fn syntax_err13() {
        ended();
    }

    breaks!(syntax_err13 => [Verilog]);
};

/// `verilog/conflict_assert.ys`, the design `top`: the procedural assertion
/// labeled `x: assert(y == 1)` beside the wire `x`. `read_verilog -sv` ends
/// it (``Cannot add procedural assertion `\x' because a signal with the same
/// name was already created``, `logger -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn top() {
        let (_x, y) = (false, false);
        ended();
        asserted(y);
    }

    breaks!(top => [Verilog]);
};

/// `verilog/conflict_cell_memory.ys`, the design `top`: the instance `x` of
/// the empty module `mod` beside the memory `reg [2:0] x [0:0]`.
/// `read_verilog` ends it (``Cannot add cell `\x' because a memory with the
/// same name was already created``): the design breaks.
const _: () = {
    #[inline(always)]
    fn r#mod() {}

    #[inline(never)]
    fn top() {
        let _x = [0_u8; 1];
        ended();
        r#mod();
    }

    breaks!(top => [Verilog]);
};

/// `verilog/conflict_interface_port.ys`, the design `top`: `mod` takes the
/// port `intf.m i` of the interface `intf` and declares the wire `i` beside
/// it, and `top` instantiates both. `read_verilog -sv` ends it (``Cannot add
/// interface port `\i' because a signal with the same name was already
/// created``): the design breaks.
const _: () = {
    struct Intf {
        x: bool,
    }

    #[inline(always)]
    fn r#mod(i: &mut Intf) {
        let _x = i.x;
        ended();
    }

    #[inline(never)]
    fn top() {
        let mut i = Intf { x: true };
        r#mod(&mut i);
    }

    breaks!(top => [Verilog]);
};

/// `verilog/conflict_memory_wire.ys`, `verilog/conflict_wire_memory.ys`,
/// the design `top`: the register `reg [2:0] x` and the memory `reg [2:0] x
/// [0:0]` in either order. `read_verilog` ends each (``Cannot add memory
/// `\x' because a signal with the same name was already created``, ``Cannot
/// add signal `\x' because a memory with the same name was already
/// created``): each design breaks.
const _: () = {
    #[inline(never)]
    fn conflict_memory_wire() {
        let _x = 0_u8;
        ended();
    }

    #[inline(never)]
    fn conflict_wire_memory() {
        let _x = [0_u8; 1];
        ended();
    }

    breaks!(conflict_memory_wire, conflict_wire_memory => [Verilog]);
};

/// `verilog/conflict_pwire.ys`, the design `top`: the wire `x`, `assign x =
/// 1`, and the localparam `x = 2`, which `read_verilog -pwires` turns into a
/// parameter wire of the same name. Yosys ends it (``Cannot add pwire `\x'
/// because a signal with the same name was already created``): the design
/// breaks.
const _: () = {
    #[inline(never)]
    fn top() {
        let _x = true;
        ended();
    }

    breaks!(top => [Verilog]);
};

/// `verilog/asgn_expr_not_proc_1.ys` to `verilog/asgn_expr_not_proc_5.ys`,
/// the design `top`: the assignments within expressions `assign x = y++`,
/// `wire [++x:0] y`, `integer y = --x`, `assign x = (y = 1)` and `assign x =
/// (y += 2)`, each outside a procedure. `read_verilog -sv` ends each
/// (`Assignments within expressions are only permitted within
/// procedures.`, `logger -expect error`): each design breaks.
const _: () = {
    #[inline(never)]
    fn asgn_expr_not_proc_1(y: u32) -> u32 {
        ended();
        y.wrapping_add(1)
    }

    #[inline(never)]
    fn asgn_expr_not_proc_2(x: u32) -> u32 {
        ended();
        x.wrapping_add(1)
    }

    #[inline(never)]
    fn asgn_expr_not_proc_3(x: u32) -> u32 {
        ended();
        x.wrapping_sub(1)
    }

    #[inline(never)]
    fn asgn_expr_not_proc_4() -> u32 {
        ended();
        1
    }

    #[inline(never)]
    fn asgn_expr_not_proc_5(y: u32) -> u32 {
        ended();
        y.wrapping_add(2)
    }

    breaks!(
        asgn_expr_not_proc_1,
        asgn_expr_not_proc_2,
        asgn_expr_not_proc_3,
        asgn_expr_not_proc_4,
        asgn_expr_not_proc_5
        => [Verilog]
    );
};

/// `verilog/asgn_expr_not_sv_1.ys` to `verilog/asgn_expr_not_sv_3.ys`, the
/// design `top`: `initial y = ++x`, `initial y = x++` and `initial y = (x =
/// 1)` read as plain Verilog. `read_verilog` ends each (`Assignments within
/// expressions are only supported in SystemVerilog mode.`, `logger -expect
/// error`): each design breaks.
const _: () = {
    #[inline(never)]
    fn asgn_expr_not_sv_1(x: u32) -> u32 {
        ended();
        x.wrapping_add(1)
    }

    #[inline(never)]
    fn asgn_expr_not_sv_2(x: u32) -> u32 {
        ended();
        x
    }

    #[inline(never)]
    fn asgn_expr_not_sv_3() -> u32 {
        ended();
        1
    }

    breaks!(
        asgn_expr_not_sv_1,
        asgn_expr_not_sv_2,
        asgn_expr_not_sv_3
        => [Verilog]
    );
};

/// `verilog/asgn_expr_not_sv_4.ys`, its first design `top`: `initial y = (x
/// += 1)` under `read_verilog -sv`, which reads the assignment within the
/// expression, so `y` takes the value `x + 1` writes into `x`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(x: u32) -> (u32, u32) {
        let x = x.wrapping_add(1);
        let y = x;
        (x, y)
    }

    holds!(top => [Verilog]);
};

/// `verilog/asgn_expr_not_sv_4.ys`, its second design `top`: the same
/// source as plain Verilog. `read_verilog` ends it (`syntax error, unexpected
/// TOK_ID`, `logger -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn top(x: u32) -> (u32, u32) {
        ended();
        let x = x.wrapping_add(1);
        (x, x)
    }

    breaks!(top => [Verilog]);
};

/// `verilog/module_end_label.ys`, its first design `correct_name`: the
/// localparam `X = 1` and the end label `endmodule : correct_name`, which
/// matches the module name; `logger -expect-no-warnings` reads it with zero
/// warnings: the design holds.
const _: () = {
    #[inline(never)]
    fn correct_name() {
        const X: u32 = 1;
        let _ = X;
    }

    holds!(correct_name => [Verilog]);
};

/// `verilog/module_end_label.ys`, its second design `correct_name`: the end
/// label `endmodule : incorrect_name`. `read_verilog -sv` ends it (`Module
/// name (correct_name) and end label (incorrect_name) don't match.`, `logger
/// -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn correct_name() {
        ended();
    }

    breaks!(correct_name => [Verilog]);
};

/// `various/bug1745.ys`, the design `inverter`: `y = (a == 1'b0? 1'b1 :
/// 1'b0)`, whose `1'b0?` the lexer reads as one constant. `read_verilog` ends
/// it (`syntax error, unexpected TOK_CONSTVAL`, as `logger -expect error`
/// expects): the design breaks.
const _: () = {
    #[inline(never)]
    fn inverter(a: bool) -> bool {
        let _ = a;
        ended() & 1 != 0
    }

    breaks!(inverter => [Verilog]);
};

/// `various/integer_range_bad_syntax.ys` and
/// `various/integer_real_bad_syntax.ys`, the designs `test_integer_range`
/// and `test_integer_real` under `read_verilog -sv`: `parameter integer
/// [31:0] a = 0` and `parameter integer real a = 0`. `read_verilog` ends each
/// (`syntax error, unexpected`, `syntax error, unexpected TOK_REAL`): each
/// design breaks.
const _: () = {
    #[inline(never)]
    fn test_integer_range() {
        let _a = ended();
    }

    #[inline(never)]
    fn test_integer_real() {
        let _a = ended();
    }

    breaks!(test_integer_range, test_integer_real => [Verilog]);
};

/// `various/signed.ys` (IEEE 1800 A.2.2.1), the third design `test_signed`
/// under `read_verilog -sv`: `parameter signed integer a = 0` and `parameter
/// unsigned integer b = 0`, the signing ahead of the type. `read_verilog` ends
/// it (`syntax error, unexpected TOK_INTEGER`): the design breaks.
const _: () = {
    #[inline(never)]
    fn test_signed() {
        let _a = ended();
    }

    breaks!(test_signed => [Verilog]);
};

/// `various/constcomment.ys`, the design `top2`: `a = 12'h4 /*foo*/'b0`, a
/// second base after the comment. `read_verilog` ends it (`syntax error,
/// unexpected TOK_BASE`): the design breaks.
const _: () = {
    #[inline(never)]
    fn top2() {
        let _a = ended();
    }

    breaks!(top2 => [Verilog]);
};
