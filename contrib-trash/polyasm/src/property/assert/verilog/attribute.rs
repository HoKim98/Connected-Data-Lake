//! Attributes: the `(* ... *)` attributes on modules, ports, parameters,
//! localparams, nets, variables, operators, instances, `case` statements
//! and null statements, which Yosys keeps on the cells and wires it builds
//! and leaves out of the logic, each design the logic the machine spells
//! with every attribute left out.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/attrib01_module.v`: `attrib01_bar`, `attrib01_foo`.
//! - `simple/attrib02_port_decl.v`: `attrib02_bar`, `attrib02_foo`.
//! - `simple/attrib03_parameter.v`: `attrib03_bar`, `attrib03_foo`.
//! - `simple/attrib04_net_var.v`: `attrib04_bar`, `attrib04_foo`.
//! - `simple/attrib06_operator_suffix.v`: `attrib06_bar`, `attrib06_foo`.
//! - `simple/attrib09_case.v`: `attrib09_bar`, `attrib09_foo`.
//! - `simple/localparam_attr.v`: `uut_localparam_attr`.
//! - `simple/param_attr.v`: `uut_param_attr`.
//! - `verilog/bug2037.ys` (YosysHQ/yosys issue 2037): its five designs `test`.
//!
//! An attribute reads as nothing, and the design keeps the logic the
//! attribute stands beside; a null statement reads as nothing as well. A
//! module of `WIDTH` bits reads as a function generic over `WIDTH`, held at
//! the default the module declares.

use super::*;

/// `simple/attrib01_module.v`, `simple/attrib02_port_decl.v` and
/// `simple/attrib04_net_var.v`: `attrib01_bar` and `attrib02_bar` clock
/// `~inp` into `out` and clear it on `rst`, the second under attributes on
/// its port declarations; `attrib04_bar` counts the 8-bit prescaler
/// `counter`, attributed, and clocks `inp ^ counter[4]` through the
/// attributed wire `out_val`; each `*_foo` instantiates its `*_bar`. Yosys
/// synthesizes each module and the netlist simulates as the source does:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn attrib01_bar(rst: bool, inp: bool) -> bool {
        if rst { false } else { !inp }
    }

    #[inline(never)]
    fn attrib01_foo(rst: bool, inp: bool) -> bool {
        attrib01_bar(rst, inp)
    }

    #[inline(never)]
    fn attrib02_bar(rst: bool, inp: bool) -> bool {
        if rst { false } else { !inp }
    }

    #[inline(never)]
    fn attrib02_foo(rst: bool, inp: bool) -> bool {
        attrib02_bar(rst, inp)
    }

    #[inline(never)]
    fn attrib04_bar(rst: bool, inp: bool, counter: u8) -> (u8, bool) {
        let next_counter = counter.wrapping_add(1);
        let out_val = inp ^ (counter >> 4 & 1 != 0);
        let out = if rst { false } else { out_val };
        (next_counter, out)
    }

    #[inline(never)]
    fn attrib04_foo(rst: bool, inp: bool, counter: u8) -> (u8, bool) {
        attrib04_bar(rst, inp, counter)
    }

    holds!(
        attrib01_bar,
        attrib01_foo,
        attrib02_bar,
        attrib02_foo,
        attrib04_bar,
        attrib04_foo
        => [Verilog]
    );
};

/// `simple/attrib03_parameter.v`: `attrib03_bar` clocks `inp + INCREMENT`
/// (5) into `out` of `WIDTH` bits under attributes on the parameter and the
/// localparam, and `attrib03_foo` instantiates it with `WIDTH` 8. Yosys
/// synthesizes each module and the netlist simulates as the source does:
/// each design holds.
const _: () = {
    const INCREMENT: u32 = 5;

    #[inline(never)]
    fn attrib03_bar<const WIDTH: u32>(rst: bool, inp: u32) -> u32 {
        let ones = u32::MAX.wrapping_shr(32_u32.wrapping_sub(WIDTH));
        if rst {
            0
        } else {
            (inp & ones).wrapping_add(INCREMENT) & ones
        }
    }

    #[inline(never)]
    fn attrib03_foo(rst: bool, inp: u8) -> u8 {
        attrib03_bar::<8>(rst, u32::from(inp)) as u8
    }

    holds!(attrib03_bar::<2>, attrib03_foo => [Verilog]);
};

/// `simple/attrib06_operator_suffix.v`: `attrib06_bar` clocks `inp_a + (*
/// ripple_adder *) inp_b`, an attribute on the operator, into the 8-bit
/// `out`, and `attrib06_foo` instantiates it; `simple/attrib09_case.v`:
/// `attrib09_bar` writes `out` from the four items of a `(* full_case,
/// parallel_case *)` `case` over the 2-bit `inp`, 3, 2, 1 and 0, and
/// `attrib09_foo` instantiates it. Yosys synthesizes each module and the
/// netlist simulates as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn attrib06_bar(rst: bool, inp_a: u8, inp_b: u8) -> u8 {
        if rst { 0 } else { inp_a.wrapping_add(inp_b) }
    }

    #[inline(never)]
    fn attrib06_foo(rst: bool, inp_a: u8, inp_b: u8) -> u8 {
        attrib06_bar(rst, inp_a, inp_b)
    }

    #[inline(never)]
    fn attrib09_bar(inp: u8) -> u8 {
        match inp & 3 {
            0 => 3,
            1 => 2,
            2 => 1,
            _ => 0,
        }
    }

    #[inline(never)]
    fn attrib09_foo(inp: u8) -> u8 {
        attrib09_bar(inp)
    }

    holds!(attrib06_bar, attrib06_foo, attrib09_bar, attrib09_foo => [Verilog]);
};

/// `simple/localparam_attr.v:1`, `uut_localparam_attr`, and
/// `simple/param_attr.v:1`, `uut_param_attr`: `O = I` over `WIDTH` (1)
/// bits, the width a localparam and a parameter carrying an attribute give.
/// Yosys synthesizes each module and the netlist simulates as the source
/// does: each design holds.
const _: () = {
    const WIDTH: u32 = 1;

    #[inline(never)]
    fn uut_localparam_attr(i: u8) -> u8 {
        i & ((1 << WIDTH) - 1)
    }

    #[inline(never)]
    fn uut_param_attr(i: u8) -> u8 {
        i & ((1 << WIDTH) - 1)
    }

    holds!(uut_localparam_attr, uut_param_attr => [Verilog]);
};

/// `verilog/bug2037.ys` (YosysHQ/yosys issue 2037), its first four designs
/// `test`: an attributed null statement under `if (y)` with the localparam
/// `y = 1`, the same with an attributed `else`, and the two forms again
/// within a generate `if`; a null statement reads as nothing, so each module
/// holds zero logic. `logger -expect-no-warnings` reads each with zero
/// warnings, and `select -assert-none a:* a:src %d` (`a:*` for the generate
/// forms) finds zero attributes beside `src`: each design holds.
const _: () = {
    #[inline(never)]
    fn test() {}

    holds!(test => [Verilog]);
};

/// `verilog/bug2037.ys`, its second design `test`: `if (y) (* foo *) ; else
/// (* bar *) ;`, which holds zero logic: the design holds.
const _: () = {
    #[inline(never)]
    fn test() {}

    holds!(test => [Verilog]);
};

/// `verilog/bug2037.ys`, its third design `test`: `generate if (y) (* foo *)
/// ; endgenerate`, which holds zero logic: the design holds.
const _: () = {
    #[inline(never)]
    fn test() {}

    holds!(test => [Verilog]);
};

/// `verilog/bug2037.ys`, its fourth design `test`: `generate if (y) (* foo
/// *) ; else (* bar *); endgenerate`, which holds zero logic: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test() {}

    holds!(test => [Verilog]);
};

/// `verilog/bug2037.ys`, its fifth design `test`: the register `x`,
/// initially `1'b0`, written `(* foo *) x <= 1'b1` under `if (y)` and `(*
/// bar *) x = 1'b0` under `else` in an `always @(*)` process; `read_verilog`
/// reads the design: the design holds.
const _: () = {
    const Y: u32 = 1;

    #[inline(never)]
    fn test() -> bool {
        // `x <= 1'b1` under `y`, `x = 1'b0` under `else`
        Y != 0
    }

    holds!(test => [Verilog]);
};
