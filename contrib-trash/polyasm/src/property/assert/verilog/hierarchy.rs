//! Hierarchy: the instances of modules and of interfaces, their port
//! connections by position, by name and by implicit name, the parameters
//! an instance overrides by position, by name, through `defparam` and
//! through `hierarchy -chparam`, the parameters whose defaults the source
//! leaves out, the
//! packages and the names a design reaches through them, the module scope of
//! a hierarchical name, the black boxes `hierarchy` derives or generates and
//! the top module it selects, each design a call of the Rust function of
//! each instance, which the machine spells within its return stack.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/hierarchy.v`: `hierarchy_top`, `submod`.
//! - `simple/hierdefparam.v`: `hierdefparam_top`, `hierdefparam_a`,
//!   `hierdefparam_b`.
//! - `simple/paramods.v`: `pm_test1`, `pm_test2`, `pm_test3`, `inc`.
//! - `simple/scopes.v`: `scopes_test_01`.
//! - `simple/module_scope.v`: `module_scope_Example`,
//!   `module_scope_ExampleLong`, `module_scope_top`.
//! - `simple/implicit_ports.sv`: `alu`, `named_ports`.
//! - `simple/defvalue.sv`: `defvalue_top`, `cnt`.
//! - `verilog/param_default.ys`: `bar`, `empty`, `implicit`, `explicit`.
//! - `verilog/param_no_default.ys` (`param_no_default.sv`): `example`, `top`.
//! - `verilog/param_no_default_not_svmode.ys`: its three designs `Module`.
//! - `verilog/param_no_default_unbound_1.ys` to
//!   `verilog/param_no_default_unbound_5.ys`: `Example`, `top`.
//! - `verilog/localparam_no_default_1.ys`,
//!   `verilog/localparam_no_default_2.ys`: their two designs `Module` each.
//! - `verilog/global_parameter.ys`: `example`, `top`.
//! - `verilog/parameters_across_files.ys`: `top`.
//! - `verilog/package_end_label.ys`: its two packages `correct_name`.
//! - `verilog/package_import_separate.ys` (`package_import_separate.sv`,
//!   `package_import_separate_module.sv`): `package_import_separate_module`.
//! - `verilog/package_import_specific.ys` (`package_import_specific.sv`,
//!   `package_import_specific_module.sv`): `package_import_specific_module`.
//! - `various/hierarchy.sh`: its three designs, `TOP` with the instance array
//!   `p`, `TOP` with the instance `foo`, and `noTop`.
//! - `various/hierarchy_defer.ys`: `first`, `top`, `sub`.
//! - `various/hierarchy_generate.ys`: `top`, `sub`.
//! - `various/hierarchy_keep.ys`: its two designs `top`, `foo`, `sub`.
//! - `various/hierarchy_param.ys`: `bb`, `top`.
//! - `various/hierarchy_recursive.ys` (`hierarchy_recursive.v`): `top`.
//! - `various/hierarchy_reprocess_abc9.ys`: `top`, `sub`, `bb`.
//! - `various/hierarchy_unknown_type.ys`: `top`.
//! - `various/chparam.sh`: `top` of `chparam2.sv` under `read_verilog` (the
//!   script runs `chparam1.sv` and `chparam2.sv` under `verific` alone where
//!   Yosys carries Verific).
//! - `various/logic_param_simple.ys`: `test_logic_param`.
//! - `svinterfaces/svinterface1.sv`, `svinterfaces/svinterface1_ref.v`, which
//!   `svinterfaces/generate_mk.py` synthesizes and simulates against each
//!   other: `TopModule`, `SubModule1`, `SubModule2` (the generator keeps
//!   `svinterface_at_top` in a comment).
//! - `svinterfaces/load_and_derive.ys` (`load_and_derive.sv`, `ondemand.sv`):
//!   `dut`, `ref`, `ondemand`.
//! - `svinterfaces/resolve_types.ys` (`resolve_types.sv`, `ondemand.sv`):
//!   `dut`, `ref`, `ondemand`.
//! - `svinterfaces/positional_args.ys`: `driver_mod`, `receiver_mod`, `top`.
//! - `simple/attrib08_mod_inst.v`: `attrib08_bar`, `attrib08_foo`.
//! - `various/attrib05_port_conn.ys` (`attrib05_port_conn.v`): `bar`, `foo`.
//! - `various/cellarray_array_connections.ys` (YosysHQ/yosys issue 3467):
//!   `bit_buf`, `top`, `top2`.
//! - `various/global_scope.ys`: `top`.
//! - `various/sv_implicit_ports.sh`: its ten designs `top` over `add`.
//! - `verilog/bug4785.ys`: `test`.
//! - `hana/test_simulation_vlib.v`: `f1_test`, `f2_test` over the cells `BUF`,
//!   `DIV1`, `AND2`, `MUX2`, `FF` and `VCC` of `hana/hana_vlib.v`.
//! - `verilog/issue5745.ys`: `mod`.
//! - `various/bug3462.ys` (`various/sub.v`): `top`.
//! - `verific/blackbox_empty.ys`, `verific/blackbox.ys`: `top` over the black
//!   box `TEST_CELL`; `verific/blackbox_ql.ys`: `top` over the black box
//!   `QL_DSP2_MULT_REGIN_REGOUT`; `verific/mixed_flist.ys`
//!   (`verific/mixed_flist.flist`, `verific/mixed_flist.sv`,
//!   `verific/mixed_flist.vhd`): `sv_top`, `vhdl_mod`.
//!
//! A parameterized module reads as a Rust function generic over one `const`
//! parameter per Verilog parameter, under the name of the parameter in upper
//! case, and an instance as a call that names every value the instance or a
//! `defparam` gives and the default for every other; an instance that
//! leaves unbound a parameter whose default the source leaves out retains
//! the parameter declaration and instance arguments. An interface reads as a
//! Rust struct of its signals under the name of the interface, an instance of
//! it as a binding of that struct, and a port of an interface or of one of its
//! modports as a `&mut` of it. An instance of a black box, a module whose body
//! stands outside the design (`(* blackbox *)`, the modules `hierarchy
//! -generate` writes), reads as a call of a foreign function, which the machine
//! ends (`no host call`).

use super::*;

/// `simple/hierarchy.v:3`, `hierarchy_top`: the instance `foo` of `submod`
/// overrides `c` and `d` by position with `-3'sd1`; `submod` answers its
/// unsigned 4-bit `a` and `b` zero-extended into the 8-bit `y1` and `y2`,
/// the signed `c` extended with its sign into `y3 = 8'hff` and `d`, an 8-bit
/// parameter, into `y4 = 8'hff`. Yosys synthesizes the modules and the
/// netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(always)]
    fn submod<const C: i64, const D: u8>(a: u8, b: u8) -> [u8; 4] {
        [
            a & 0xF,
            b & 0xF,
            low(C.cast_unsigned(), 8).to_le_bytes()[0],
            D,
        ]
    }

    const C: i64 = -1;
    const D: u8 = (-1_i8).cast_unsigned();

    #[inline(never)]
    fn hierarchy_top(a: u8, b: u8) -> [u8; 4] {
        submod::<C, D>(a, b)
    }

    holds!(hierarchy_top => [Verilog]);
};

/// `simple/hierdefparam.v:3`, `hierdefparam_top`: the block `foo` instantiates
/// `hierdefparam_a`, whose generate loop `bar` chains two instances
/// `mod_b` of `hierdefparam_b` (`Y = A + addvalue`, `addvalue = 44`), and
/// the hierarchical `defparam foo.mod_a.bar[0].mod_b.addvalue = 42` and
/// `defparam foo.mod_a.bar[1].mod_b.addvalue = 43` set each addend. Yosys
/// synthesizes the modules and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    #[inline(always)]
    fn hierdefparam_b<const ADDVALUE: u8>(a: u8) -> u8 {
        a.wrapping_add(ADDVALUE)
    }

    #[inline(always)]
    fn hierdefparam_a(a: u8) -> u8 {
        let bar_0_a = a;
        let bar_0_y = hierdefparam_b::<42>(bar_0_a);
        let bar_1_a = bar_0_y;
        hierdefparam_b::<43>(bar_1_a)
    }

    #[inline(never)]
    fn hierdefparam_top(a: u8) -> u8 {
        hierdefparam_a(a)
    }

    holds!(hierdefparam_top => [Verilog]);
};

/// `simple/paramods.v`, the parameter overrides of `inc` (`width = 8`,
/// `step = 1`, `out = in + step` at `width` bits): `pm_test1` (`:2`) names
/// `.step(3)` and `.width(4), .step(7)`; `pm_test2` (`:14`) gives `#(5)`,
/// which binds `width` by position, and `#(4, 7)`; `pm_test3` (`:26`) sets
/// `inc_a.step = 3`, `inc_b.step = 7` and `inc_b.width = 4` through
/// `defparam`. A narrower `inc` reads the low bits of the 8-bit input and its
/// answer fills the 8-bit output with zeros. Yosys synthesizes the modules
/// and the netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(always)]
    fn inc<const WIDTH: u32, const STEP: u64>(r#in: u8) -> u8 {
        low(low(u64::from(r#in), WIDTH).wrapping_add(STEP), WIDTH).to_le_bytes()
            [0]
    }

    #[inline(never)]
    fn pm_test1(a: u8, b: u8) -> (u8, u8) {
        (inc::<8, 3>(a), inc::<4, 7>(b))
    }

    #[inline(never)]
    fn pm_test2(a: u8, b: u8) -> (u8, u8) {
        (inc::<5, 1>(a), inc::<4, 7>(b))
    }

    #[inline(never)]
    fn pm_test3(a: u8, b: u8) -> (u8, u8) {
        (inc::<8, 3>(a), inc::<4, 7>(b))
    }

    holds!(pm_test1, pm_test2, pm_test3 => [Verilog]);
};

/// `simple/scopes.v:1`, `scopes_test_01`: `func_01` and `func_02` declare
/// block variables that shadow their inputs and their own answer, `task_01`
/// adds `a * 23` to the `x` of the module through its own `y`, and `task_02`
/// writes the `y` of the module from the `x` and `z` of its block `foo`,
/// whose block `bar` shadows `x` with `77 + a`; the process block `foo`
/// shadows `y` with `x + k`. Every value is 16 bits. Yosys synthesizes the
/// module and the netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(always)]
    fn func_01(x: u16, y: u16) -> u16 {
        let mut answer = x.wrapping_add(y);
        {
            let x = y;
            answer ^= x;
        }
        answer ^= x;
        answer
    }

    #[inline(always)]
    fn func_02(x: u16, y: u16) -> u16 {
        let answer = x.wrapping_sub(y);
        {
            let func_02 = 0_u16;
            let _ = func_02;
        }
        answer
    }

    #[inline(always)]
    fn task_01(a: u8, x: &mut u16) {
        let y = u16::from(a & 0xF).wrapping_mul(23);
        *x = x.wrapping_add(y);
    }

    #[inline(always)]
    fn task_02(a: u8, y: &mut u16) {
        let x = *y;
        let z;
        {
            let x = 77_u16.wrapping_add(u16::from(a & 0xF));
            z = x.wrapping_neg();
        }
        *y = x ^ z;
    }

    #[inline(never)]
    fn scopes_test_01(k: u8) -> (u16, u16) {
        let k = k & 0xF;
        let mut x = func_01(11, 22);
        let mut y = func_02(33, 44);
        task_01(k, &mut x);
        task_02(k, &mut y);
        {
            let mut y = x;
            y = y.wrapping_add(u16::from(k));
            x = y;
        }
        x = func_01(y, x);
        y = func_02(y, x);
        (x, y)
    }

    holds!(scopes_test_01 => [Verilog]);
};

/// `simple/module_scope.v`: `module_scope_Example` (`:3`) answers its 32-bit
/// parameters `v1 = 10` and `v2 = 20` through the module-scoped names
/// `module_scope_Example.o1` and `module_scope_Example.v1`, and
/// `module_scope_ExampleLong` (`:11`) the same through two parameters of 61
/// characters, long enough that Yosys shortens the name of each derived
/// module; `module_scope_top` (`:19`) instantiates each with its defaults,
/// `#(1)` and `#(1, 2)`. Yosys synthesizes the modules and the netlist
/// simulates as the source does: the design holds.
const _: () = {
    #[inline(always)]
    fn module_scope_example<const V1: u32, const V2: u32>() -> (u32, u32) {
        (V1, V2)
    }

    #[inline(always)]
    fn module_scope_example_long<const LONG1: u32, const LONG2: u32>()
    -> (u32, u32) {
        (LONG1, LONG2)
    }

    #[inline(never)]
    fn module_scope_top() -> [(u32, u32); 6] {
        [
            module_scope_example::<10, 20>(),
            module_scope_example::<1, 20>(),
            module_scope_example::<1, 2>(),
            module_scope_example_long::<10, 20>(),
            module_scope_example_long::<1, 20>(),
            module_scope_example_long::<1, 2>(),
        ]
    }

    holds!(module_scope_top => [Verilog]);
};

/// `simple/implicit_ports.sv:7`, `named_ports`: the instance `alu` of `alu`
/// (`:2`, `cout = cin`, `result = a + b` at 3 bits) connects `.a(a)`, the
/// implicit `.b`, the explicitly open `.cin()`, which leaves the wire `cin =
/// 1` of the module aside and reads `z`, `.cout(cout)` and
/// `.result(alu_result)`. Yosys synthesizes the modules and the netlist
/// simulates as the source does: the design holds.
const _: () = {
    #[inline(always)]
    fn alu(a: u8, b: u8, cin: bool) -> (bool, u8) {
        (cin, a.wrapping_add(b) & 7)
    }

    #[inline(never)]
    fn named_ports(a: u8, b: u8) -> (u8, bool) {
        let _cin = true;
        let (cout, result) = alu(a & 7, b & 7, false);
        (result, cout)
    }

    holds!(named_ports => [Verilog]);
};

/// `simple/defvalue.sv:1`, `defvalue_top`: two instances of `cnt` (`:6`),
/// whose `output logic [3:0] cnt = initval` counts by `delta` on each edge,
/// `foo` with `initval = 1` and the implicit `.delta`, and `bar` with
/// `initval = 2` and no `delta`, which takes the default value `10` of its
/// input port. Yosys synthesizes the modules and the netlist simulates as
/// the source does: the design holds.
const _: () = {
    #[inline(always)]
    fn cnt<const INITVAL: i32>(delta: u8, cnt: u8) -> u8 {
        let _ = INITVAL;
        cnt.wrapping_add(delta) & 0xF
    }

    #[inline(never)]
    fn defvalue_top(delta: u8, cnt1: u8, cnt2: u8) -> (u8, u8) {
        (cnt::<1>(delta & 0xF, cnt1), cnt::<2>(10, cnt2))
    }

    holds!(defvalue_top => [Verilog]);
};

/// `verilog/param_default.ys`: `bar` declares `paramname = 7` and the input
/// `portname`; `empty` instantiates it with the empty override `#()`,
/// `implicit` with `#(.paramname())` and `.portname()`, and `explicit` with
/// `#(.paramname(3))` and `.portname(a)`. `read_verilog` logs a clean run
/// (`logger -expect-no-warnings`): each design holds.
const _: () = {
    #[inline(always)]
    fn bar<const PARAMNAME: i32>(portname: bool) {
        let _ = (PARAMNAME, portname);
    }

    #[inline(never)]
    fn empty() {
        bar::<7>(false);
    }

    #[inline(never)]
    fn implicit() {
        bar::<7>(false);
    }

    #[inline(never)]
    fn explicit(a: bool) {
        bar::<3>(a);
    }

    holds!(empty, implicit, explicit => [Verilog]);
};

/// `verilog/param_no_default.ys` (`param_no_default.sv`), `top`: `example`
/// declares `w` and `byte y` with their defaults left out beside `x = 1` and
/// `byte z =
/// 3`, and answers them; the instances bind `#(0, 1, 2)`, `#(.w(1),
/// .y(4))`, `#(.x(0), .w(1), .y(5))` and `#(1, 0, 9, 10)`, and the
/// assertions state each output (the source states `d3 == 3` twice and
/// leaves `d2` out). `sat -verify -tempinduct -prove-asserts -show-all`
/// proves every assertion after `hierarchy -top top`, `proc`, `flatten`,
/// `opt -full` and `async2sync`: the design holds.
const _: () = {
    #[inline(always)]
    fn example<const W: i32, const X: i32, const Y: i8, const Z: i8>()
    -> (bool, bool, i8, i8) {
        (W & 1 != 0, X & 1 != 0, Y, Z)
    }

    #[inline(never)]
    fn top() {
        let (a1, b1, c1, d1) = example::<0, 1, 2, 3>();
        let (a2, b2, c2, _d2) = example::<1, 1, 4, 3>();
        let (a3, b3, c3, d3) = example::<1, 0, 5, 3>();
        let (a4, b4, c4, d4) = example::<1, 0, 9, 10>();
        asserted(!a1);
        asserted(b1);
        asserted(c1 == 2);
        asserted(d1 == 3);
        asserted(a2);
        asserted(b2);
        asserted(c2 == 4);
        asserted(d3 == 3);
        asserted(a3);
        asserted(!b3);
        asserted(c3 == 5);
        asserted(d3 == 3);
        asserted(a4);
        asserted(!b4);
        asserted(c4 == 9);
        asserted(d4 == 10);
    }

    holds!(top => [Verilog]);
};

/// `verilog/param_no_default_not_svmode.ys`, its first two designs `Module`:
/// `parameter X;` in the body and in the parameter list, read in
/// SystemVerilog mode, the module standing uninstantiated so `X` stays
/// unbound; `read_verilog -sv` logs a clean run (`logger
/// -expect-no-warnings`): each design holds.
const _: () = {
    #[inline(never)]
    fn module() {}

    holds!(module => [Verilog]);
};

/// `verilog/param_no_default_not_svmode.ys`, its third design `Module`: the
/// parameter list declares `parameter X` and leaves its default out outside
/// SystemVerilog mode. Yosys ends the design at the declaration (`Parameter
/// defaults can only be omitted in SystemVerilog mode!`, `logger -expect
/// error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn module() {
        ended();
    }

    breaks!(module => [Verilog]);
};

/// `verilog/param_no_default_unbound_1.ys` to
/// `verilog/param_no_default_unbound_5.ys`, `top`: the instance `e` of
/// `Example` leaves unbound a parameter whose default the list leaves out:
/// `X` under the bare instance (`_1`), `X` of `X, Y` under the bare
/// instance (`_2`), `Y` under `#(1)`
/// (`_3`), `X` under `#(.Y(1))` (`_4`), and `X` of `X, Y = 2` under
/// `#(.Y(1))` (`_5`). Yosys ends each design at `hierarchy -top top`
/// (`Parameter `\X' has no default value and has not been overridden!`, and
/// `\Y'` for `_3`, `logger -expect error`): each design breaks.
const _: () = {
    #[inline(never)]
    fn param_no_default_unbound_1() {
        ended();
    }

    #[inline(never)]
    fn param_no_default_unbound_2() {
        ended();
    }

    #[inline(never)]
    fn param_no_default_unbound_3() {
        ended();
    }

    #[inline(never)]
    fn param_no_default_unbound_4() {
        ended();
    }

    #[inline(never)]
    fn param_no_default_unbound_5() {
        ended();
    }

    breaks!(
        param_no_default_unbound_1,
        param_no_default_unbound_2,
        param_no_default_unbound_3,
        param_no_default_unbound_4,
        param_no_default_unbound_5
        => [Verilog]
    );
};

/// `verilog/localparam_no_default_1.ys` and
/// `verilog/localparam_no_default_2.ys`, their first designs `Module`:
/// `localparam X = 1` in the parameter list and in the body, read in
/// SystemVerilog mode; `read_verilog -sv` logs a clean run (`logger
/// -expect-no-warnings`): each design holds.
const _: () = {
    #[inline(never)]
    fn module() -> i32 {
        const X: i32 = 1;
        X
    }

    holds!(module => [Verilog]);
};

/// `verilog/localparam_no_default_1.ys` and
/// `verilog/localparam_no_default_2.ys`, their second designs `Module`:
/// `localparam X` with its value left out, in the parameter list and in the
/// body.
/// Yosys ends each design at the declaration (`localparam initialization is
/// missing!`, `logger -expect error`): each design breaks.
const _: () = {
    #[inline(never)]
    fn module() -> u64 {
        ended()
    }

    breaks!(module => [Verilog]);
};

/// `verilog/global_parameter.ys`: the global `parameter P = 1` stands
/// outside every module, `example` answers `out = P`, and `top` overrides
/// it with `example #(2) e1(out)`, where `example` declares zero parameters
/// of its own. Yosys ends the design at `hierarchy` (`Can't find object for
/// defparam`, `logger -expect error`): the design breaks.
const _: () = {
    const P: i32 = 1;

    #[inline(always)]
    fn example() -> i32 {
        P
    }

    #[inline(never)]
    fn top() -> i32 {
        ended();
        example()
    }

    breaks!(top => [Verilog]);
};

/// `verilog/parameters_across_files.ys`: the global `parameter Q = 1` of one
/// `read_verilog` and `parameter P = Q` of a second set the `integer out =
/// P` of `top`, and `always @* assert (out == 1)`. `sat -verify -tempinduct
/// -prove-asserts -show-all` proves the assertion after `hierarchy`, `proc`,
/// `flatten`, `opt -full` and `async2sync`: the design holds.
const _: () = {
    const Q: i32 = 1;
    const P: i32 = Q;

    #[inline(never)]
    fn top() -> u32 {
        let out = P;
        asserted(out == 1);
        out.cast_unsigned()
    }

    holds!(top => [Verilog]);
};

/// `verilog/package_end_label.ys`, its first package `correct_name`: the
/// package holds `localparam X = 1` and closes with `endpackage :
/// correct_name`; `read_verilog -sv` logs a clean run (`logger
/// -expect-no-warnings`): the design holds.
const _: () = {
    #[inline(never)]
    fn correct_name() -> i32 {
        const X: i32 = 1;
        X
    }

    holds!(correct_name => [Verilog]);
};

/// `verilog/package_end_label.ys`, its second package `correct_name`: the
/// package closes with `endpackage : incorrect_name`. Yosys ends the design
/// at the label (`Package name (correct_name) and end label (incorrect_name)
/// don't match.`, `logger -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn correct_name() -> i32 {
        const X: i32 = 1;
        ended();
        X
    }

    breaks!(correct_name => [Verilog]);
};

/// `verilog/package_import_separate.ys`, `package_import_separate_module` of
/// `verilog/package_import_separate_module.sv`: the wildcard import of the
/// package `package_import_separate` (`DATAWIDTH = 8`, `ADDRWIDTH = 4` and
/// the five 3-bit states), read from a second file, sizes `data` and `addr`
/// and names the items of the `case` over the undriven `state`.
/// `verilog/package_import_specific.ys`, `package_import_specific_module` of
/// `verilog/package_import_specific_module.sv`: the imports of
/// `package_import_specific::DATA_WIDTH` and `package_import_specific::IDLE`
/// alone. `hierarchy -check`, `proc` and `opt -full` pass: each design
/// holds.
const _: () = {
    const DATAWIDTH: u32 = 8;
    const ADDRWIDTH: u32 = 4;
    const IDLE: u8 = 0b000;
    const START: u8 = 0b001;
    const DATA: u8 = 0b010;
    const STOP: u8 = 0b100;
    const DONE: u8 = 0b101;
    const DATA_WIDTH: u32 = 8;

    #[inline(never)]
    fn package_import_separate_module() {
        let state = 0_u8;
        let _addr = low(0, ADDRWIDTH);
        let data: u8 = match state {
            IDLE => 0x00,
            START => 0x01,
            DATA => 0x02,
            STOP => 0x04,
            DONE => 0x05,
            _ => 0xFF,
        };
        let _ = low(u64::from(data), DATAWIDTH);
    }

    #[inline(never)]
    fn package_import_specific_module() {
        let state = 0_u8;
        let data: u8 = match state {
            IDLE => 0x00,
            _ => 0xFF,
        };
        let _ = low(u64::from(data), DATA_WIDTH);
    }

    holds!(
        package_import_separate_module, package_import_specific_module
        => [Verilog]
    );
};

/// `various/hierarchy.sh`, the three designs `hierarchy -auto-top` reads:
/// `TOP` drives its 32-bit `y` through the instance array `aoi12 p [31:0]
/// (a, y)`, each `aoi12` answering `y = ~a` over the one-bit `a`; `TOP`
/// drives `y` through the single instance `aoi12 foo (a, y)`, which reaches
/// bit 0 alone; and `noTop` answers `y = a`. The script finds the top it
/// expects in each log (`Automatically selected TOP as design top module`,
/// `noTop`): each design holds.
const _: () = {
    #[inline(always)]
    fn aoi12(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn top_first(a: bool) -> u32 {
        let mut y = 0_u32;
        let mut i = 0_u32;
        while i < 32 {
            y |= u32::from(aoi12(a)).wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        y
    }

    #[inline(never)]
    fn top_last(a: bool) -> u32 {
        u32::from(aoi12(a))
    }

    #[inline(never)]
    fn no_top(a: bool) -> u32 {
        u32::from(a)
    }

    holds!(top_first, top_last, no_top => [Verilog]);
};

/// `various/hierarchy_defer.ys`: `first` holds nothing, `top` (`(* top *)`)
/// answers `o` through the instance `s0` of `sub`, `o = ~i`, whose attribute
/// `constant_expression=1+1?2*2:3/3` Yosys reads as text; `hierarchy
/// -auto-top` and `hierarchy` keep `top` and `sub` and find no `foo`: the
/// design holds.
const _: () = {
    #[inline(always)]
    fn sub(i: bool) -> bool {
        !i
    }

    #[inline(never)]
    fn first() {}

    #[inline(never)]
    fn top(i: bool) -> bool {
        sub(i)
    }

    holds!(first, top => [Verilog]);
};

/// `various/hierarchy_generate.ys`, `top`: `y[0]` takes the instance of
/// `sub` (`y = a ^ b`), and `y[1]` and `y[2]` the instances of
/// `unknown_sub` and `$__dunder_sub`, which `read_verilog -icells` leaves
/// undefined and `hierarchy -generate` declares as black boxes with the
/// ports `i:a i:b o:y`; `hierarchy -top top -check` and `check -assert`
/// pass in Yosys. The two black boxes keep their bodies outside the design,
/// and the machine ends each call of them (`no host call`): the design
/// breaks.
const _: () = {
    unsafe extern "C" {
        safe fn unknown_sub(a: bool, b: bool) -> bool;
        safe fn __dunder_sub(a: bool, b: bool) -> bool;
    }

    #[inline(always)]
    fn sub(a: bool, b: bool) -> bool {
        a ^ b
    }

    #[inline(never)]
    fn top(a: u8, b: u8) -> u8 {
        let bit = |value: u8, index: u32| value.wrapping_shr(index) & 1 != 0;
        u8::from(sub(bit(a, 0), bit(b, 0)))
            | (u8::from(unknown_sub(bit(a, 1), bit(b, 1))) << 1)
            | (u8::from(__dunder_sub(bit(a, 2), bit(b, 2))) << 2)
    }

    breaks!(top => [Verilog]);
};

/// `various/hierarchy_keep.ys`: `top` instantiates `sub` and `foo`, and
/// `foo` instantiates `sub` beside an `initial` block that runs
/// `$display("hello")` in the first design and `assert(false)` in the
/// second, which the script reads and leaves unproven; `hierarchy -top top`
/// marks `top` with `keep` for the print and for the assertion, and
/// `hierarchy -nokeep_prints` and `hierarchy -nokeep_asserts` leave the mark
/// out (`select -assert-any`, `select -assert-none`): each design holds.
const _: () = {
    #[inline(always)]
    fn sub() {}

    #[inline(always)]
    fn foo() {
        sub();
    }

    #[inline(never)]
    fn top() {
        sub();
        foo();
    }

    holds!(top => [Verilog]);
};

/// `various/hierarchy_param.ys`, `top`: the instance `my_bb` of `bb`, a
/// module of the ports `a` and `b` alone, overrides `A = "abc"` and `B = 1`
/// by position with `"def"` and `3` and keeps `C = 2`; `select
/// -assert-count 1 t:bb r:A=def %i` and `r:B=3` find the overrides after
/// `hierarchy -top top`. The output `b` of `bb` stays undriven: the design
/// holds.
const _: () = {
    const DEF: u32 = u32::from_be_bytes([0, b'd', b'e', b'f']);

    #[inline(always)]
    fn bb<const A: u32, const B: i32, const C: i32>(a: bool) -> bool {
        let _ = (A, B, C, a);
        false
    }

    #[inline(never)]
    fn top(a: bool) -> bool {
        bb::<DEF, 3, 2>(a)
    }

    holds!(top => [Verilog]);
};

/// `various/hierarchy_recursive.ys` (`hierarchy_recursive.v`), `top`: the
/// module instantiates itself, `top top_i(.x(x), .y(y))`, which `hierarchy`
/// reads as one more cell of the type `top`. The body calls itself on every
/// path, and the machine ends the chain past its 64 return records (`a call
/// reached deeper than 64 records`): the design breaks.
const _: () = {
    #[inline(never)]
    #[expect(unconditional_recursion)]
    fn top(x: bool) -> bool {
        top(x)
    }

    breaks!(top => [Verilog]);
};

/// `various/hierarchy_reprocess_abc9.ys`, `top`: `o` takes the instance `s`
/// of `sub` (`o = ~i`), and `y` the instance `b` of the black box `bb
/// #(.P(1))` (`(* blackbox *)`) over `'0`; `hierarchy -top top`, `flatten`,
/// `abc9 -lut 4` and `hierarchy -check` pass in Yosys. The black box keeps
/// its body outside the design, and the machine ends its call (`no host
/// call`): the design breaks.
const _: () = {
    unsafe extern "C" {
        safe fn bb(a: bool) -> bool;
    }

    #[inline(always)]
    fn sub(i: bool) -> bool {
        !i
    }

    #[inline(never)]
    fn top(i: bool) -> (bool, bool) {
        (sub(i), bb(false))
    }

    breaks!(top => [Verilog]);
};

/// `various/hierarchy_unknown_type.ys`, `top` (`read_rtlil`): the cell `u` of
/// the type `$__UNKNOWN` drives `y` from `a`. Yosys ends the design at
/// `hierarchy -check -top top` (`Cell type $__UNKNOWN referenced in module
/// top in cell u is neither a known internal cell type nor part of the
/// design`, `logger -expect error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> u64 {
        let _ = a;
        ended()
    }

    breaks!(top => [Verilog]);
};

/// `various/chparam.sh`, `top` of `chparam2.sv`: `dout = X - din` and
/// `always @* assert (dout != 123456789)`, with `hierarchy -chparam X
/// 123123123 -top top` setting `X`; `sat -verify -prove-asserts -show-ports
/// -set din[0] 1` proves the assertion for every odd `din`, since the one
/// `din` that fails it, `X - 123456789`, is even: the design holds.
const _: () = {
    const X: u32 = 123123123;

    #[inline(always)]
    fn top(din: u32) -> u32 {
        let dout = X.wrapping_sub(din);
        asserted(dout != 123456789);
        dout
    }

    #[inline(never)]
    fn chparam(din: u32) -> u32 {
        top(din | 1)
    }

    holds!(chparam => [Verilog]);
};

/// `various/chparam.sh`, `top` of `chparam2.sv` under `sat -falsify
/// -prove-asserts -show-ports -set din[0] 0`: the script expects the
/// assertion to fail for an even `din`, and `din = X - 123456789` fails it:
/// the design breaks.
const _: () = {
    const X: u32 = 123123123;

    #[inline(always)]
    fn top(din: u32) -> u32 {
        let dout = X.wrapping_sub(din);
        asserted(dout != 123456789);
        dout
    }

    #[inline(never)]
    fn chparam(din: u32) -> u32 {
        top(din & !1)
    }

    breaks!(chparam => [Verilog]);
};

/// `various/logic_param_simple.ys`, `test_logic_param`: the parameters
/// `logic a`, `logic [31:0] e`, `logic signed b`, `logic unsigned c` and
/// `logic unsigned [31:0] d`, each `0`, typed by the keyword `logic`;
/// `read_verilog -sv` reads them: the design holds.
const _: () = {
    const A: bool = false;
    const E: u32 = 0;
    const B: i8 = 0;
    const C: bool = false;
    const D: u32 = 0;

    #[inline(never)]
    fn test_logic_param() {
        let _ = (A, E, B, C, D);
    }

    holds!(test_logic_param => [Verilog]);
};

/// `svinterfaces/svinterface1.sv`, `TopModule`: the interface `MyInterface
/// #(.WIDTH(4))` carries `setting = flip`, the registered `mysig_out` and
/// `passThrough` between `TopModule` and `SubModule1`, whose clocked process
/// resets `mysig_out` under `rst` and loads `sig` or `~sig` by `setting`,
/// and whose second interface `MyInterface #(.WIDTH(22))` carries `sig` into
/// `SubModule2`, which answers `other_setting` as 1000, 2000, 3000 or 4000
/// by it and drives `passThrough` with `{200, 124}`.
/// `svinterfaces/svinterface1_ref.v` spells the same design through flat
/// ports, and the generator synthesizes both with `hierarchy -check -top
/// TopModule` and `synth` and simulates them under one bench with equal
/// answers: the design holds.
const _: () = {
    struct MyInterface {
        setting: bool,
        other_setting: u32,
        mysig_out: u8,
        pass_through: u16,
    }

    #[inline(always)]
    fn sub_module2(
        u_my_interface_in_sub2: &mut MyInterface,
        u_my_interface_in_sub3: &mut MyInterface,
    ) {
        u_my_interface_in_sub3.other_setting =
            match u_my_interface_in_sub3.mysig_out & 3 {
                0b00 => 1000,
                0b01 => 2000,
                0b10 => 3000,
                _ => 4000,
            };
        u_my_interface_in_sub2.pass_through = (200 << 8) | 124;
    }

    #[inline(always)]
    fn sub_module1(
        rst: bool,
        u_my_interface: &mut MyInterface,
        sig: u8,
    ) -> u32 {
        u_my_interface.mysig_out = if rst {
            0
        } else if u_my_interface.setting {
            sig & 3
        } else {
            !sig & 3
        };
        let mut my_interface_instance_in_sub = MyInterface {
            setting: false,
            other_setting: 0,
            mysig_out: sig & 3,
            pass_through: 0,
        };
        sub_module2(u_my_interface, &mut my_interface_instance_in_sub);
        my_interface_instance_in_sub.other_setting & 0x3F_FFFF
    }

    #[inline(never)]
    fn top_module(
        rst: bool,
        sig: u8,
        flip: bool,
        mysig_out: u8,
    ) -> (u8, u32, u8, u16) {
        let mut my_interface_instance = MyInterface {
            setting: flip,
            other_setting: 0,
            mysig_out,
            pass_through: 0,
        };
        let sig_out = my_interface_instance.mysig_out;
        let out_other = sub_module1(rst, &mut my_interface_instance, sig);
        (
            my_interface_instance.mysig_out,
            out_other,
            sig_out,
            my_interface_instance.pass_through,
        )
    }

    holds!(top_module => [Verilog]);
};

/// `svinterfaces/load_and_derive.ys` (`load_and_derive.sv`) and
/// `svinterfaces/resolve_types.ys` (`resolve_types.sv`), `dut` and `ref`:
/// `dut` drives the `x` of its interface instance `intf` (`logic [7:0]`, and
/// the typedef `x_t` and the package type `pkg::y_t` in `resolve_types`) and
/// answers its `y`, which the module `ondemand`, read from `ondemand.sv`
/// through `hierarchy -libdir .`, drives with `~intf.x`; `ref` answers `y =
/// ~x`. `equiv_make ref dut equiv`, `equiv_simple` and `equiv_status
/// -assert` prove the two modules equal after `hierarchy -check` and
/// `flatten`: each design holds.
const _: () = {
    struct Iface {
        x: u8,
        y: u8,
    }

    #[inline(always)]
    fn ondemand(intf: &mut Iface) {
        intf.y = !intf.x;
    }

    #[inline(always)]
    fn dut(x: u8) -> u8 {
        let mut intf = Iface { x: 0, y: 0 };
        intf.x = x;
        ondemand(&mut intf);
        intf.y
    }

    #[inline(always)]
    fn r#ref(x: u8) -> u8 {
        !x
    }

    #[inline(never)]
    fn load_and_derive(x: u8) {
        asserted(r#ref(x) == dut(x));
    }

    #[inline(never)]
    fn resolve_types(x: u8) {
        asserted(r#ref(x) == dut(x));
    }

    holds!(load_and_derive, resolve_types => [Verilog]);
};

/// `svinterfaces/positional_args.ys`, `top`: the instances of `driver_mod`
/// and `receiver_mod` connect the interface instances `intf0` and `intf1` by
/// position. Yosys ends the design at `hierarchy -top top` (`Unable to
/// connect ... with positional interface`, `logger -expect error`): the
/// design breaks.
const _: () = {
    struct SimpleIf {
        receiver: bool,
        driver: bool,
    }

    #[inline(always)]
    fn driver_mod(intf: &mut SimpleIf, r#in: bool) {
        ended();
        intf.driver = r#in;
    }

    #[inline(always)]
    fn receiver_mod(intf: &mut SimpleIf) {
        ended();
        intf.receiver = intf.driver;
    }

    #[inline(never)]
    fn top(inputs: u8) -> u8 {
        let mut intf0 = SimpleIf {
            receiver: false,
            driver: false,
        };
        let mut intf1 = SimpleIf {
            receiver: false,
            driver: false,
        };
        driver_mod(&mut intf0, inputs & 1 != 0);
        driver_mod(&mut intf1, inputs & 2 != 0);
        receiver_mod(&mut intf0);
        receiver_mod(&mut intf1);
        (u8::from(intf0.receiver) << 1) | u8::from(intf1.receiver)
    }

    breaks!(top => [Verilog]);
};

/// `simple/attrib08_mod_inst.v`, `attrib08_foo` (`:13`): the instance
/// `bar_instance` of `attrib08_bar` (`:1`) under the attribute `(*
/// my_module_instance = 99 *)`, whose clocked `out` takes `1'd0` under
/// `rst` and `~inp` otherwise; Yosys synthesizes the modules and the
/// netlist simulates as the source does. `various/attrib05_port_conn.ys`
/// (`attrib05_port_conn.v`), `foo`: the same register through the instance
/// `bar_instance` of `bar`, whose port connections carry the attributes `(*
/// clock_connected *)` and `(* this_is_the_input *)`; the script reads the
/// design: each design holds.
const _: () = {
    #[inline(always)]
    fn bar(rst: bool, inp: bool) -> bool {
        if rst { false } else { !inp }
    }

    #[inline(never)]
    fn attrib08_foo(rst: bool, inp: bool) -> bool {
        bar(rst, inp)
    }

    #[inline(never)]
    fn foo(rst: bool, inp: bool) -> bool {
        bar(rst, inp)
    }

    holds!(attrib08_foo, foo => [Verilog]);
};

/// `various/cellarray_array_connections.ys` (YosysHQ/yosys issue 3467):
/// `top` passes `data_in` through the unpacked `data [0:4]`, the generate
/// loop over `i` from 0 to 3 connecting the 4-bit `data[i]` and `data[i +
/// 1]` through the instance array `bit_buf bit_buf_instance[3:0]`, one bit
/// an instance, and `top2` answers `data_out = data_in`. `miter -equiv
/// -make_assert -flatten top top2 miter` and `sat -prove-asserts -verify`
/// prove the two modules equal after `hierarchy` and `proc`: the design
/// holds.
const _: () = {
    #[inline(always)]
    fn bit_buf(bit_in: bool) -> bool {
        bit_in
    }

    #[inline(never)]
    fn top(data_in: u8) -> u8 {
        let mut data = [0_u8; 5];
        data[0] = data_in & 0xF;
        let mut i = 0_usize;
        while i <= 3 {
            let mut word = 0_u8;
            let mut k = 0_u32;
            while k < 4 {
                let bit = bit_buf(data[i].wrapping_shr(k) & 1 != 0);
                word |= u8::from(bit).wrapping_shl(k);
                k = k.wrapping_add(1);
            }
            data[i.wrapping_add(1)] = word;
            i = i.wrapping_add(1);
        }
        data[4]
    }

    #[inline(never)]
    fn top2(data_in: u8) -> u8 {
        data_in & 0xF
    }

    #[inline(never)]
    fn cellarray_array_connections(data_in: u8) {
        asserted(top(data_in) == top2(data_in));
    }

    holds!(cellarray_array_connections => [Verilog]);
};

/// `various/global_scope.ys`, `top`: the global parameters `A = 10` and `B
/// = A` and the global enumeration `enum_t` of `CONST_A = A` and `CONST_B =
/// A+1`; `q = 10` and `r = CONST_B` fill the 4-bit outputs. `sat -verify
/// -prove q 10 top` and `sat -verify -prove r 11 top` prove both after
/// `hierarchy -top top`: the design holds.
const _: () = {
    const A: i32 = 10;
    const B: i32 = A;
    const CONST_A: i32 = A;
    const CONST_B: i32 = A + 1;

    #[inline(never)]
    fn top() -> (u8, u8) {
        let _ = (B, CONST_A);
        let q = low(10, 4).to_le_bytes()[0];
        let r = low(u64::from(CONST_B.cast_unsigned()), 4).to_le_bytes()[0];
        (q, r)
    }

    #[inline(never)]
    fn global_scope() {
        let (q, r) = top();
        asserted(q == 10);
        asserted(r == 11);
    }

    holds!(global_scope => [Verilog]);
};

/// `various/sv_implicit_ports.sh`, the designs whose `.*` connections hold:
/// `add` answers `q = a + b` at 8 bits, and `top` connects it through `.*`
/// to its own `a` and `q` and to `wire [7:0] b = 8'd42` of the module or of
/// the generate block `ablock`; to the default values `a = 8'd00` and `b =
/// 8'd01` of the ports of `add`, plain and under `#(.N(8))`; to `.b(8'd42)`
/// beside `.*`; and to the 10-bit input `b` through `.b`, which Yosys
/// resizes to 8 bits (`Resizing cell port top.add_i.b from 10 bits to 8
/// bits.`). `prep -flatten -top top` and `select -assert-count 1 t:$add`
/// pass for each: each design holds.
const _: () = {
    #[inline(always)]
    fn add(a: u8, b: u8) -> u8 {
        a.wrapping_add(b)
    }

    #[inline(always)]
    fn add_n<const N: u32>(a: u64, b: u64) -> u64 {
        low(low(a, N).wrapping_add(low(b, N)), N)
    }

    #[inline(never)]
    fn simple_case(a: u8) -> u8 {
        let b = 42_u8;
        add(a, b)
    }

    #[inline(never)]
    fn generate_block(a: u8) -> u8 {
        let ablock_b = 42_u8;
        add(a, ablock_b)
    }

    #[inline(never)]
    fn defaults(a: u8) -> u8 {
        add(a, 0x01)
    }

    #[inline(never)]
    fn parameterised_module(a: u8) -> u8 {
        add_n::<8>(u64::from(a), 0x01).to_le_bytes()[0]
    }

    #[inline(never)]
    fn mixed_implicit_and_explicit_1(a: u8) -> u8 {
        add(a, 42)
    }

    #[inline(never)]
    fn mixed_implicit_and_explicit_2(a: u8, b: u16) -> u8 {
        add(a, b.to_le_bytes()[0])
    }

    holds!(
        simple_case,
        generate_block,
        defaults,
        parameterised_module,
        mixed_implicit_and_explicit_1,
        mixed_implicit_and_explicit_2
        => [Verilog]
    );
};

/// `various/sv_implicit_ports.sh`, the parameterised black box: `(*
/// blackbox *) add #(parameter N=3)`, connected through `.*` under
/// `#(.N(8))`, passes `prep -flatten -top top` and `select -assert-count 1
/// t:add` in Yosys. The black box keeps its body outside the design, and the
/// machine ends its call (`no host call`): the design breaks.
const _: () = {
    unsafe extern "C" {
        safe fn add(a: u8, b: u8) -> u8;
    }

    #[inline(never)]
    fn parameterised_blackbox_module(a: u8, b: u8) -> u8 {
        add(a, b)
    }

    breaks!(parameterised_blackbox_module => [Verilog]);
};

/// `various/sv_implicit_ports.sh`, the designs whose `.*` connections end
/// the design at `hierarchy -top top`: `top` holds no `b` (`No matching wire
/// for implicit port connection `b' of cell top.add_i (add).`), `top` holds
/// the 7-bit `wire [6:0] b` (`Width mismatch between wire (7 bits) and port
/// (8 bits) for implicit port connection `b' of cell top.add_i (add).`), and
/// the black box `add #(.N(6))` meets the 8-bit `q` (`Width mismatch between
/// wire (8 bits) and port (6 bits) for implicit port connection `q' of cell
/// top.add_i (add).`); the script finds each message: each design breaks.
const _: () = {
    #[inline(never)]
    fn missing_wire(a: u8) -> u8 {
        let _ = a;
        ended().to_le_bytes()[0]
    }

    #[inline(never)]
    fn incorrectly_sized_wire(a: u8) -> u8 {
        let _b = 42_u8 & 0x7F;
        let _ = a;
        ended().to_le_bytes()[0]
    }

    #[inline(never)]
    fn parameterised_blackbox_module_incorrect_width(a: u8, b: u8) -> u8 {
        let _ = (a, b);
        ended().to_le_bytes()[0]
    }

    breaks!(
        missing_wire,
        incorrectly_sized_wire,
        parameterised_blackbox_module_incorrect_width
        => [Verilog]
    );
};

/// `verilog/bug4785.ys`, `test`: the primitive array `nand #2
/// t_nand[0:7](out1, in1, in2)`. Yosys ends the design at the array (`Cell
/// arrays of primitives are currently not supported`, `logger -expect
/// error`): the design breaks.
const _: () = {
    #[inline(never)]
    fn test(in1: bool, in2: bool) -> bool {
        let _ = !(in1 && in2);
        ended() != 0
    }

    breaks!(test => [Verilog]);
};

/// `hana/test_simulation_vlib.v`, the netlists over the cells of
/// `hana/hana_vlib.v`, which `hana/generate_mk.py` reads beside each design
/// (`autotest.sh -l hana_vlib.v`): `f1_test` (`test_simulation_mod_1_xx.v`)
/// drives `out` through `BUF` from the quotient of `DIV1`, whose remainder
/// stays unread, and `f2_test` (`test_simulation_always_31_tt.v`) clocks
/// `data` through `FF` from a net of `AND2`, `MUX2`, `BUF` and `VCC` cells
/// that answers `cond ? 1 : data`. `MUX2` picks `in[select]`, and a
/// concatenation `{a, b}` on its `in` port places `a` at bit 1. Yosys
/// synthesizes each module and the netlist simulates as the source does:
/// each design holds.
const _: () = {
    #[inline(always)]
    fn buf(r#in: bool) -> bool {
        r#in
    }

    #[inline(always)]
    fn div1(in1: bool, in2: bool) -> (bool, bool) {
        let out = u8::from(in1).checked_div(u8::from(in2)).unwrap_or(0) != 0;
        let rem = u8::from(in1).checked_rem(u8::from(in2)).unwrap_or(0) != 0;
        (out, rem)
    }

    #[inline(always)]
    fn and2<const SIZE: u32>(r#in: u8) -> bool {
        let ones = 1_u8.wrapping_shl(SIZE).wrapping_sub(1);
        r#in & ones == ones
    }

    #[inline(always)]
    fn mux2(r#in: u8, select: bool) -> bool {
        match select {
            false => r#in & 1 != 0,
            true => r#in & 2 != 0,
        }
    }

    #[inline(always)]
    fn vcc() -> bool {
        true
    }

    #[inline(always)]
    fn ff(d: bool) -> bool {
        d
    }

    #[inline(always)]
    fn pair(high: bool, low: bool) -> u8 {
        u8::from(high) << 1 | u8::from(low)
    }

    #[inline(never)]
    fn f1_test(in1: bool, in2: bool) -> bool {
        let (synth_net_1, _synth_net_0) = div1(in1, in2);
        buf(synth_net_1)
    }

    #[inline(never)]
    fn f2_test(cond: bool, data: bool) -> bool {
        let synth_net = vcc();
        let synth_net_1 = vcc();
        let synth_net_4 = vcc();
        let synth_net_10 = vcc();
        let synth_net_0 = buf(synth_net);
        let synth_net_3 = buf(data);
        let synth_net_2 = and2::<2>(pair(synth_net_0, synth_net_1));
        let synth_net_5 = and2::<2>(pair(synth_net_3, synth_net_4));
        let synth_net_6 = mux2(pair(synth_net_2, synth_net_5), cond);
        let synth_net_7 = mux2(pair(synth_net_1, synth_net_4), cond);
        let synth_net_8 = and2::<2>(pair(synth_net_6, synth_net_7));
        let tmp = buf(synth_net_8);
        let synth_net_9 = buf(tmp);
        let synth_net_11 = and2::<2>(pair(synth_net_9, synth_net_10));
        ff(synth_net_11)
    }

    holds!(f1_test, f2_test => [Verilog]);
};

/// `verilog/issue5745.ys` (YosysHQ/yosys issue 5745), the design `mod`: the
/// signed 9-bit wire `m = -32` compared with the parameter `p2`, which
/// `chparam -set p2 11` sets to 11 and which keeps its sign, so `k = m < p2`
/// compares two signed operands; `hierarchy -top mod` and `sat -prove k 1
/// -verify` prove `k` high: the design holds.
const _: () = {
    #[inline(never)]
    fn r#mod<const P2: i32>() -> bool {
        let m = sext((-32_i64).cast_unsigned(), 9).cast_signed();
        let k = m < i64::from(P2);
        asserted(k);
        k
    }

    holds!(r#mod::<11> => [Verilog]);
};

/// `various/bug3462.ys`, the design `top`, no port: the instance `inst` of
/// `sub` (`d` 1), which `hierarchy -top top -libdir .` finds in
/// `various/sub.v` (`out = in`), reads `in = array[0]` of the undriven
/// one-element array `array[0:0]`: the design holds.
const _: () = {
    #[inline(never)]
    fn sub(r#in: bool) -> bool {
        r#in
    }

    #[inline(never)]
    fn top() {
        let array = [false];
        let _out = sub(array[0]);
    }

    holds!(sub, top => [Verilog]);
};

/// `verific/blackbox_empty.ys` and `verific/blackbox.ys`, the design `top`:
/// the instances `test1` and `test2` of `TEST_CELL` (`clk`, `a`, `b`,
/// `output reg c`, `parameter PATH = "DEFAULT"`) under `.PATH("TEST")` over
/// `.b(1'b1)` and under `.PATH("DEFAULT")` over `.b(1'bx)`, answering `c`
/// and `d`. `TEST_CELL` stands empty in `verific/blackbox_empty.ys` and as a
/// library module (`verific -sv -lib`, `c <= PATH == "DEFAULT" ? a : b` on
/// `posedge clk`) in `verific/blackbox.ys`, and `verific -import top` and
/// `hierarchy -top top` keep both instances as black-box cells (`select
/// -assert-count 2 t:TEST_CELL`), so `c` and `d` read as the values the two
/// cells answer: each design holds.
const _: () = {
    #[inline(never)]
    fn blackbox_empty(test1_c: bool, test2_c: bool) -> (bool, bool) {
        (test1_c, test2_c)
    }

    #[inline(never)]
    fn blackbox(test1_c: bool, test2_c: bool) -> (bool, bool) {
        (test1_c, test2_c)
    }

    holds!(blackbox_empty, blackbox => [Verilog]);
};

/// `verific/blackbox_ql.ys`, the design `top`: the instance `u1` of
/// `QL_DSP2_MULT_REGIN_REGOUT #(.MODE_BITS(80'h1232324))`, which `verific -sv
/// -lib +/quicklogic/qlf_k6n10f/dsp_sim.v` reads as a library module, over
/// the 20-bit `a`, the 18-bit `b` and the controls, answering the 38-bit `z`.
/// `synth_quicklogic -family qlf_k6n10f` keeps the cell (`select -assert-count
/// 1 t:QL_DSP2_MULT_REGIN_REGOUT a:MODE_BITS=80'h1232324`), so `z` reads as
/// the value the cell answers: the design holds.
const _: () = {
    #[inline(never)]
    fn blackbox_ql(u1_z: u64) -> u64 {
        u1_z & 0x3F_FFFF_FFFF
    }

    holds!(blackbox_ql => [Verilog]);
};

/// `verific/mixed_flist.ys`, the design `sv_top` of `verific/mixed_flist.sv`:
/// the instance `u_vhdl` of the VHDL entity `vhdl_mod` of
/// `verific/mixed_flist.vhd` (`y <= a`), both files named in
/// `verific/mixed_flist.flist`. `verific -f -sv mixed_flist.flist` and
/// `verific -import sv_top` leave the module (`select -assert-mod-count 1
/// sv_top`): the design holds.
const _: () = {
    #[inline(always)]
    fn vhdl_mod(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn mixed_flist(a: bool) -> bool {
        vhdl_mod(a)
    }

    holds!(mixed_flist => [Verilog]);
};
