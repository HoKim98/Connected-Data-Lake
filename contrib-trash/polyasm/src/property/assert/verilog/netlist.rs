//! Netlist commands: the passes that rename, split, wrap, extract, count,
//! check, compare and write the netlist of a design, each design the rows the
//! machine spells for the netlist before the command, which the command keeps.
//!
//! The family gathers, below `tests`:
//!
//! - `various/rename_scramble_name.ys`, `various/rename_src.ys`,
//!   `various/rename_unescape.ys`, `various/rename_wire_move_to_cell.ys`,
//!   `various/autoname.ys`, `various/splitnets.ys`: every design of each
//!   script.
//! - `various/submod.ys`, `various/submod_extract.ys`, `various/wrapcell.ys`,
//!   `various/box_derive.ys`, `various/keep_hierarchy.ys`,
//!   `various/blackbox_wb.ys`, `various/scopeinfo.ys`,
//!   `various/json_scopeinfo.ys`: every design of each script.
//! - `various/json_escape_chars.ys`, `various/json_netnames_signed.ys`
//!   (`various/json_netnames_signed.v`), `various/json_param_defaults.ys`
//!   (`various/json_param_defaults.v`), `various/rtlil_signed_attribute.ys`,
//!   `various/rtlil_z_bits.ys`, `various/write_gzip.ys`,
//!   `various/gzip_verilog.ys`, `various/write_verilog_sv_reset.ys`: the
//!   designs each writer and reader carries through.
//! - `various/design.ys`, `various/design1.ys`, `various/design2.ys`,
//!   `various/design_equal_pass.ys`, `various/design_equal_fail.ys`,
//!   `various/design_equal_pools.ys`, `various/design_equal_pools_fail.ys`: the
//!   designs each script saves, loads and compares.
//! - `various/stat.ys`, `various/stat_hierarchy.ys`,
//!   `various/stat_high_level.ys`, `various/stat_high_level2.ys`: the designs
//!   `stat -liberty` counts.
//! - `various/check.ys`, `various/check_2.ys`, `various/check_3.ys`,
//!   `various/check_4.ys`, `various/check_nolatches.ys`,
//!   `various/check_proc_driver_conflict.ys`, `various/check_unknown_type.ys`,
//!   `various/constant_drive_conflict.ys`: every design `check` reads.
//! - `various/printattr.ys`, `various/src.ys`, `various/ltp_select.ys`,
//!   `various/script.ys`, `various/debugon.ys`, `various/logger_error.ys`,
//!   `various/logger_nowarning.ys`, `various/logger_warning.ys`,
//!   `various/logger_warn.ys`, `various/const_cmdline.ys`,
//!   `various/const_cmdline_nested.sh`, `various/tcl_apis.ys`
//!   (`various/tcl_apis.v`), `various/bug4082.ys`, `various/bug4909.ys`: the
//!   design each command runs over.
//! - `select/boxes_equals_name.ys`, `select/boxes_equals_operators.ys`,
//!   `select/boxes_equals_pattern.ys`, `select/boxes_equals_wildcard.ys`,
//!   `select/boxes_import.ys`, `select/boxes_no_equals_clean.ys`,
//!   `select/boxes_no_equals.ys`, `select/boxes_setattr.ys`,
//!   `select/boxes_stack.ys`, `select/internal_selects.ys`: the designs of
//!   `select/boxes.v`; `select/list_mod.ys`, `select/unset.ys`,
//!   `select/unset2.ys`, `select/mod-attribute.ys`, `select/no_warn_assert.ys`,
//!   `select/no_warn_prefixed_empty_select_arg.ys`,
//!   `select/warn_empty_select_arg.ys` and
//!   `select/no_warn_prefixed_arg_memb.ys` (`examples/igloo2/example.v`): the
//!   design each script selects in.
//! - `rtlil/bug1206.ys` and the eight `rtlil/bug1206_*.ys`, `rtlil/bug5424.ys`,
//!   `rtlil/roundtrip-design.sh` and `rtlil/roundtrip-text.sh`
//!   (`rtlil/everything.v`), `rtlil/roundtrip-suffix.sh`
//!   (`rtlil/suffix-twines.il`, `rtlil/suffix-chain.il`),
//!   `rtlil/twines-forward-compat.sh`: every design each reader and writer
//!   carries through or ends.
//! - `blif/bug2729.ys`, `blif/bug3374.ys`, `blif/bug3385.ys`, `blif/gatesi.ys`
//!   (`blif/gatesi.blif`); `write_verilog/mixed_upto.sv`; `aiger/*.aag` with
//!   their `.aig` twins, `aiger/io.ys` and the `aigmap` cells of `aiger/gold`;
//!   `cxxrtl/test_unconnected_output.v`; `rpc/exec.ys` (`rpc/design.v`,
//!   `rpc/frontend.py`): the designs each reader and writer carries through or
//!   ends.
//! - `bugpoint/mod_constraints.ys`, `bugpoint/failures.ys`
//!   (`bugpoint/mods.il`), `bugpoint/proc_constraints.ys`
//!   (`bugpoint/procs.il`), `bugpoint/raise_error.ys`; `sdc/alu_sub.ys`,
//!   `sdc/side-effects.sh`, `sdc/unknown-getter.sh` (`sdc/alu_sub.v`): the
//!   designs `bugpoint` minimizes and `sdc` constrains.
//! - `verific/port_bus_order.ys`: `simple`.
//!
//! Each script checks the netlist a command leaves (`select -assert-count`,
//! `select -assert-none`, `select -assert-mod-count`), the log it writes
//! (`logger -expect`), or the function it keeps (`miter -equiv` with `sat
//! -verify`), and every check passes: each design holds, except where a block
//! states the error Yosys ends with (`check -assert` over a logic loop, an
//! unknown cell type or an undriven wire, `logger -werror`). A module without
//! ports reads as a body without parameters and without an answer. A cell of
//! a liberty library the design leaves without a module (`sg13g2_and2_1`,
//! `sg13g2_dfrbp_1`) reads as an argument of the body for each output, the
//! value that cell answers.

use super::*;

/// The constant `1'0` the RTLIL designs connect to a cell input.
const ZERO: bool = false;

/// The resolution of several continuous drivers of one bit: the value every
/// driver drives alike, and `x`, zero, where they drive apart.
#[inline(always)]
fn resolved(drivers: &[bool]) -> bool {
    let mut all = true;
    let mut index = 0;
    while index < drivers.len() {
        all &= drivers[index];
        index = index.wrapping_add(1);
    }
    all
}

/// `various/rename_scramble_name.ys`, the first design `top`: the wires `a`,
/// `b` and `c` and no port. `rename -seed 2 -scramble-name w:*` renames the
/// three wires to `$_*_` names: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {}

    holds!(top => [Verilog]);
};

/// `various/rename_scramble_name.ys`, the second design: `foo` answers `c = a
/// + b` over 1 bit, and `top` connects its instance `bar` to the wires `a`,
/// `b` and `c`, which nothing drives. `rename -seed 2 -scramble-name c:bar`
/// renames the instance to a `$_*_` name: the design holds.
const _: () = {
    #[inline(never)]
    fn foo(a: bool, b: bool) -> bool {
        a ^ b
    }

    #[inline(never)]
    fn top() {
        let _c = foo(false, false);
    }

    holds!(foo, top => [Verilog]);
};

/// `various/rename_src.ys`, the first RTLIL design `top`: the `$not` `$foo`
/// answers `$n = !a` and the `$not` `$bar` answers `y = !$n`. `check -assert`
/// passes and `rename -src` names the wire and the cell of `src` attribute
/// `a.v:2.3-2.9` after it, keeping `$bar`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> bool {
        let n = !a;
        !n
    }

    holds!(top => [Verilog]);
};

/// `various/rename_src.ys`, the second RTLIL design `top`: the `$not` cells
/// `$foo` and `$1` answer `y = !a` and `z = !a`; `rename -src` leaves both
/// cells (`select -assert-count 2 c:*`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> (bool, bool) {
        (!a, !a)
    }

    holds!(top => [Verilog]);
};

/// `various/rename_unescape.ys`, the first design `top`: the wires `\a[0]`,
/// `\0b`, `c`, `d_`, `d$`, `\$e` and `\wire` and `add = c + d$`, no port.
/// `rename -unescape` renames them to `a_0_`, `_0b`, `c`, `d_`, `d__1`, `_e`
/// and `wire_` and keeps the internal `$add` output: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let (c, d_1) = (false, false);
        let _add = c ^ d_1;
    }

    holds!(top => [Verilog]);
};

/// `various/rename_unescape.ys`, the second design: `submod` answers `\a[0]
/// = 0`, and `top` answers `\$e` through its instance `\a$` of `submod`.
/// `rename -unescape` updates the ports and `check` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn submod() -> bool {
        false
    }

    #[inline(never)]
    fn top() -> bool {
        submod()
    }

    holds!(submod, top => [Verilog]);
};

/// `various/rename_wire_move_to_cell.ys`, the design `top`: on `posedge clk,
/// posedge rst` the 8-bit `dq` clears under `rst` and otherwise takes `din`,
/// on `posedge clk` `bq <= bin`, and `dout = dq`, `bout = bq`. `rename -wire
/// -move-to-cell` names the `$adff` `dq` and the `$dff` `bq` and drops the two
/// wires: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        rst: bool,
        din: u8,
        bin: bool,
        (dq, bq): (u8, bool),
    ) -> (u8, bool, u8, bool) {
        let next_dq = if rst { 0 } else { din };
        (next_dq, bin, dq, bq)
    }

    holds!(top => [Verilog]);
};

/// `various/splitnets.ys`, the design `test_module`: `b = a` over 1 bit and `y
/// = x` over 2 bits. `splitnets -ports -format __:` splits the ports into
/// `a_0_`, `b_0_`, `x_0_`, `x_1_`, `y_0_` and `y_1_`: the design holds.
const _: () = {
    #[inline(never)]
    fn test_module(a: bool, x: u8) -> (bool, u8) {
        (a, x & 0b11)
    }

    holds!(test_module => [Verilog]);
};

/// `various/autoname.ys`, the RTLIL design `top` of the output name: the
/// `$and` `$name` answers `y = a & b`. `debug autoname` renames the cell to
/// `y_$and_Y` (`Renamed 1 objects`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        a & b
    }

    holds!(top => [Verilog]);
};

/// `various/autoname.ys`, the RTLIL design `top` of a private output: the
/// `$or` `$name` answers `$y = ab | abcd`. `debug autoname` falls back to the
/// shortest name, `ab_$or_A`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(ab: bool, abcd: bool) -> bool {
        ab | abcd
    }

    holds!(top => [Verilog]);
};

/// `various/autoname.ys`, the RTLIL design `top` of the fanout, read twice:
/// the `$and` `$name` over `a` and `bcd` and the `$or` `$name2` over `a` and
/// `c_has_a_long_name` both drive `$y`, which resolves the two drivers.
/// `debug autoname` renames the cells to `bcd_$and_B` and
/// `c_has_a_long_name_$or_B`, and `debug autoname c:$name` renames `$name`
/// alone to the same name: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, bcd: bool, c_has_a_long_name: bool) -> bool {
        resolved(&[a & bcd, a | c_has_a_long_name])
    }

    holds!(top => [Verilog]);
};

/// `various/autoname.ys`, the RTLIL design `top` of unique names: the `$and`
/// cells `$name` and `$name2` both answer `y = a & b`. `debug autoname`
/// renames them to `y_$and_Y` and `y_$and_Y_1`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        resolved(&[a & b, a & b])
    }

    holds!(top => [Verilog]);
};

/// `various/autoname.ys`, the RTLIL design `top` of the order, read four
/// times: the `$__unknown` `$name` over `a` and `bcd` answers `$c`, an
/// argument of the body; the `$or` `or` answers `$d = a | bcd`, the `$or`
/// `$name2` answers `$e = $c | $d`, and the `$and` `$name3` answers `$y = $c &
/// $e`. `debug autoname` renames six objects in the order the script expects
/// (`or_Y`, `or_Y_$or_B`, `or_Y_$or_B_Y`, `a_$__unknown_A`,
/// `or_Y_$or_B_Y_$and_B`, `or_Y_$or_B_A`), and the runs over `t:$or`, `w:*`
/// and `c:$name3` give each selected object the same name: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, bcd: bool, c: bool) -> bool {
        let d = a | bcd;
        let e = c | d;
        c & e
    }

    holds!(top => [Verilog]);
};

/// `various/submod.ys`, the first design `top`: the instance `s1` of `sub`
/// under `(* submod="bar" *)` answers `c = a`, and `b = c`. `submod` moves the
/// instance into the module `bar`, `check -assert` passes, and `miter
/// -equiv` with `sat -verify -prove-asserts` proves the move: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn sub(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn top(a: bool) -> bool {
        sub(a)
    }

    holds!(sub, top => [Verilog]);
};

/// `various/submod.ys`, the second design `top`: `s1` drives `b[1] = a` and
/// `b[0] = 1'b0`. `submod`, `check -assert top` and the miter pass: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn sub(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn top(a: bool) -> u8 {
        u8::from(sub(a)) << 1
    }

    holds!(sub, top => [Verilog]);
};

/// `various/submod.ys`, the third design `top`: `s1` drives `b[0] = a`, `s2`
/// drives `c[1] = a`, and `c = b` joins the two 2-bit nets, so `b = c =
/// {a, a}`. `submod`, `check -assert top` and the miter pass: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn sub(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn top(a: bool) -> (u8, u8) {
        let low = u8::from(sub(a));
        let high = u8::from(sub(a));
        let b = (high << 1) | low;
        (b, b)
    }

    holds!(sub, top => [Verilog]);
};

/// `various/submod.ys`, the fourth and the fifth designs `top`: the instances
/// `s1`, `s2` and `s3` of `DFF`, whose module drives nothing, connect `q[1]`,
/// `q[0]` and `q[2]`, so the 3-bit `q` reads zero, with `(* init = 3'b011 *)`
/// on `q` in the fourth. `submod`, `dffinit -ff DFF Q INIT` and `check
/// -noinit -assert`, and `submod`, `flatten` and `check -assert` over the
/// `DFF` read afterwards, pass: the design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        let _ = d;
        false
    }

    #[inline(never)]
    fn top(d: bool) -> u8 {
        (u8::from(dff(d)) << 2) | (u8::from(dff(d)) << 1) | u8::from(dff(d))
    }

    holds!(dff, top => [Verilog]);
};

/// `various/submod_extract.ys`, the design `test`: `x = a + b`, `y = b + c`
/// and `z = c + d` over 8 bits. `submod -name mycell gate/x %ci*` and
/// `extract -map %mymap gate` turn each `$add` of the copy `gate` into a
/// `mycell`, and `miter -equiv` with `sat -verify -prove trigger 0` proves
/// `gate` against `gold`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8, c: u8, d: u8) -> (u8, u8, u8) {
        (a.wrapping_add(b), b.wrapping_add(c), c.wrapping_add(d))
    }

    holds!(test => [Verilog]);
};

/// `various/wrapcell.ys`, the first design `top`: `y = a | b` (2 and 3 bits
/// into 3), `y2 = a2 | b2` (3 and 4 into 4) and `y3 = a3 | b3` (2 and 3 into
/// 3), each `b` under `(* keep *)`. `wreduce` and `wrapcell -name
/// OR_{A_WIDTH}_{B_WIDTH}_{Y_WIDTH}` wrap the cells into two `OR_2_3_3` and
/// one `OR_3_4_4`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(ab: (u8, u8), ab2: (u8, u8), ab3: (u8, u8)) -> (u8, u8, u8) {
        let y = (ab.0 & 0b11) | (ab.1 & 0b111);
        let y2 = (ab2.0 & 0b111) | (ab2.1 & 0xF);
        let y3 = (ab3.0 & 0b11) | (ab3.1 & 0b111);
        (y, y2, y3)
    }

    holds!(top => [Verilog]);
};

/// `various/wrapcell.ys`, the second design `top`: as the first, with the
/// 3-bit `y3_ = a3 | b3` and `y3 = {y3_[2], y3_[0]}` extended with a zero.
/// `opt_clean`, `wreduce` and `wrapcell` with `{%unused}` wrap the cells into
/// `OR_2_3_3`, `OR_2_3_3_unused_Y[1]` and `OR_3_4_4`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(ab: (u8, u8), ab2: (u8, u8), ab3: (u8, u8)) -> (u8, u8, u8) {
        let y = (ab.0 & 0b11) | (ab.1 & 0b111);
        let y2 = (ab2.0 & 0b111) | (ab2.1 & 0xF);
        let y3_ = (ab3.0 & 0b11) | (ab3.1 & 0b111);
        let y3 = (((y3_ >> 2) & 1) << 1) | (y3_ & 1);
        (y, y2, y3)
    }

    holds!(top => [Verilog]);
};

/// `various/box_derive.ys`, the designs of the `(* whitebox *)` modules `aa`
/// (`q = X[d]`), `bb` (`q = X[~d]`) and `cc` (`q = ~X[d]`) of the 2-bit `X`,
/// and `top`, which instances `aa` for `X` 1 and 2, `bb` for 1 and 3 and `cc`
/// twice for 1 over the undriven `d`, and has no port. `box_derive
/// -naming_attr final_name` derives `aa1`, `aa2`, `bb1`, `bb3` and `cc1`,
/// with and without `-apply_derived_type`: the design holds.
const _: () = {
    #[inline(always)]
    fn bit(x: u8, index: bool) -> bool {
        x.checked_shr(u32::from(index)).unwrap_or(0) & 1 != 0
    }

    #[inline(never)]
    fn aa1(d: bool) -> bool {
        bit(1, d)
    }

    #[inline(never)]
    fn aa2(d: bool) -> bool {
        bit(2, d)
    }

    #[inline(never)]
    fn bb1(d: bool) -> bool {
        bit(1, !d)
    }

    #[inline(never)]
    fn bb3(d: bool) -> bool {
        bit(3, !d)
    }

    #[inline(never)]
    fn cc1(d: bool) -> bool {
        !bit(1, d)
    }

    #[inline(never)]
    fn top() {
        let d = false;
        let _q = (aa1(d), aa2(d), bb1(d), bb3(d), cc1(d), cc1(d));
    }

    holds!(aa1, aa2, bb1, bb3, cc1, top => [Verilog]);
};

/// `various/keep_hierarchy.ys`, the design `top`: `branch1` and `branch2`
/// instance three and four of the `(* blackbox *)` `macro` of
/// `gate_cost_equivalent=150`, `branch3` four `branch3_submod`, whose `y = a *
/// b` over 3 bits reads undriven operands, and `branch3_wrapper` one
/// `branch3`; no module has a port. `keep_hierarchy -min_cost 500` marks
/// `branch2` and `branch3`: the design holds.
const _: () = {
    #[inline(never)]
    fn branch3_submod() {
        let (a, b) = (0_u8, 0_u8);
        let _y = a.wrapping_mul(b) & 0b111;
    }

    #[inline(never)]
    fn top() {
        let mut index = 0_u32;
        while index < 4 {
            branch3_submod();
            index = index.wrapping_add(1);
        }
    }

    holds!(branch3_submod, top => [Verilog]);
};

/// `various/blackbox_wb.ys`, the design `top`: the instance `box_i` of the
/// `(* whitebox *)` `box`, `q = ~a`. `blackbox =box` empties `box` and drops
/// its `whitebox` mark: the design holds.
const _: () = {
    #[inline(never)]
    fn r#box(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn top(a: bool) -> bool {
        r#box(a)
    }

    holds!(r#box, top => [Verilog]);
};

/// `various/scopeinfo.ys`, its three designs `top`: `some_mod` answers `y =
/// a`, and `top` answers `y` through `some_inst`, once directly and twice
/// through `some_mod_deep` inside `some_mod` (the third under `(*
/// keep_hierarchy *)` until `setattr -mod -unset keep_hierarchy`). `flatten`
/// leaves one `$scopeinfo` per flattened instance with the attributes the
/// script names, and `opt_clean -purge` removes them: each design holds.
const _: () = {
    #[inline(never)]
    fn some_mod_deep(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn some_mod(a: bool) -> bool {
        some_mod_deep(a)
    }

    #[inline(never)]
    fn top(a: bool) -> bool {
        some_mod(a)
    }

    holds!(some_mod_deep, some_mod, top => [Verilog]);
};

/// `various/json_scopeinfo.ys`, the design `top`: `u1` of `f1_test` answers
/// `w1[0] = in`, `u2` of `f2_test` answers `w2 = w1` bit by bit, `w1[1]`
/// undriven, and `u3` of `f3_test` answers `{in, in}` of `w2[0]` into `out`,
/// cut to its 1 bit. `flatten -scopename`, `prep`, `write_json` and `json`
/// with and without `-noscopeinfo` write the `$scopeinfo` cells as the
/// script expects: the design holds.
const _: () = {
    #[inline(never)]
    fn f1_test(r#in: bool) -> bool {
        r#in
    }

    #[inline(never)]
    fn f2_test(r#in: u8) -> u8 {
        (r#in & 0b10) | (r#in & 1)
    }

    #[inline(never)]
    fn f3_test(r#in: bool) -> u8 {
        (u8::from(r#in) << 1) | u8::from(r#in)
    }

    #[inline(never)]
    fn top(r#in: bool) -> bool {
        let w1 = u8::from(f1_test(r#in));
        let w2 = f2_test(w1);
        f3_test(w2 & 1 != 0) & 1 != 0
    }

    holds!(f1_test, f2_test, f3_test, top => [Verilog]);
};

/// `various/json_escape_chars.ys`, the design `foo`: no port, its `src`
/// attribute holding the escapes `\042 \057 \134 \010 \014 \012 \015 \011
/// \025 \033`. `write_json`, `read_json` twice and `write_rtlil` keep the
/// escapes: the design holds.
const _: () = {
    #[inline(never)]
    fn foo() {}

    holds!(foo => [Verilog]);
};

/// `various/json_netnames_signed.ys`, the design `top` of
/// `various/json_netnames_signed.v`: the signed 16-bit `t = a` and `y = t`
/// over 32 bits, extended with the sign of `t`. The round trip through
/// `write_json` and `read_json` keeps `t` signed: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16) -> u32 {
        let t = a;
        low(sext(u64::from(t), 16), 32) as u32
    }

    holds!(top => [Verilog]);
};

/// `various/json_param_defaults.ys`, the design `json_param_defaults` of
/// `various/json_param_defaults.v` under `read_verilog -sv`, of `WIDTH = 8`
/// and `SIGNED = 1`: `y_int = a << SIGNED` and `y = y_int`. The round trip
/// through `write_json`, `read_json` and `write_verilog -defaultparams` writes
/// `parameter WIDTH = 32'd8` and `parameter SIGNED = 32'd1`: the design
/// holds.
const _: () = {
    const SIGNED: u32 = 1;

    #[inline(never)]
    fn json_param_defaults(a: u8) -> u8 {
        a << SIGNED
    }

    holds!(json_param_defaults => [Verilog]);
};

/// `various/rtlil_signed_attribute.ys` and `various/rtlil_z_bits.ys`, the
/// RTLIL designs `test`: the 3-bit `a = 3'001` under the signed attribute
/// `bottom_bound 3's101`, and the 1-bit `a = 1'z`, which reads zero.
/// `write_rtlil` keeps `3's101` and `1'z`: each design holds.
const _: () = {
    #[inline(never)]
    fn test() -> u8 {
        0b001
    }

    #[inline(never)]
    fn test_z() -> bool {
        false
    }

    holds!(test, test_z => [Verilog]);
};

/// `various/write_gzip.ys` and `various/gzip_verilog.ys`, the designs `top`:
/// `y = !a`, written through `write_verilog write_gzip.v.gz` and read back,
/// and `q = 1'b1` of `gzip_verilog.v.gz`. `select -assert-any top` finds each:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn top_gzip() -> bool {
        true
    }

    holds!(top, top_gzip => [Verilog]);
};

/// `various/write_verilog_sv_reset.ys`, the design `m`: `q <= d` on `posedge
/// c`. `write_verilog -sv` and `write_verilog` write it, and `read_verilog`
/// reads the second back: the design holds.
const _: () = {
    #[inline(never)]
    fn m(d: bool) -> bool {
        d
    }

    holds!(m => [Verilog]);
};

/// `various/design.ys`, the designs `wb` and `top`, each `o = ~i`, beside
/// the empty `(* blackbox *)` `bb`. `design -stash gate` and `design -import
/// gate -as gate` carry them over: the design holds.
const _: () = {
    #[inline(never)]
    fn wb(i: bool) -> bool {
        !i
    }

    #[inline(never)]
    fn top(i: bool) -> bool {
        !i
    }

    holds!(wb, top => [Verilog]);
};

/// `various/design1.ys` and `various/design2.ys`, the design `top`: `o = i`.
/// `design -stash foo` and `design -delete foo` run, and the second `design
/// -delete foo` and `design -load foo` end with `No saved design 'foo'
/// found!`, an error of the command the scripts expect: the design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> bool {
        i
    }

    holds!(top => [Verilog]);
};

/// `various/design_equal_pass.ys` and `various/design_equal_fail.ys`, the
/// RTLIL designs `top` and `top_renamed`, each `y = a`. `design_equal` finds
/// `top` equal to its saved copies, and ends with `Second design missing
/// module top_renamed` against the renamed copy, as the script expects: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn top_renamed(a: bool) -> bool {
        a
    }

    holds!(top, top_renamed => [Verilog]);
};

/// `various/design_equal_pools.ys` and `various/design_equal_pools_fail.ys`,
/// the RTLIL designs: `zz_top_mod`, whose `$and` `zz_the_gate` answers
/// `zz_out_gamma = zz_in_alpha & zz_in_beta`, read once beside the deleted
/// `zz_filler`; and `top` answering `renamed = a` and `other = a`.
/// `design_equal` finds the two `zz_top_mod` equal, and ends with `Module top
/// missing wire other in second design`, as the script expects: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn zz_top_mod(zz_in_alpha: bool, zz_in_beta: bool) -> bool {
        zz_in_alpha & zz_in_beta
    }

    #[inline(never)]
    fn top(a: bool) -> bool {
        a
    }

    holds!(zz_top_mod, top => [Verilog]);
};

/// `various/stat.ys`, the first RTLIL design `top`: the liberty cell `sub` of
/// type `sg13g2_and2_1` over `A` and `1'0` answers `Y`, an argument of the
/// body. `stat -liberty` over `sg13g2_stdcell_typ_1p20V_25C.lib` reports
/// `Chip area for module '\top': 9.072000`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, sub_y: bool) -> bool {
        let _ = a;
        sub_y
    }

    holds!(top => [Verilog]);
};

/// `various/stat.ys` and `various/stat_hierarchy.ys`, the RTLIL design `top`
/// of the cells `sub1` and `sub2` of `sg13g2_and2_1` and the instances
/// `sequential` and `sequential1` of `child`, whose `sg13g2_dfrbp_1` cell
/// `sequential_ff` answers `Y` and `N`; the four drivers of `Y` resolve, and
/// the two of `N`. `stat -liberty -top \top` reports `Chip area for top module
/// '\top': 112.492800` with 94.348800 for sequential elements, and with
/// `-hierarchy` the rows the script expects: the design holds.
const _: () = {
    #[inline(never)]
    fn child(
        a: bool,
        b: bool,
        r: bool,
        (q, q_n): (bool, bool),
    ) -> (bool, bool) {
        let _ = (a, b, r);
        (q, q_n)
    }

    #[inline(never)]
    fn top(
        a: bool,
        (sub1, sub2): (bool, bool),
        ff: (bool, bool),
        ff1: (bool, bool),
    ) -> (bool, bool) {
        let sequential = child(a, false, false, ff);
        let sequential1 = child(a, false, false, ff1);
        (
            resolved(&[sub1, sequential.0, sequential1.0, sub2]),
            resolved(&[sequential.1, sequential1.1]),
        )
    }

    holds!(child => [Verilog]);
    holds!(top => [Verilog]);
};

/// `various/stat_high_level.ys` and `various/stat_high_level2.ys`, the RTLIL
/// designs `top`: the `$and` `sub1` answers `A & 1'0` and the `$xor` `sub2`
/// answers `A ^ 1'0`, and the instances `sequential` and `sequential1` of
/// `child`, whose `sg13g2_dfrbp_1` answers `Y` and `N` beside the `$xor`
/// `sub2` of `B ^ 1'0`, the `$reduce_xor` `sub3` of `10'0000000000` (and the
/// `$bmux` `bmux1` of `8'00000000` in the second), all driving `Y` together.
/// `stat -liberty ./stat_area_by_width.lib -top \top -hierarchy` reports
/// `Chip area for top module '\top': 66.000000` and `80.000000`: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn child(b: bool, (q, q_n): (bool, bool)) -> (bool, bool) {
        let _y1 = b ^ ZERO;
        let _y2 = false;
        (q, q_n)
    }

    #[inline(never)]
    fn top(a: bool, ff: (bool, bool), ff1: (bool, bool)) -> (bool, bool) {
        let sequential = child(false, ff);
        let sequential1 = child(false, ff1);
        (
            resolved(&[a & ZERO, sequential.0, sequential1.0, a ^ ZERO]),
            resolved(&[sequential.1, sequential1.1]),
        )
    }

    holds!(child => [Verilog]);
    holds!(top => [Verilog]);
};

/// `various/check.ys`, the first design `top` under `read -vlog2k`: the
/// 10-bit `prev_ripple`, initially 0, clocks `ripple`, and `ripple =
/// {ripple[8:0], a} ^ prev_ripple`, cyclic at the coarse grain alone, each bit
/// reading the bit below it; `x = ripple[9] + b` over 10 bits. `prep` and
/// `check -assert` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, prev_ripple: u16) -> (u16, u16) {
        let mut ripple = 0_u16;
        let mut carry = u16::from(a);
        let mut index = 0;
        while index < 10 {
            let bit = carry ^ (prev_ripple.checked_shr(index).unwrap_or(0) & 1);
            ripple |= bit.checked_shl(index).unwrap_or(0);
            carry = bit;
            index = index.wrapping_add(1);
        }
        let x = ((ripple >> 9) & 1).wrapping_add(u16::from(b));
        (ripple, x)
    }

    holds!(top => [Verilog]);
};

/// `various/check.ys`, the second design `top`: the memory `mem [255:0]` of
/// 8 bits takes `mem[i] = i * 371` for each `i` from 0 to 255 at its
/// initialization, `y`, initially 1, clocks `y <= mem[y]`, and `sideread_data
/// = mem[sideread_addr]`. `prep -rdff` leaves one `$mem_v2`, `memory_unpack`
/// two `$memrd_v2`, and `check -assert` passes on both: the design holds.
const _: () = {
    #[inline(never)]
    fn top(sideread_addr: u8, y: u8) -> (u8, u8) {
        let mut mem = [0_u8; 256];
        let mut i = 0_u32;
        while i < 256 {
            mem[i as usize] = i.wrapping_mul(371) as u8;
            i = i.wrapping_add(1);
        }
        (mem[usize::from(y)], mem[usize::from(sideread_addr)])
    }

    holds!(top => [Verilog]);
};

/// `various/check_2.ys`, the design `top`: as the first design of
/// `check.ys` with `ripple = {ripple[8:1], a, ripple[0]} ^ prev_ripple`, so
/// `ripple[0]` reads itself, a loop the body reads as one pass over the value
/// of the loop before it. `check -assert` warns `found logic loop in module
/// top:` and ends with `Found 1 problems in 'check -assert'`, a lint the script
/// asserts: the design takes the verdict of the flow of the Verilog lane, where
/// it holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, prev_ripple: u16, looped: u16) -> (u16, u16) {
        let shifted = (looped & 0x3FC) | (u16::from(a) << 1) | (looped & 1);
        let ripple = (shifted ^ prev_ripple) & 0x3FF;
        let x = ((ripple >> 9) & 1).wrapping_add(u16::from(b));
        (ripple, x)
    }

    holds!(top => [Verilog]);
};

/// `various/check_3.ys`, the design `pingpong`: the 4-bit memory `mem
/// [15:0]` takes `mem[i] = i * 371` at its initialization, and the
/// asynchronous reads `y1 = mem[{y2[3:2], x}]` and `y2 = mem[y1]` form a
/// loop through the memory ports, read as one pass over the value of `y2`
/// before it. `check -assert` ends with `Found N problems in 'check
/// -assert'`, a lint the script asserts: the design takes the verdict of the
/// flow of the Verilog lane, where it holds.
const _: () = {
    #[inline(never)]
    fn pingpong(x: u8, y2: u8) -> (u8, u8) {
        let mut mem = [0_u8; 16];
        let mut i = 0_u32;
        while i < 16 {
            mem[i as usize] = (i.wrapping_mul(371) & 0xF) as u8;
            i = i.wrapping_add(1);
        }
        let y1 = mem[usize::from((y2 & 0b1100) | (x & 0b11))];
        (y1, mem[usize::from(y1)])
    }

    holds!(pingpong => [Verilog]);
};

/// `various/check_4.ys`, the design `top`: the memory of `check_3.ys` and the
/// 4-bit `data`, which takes `4'hx`, zero, on `posedge arst` of `arst =
/// !data[0]` and `mem[addr]` on `posedge clk`, a loop through the
/// asynchronous reset. `proc`, `opt -keepdc`, `memory_dff` and `check
/// -assert` end with `Found N problems in 'check -assert'`, a lint the script
/// asserts: the design takes the verdict of the flow of the Verilog lane, where
/// it holds.
const _: () = {
    #[inline(never)]
    fn top(addr: u8, data: u8) -> u8 {
        let mut mem = [0_u8; 16];
        let mut i = 0_u32;
        while i < 16 {
            mem[i as usize] = (i.wrapping_mul(371) & 0xF) as u8;
            i = i.wrapping_add(1);
        }
        let arst = data & 1 == 0;
        if arst {
            0
        } else {
            mem[usize::from(addr & 0xF)]
        }
    }

    holds!(top => [Verilog]);
};

/// `various/check_nolatches.ys`, its first three designs `top`: the latch `if
/// (g) q = d` in `always @*` (`check -nolatches` warns `is a latch of type`),
/// the selection `q = g ? d : 1'b0` (`check -nolatches -assert` passes) and
/// the latch of `always_latch if (g) q <= d` (`check -nolatches -assert` and
/// `check -latchonly -assert` pass): each design holds.
const _: () = {
    #[inline(never)]
    fn latch(g: bool, d: bool, q: bool) -> bool {
        if g { d } else { q }
    }

    #[inline(never)]
    fn select(g: bool, d: bool) -> bool {
        if g { d } else { false }
    }

    #[inline(never)]
    fn always_latch(g: bool, d: bool, q: bool) -> bool {
        if g { d } else { q }
    }

    holds!(latch, select, always_latch => [Verilog]);
};

/// `various/check_nolatches.ys`, the fourth design `top`: the latch `if (g) q
/// = d` beside `y = u` of the undriven `u`, which reads zero. `check
/// -latchonly -assert` ends with `Found N problems in 'check -assert'`, a lint
/// the script asserts: the design takes the verdict of the flow of the Verilog
/// lane, where it holds.
const _: () = {
    #[inline(never)]
    fn top(g: bool, d: bool, q: bool) -> (bool, bool) {
        let u = false;
        (if g { d } else { q }, u)
    }

    holds!(top => [Verilog]);
};

/// `various/check_proc_driver_conflict.ys`, the first design `top`: `ff1`
/// clocks `q <= d` in `always_ff`, and `top` drives `q_inst` from the
/// instance `u0` and from its declaration `= 0`. `check` reports no problem
/// before `hierarchy -top top -check` and `multiple conflicting drivers for
/// top` after it, without `-assert`: the design holds.
const _: () = {
    #[inline(never)]
    fn ff1(d: bool) -> bool {
        d
    }

    #[inline(never)]
    fn top(d: bool, q: bool) -> bool {
        let _ = ff1(d);
        resolved(&[q, false])
    }

    holds!(ff1 => [Verilog]);
    holds!(top => [Verilog]);
};

/// `various/check_proc_driver_conflict.ys`, the second design `top`:
/// `q_inst`, initially 0, clocks `q_inst <= d` in `always_ff`, and `q =
/// q_inst`. `check` reports 0 problems: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, q_inst: bool) -> (bool, bool) {
        (d, q_inst)
    }

    holds!(top => [Verilog]);
};

/// `various/check_unknown_type.ys`, the RTLIL design `top`: the cell `u` of
/// the unknown type `$__UNKNOWN` over `A = a` answers `y`, an argument of the
/// body. `check` warns `Cell top.u has unknown internal type $__UNKNOWN`, and
/// `check -assert` ends with `Found 1 problems in 'check -assert'`. The flow
/// of the Verilog lane ends the cell at `hierarchy -check`, the first step
/// of `synth` (`neither a known internal cell type nor part of the design`),
/// as `various/hierarchy_unknown_type.ys` states. The original cell type
/// and its instance remain the structural requirement.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> u64 {
        let _ = a;
        ended()
    }

    breaks!(top => [Verilog]);
};

/// `various/constant_drive_conflict.ys`, its three designs `top`: `assign A =
/// 1` drives the input `A`, `Y = A`; the instance `some_buffer` of `buffer`
/// and `assign Y = 1` both drive `Y`; and the register `Q` clocks `Q <= A`
/// beside `assign Q = 1`, `Y = A`. `check` warns `Drivers conflicting with a
/// constant` and logs `Found and reported 1 problems.` for each, without
/// `-assert`: each design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> bool {
        resolved(&[a, true])
    }

    #[inline(never)]
    fn buffer(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn top_buffer(a: bool) -> bool {
        resolved(&[buffer(a), true])
    }

    #[inline(never)]
    fn top_register(a: bool, q: bool) -> (bool, bool) {
        let _ = resolved(&[q, true]);
        (a, a)
    }

    holds!(buffer => [Verilog]);
    holds!(top, top_buffer, top_register => [Verilog]);
};

/// `various/printattr.ys`, the design `mux2`: `s_n = ~s`, `t0 = s & a`, `t1 =
/// s_n & b` and `y = t0 | t1`. `printattrs` prints the `cells_not_processed`
/// and `src` attributes: the design holds.
const _: () = {
    #[inline(never)]
    fn mux2(a: bool, b: bool, s: bool) -> bool {
        let s_n = !s;
        let t0 = s & a;
        let t1 = s_n & b;
        t0 | t1
    }

    holds!(mux2 => [Verilog]);
};

/// `various/src.ys`, the design `top`: the wires `o` and `p` take `i` in
/// `always @*` (`o <= i`, `p = i`), and `read_verilog` warns `wire '\o' is
/// assigned in a block` and `wire '\p' is assigned in a block`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool) -> (bool, bool) {
        (i, i)
    }

    holds!(top => [Verilog]);
};

/// `various/ltp_select.ys`, the RTLIL designs: `first` answers `y = !mid` of
/// `mid = !a` and `short = !a`, `second` answers `y = !a`, and `direct`
/// answers `y = a`. `ltp -select` selects the longest path of each: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn first(a: bool) -> (bool, bool) {
        let mid = !a;
        (!mid, !a)
    }

    #[inline(never)]
    fn second(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn direct(a: bool) -> bool {
        a
    }

    holds!(first, second, direct => [Verilog]);
};

/// `various/script.ys`, the designs `top` and `other` under `read_verilog
/// -formal`: `top` instances `foo` twice and `winnie` once, unknown modules
/// without ports, beside the 1024-bit wires `_RUNME0` and `_RUNME1`, and
/// `other` holds `_DELETE`. `script -scriptwire` runs the commands of the
/// wires (`select -assert-count 2 t:foo`, `cd; delete c:bar`): the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top() {}

    #[inline(never)]
    fn other() {}

    holds!(top, other => [Verilog]);
};

/// `various/debugon.ys`, the design `top`: `y = a & b`. `debug -on`,
/// `hierarchy` and `debug -off` leave one `$and`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        a & b
    }

    holds!(top => [Verilog]);
};

/// `various/logger_nowarning.ys`, `various/logger_warning.ys` and
/// `various/logger_warn.ys`, the design `top(...)`: `assign b = w` over the
/// implicit nets `b` and `w`, no port. `logger -expect-no-warnings -nowarn`,
/// `logger -expect warning "is implicitly declared." 2` and `logger -warn` of
/// the frontend message pass: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let w = false;
        let _b = w;
    }

    holds!(top => [Verilog]);
};

/// `various/logger_error.ys`, the design `top(...)` of `logger_warning.ys`
/// under `logger -werror "is implicitly declared."`, which turns the warning
/// of each implicit net into the error that ends `read_verilog`, a failure
/// of the option of the script: the design takes the verdict of the flow of the
/// Verilog lane, where it holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let w = false;
        let _b = w;
    }

    holds!(top => [Verilog]);
};

/// `various/const_cmdline.ys` and `various/const_cmdline_nested.sh`
/// (YosysHQ/yosys issue 6009), the design `top`: `o = 8'hAA`. `setattr -set
/// foo 2'd7 t:*` warns `While parsing constant`, and `setattr -set foo
/// 8'00000101 t:*` ends with `Failed to parse constant`, a command error the
/// script expects, with the location of the script prefixed: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top() -> u8 {
        0xAA
    }

    holds!(top => [Verilog]);
};

/// `various/tcl_apis.ys` over `various/tcl_apis.v`, the designs `m` of
/// `PARAM = 0` and `top` of the attributes `foo="bar"` and `val=32'hffffffff`,
/// the wire `w` under `(* dont_touch *)` and the instance `inst` of `m` of
/// `PARAM` `-3`, no port in either. `tcl tcl_apis.tcl` reads them through the
/// Tcl interface: the design holds.
const _: () = {
    #[inline(never)]
    fn m() {}

    #[inline(never)]
    fn top() {
        m();
    }

    holds!(m, top => [Verilog]);
};

/// `various/bug4082.ys`, the design `top`: `assign a = b` of two wires, no
/// port. `delete w:a` runs through: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let b = false;
        let _a = b;
    }

    holds!(top => [Verilog]);
};

/// `various/bug4909.ys`, the RTLIL design `top`: the `$xnor` over `3'x` and
/// the undriven 4-bit wire answers `4'1111`, `wire4` its low three bits, the
/// process clocks `reg5 <= {wire4[2], wire4}` on `posedge` of the undriven
/// `$delete_wire$14`, and `y[4:0] = {reg5, 1'0}` of the 12-bit `y`. `prep`
/// and `splitcells` run through: the design holds.
const _: () = {
    #[inline(never)]
    fn top(reg5: u8) -> (u8, u16) {
        let (a, b) = (0_u8, 0_u8);
        let xnor = !(a ^ b) & 0xF;
        let wire4 = xnor & 0b111;
        let next = (((wire4 >> 2) & 1) << 3) | wire4;
        (next, u16::from(reg5 & 0xF) << 1)
    }

    holds!(top => [Verilog]);
};

/// `select/boxes.v` under `read_verilog -specify`, the design every script of
/// `select` but four reads: `top` answers `o = a & b`, the `(* blackbox *)`
/// `bb` keeps its body `o = a | b` and its `specify` path out of the netlist,
/// and the `(* whitebox *)` `wb` answers `o = a ^ b`.
/// `select/boxes_equals_name.ys`, `select/boxes_equals_operators.ys`,
/// `select/boxes_equals_pattern.ys`, `select/boxes_equals_wildcard.ys`,
/// `select/boxes_import.ys`, `select/boxes_no_equals_clean.ys`,
/// `select/boxes_no_equals.ys`, `select/boxes_setattr.ys`,
/// `select/boxes_stack.ys` and `select/internal_selects.ys` count the objects
/// each selection takes (4 in `top`, 9 in the boxes, 13 in all), `setattr`
/// and `wbflip` mark the boxes, `design -import read -as new_wb wb` ends with
/// `No top module found in source design.` as the script expects, and
/// `test_select` warns where the script expects: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        a & b
    }

    #[inline(never)]
    fn wb(a: bool, b: bool) -> bool {
        a ^ b
    }

    holds!(top, wb => [Verilog]);
};

/// `select/list_mod.ys`, the designs `top1` and `top2`, no port, each the
/// wire `w` under `(* foo *)` and `(* bar *)`; `select -list-mod a:foo %m`
/// lists `top1`. `select/unset.ys` and `select/unset2.ys`, the design `top`,
/// `o = i`; `select -unset foo` drops the selection, and `select -unset foo`
/// and `select -list @foo` then end with `Selection '\foo' does not exist!`
/// and `Selection @foo is not defined!`, the errors of the command the
/// scripts expect. `select/no_warn_assert.ys`,
/// `select/no_warn_prefixed_empty_select_arg.ys` and
/// `select/warn_empty_select_arg.ys` select over an empty design: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn top1() {}

    #[inline(never)]
    fn top2() {}

    #[inline(never)]
    fn top(i: bool) -> bool {
        i
    }

    holds!(top1, top2, top => [Verilog]);
};

/// `select/mod-attribute.ys`, the RTLIL designs `pdk_not`, the `$_NOT_` `Y =
/// !A`, `pdk_buf`, the `$_BUF_` `Y = A`, and `top`, `Y = !w` of `w = A`
/// through one of each. `cellmatch -derive_luts *` marks `pdk_buf` with `lut
/// = 2'b10` and `pdk_not` with `lut = 2'b01`: the design holds.
const _: () = {
    #[inline(never)]
    fn pdk_not(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn pdk_buf(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn top(a: bool) -> bool {
        let w = pdk_buf(a);
        pdk_not(w)
    }

    holds!(pdk_not, pdk_buf, top => [Verilog]);
};

/// `select/no_warn_prefixed_arg_memb.ys` over `examples/igloo2/example.v`,
/// the design `example` of `BITS = 8` and `LOG2DELAY = 22`: the 30-bit
/// `counter`, initially 0, takes `counter + SW1 + SW2 + 1` on `posedge clk`
/// and `outcnt <= counter >> LOG2DELAY`; `{LED1, LED2, LED3, LED4} = outcnt ^
/// (outcnt >> 1)`, `{AA, AB, AC, AD, AE, AF, AG} = ~(7'b 100_0000 >>
/// outcnt[6:4])` and `CA = outcnt[7]`; beside it `seg7enc` maps each digit to
/// its segments. `hierarchy`, `proc` and `select example/t:$add` run without
/// a warning: the design holds.
const _: () = {
    const BITS: u32 = 8;
    const LOG2DELAY: u32 = 22;
    const SEGMENTS: [u8; 16] = [
        0b0111111, 0b0000110, 0b1011011, 0b1001111, 0b1100110, 0b1101101,
        0b1111101, 0b0000111, 0b1111111, 0b1101111, 0b1110111, 0b1111100,
        0b0111001, 0b1011110, 0b1111001, 0b1110001,
    ];

    #[inline(never)]
    fn example(
        sw1: bool,
        sw2: bool,
        counter: u32,
        outcnt: u8,
    ) -> (u32, u8, u8, u8, bool) {
        let width = BITS + LOG2DELAY;
        let next = low(
            u64::from(counter)
                .wrapping_add(u64::from(sw1))
                .wrapping_add(u64::from(sw2))
                .wrapping_add(1),
            width,
        ) as u32;
        let next_outcnt = low(u64::from(counter) >> LOG2DELAY, BITS) as u8;
        let leds = (outcnt ^ (outcnt >> 1)) & 0xF;
        let shift = u32::from((outcnt >> 4) & 0b111);
        let segments = !0b100_0000_u8.checked_shr(shift).unwrap_or(0) & 0x7F;
        (next, next_outcnt, leds, segments, outcnt & 0x80 != 0)
    }

    #[inline(never)]
    fn seg7enc(dat: u8) -> u8 {
        !SEGMENTS[usize::from(dat & 0xF)] & 0x7F
    }

    holds!(example, seg7enc => [Verilog]);
};

/// `rtlil/bug1206.ys`, `rtlil/bug1206_overflow.ys`,
/// `rtlil/bug1206_wire_offset_overflow.ys`,
/// `rtlil/bug1206_wire_offset_negative_overflow.ys`,
/// `rtlil/bug1206_memory.ys`, `rtlil/bug1206_memory_overflow.ys`,
/// `rtlil/bug1206_memory_offset_overflow.ys`,
/// `rtlil/bug1206_memory_offset_negative_overflow.ys` and
/// `rtlil/bug1206_memory_size_overflow.ys`, the RTLIL designs `foo`: a wire
/// of width 1073741824 or 4294967396 or of offset `±4294967396`, and a
/// memory of width 1073741824 or 4294967396, of offset `±4294967396` or of
/// size 4294967396. `read_rtlil` ends each (`Wire width .* out of range`,
/// `Wire offset .* out of range`, `Memory width .* out of range`, `Memory
/// offset .* out of range`, `Memory size .* out of range`), the declaration
/// retaining its original width, offset and size fields: each design breaks.
const _: () = {
    #[inline(never)]
    fn wire_width() {
        let _bar = ended();
    }

    #[inline(never)]
    fn wire_offset() {
        let _bar = ended();
    }

    #[inline(never)]
    fn memory_width() {
        let _mem = ended();
    }

    #[inline(never)]
    fn memory_offset() {
        let _mem = ended();
    }

    #[inline(never)]
    fn memory_size() {
        let _mem = ended();
    }

    breaks!(
        wire_width, wire_offset, memory_width, memory_offset, memory_size
        => [Verilog]
    );
};

/// `rtlil/bug5424.ys`, the RTLIL design `meow`: the process `$cat` assigns
/// the 8-bit `nya = { mrrp purr } [7:0]` of the undriven output `mrrp`, which
/// reads zero. `select -assert-count 1 meow/$cat` finds the process: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn meow(purr: bool) -> u8 {
        let mrrp = 0_u8;
        let _nya = (mrrp << 1) | u8::from(purr);
        mrrp
    }

    holds!(meow => [Verilog]);
};

/// `rtlil/roundtrip-design.sh` and `rtlil/roundtrip-text.sh` over
/// `rtlil/everything.v` under `read_verilog -sv`: `alu` clocks `result`,
/// `CF`, `ZF` and `SF` from the 9-bit `tmp`, which takes `A + B` for
/// `ALU_OP_ADD`, `A - B` for `ALU_OP_SUB` and keeps its value otherwise;
/// `foo` answers `y = a + bb` of the undriven `bb`, which also drives the
/// input `b`; `set_param` answers `out = VALUE`, `4'bx` by default; and
/// `use_param` instances it with `$signed(1)`, `'1`, `1.1` and `1'b1`.
/// `design -push`, `design -pop`, `design -save`, `design -load`, `dump`,
/// `write_rtlil` and `read_rtlil` leave the RTLIL text the same: the design
/// holds.
const _: () = {
    const ALU_OP_ADD: u8 = 0b0000;
    const ALU_OP_SUB: u8 = 0b0001;

    #[inline(never)]
    fn alu(
        a: u8,
        b: u8,
        operation: u8,
        tmp: u16,
    ) -> (u16, u8, bool, bool, bool) {
        let tmp = match operation & 0xF {
            ALU_OP_ADD => u16::from(a).wrapping_add(u16::from(b)) & 0x1FF,
            ALU_OP_SUB => u16::from(a).wrapping_sub(u16::from(b)) & 0x1FF,
            _ => tmp,
        };
        (
            tmp,
            tmp as u8,
            tmp & 0x100 != 0,
            tmp & 0xFF == 0,
            tmp & 0x80 != 0,
        )
    }

    #[inline(never)]
    fn foo(a: u8, b: u8) -> u8 {
        let _ = b;
        let bb = 0_u8;
        a.wrapping_add(bb)
    }

    #[inline(never)]
    fn set_param<const VALUE: u8>() -> u8 {
        VALUE & 0xF
    }

    #[inline(never)]
    fn use_param() -> (u8, u8, u8, u8) {
        (
            set_param::<1>(),
            set_param::<0b1111>(),
            set_param::<1>(),
            set_param::<1>(),
        )
    }

    holds!(alu, foo, use_param => [Verilog]);
};

/// `rtlil/roundtrip-suffix.sh` over `rtlil/suffix-twines.il` and
/// `rtlil/suffix-chain.il`, and `rtlil/twines-forward-compat.sh`: the RTLIL
/// designs whose names a `twines` table spells, `tiny` answering
/// `everything.b = everything.a`, `chain` answering `home.repo.chain.out =
/// home.repo.chain.in`, and the modules `$pub@999999` and `$pub@5` of one
/// input. `write_rtlil`, `design -push`, `design -pop` and `opt_clean` keep
/// the text and resolve the names: each design holds.
const _: () = {
    #[inline(never)]
    fn tiny(everything_a: bool) -> bool {
        everything_a
    }

    #[inline(never)]
    fn chain(home_repo_chain_in: bool) -> bool {
        home_repo_chain_in
    }

    #[inline(never)]
    fn moved_static(a: bool) {
        let _ = a;
    }

    holds!(tiny, chain, moved_static => [Verilog]);
};

/// `blif/bug2729.ys`, the design `top`: the instance `my_cell` of the empty
/// module `cell`, whose 11-bit `O[5:-5]` stays undriven, takes the 11-bit `A`
/// on `I[2:12]` and drives `B`. `write_blif` and `read_blif -wideports` keep
/// both connections (`connect -assert -port _0_ I A`): the design holds.
const _: () = {
    #[inline(never)]
    fn cell(i: u16) -> u16 {
        let _ = i;
        0
    }

    #[inline(never)]
    fn top(a: u16) -> u16 {
        cell(a & 0x7FF)
    }

    holds!(cell, top => [Verilog]);
};

/// `blif/bug3374.ys` and `blif/bug3385.ys`, the BLIF designs `.model`
/// without a name and `test`, whose `.names` over the 31 inputs `w0` to `w30`
/// and `out` takes more than 12 signals. `read_blif` ends each (`Syntax error
/// in line 1!`, `Syntax error in line 4: names' input plane must have fewer
/// than 13 signals.`): each design breaks.
const _: () = {
    #[inline(never)]
    fn model() {
        ended();
    }

    #[inline(never)]
    fn test(w: u32) -> bool {
        let _ = w;
        ended() & 1 != 0
    }

    breaks!(model, test => [Verilog]);
};

/// `write_verilog/mixed_upto.sv`, the design `gold` that
/// `write_verilog/generate_mk.py` writes back as `gate` and proves equal
/// (`equiv_make gold gate equiv`, `equiv_induct`, `equiv_status -assert`):
/// on `posedge clk`, `out <= r` and `r <= in` of the upto `r [0:1]`, so `in[1]`
/// lands in `r[0]`: the design holds.
const _: () = {
    #[inline(never)]
    fn gold(r#in: u8, r: u8) -> (u8, u8) {
        (r#in & 0b11, r & 0b11)
    }

    holds!(gold => [Verilog]);
};

/// `bugpoint/mod_constraints.ys` and `bugpoint/failures.ys` over
/// `bugpoint/mods.il`: `m_a` answers `w_o = w_i`, `m_b` leaves `w_o`
/// undriven, and `top`, no port, chains `c_a` and `c_b` of `m_a` from `w_a`
/// over `w_b` to `w_c`, `c_c` of `m_b` back into `w_a`, and `c_d` of `m_b`
/// over `1'0`. `bugpoint` under `raise_error` minimizes the design to what
/// each constraint keeps, and its argument errors end the runs `failures.ys`
/// expects: the design holds.
const _: () = {
    #[inline(never)]
    fn m_a(w_i: bool) -> bool {
        w_i
    }

    #[inline(never)]
    fn m_b(w_i: bool) -> bool {
        let _ = w_i;
        false
    }

    #[inline(never)]
    fn top() {
        let w_a = m_b(false);
        let w_b = m_a(w_a);
        let w_c = m_a(w_b);
        let _ = (m_b(w_c), m_b(false));
    }

    holds!(m_a, m_b, top => [Verilog]);
};

/// `bugpoint/proc_constraints.ys` over `bugpoint/procs.il`, the RTLIL design
/// `ff_with_en_and_sync_reset`: the processes `proc_a` and `proc_b` clock
/// `q[0]` and `q[1]` on `posedge clock`, each clearing under `reset` and
/// taking its bit of `d` where `enable` holds. `bugpoint` keeps the
/// processes, assigns, updates and ports each constraint names: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn ff_with_en_and_sync_reset(
        reset: bool,
        enable: bool,
        d: u8,
        q: u8,
    ) -> u8 {
        if reset {
            0
        } else if enable {
            d & 0b11
        } else {
            q & 0b11
        }
    }

    holds!(ff_with_en_and_sync_reset => [Verilog]);
};

/// `bugpoint/raise_error.ys`, the designs `top`, `other` and `def`, no port,
/// under `(* raise_error=7 *)`, `(* raise_error="help me" *)` and `(*
/// raise_error *)`. `raise_error` and `bugpoint` reduce the design to the
/// module each run expects: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {}

    #[inline(never)]
    fn other() {}

    #[inline(never)]
    fn def() {}

    holds!(top, other, def => [Verilog]);
};

/// `sdc/alu_sub.ys`, `sdc/side-effects.sh` and `sdc/unknown-getter.sh` over
/// `sdc/alu_sub.v`: `adder` answers `y = a + b` over 8 bits, `alu` clocks
/// `result`, `CF`, `ZF` and `SF` from `tmp`, which takes `added` of its
/// instance `adder` for `ALU_OP_ADD`, `A - B` for `ALU_OP_SUB` and keeps its
/// value otherwise, and `wrapper` instances `alu`. `sdc -keep_hierarchy
/// alu_sub.sdc` and `flatten` flatten `adder` alone, and `sdc` runs the
/// side effects of `side-effects.sdc` and `get_foo.sdc`: the design holds.
const _: () = {
    const ALU_OP_ADD: u8 = 0b0000;
    const ALU_OP_SUB: u8 = 0b0001;

    #[inline(never)]
    fn adder(a: u8, b: u8) -> u8 {
        a.wrapping_add(b)
    }

    #[inline(never)]
    fn alu(
        a: u8,
        b: u8,
        operation: u8,
        tmp: u16,
    ) -> (u16, u8, bool, bool, bool) {
        let added = adder(a, b);
        let tmp = match operation & 0xF {
            ALU_OP_ADD => u16::from(added),
            ALU_OP_SUB => u16::from(a).wrapping_sub(u16::from(b)) & 0x1FF,
            _ => tmp,
        };
        (
            tmp,
            tmp as u8,
            tmp & 0x100 != 0,
            tmp & 0xFF == 0,
            tmp & 0x80 != 0,
        )
    }

    #[inline(never)]
    fn wrapper(a: u8, b: u8, op: u8, tmp: u16) -> (u16, u8) {
        let (tmp, result, _, _, _) = alu(a, b, op, tmp);
        (tmp, result)
    }

    holds!(adder, alu, wrapper => [Verilog]);
};

/// `rpc/exec.ys` with `rpc/frontend.py` and `rpc/design.v`, the design `top`:
/// the instance `inv` of `python_inv` of `width` 4, which `connect_rpc -exec
/// python3 frontend.py stdio` derives as the RTLIL `impl` of one `$neg`,
/// answers `o = -i` over 4 bits: the design holds.
const _: () = {
    #[inline(never)]
    fn r#impl(i: u8) -> u8 {
        i.wrapping_neg() & 0xF
    }

    #[inline(never)]
    fn top(i: u8) -> u8 {
        r#impl(i)
    }

    holds!(r#impl, top => [Verilog]);
};

/// `cxxrtl/test_unconnected_output.v`, the design `unconnected_output`: the
/// instance `bb` of the `(* cxxrtl_blackbox *)` `blackbox` drives `out` from
/// `out1`, an argument of the body, and leaves `out2` unconnected. `proc`,
/// `clean` and `write_cxxrtl` write C++ that compiles: the design holds.
const _: () = {
    #[inline(never)]
    fn unconnected_output(r#in: bool, out1: u8) -> bool {
        let _ = r#in;
        out1 & 1 != 0
    }

    holds!(unconnected_output => [Verilog]);
};

/// `aiger/and_.aag` (`aiger/and_.aig`), the AIGER design of the header
/// `aag 3 2 0 1 1`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn and_(i: [bool; 2]) -> [bool; 1] {
        let a3 = i[0] & i[1];
        [a3]
    }

    holds!(and_ => [Verilog]);
};

/// `aiger/and_to_bad_out.aag` (`aiger/and_to_bad_out.aig`), the AIGER design of
/// the header `aag 3 2 0 0 1 1 0 0 0`, each literal read as its variable and an
/// odd literal as its negation, the AND gates in the order of their operands, a
/// latch read as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn and_to_bad_out(i: [bool; 2]) -> [bool; 1] {
        let a3 = i[0] & i[1];
        [a3]
    }

    holds!(and_to_bad_out => [Verilog]);
};

/// `aiger/buffer.aag` (`aiger/buffer.aig`), the AIGER design of the header
/// `aag 1 1 0 1 0`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn buffer(i: [bool; 1]) -> [bool; 1] {
        [i[0]]
    }

    holds!(buffer => [Verilog]);
};

/// `aiger/cnt1.aag` (`aiger/cnt1.aig`), the AIGER design of the header
/// `aag 1 0 1 0 0 1`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn cnt1(l: [bool; 1]) -> ([bool; 1], [bool; 1]) {
        ([!l[0]], [l[0]])
    }

    holds!(cnt1 => [Verilog]);
};

/// `aiger/cnt1e.aag` (`aiger/cnt1e.aig`), the AIGER design of the header
/// `aag 5 1 1 0 3 1`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn cnt1e(i: [bool; 1], l: [bool; 1]) -> ([bool; 1], [bool; 1]) {
        let a3 = !l[0] & !i[0];
        let a4 = l[0] & i[0];
        let a5 = !a4 & !a3;
        ([a5], [l[0]])
    }

    holds!(cnt1e => [Verilog]);
};

/// `aiger/empty.aag` (`aiger/empty.aig`), the AIGER design of the header
/// `aag 0 0 0 0 0`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn empty() {}

    holds!(empty => [Verilog]);
};

/// `aiger/false.aag` (`aiger/false.aig`), the AIGER design of the header
/// `aag 0 0 0 1 0`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn r#false() -> [bool; 1] {
        [false]
    }

    holds!(r#false => [Verilog]);
};

/// `aiger/halfadder.aag` (`aiger/halfadder.aig`), the AIGER design of the
/// header `aag 7 2 0 2 3`, each literal read as its variable and an odd literal
/// as its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn halfadder(i: [bool; 2]) -> [bool; 2] {
        let a6 = i[0] & i[1];
        let a7 = !i[0] & !i[1];
        let a3 = !a6 & !a7;
        [a3, a6]
    }

    holds!(halfadder => [Verilog]);
};

/// `aiger/inverter.aag` (`aiger/inverter.aig`), the AIGER design of the header
/// `aag 1 1 0 1 0`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn inverter(i: [bool; 1]) -> [bool; 1] {
        [!i[0]]
    }

    holds!(inverter => [Verilog]);
};

/// `aiger/notcnt1.aag` (`aiger/notcnt1.aig`), the AIGER design of the header
/// `aag 1 0 1 0 0 1`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn notcnt1(l: [bool; 1]) -> ([bool; 1], [bool; 1]) {
        ([!l[0]], [!l[0]])
    }

    holds!(notcnt1 => [Verilog]);
};

/// `aiger/notcnt1e.aag` (`aiger/notcnt1e.aig`), the AIGER design of the header
/// `aag 5 1 1 0 3 1`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn notcnt1e(i: [bool; 1], l: [bool; 1]) -> ([bool; 1], [bool; 1]) {
        let a3 = !l[0] & !i[0];
        let a4 = l[0] & i[0];
        let a5 = !a4 & !a3;
        ([a5], [!l[0]])
    }

    holds!(notcnt1e => [Verilog]);
};

/// `aiger/or_.aag` (`aiger/or_.aig`), the AIGER design of the header
/// `aag 3 2 0 1 1`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn or_(i: [bool; 2]) -> [bool; 1] {
        let a3 = !i[0] & !i[1];
        [!a3]
    }

    holds!(or_ => [Verilog]);
};

/// `aiger/symbols.aag` (`aiger/symbols.aig`), the AIGER design of the header
/// `aag 2 1 1 1 0`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn symbols(i: [bool; 1], l: [bool; 1]) -> ([bool; 1], [bool; 1]) {
        ([i[0]], [l[0]])
    }

    holds!(symbols => [Verilog]);
};

/// `aiger/toggle.aag` (`aiger/toggle.aig`), the AIGER design of the header
/// `aag 1 0 1 2 0`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn toggle(l: [bool; 1]) -> ([bool; 1], [bool; 2]) {
        ([!l[0]], [l[0], !l[0]])
    }

    holds!(toggle => [Verilog]);
};

/// `aiger/toggle-re.aag` (`aiger/toggle-re.aig`), the AIGER design of the
/// header `aag 7 2 1 2 4`, each literal read as its variable and an odd literal
/// as its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn toggle_re(i: [bool; 2], l: [bool; 1]) -> ([bool; 1], [bool; 2]) {
        let a6 = i[0] & l[0];
        let a7 = !i[0] & !l[0];
        let a5 = !a6 & !a7;
        let a4 = i[1] & a5;
        ([a4], [l[0], !l[0]])
    }

    holds!(toggle_re => [Verilog]);
};

/// `aiger/true.aag` (`aiger/true.aig`), the AIGER design of the header
/// `aag 0 0 0 1 0`, each literal read as its variable and an odd literal as
/// its negation, the AND gates in the order of their operands, a latch read
/// as a register and a bad-state property as one more answer.
/// `aiger/generate_mk.py` reads the `.aig` through ABC as `gold` and the
/// `.aag` through `read_aiger -clk_name clock` as `gate`, and `miter -equiv`
/// with `sat -verify -prove-asserts -seq 16` proves the two equal: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn r#true() -> [bool; 1] {
        [true]
    }

    holds!(r#true => [Verilog]);
};

/// `aiger/generate_mk.py`, its target `aigmap`: `test_cell -aigmap -w gate/ -n
/// 1 -s 1 all` writes one AIGER design of each cell type through the map
/// `aigmap` gives it, and `diff --brief gold gate` finds each equal to its
/// file of `aiger/gold` (`_add_00000.aag` to `__XOR__00000.aag`). Each design
/// reads as its AND gates under the name of its cell without `$`, a gate
/// cell under `gate_` and its name in lower case: each design holds.
const _: () = {
    #[inline(never)]
    fn add(i: [bool; 4]) -> [bool; 8] {
        let a5 = i[2] & i[0];
        let a6 = !i[2] & !i[0];
        let a7 = !a6 & !a5;
        let a8 = i[2] & i[0];
        let a9 = i[3] & i[1];
        let a10 = !i[3] & !i[1];
        let a11 = !a10 & !a9;
        let a12 = a11 & a8;
        let a13 = !a10 & !a9;
        let a14 = !a13 & !a5;
        let a15 = !a14 & !a12;
        let a16 = !a10 & a8;
        let a17 = !a16 & !a9;
        let a18 = !a17 & a11;
        let a19 = !a16 & !a9;
        let a20 = a19 & !a13;
        let a21 = !a20 & !a18;
        let a22 = !a17 & !a10;
        let a23 = !a22 & !a9;
        let a24 = !a23 & a11;
        let a25 = !a22 & !a9;
        let a26 = a25 & !a13;
        let a27 = !a26 & !a24;
        let a28 = !a23 & !a10;
        let a29 = !a28 & !a9;
        let a30 = !a29 & a11;
        let a31 = !a28 & !a9;
        let a32 = a31 & !a13;
        let a33 = !a32 & !a30;
        let a34 = !a29 & !a10;
        let a35 = !a34 & !a9;
        let a36 = !a35 & a11;
        let a37 = !a34 & !a9;
        let a38 = a37 & !a13;
        let a39 = !a38 & !a36;
        let a40 = !a35 & !a10;
        let a41 = !a40 & !a9;
        let a42 = !a41 & a11;
        let a43 = !a40 & !a9;
        let a44 = a43 & !a13;
        let a45 = !a44 & !a42;
        let a46 = !a41 & !a10;
        let a47 = !a46 & !a9;
        let a48 = !a47 & a11;
        let a49 = !a46 & !a9;
        let a50 = a49 & !a13;
        let a51 = !a50 & !a48;
        [a7, a15, a21, a27, a33, a39, a45, a51]
    }

    #[inline(never)]
    fn alu(i: [bool; 5]) -> [bool; 9] {
        let a6 = i[3] & i[2];
        let a7 = !i[3] & !i[2];
        let a8 = !a7 & !a6;
        let a9 = a8 & i[0];
        let a10 = !a7 & !a6;
        let a11 = !a10 & !i[0];
        let a12 = !a11 & i[4];
        let a13 = !a12 & !a9;
        let a14 = i[3] & i[1];
        let a15 = !i[3] & !i[1];
        let a16 = !a15 & !a13;
        let a17 = !a16 & !a14;
        let a18 = !a17 & i[3];
        let a19 = !a11 & !a9;
        let a20 = !a15 & !a14;
        let a21 = a19 & i[4];
        let a22 = !a11 & !a9;
        let a23 = !a22 & !i[4];
        let a24 = !a23 & !a21;
        let a25 = a20 & !a13;
        let a26 = !a15 & !a14;
        let a27 = !a12 & !a9;
        let a28 = a27 & !a26;
        let a29 = !a28 & !a25;
        let a30 = !a17 & i[3];
        let a31 = !a16 & !a14;
        let a32 = a31 & !i[3];
        let a33 = !a32 & !a30;
        [!a13, !a17, a18, a19, a20, i[3], a24, a29, a33]
    }

    #[inline(never)]
    fn and(i: [bool; 11]) -> [bool; 8] {
        let a12 = i[6] & i[0];
        let a13 = i[7] & i[1];
        let a14 = i[8] & i[2];
        let a15 = i[9] & i[3];
        let a16 = i[10] & i[4];
        let a17 = i[10] & i[5];
        [a12, a13, a14, a15, a16, a17, a17, a17]
    }

    #[inline(never)]
    fn gate_and(i: [bool; 2]) -> [bool; 1] {
        let a3 = i[1] & i[0];
        [a3]
    }

    #[inline(never)]
    fn gate_andnot(i: [bool; 2]) -> [bool; 1] {
        let a3 = !i[1] & i[0];
        [a3]
    }

    #[inline(never)]
    fn gate_aoi3(i: [bool; 3]) -> [bool; 1] {
        let a4 = i[1] & i[0];
        let a5 = !a4 & !i[2];
        [a5]
    }

    #[inline(never)]
    fn gate_aoi4(i: [bool; 4]) -> [bool; 1] {
        let a5 = i[1] & i[0];
        let a6 = i[3] & i[2];
        let a7 = !a6 & !a5;
        [a7]
    }

    #[inline(never)]
    fn buf(i: [bool; 6]) -> [bool; 6] {
        [i[0], i[1], i[2], i[3], i[4], i[5]]
    }

    #[inline(never)]
    fn gate_buf(i: [bool; 1]) -> [bool; 1] {
        [i[0]]
    }

    #[inline(never)]
    fn eq(i: [bool; 11]) -> [bool; 5] {
        let a12 = i[4] & i[0];
        let a13 = !i[4] & !i[0];
        let a14 = !a13 & !a12;
        let a15 = i[5] & i[1];
        let a16 = !i[5] & !i[1];
        let a17 = !a16 & !a15;
        let a18 = !a17 & !a14;
        let a19 = i[6] & i[2];
        let a20 = !i[6] & !i[2];
        let a21 = !a20 & !a19;
        let a22 = !a21 & a18;
        let a23 = i[7] & i[3];
        let a24 = !i[7] & !i[3];
        let a25 = !a24 & !a23;
        let a26 = !a25 & a22;
        let a27 = i[8] & i[3];
        let a28 = !i[8] & !i[3];
        let a29 = !a28 & !a27;
        let a30 = !a29 & a26;
        let a31 = i[9] & i[3];
        let a32 = !i[9] & !i[3];
        let a33 = !a32 & !a31;
        let a34 = !a33 & a30;
        let a35 = i[10] & i[3];
        let a36 = !i[10] & !i[3];
        let a37 = !a36 & !a35;
        let a38 = !a37 & a34;
        [a38, false, false, false, false]
    }

    #[inline(never)]
    fn ge(i: [bool; 2]) -> [bool; 3] {
        let a3 = i[1] & !i[0];
        [!a3, false, false]
    }

    #[inline(never)]
    fn gt(i: [bool; 10]) -> [bool; 2] {
        let a11 = i[9] & !i[2];
        let a12 = !i[9] & i[2];
        let a13 = !a12 & !a11;
        let a14 = i[8] & !i[2];
        let a15 = i[7] & !i[2];
        let a16 = i[6] & !i[2];
        let a17 = i[5] & !i[2];
        let a18 = i[4] & !i[1];
        let a19 = !i[3] & i[0];
        let a20 = i[3] & !i[0];
        let a21 = !a20 & a19;
        let a22 = !i[4] & i[1];
        let a23 = !a22 & !a21;
        let a24 = !a23 & !a18;
        let a25 = !i[5] & i[2];
        let a26 = !a25 & !a24;
        let a27 = !a26 & !a17;
        let a28 = !i[6] & i[2];
        let a29 = !a28 & !a27;
        let a30 = !a29 & !a16;
        let a31 = !i[7] & i[2];
        let a32 = !a31 & !a30;
        let a33 = !a32 & !a15;
        let a34 = !i[8] & i[2];
        let a35 = !a34 & !a33;
        let a36 = !a35 & !a14;
        let a37 = !a36 & !a12;
        let a38 = !a37 & !a11;
        let a39 = !a38 & a13;
        let a40 = !a12 & !a11;
        let a41 = !a37 & !a11;
        let a42 = a41 & !a40;
        let a43 = !a42 & !a39;
        [a43, false]
    }

    #[inline(never)]
    fn le(i: [bool; 12]) -> [bool; 2] {
        let a13 = !i[11] & i[3];
        let a14 = i[11] & !i[3];
        let a15 = !a14 & !a13;
        let a16 = !i[10] & i[3];
        let a17 = !i[9] & i[3];
        let a18 = !i[8] & i[3];
        let a19 = !i[7] & i[3];
        let a20 = !i[6] & i[2];
        let a21 = !i[5] & i[1];
        let a22 = !i[4] & i[0];
        let a23 = i[5] & !i[1];
        let a24 = !a23 & a22;
        let a25 = !a24 & !a21;
        let a26 = i[6] & !i[2];
        let a27 = !a26 & !a25;
        let a28 = !a27 & !a20;
        let a29 = i[7] & !i[3];
        let a30 = !a29 & !a28;
        let a31 = !a30 & !a19;
        let a32 = i[8] & !i[3];
        let a33 = !a32 & !a31;
        let a34 = !a33 & !a18;
        let a35 = i[9] & !i[3];
        let a36 = !a35 & !a34;
        let a37 = !a36 & !a17;
        let a38 = i[10] & !i[3];
        let a39 = !a38 & !a37;
        let a40 = !a39 & !a16;
        let a41 = !a40 & !a14;
        let a42 = !a41 & !a13;
        let a43 = !a42 & a15;
        let a44 = !a14 & !a13;
        let a45 = !a41 & !a13;
        let a46 = a45 & !a44;
        let a47 = !a46 & !a43;
        [a47, false]
    }

    #[inline(never)]
    fn logic_and(i: [bool; 11]) -> [bool; 6] {
        let a12 = !i[1] & !i[0];
        let a13 = a12 & !i[2];
        let a14 = a13 & !i[3];
        let a15 = a14 & !i[4];
        let a16 = a15 & !i[5];
        let a17 = !i[7] & !i[6];
        let a18 = a17 & !i[8];
        let a19 = a18 & !i[9];
        let a20 = a19 & !i[10];
        let a21 = !a20 & !a16;
        [a21, false, false, false, false, false]
    }

    #[inline(never)]
    fn logic_not(i: [bool; 4]) -> [bool; 5] {
        let a5 = !i[1] & !i[0];
        let a6 = a5 & !i[2];
        let a7 = a6 & !i[3];
        [a7, false, false, false, false]
    }

    #[inline(never)]
    fn logic_or(i: [bool; 11]) -> [bool; 5] {
        let a12 = !i[1] & !i[0];
        let a13 = a12 & !i[2];
        let a14 = a13 & !i[3];
        let a15 = a14 & !i[4];
        let a16 = a15 & !i[5];
        let a17 = !i[7] & !i[6];
        let a18 = a17 & !i[8];
        let a19 = a18 & !i[9];
        let a20 = a19 & !i[10];
        let a21 = a20 & a16;
        [!a21, false, false, false, false]
    }

    #[inline(never)]
    fn lt(i: [bool; 9]) -> [bool; 6] {
        let a10 = !i[8] & i[4];
        let a11 = i[8] & !i[4];
        let a12 = !a11 & !a10;
        let a13 = !i[8] & i[3];
        let a14 = !i[7] & i[2];
        let a15 = !i[6] & i[1];
        let a16 = i[5] & !i[0];
        let a17 = !i[5] & i[0];
        let a18 = !a17 & a16;
        let a19 = i[6] & !i[1];
        let a20 = !a19 & !a18;
        let a21 = !a20 & !a15;
        let a22 = i[7] & !i[2];
        let a23 = !a22 & !a21;
        let a24 = !a23 & !a14;
        let a25 = i[8] & !i[3];
        let a26 = !a25 & !a24;
        let a27 = !a26 & !a13;
        let a28 = !a27 & !a11;
        let a29 = !a28 & !a10;
        let a30 = !a29 & a12;
        let a31 = !a11 & !a10;
        let a32 = !a28 & !a10;
        let a33 = a32 & !a31;
        let a34 = !a33 & !a30;
        [a34, false, false, false, false, false]
    }

    #[inline(never)]
    fn mux(i: [bool; 3]) -> [bool; 1] {
        let a4 = !i[2] & i[0];
        let a5 = i[2] & i[1];
        let a6 = !a5 & !a4;
        [!a6]
    }

    #[inline(never)]
    fn gate_mux(i: [bool; 3]) -> [bool; 1] {
        let a4 = !i[2] & i[0];
        let a5 = i[2] & i[1];
        let a6 = !a5 & !a4;
        [!a6]
    }

    #[inline(never)]
    fn gate_nand(i: [bool; 2]) -> [bool; 1] {
        let a3 = i[1] & i[0];
        [!a3]
    }

    #[inline(never)]
    fn ne(i: [bool; 10]) -> [bool; 8] {
        let a11 = i[5] & i[0];
        let a12 = !i[5] & !i[0];
        let a13 = !a12 & !a11;
        let a14 = i[6] & i[1];
        let a15 = !i[6] & !i[1];
        let a16 = !a15 & !a14;
        let a17 = !a16 & !a13;
        let a18 = i[7] & i[2];
        let a19 = !i[7] & !i[2];
        let a20 = !a19 & !a18;
        let a21 = !a20 & a17;
        let a22 = i[8] & i[3];
        let a23 = !i[8] & !i[3];
        let a24 = !a23 & !a22;
        let a25 = !a24 & a21;
        let a26 = i[9] & i[4];
        let a27 = !i[9] & !i[4];
        let a28 = !a27 & !a26;
        let a29 = !a28 & a25;
        [!a29, false, false, false, false, false, false, false]
    }

    #[inline(never)]
    fn gate_nmux(i: [bool; 3]) -> [bool; 1] {
        let a4 = !i[2] & i[0];
        let a5 = i[2] & i[1];
        let a6 = !a5 & !a4;
        [a6]
    }

    #[inline(never)]
    fn gate_nor(i: [bool; 2]) -> [bool; 1] {
        let a3 = !i[1] & !i[0];
        [a3]
    }

    #[inline(never)]
    fn not(i: [bool; 6]) -> [bool; 2] {
        [!i[0], !i[1]]
    }

    #[inline(never)]
    fn gate_not(i: [bool; 1]) -> [bool; 1] {
        [!i[0]]
    }

    #[inline(never)]
    fn gate_oai3(i: [bool; 3]) -> [bool; 1] {
        let a4 = !i[1] & !i[0];
        let a5 = !a4 & i[2];
        [!a5]
    }

    #[inline(never)]
    fn gate_oai4(i: [bool; 4]) -> [bool; 1] {
        let a5 = !i[1] & !i[0];
        let a6 = !i[3] & !i[2];
        let a7 = !a6 & !a5;
        [!a7]
    }

    #[inline(never)]
    fn or(i: [bool; 4]) -> [bool; 2] {
        let a5 = !i[1] & !i[0];
        let a6 = !i[2] & !i[0];
        [!a5, !a6]
    }

    #[inline(never)]
    fn gate_or(i: [bool; 2]) -> [bool; 1] {
        let a3 = !i[1] & !i[0];
        [!a3]
    }

    #[inline(never)]
    fn gate_ornot(i: [bool; 2]) -> [bool; 1] {
        let a3 = i[1] & !i[0];
        [!a3]
    }

    #[inline(never)]
    fn pos(i: [bool; 1]) -> [bool; 5] {
        [i[0], i[0], i[0], i[0], i[0]]
    }

    #[inline(never)]
    fn reduce_and(i: [bool; 1]) -> [bool; 3] {
        [i[0], false, false]
    }

    #[inline(never)]
    fn reduce_bool(i: [bool; 4]) -> [bool; 3] {
        let a5 = !i[1] & !i[0];
        let a6 = a5 & !i[2];
        let a7 = a6 & !i[3];
        [!a7, false, false]
    }

    #[inline(never)]
    fn reduce_or(i: [bool; 2]) -> [bool; 1] {
        let a3 = !i[1] & !i[0];
        [!a3]
    }

    #[inline(never)]
    fn reduce_xnor(i: [bool; 6]) -> [bool; 2] {
        let a7 = i[1] & i[0];
        let a8 = !i[1] & !i[0];
        let a9 = !a8 & !a7;
        let a10 = a9 & i[2];
        let a11 = !a8 & !a7;
        let a12 = !a11 & !i[2];
        let a13 = !a12 & !a10;
        let a14 = a13 & i[3];
        let a15 = !a12 & !a10;
        let a16 = !a15 & !i[3];
        let a17 = !a16 & !a14;
        let a18 = a17 & i[4];
        let a19 = !a16 & !a14;
        let a20 = !a19 & !i[4];
        let a21 = !a20 & !a18;
        let a22 = a21 & i[5];
        let a23 = !a20 & !a18;
        let a24 = !a23 & !i[5];
        let a25 = !a24 & !a22;
        [!a25, false]
    }

    #[inline(never)]
    fn reduce_xor(i: [bool; 2]) -> [bool; 1] {
        let a3 = i[1] & i[0];
        let a4 = !i[1] & !i[0];
        let a5 = !a4 & !a3;
        [a5]
    }

    #[inline(never)]
    fn sub(i: [bool; 13]) -> [bool; 1] {
        let a14 = !i[7] & i[0];
        let a15 = i[7] & !i[0];
        let a16 = !a15 & !a14;
        [!a16]
    }

    #[inline(never)]
    fn xnor(i: [bool; 4]) -> [bool; 4] {
        let a5 = i[2] & i[0];
        let a6 = !i[2] & !i[0];
        let a7 = !a6 & !a5;
        let a8 = i[3] & i[1];
        let a9 = !i[3] & !i[1];
        let a10 = !a9 & !a8;
        [!a7, !a10, !a10, !a10]
    }

    #[inline(never)]
    fn gate_xnor(i: [bool; 2]) -> [bool; 1] {
        let a3 = i[1] & i[0];
        let a4 = !i[1] & !i[0];
        let a5 = !a4 & !a3;
        [!a5]
    }

    #[inline(never)]
    fn xor(i: [bool; 5]) -> [bool; 1] {
        let a6 = i[3] & i[0];
        let a7 = !i[3] & !i[0];
        let a8 = !a7 & !a6;
        [a8]
    }

    #[inline(never)]
    fn gate_xor(i: [bool; 2]) -> [bool; 1] {
        let a3 = i[1] & i[0];
        let a4 = !i[1] & !i[0];
        let a5 = !a4 & !a3;
        [a5]
    }

    holds!(
        add, alu, and, gate_and, gate_andnot, gate_aoi3, gate_aoi4, buf, gate_buf, eq, ge, gt, le, logic_and, logic_not, logic_or, lt, mux, gate_mux, gate_nand, ne, gate_nmux, gate_nor, not, gate_not, gate_oai3, gate_oai4, or, gate_or, gate_ornot, pos, reduce_and, reduce_bool, reduce_or, reduce_xnor, reduce_xor, sub, xnor, gate_xnor, xor, gate_xor
        => [Verilog]
    );
};

/// `blif/gatesi.ys` over `blif/gatesi.blif`, the BLIF design `test` that
/// Yosys wrote through ABC: 434 gates of the types `AND`, `ANDNOT`, `MUX`,
/// `NAND`, `NOR`, `NOT`, `OR`, `ORNOT`, `XNOR` and `XOR` over the 8-bit
/// `in_a_var` and `in_b_var` and the 24 `DFF` cells clocked by `clk`, whose
/// outputs drive `out_var`; each `MUX` answers `S ? B : A`, the gates stand in
/// the order of their operands and each `DFF` reads as a register.
/// `read_blif` and `write_blif -gatesi` write the file back as
/// `blif/gatesi.blif.ok` holds it: the design holds.
const _: () = {
    #[inline(never)]
    fn test(
        in_a_var: [bool; 8],
        in_b_var: [bool; 8],
        q: [bool; 24],
    ) -> ([bool; 24], [bool; 8]) {
        let n0 = q[8] | !in_a_var[0];
        let n1 = in_a_var[0] | !q[8];
        let n2 = !(q[8] ^ in_a_var[0]);
        let n3 = !(in_b_var[0] & n2);
        let n4 = in_b_var[0] ^ n2;
        let n5 = !(n0 & n3);
        let n6 = !(q[8] | q[9]);
        let n7 = q[8] & q[9];
        let n8 = q[8] ^ q[9];
        let n9 = !n8;
        let n10 = q[10] & n7;
        let n11 = q[11] & n10;
        let n12 = q[12] & n11;
        let n13 = q[13] & n12;
        let n14 = q[14] & n13;
        let n15 = !(q[14] ^ n13);
        let n16 = !n15;
        let n17 = q[15] & n14;
        let n18 = !(q[15] ^ n14);
        let n19 = q[13] & !n12;
        let n20 = !(q[13] ^ n12);
        let n21 = !(q[11] | q[12]);
        let n22 = n6 & n21;
        let n23 = n22 & !q[10];
        let n24 = n20 & n23;
        let n25 = !(n18 & n24);
        let n26 = n16 | n25;
        let n27 = n9 & n26;
        let n28 = n27 | !in_a_var[1];
        let n29 = !(in_a_var[1] ^ n27);
        let n30 = !(in_b_var[1] & n29);
        let n31 = !(in_b_var[1] ^ n29);
        let n32 = n5 & !n31;
        let n33 = n28 & n30;
        let n34 = !(q[10] ^ n7);
        let n35 = n26 & n34;
        let n36 = n35 | !in_a_var[2];
        let n37 = !(in_a_var[2] ^ n35);
        let n38 = !(in_b_var[2] & n37);
        let n39 = !(in_b_var[2] ^ n37);
        let n40 = n33 | n39;
        let n41 = n33 ^ n39;
        let n42 = !(n32 & n41);
        let n43 = n32 ^ n41;
        let n44 = !(n40 & n42);
        let n45 = n36 & n38;
        let n46 = !(q[11] ^ n10);
        let n47 = n26 & n46;
        let n48 = n47 | !in_a_var[3];
        let n49 = !(in_a_var[3] ^ n47);
        let n50 = !(in_b_var[3] & n49);
        let n51 = !(in_b_var[3] ^ n49);
        let n52 = n45 | n51;
        let n53 = n45 ^ n51;
        let n54 = !(n44 & n53);
        let n55 = n44 ^ n53;
        let n56 = !(n52 & n54);
        let n57 = n48 & n50;
        let n58 = !(q[12] ^ n11);
        let n59 = n26 & n58;
        let n60 = n59 | !in_a_var[4];
        let n61 = !(in_a_var[4] ^ n59);
        let n62 = !(in_b_var[4] & n61);
        let n63 = !(in_b_var[4] ^ n61);
        let n64 = n57 | n63;
        let n65 = n57 ^ n63;
        let n66 = !(n56 & n65);
        let n67 = n56 ^ n65;
        let n68 = n64 & n66;
        let n69 = n60 & n62;
        let n70 = n20 & n26;
        let n71 = n70 | !in_a_var[5];
        let n72 = !(in_a_var[5] ^ n70);
        let n73 = !(in_b_var[5] & n72);
        let n74 = !(in_b_var[5] ^ n72);
        let n75 = n69 | n74;
        let n76 = !(n69 & n74);
        let n77 = n69 ^ n74;
        let n78 = !(n68 ^ n77);
        let n79 = n71 & n73;
        let n80 = n15 & n25;
        let n81 = n80 | !in_a_var[6];
        let n82 = !(in_a_var[6] ^ n80);
        let n83 = !(in_b_var[6] & n82);
        let n84 = !(in_b_var[6] ^ n82);
        let n85 = n79 | n84;
        let n86 = n79 ^ n84;
        let n87 = !(n68 & n75);
        let n88 = n76 & n87;
        let n89 = !(n86 & n88);
        let n90 = n86 ^ n88;
        let n91 = n85 & n89;
        let n92 = n81 & n83;
        let n93 = n18 & n26;
        let n94 = !(in_b_var[7] | in_a_var[7]);
        let n95 = in_b_var[7] ^ in_a_var[7];
        let n96 = !(n93 ^ n95);
        let n97 = !(n92 ^ n96);
        let n98 = !(n91 ^ n97);
        let n99 = !(n5 ^ n31);
        let n100 = !(q[8] & q[16]);
        let n101 = q[16] & !n34;
        let n102 = q[17] & !n7;
        let n103 = q[17] & n8;
        let n104 = n103 | !q[8];
        let n105 = q[18] & n104;
        let n106 = q[9] & !q[8];
        let n107 = q[18] & !q[8];
        let n108 = !(n103 ^ n107);
        let n109 = if q[18] { n108 } else { n103 };
        let n110 = q[16] | !q[8];
        let n111 = n102 & n110;
        let n112 = n109 & n111;
        let n113 = n109 ^ n111;
        let n114 = n101 & n113;
        let n115 = q[16] & !n46;
        let n116 = q[17] & !n34;
        let n117 = q[17] & !n46;
        let n118 = n101 & n117;
        let n119 = n115 ^ n116;
        let n120 = !(q[18] & n8);
        let n121 = q[8] & q[19];
        let n122 = !(q[8] & n120);
        let n123 = !(n120 ^ n121);
        let n124 = !(n105 & n123);
        let n125 = n105 ^ n123;
        let n126 = !(n119 & n125);
        let n127 = n119 ^ n125;
        let n128 = !(n114 & n127);
        let n129 = n114 ^ n127;
        let n130 = !(n112 & n129);
        let n131 = !(n128 & n130);
        let n132 = q[16] & !n58;
        let n133 = q[17] & !n58;
        let n134 = !(n115 & n133);
        let n135 = n117 ^ n132;
        let n136 = q[18] & !n34;
        let n137 = !(n135 & n136);
        let n138 = n135 ^ n136;
        let n139 = q[19] & n122;
        let n140 = !(q[19] & n8);
        let n141 = !(q[8] & n140);
        let n142 = q[20] & n141;
        let n143 = !(q[19] & n106);
        let n144 = !(n142 & n143);
        let n145 = q[20] | !n140;
        let n146 = n144 & n145;
        let n147 = !(n118 & n146);
        let n148 = n118 ^ n146;
        let n149 = !(n139 & n148);
        let n150 = n139 ^ n148;
        let n151 = n138 & n150;
        let n152 = n138 ^ n150;
        let n153 = !(n124 & n126);
        let n154 = n152 & n153;
        let n155 = n152 ^ n153;
        let n156 = n131 & n155;
        let n157 = q[16] & !n20;
        let n158 = q[19] & !n34;
        let n159 = q[18] & !n46;
        let n160 = q[18] & !n58;
        let n161 = !(n117 & n160);
        let n162 = n133 ^ n159;
        let n163 = !(n158 & n162);
        let n164 = n158 ^ n162;
        let n165 = n157 & n164;
        let n166 = n157 ^ n164;
        let n167 = !(q[20] & n8);
        let n168 = !(q[8] & n167);
        let n169 = q[21] & n168;
        let n170 = !(q[20] & n106);
        let n171 = !(n169 & n170);
        let n172 = q[21] | !n167;
        let n173 = n171 & n172;
        let n174 = !(n134 & n137);
        let n175 = !(n173 & n174);
        let n176 = n173 ^ n174;
        let n177 = !(n142 & n176);
        let n178 = n142 ^ n176;
        let n179 = n166 & n178;
        let n180 = n166 ^ n178;
        let n181 = !(n151 & n180);
        let n182 = n151 ^ n180;
        let n183 = !(n147 & n149);
        let n184 = !(n182 & n183);
        let n185 = n182 ^ n183;
        let n186 = n154 & n185;
        let n187 = n154 ^ n185;
        let n188 = !(n156 & n187);
        let n189 = q[16] & n106;
        let n190 = !(q[16] & n106);
        let n191 = n101 ^ n113;
        let n192 = n189 & n191;
        let n193 = n112 ^ n129;
        let n194 = n192 & n193;
        let n195 = n131 ^ n155;
        let n196 = n194 & n195;
        let n197 = !(n187 & n196);
        let n198 = !(n156 ^ n187);
        let n199 = !(n188 & n197);
        let n200 = !(n181 & n184);
        let n201 = q[16] & !n15;
        let n202 = n20 | !q[17];
        let n203 = q[17] & !n15;
        let n204 = !(n157 & n203);
        let n205 = !(n201 ^ n202);
        let n206 = q[20] & !n34;
        let n207 = q[19] & !n46;
        let n208 = q[19] & !n58;
        let n209 = !(n159 & n208);
        let n210 = n160 ^ n207;
        let n211 = !(n206 & n210);
        let n212 = n206 ^ n210;
        let n213 = n205 & n212;
        let n214 = n205 ^ n212;
        let n215 = !(n165 & n214);
        let n216 = n165 ^ n214;
        let n217 = !(q[21] & n8);
        let n218 = !(q[8] & n217);
        let n219 = q[22] & n218;
        let n220 = !(q[21] & n106);
        let n221 = !(q[22] & n8);
        let n222 = !(n219 & n220);
        let n223 = q[22] | !n217;
        let n224 = n222 & n223;
        let n225 = !(n161 & n163);
        let n226 = !(n224 & n225);
        let n227 = n224 ^ n225;
        let n228 = !(n169 & n227);
        let n229 = n169 ^ n227;
        let n230 = !(n216 & n229);
        let n231 = n216 ^ n229;
        let n232 = !(n179 & n231);
        let n233 = n179 ^ n231;
        let n234 = !(n175 & n177);
        let n235 = !(n233 & n234);
        let n236 = n233 ^ n234;
        let n237 = !(n200 & n236);
        let n238 = n200 ^ n236;
        let n239 = !(n186 & n238);
        let n240 = n186 ^ n238;
        let n241 = !(n199 & n240);
        let n242 = !(n199 ^ n240);
        let n243 = !(n16 & n242);
        let n244 = n16 | n242;
        let n245 = n196 ^ n198;
        let n246 = !(n194 ^ n195);
        let n247 = n192 ^ n193;
        let n248 = !(n192 ^ n193);
        let n249 = !(n46 & n247);
        let n250 = n46 | n247;
        let n251 = !(n190 ^ n191);
        let n252 = !(q[8] & q[17]);
        let n253 = q[16] & !n7;
        let n254 = !(n252 ^ n253);
        let n255 = !(n9 & n254);
        let n256 = q[17] | n100;
        let n257 = !(n255 & n256);
        let n258 = n251 | n257;
        let n259 = !(n34 & n258);
        let n260 = !(n251 & n257);
        let n261 = !(n259 & n260);
        let n262 = !(n250 & n261);
        let n263 = !(n190 & n254);
        let n264 = !(n249 & n262);
        let n265 = n58 | !n246;
        let n266 = n246 | !n58;
        let n267 = !(n264 & n265);
        let n268 = !(n266 & n267);
        let n269 = !(n20 & n268);
        let n270 = !(n245 & n269);
        let n271 = n20 | n268;
        let n272 = n270 & n271;
        let n273 = !(n243 & n272);
        let n274 = n244 & n273;
        let n275 = !(n18 & n274);
        let n276 = in_b_var[5] | n245;
        let n277 = !(in_b_var[4] & n246);
        let n278 = in_b_var[4] | n246;
        let n279 = in_b_var[1] & n263;
        let n280 = in_b_var[3] | n248;
        let n281 = in_b_var[2] & !n251;
        let n282 = !(in_b_var[2] ^ n251);
        let n283 = !(in_b_var[3] & n248);
        let n284 = !(in_b_var[3] ^ n247);
        let n285 = n282 & n284;
        let n286 = !(n279 & n285);
        let n287 = !(n280 & n281);
        let n288 = n283 & n287;
        let n289 = n286 & n288;
        let n290 = in_b_var[0] & n100;
        let n291 = in_b_var[1] ^ n263;
        let n292 = n285 & n291;
        let n293 = !(n290 & n292);
        let n294 = !(n289 & n293);
        let n295 = !(n278 & n294);
        let n296 = !(n277 & n295);
        let n297 = !(n276 & n296);
        let n298 = !(in_b_var[6] & n242);
        let n299 = !(in_b_var[5] & n245);
        let n300 = n298 & n299;
        let n301 = !(n297 & n300);
        let n302 = n100 & n263;
        let n303 = n302 & !n251;
        let n304 = n248 & n303;
        let n305 = n246 & n304;
        let n306 = n245 & n305;
        let n307 = !(n242 & n306);
        let n308 = n239 & n241;
        let n309 = n232 & n235;
        let n310 = q[16] | n18;
        let n311 = n204 & n310;
        let n312 = !(n213 ^ n311);
        let n313 = !(n219 ^ n312);
        let n314 = q[18] & !n20;
        let n315 = q[21] & !n34;
        let n316 = q[20] & !n46;
        let n317 = !(n315 ^ n316);
        let n318 = !(n314 ^ n317);
        let n319 = n203 ^ n208;
        let n320 = !(n318 ^ n319);
        let n321 = !(n209 & n211);
        let n322 = q[23] & !q[8];
        let n323 = !(n221 ^ n322);
        let n324 = !(n18 ^ n323);
        let n325 = !(n321 ^ n324);
        let n326 = !(n320 ^ n325);
        let n327 = !(n313 ^ n326);
        let n328 = !(n226 & n228);
        let n329 = n215 & n230;
        let n330 = !(n328 ^ n329);
        let n331 = !(n327 ^ n330);
        let n332 = !(n309 ^ n331);
        let n333 = !(q[23] ^ n237);
        let n334 = !(n332 ^ n333);
        let n335 = !(n308 ^ n334);
        let n336 = in_b_var[6] | n242;
        let n337 = in_b_var[6] | !in_a_var[6];
        let n338 = in_a_var[5] | !in_b_var[5];
        let n339 = in_b_var[5] | !in_a_var[5];
        let n340 = in_b_var[4] | !in_a_var[4];
        let n341 = n339 & n340;
        let n342 = in_b_var[2] | !in_a_var[2];
        let n343 = in_b_var[3] | !in_a_var[3];
        let n344 = !(n342 & n343);
        let n345 = in_a_var[3] | !in_b_var[3];
        let n346 = !(n344 & n345);
        let n347 = in_a_var[2] | !in_b_var[2];
        let n348 = !(n345 & n347);
        let n349 = !(n344 | n348);
        let n350 = in_a_var[0] | !in_b_var[0];
        let n351 = in_a_var[1] | !in_b_var[1];
        let n352 = !(n350 & n351);
        let n353 = in_b_var[1] | !in_a_var[1];
        let n354 = !(n352 & n353);
        let n355 = !(n349 & n354);
        let n356 = !(n346 & n355);
        let n357 = in_a_var[4] | !in_b_var[4];
        let n358 = !(n356 & n357);
        let n359 = !(n341 & n358);
        let n360 = !(n338 & n359);
        let n361 = !(n337 & n360);
        let n362 = !(n337 & n338);
        let n363 = !(n352 | n362);
        let n364 = n341 & n363;
        let n365 = in_b_var[0] | !in_a_var[0];
        let n366 = n353 & n357;
        let n367 = n365 & n366;
        let n368 = n349 & n367;
        let n369 = !(n364 & n368);
        let n370 = in_a_var[6] | !in_b_var[6];
        let n371 = n94 & n370;
        let n372 = n369 & n371;
        let n373 = n361 & n372;
        let n374 = n336 & n373;
        let n375 = n335 & n374;
        let n376 = n307 & n375;
        let n377 = n301 & n376;
        let n378 = n275 & n377;
        let n379 = n100 & n378;
        let n380 = !(n100 ^ n378);
        let n381 = n17 | !q[8];
        let n382 = if n17 { n380 } else { q[8] };
        let n383 = q[9] | !n26;
        let n384 = !(n263 ^ n379);
        let n385 = if n17 { n384 } else { n383 };
        let n386 = q[10] | !n26;
        let n387 = n251 & !n302;
        let n388 = !(n251 ^ n302);
        let n389 = !(n378 & n388);
        let n390 = n378 | !n251;
        let n391 = n17 & n389;
        let n392 = !(n390 & n391);
        let n393 = n386 & n392;
        let n394 = q[11] | !n26;
        let n395 = n378 & n387;
        let n396 = n247 & n395;
        let n397 = !(n248 ^ n395);
        let n398 = if n17 { n397 } else { n394 };
        let n399 = q[12] | !n26;
        let n400 = n246 | !n396;
        let n401 = !(n246 ^ n396);
        let n402 = if n17 { n401 } else { n399 };
        let n403 = q[13] | !n26;
        let n404 = n245 | n400;
        let n405 = n245 ^ n400;
        let n406 = !(n17 & n405);
        let n407 = !(n403 & n406);
        let n408 = !(n242 & n404);
        let n409 = n242 | n404;
        let n410 = n17 & n409;
        let n411 = !(n408 & n410);
        let n412 = if n19 { n80 } else { n16 };
        let n413 = n17 | n412;
        let n414 = !(n411 & n413);
        let n415 = !(n335 & n410);
        let n416 = n80 & !n19;
        let n417 = !(n93 ^ n416);
        let n418 = n415 & n417;
        let n419 = n1 & n381;
        let n420 = !(in_a_var[1] & n17);
        let n421 = !(n27 & n420);
        let n422 = !(in_a_var[2] & n17);
        let n423 = !(n35 & n422);
        let n424 = !(in_a_var[3] & n17);
        let n425 = !(n47 & n424);
        let n426 = !(in_a_var[4] & n17);
        let n427 = !(n59 & n426);
        let n428 = !(in_a_var[5] & n17);
        let n429 = !(n70 & n428);
        let n430 = !(in_a_var[6] & n17);
        let n431 = !(n80 & n430);
        let n432 = !(in_a_var[7] & n17);
        let n433 = !(n93 & n432);
        (
            [
                n4, n99, n43, n55, n67, n78, n90, n98, n419, n421, n423, n425,
                n427, n429, n431, n433, n382, n385, n393, n398, n402, n407,
                n414, n418,
            ],
            [q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]],
        )
    }

    holds!(test => [Verilog]);
};

/// `aiger/io.ys`, the design `bad`: `out = {in, 1'b0}` over 2 bits.
/// `proc` and `write_aiger -vmap` write it: the design holds.
const _: () = {
    #[inline(never)]
    fn bad(r#in: bool) -> u8 {
        u8::from(r#in) << 1
    }

    holds!(bad => [Verilog]);
};

/// `verific/port_bus_order.ys`, the design `simple`: `result = I2 & I1` over
/// 4 bits, its ports in the order `I2`, `I1`, `result`. `verific -import
/// simple` and `write_verilog` keep that order (`!grep -qF
/// 'simple(I2, I1, result)'`): the design holds.
const _: () = {
    #[inline(never)]
    fn port_bus_order(i2: u8, i1: u8) -> u8 {
        i2 & i1 & 0xF
    }

    holds!(port_bus_order => [Verilog]);
};
