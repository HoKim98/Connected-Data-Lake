//! Technology: the cell libraries and technology mappings that carry a
//! design onto the cells of a target, each design the rows the machine
//! spells for the netlist before the mapping, which the mapping keeps.
//!
//! The family gathers, below `tests`:
//!
//! - `lut/lut.sh` over `lut/check_map.ys` and `lut/check_map_lut6.ys`: the
//!   design `top` of `lut/map_cmp.v` at its 16 points `CMP_VALUE=4'd0` to
//!   `CMP_VALUE=4'd15` (`map_cmp_0_eq` to `map_cmp_15_eq`), at its own
//!   `CMP_VALUE` (`map_cmp`) and at `LUT_WIDTH` 6 (`map_cmp_lut6`), and the
//!   designs `top` of `lut/map_and.v`, `lut/map_mux.v`, `lut/map_not.v`,
//!   `lut/map_or.v` and `lut/map_xor.v`.
//! - `liberty/generate_mk.py` over each library `liberty/*.lib` (`busdef`,
//!   `dff`, `idranges`, `issue3498_bad`, `non-ascii`, `normal`, `processdefs`,
//!   `retention`, `semicolextra`, `semicolmissing`, `unquoted`, `XNOR2X1`): the
//!   design `small` of `liberty/small.v` under each library and the cells of
//!   each `{lib}.verilogsim.ok`; `liberty/scl_cache.ys`: `small`;
//!   `liberty/read_liberty.ys`: `retention_cell` of `liberty/retention.lib` and
//!   its equivalence with `liberty/retention.lib.verilogsim.ok`;
//!   `liberty/options_test.ys`: the macro module and the 75 cells of
//!   `liberty/foundry_data/sg13g2_stdcell_typ_1p20V_25C.lib.filtered.gz`;
//!   `liberty/libcache.ys`, which reads `normal.lib` and `busdef.lib` alone,
//!   over the cells above.
//! - `simple_abc9/abc9.v`: `abc9_test001` to `abc9_test026`, `abc9_test030` to
//!   `abc9_test037`, `abc9_test007_sub`, `abc9_test008_sub`,
//!   `abc9_test012_sub`, `abc9_test024_sub`, `arbiter` and `MUXF7`; the designs
//!   of `simple` that `simple_abc9/generate_mk.py` copies and runs through
//!   `abc9 -lut 4` stand in their families.
//! - `techmap/abc9_init_private.ys`, `techmap/abc9-nonbox-loop-with-box.ys`,
//!   `techmap/abc9.ys`, `techmap/abc_liberty_constid_port_names.ys`,
//!   `techmap/abc_new_inout_pad.ys`, `techmap/abc_new.ys`,
//!   `techmap/abc_state.ys`, `techmap/abc_temp_dir_sanitization.ys`,
//!   `techmap/adff2dff.ys`, `techmap/autopurge.ys`, `techmap/bmuxmap_pmux.ys`,
//!   `techmap/booth.ys` (with `techmap/booth_map_script.ys_`),
//!   `techmap/bufnorm_inout_input.ys`, `techmap/bufnorm.ys`, `techmap/buf.ys`:
//!   every design of each script.
//! - `techmap/bug2183.ys`, `techmap/bug2321.ys`, `techmap/bug2332.ys`,
//!   `techmap/bug2759.ys`, `techmap/bug2972.ys`, `techmap/bug4349.ys`,
//!   `techmap/bug5495.sh` (`techmap/bug5495.v`, `techmap/bug5495.abc`),
//!   `techmap/bug5574.ys`, `techmap/cellmatch.ys`, `techmap/cellname.ys`,
//!   `techmap/cmp2lcu.ys`, `techmap/constmap.ys`, `techmap/dff2ff.ys`,
//!   `techmap/dffinit.ys`: every design of each script.
//! - `techmap/dfflegalize_adff.ys`, `techmap/dfflegalize_adff_init.ys`,
//!   `techmap/dfflegalize_adlatch.ys`, `techmap/dfflegalize_adlatch_init.ys`,
//!   `techmap/dfflegalize_aldff.ys`, `techmap/dfflegalize_aldff_init.ys`,
//!   `techmap/dfflegalize_dff.ys`, `techmap/dfflegalize_dff_init.ys`,
//!   `techmap/dfflegalize_dffsr.ys`, `techmap/dfflegalize_dffsr_init.ys`,
//!   `techmap/dfflegalize_dlatch.ys`, `techmap/dfflegalize_dlatch_init.ys`,
//!   `techmap/dfflegalize_dlatch_const.ys`,
//!   `techmap/dfflegalize_dlatch_emu.ys`, `techmap/dfflegalize_dlatchsr.ys`,
//!   `techmap/dfflegalize_dlatchsr_init.ys`, `techmap/dfflegalize_sr.ys`,
//!   `techmap/dfflegalize_sr_init.ys`, `techmap/dfflegalize_mince.ys`,
//!   `techmap/dfflegalize_minsrst.ys`, `techmap/dfflegalize_inv.ys`: every
//!   design of each script, over the fine cells of `simcells.v`.
//! - `techmap/dfflibmap_attributes.ys`, `techmap/dfflibmap.ys`,
//!   `techmap/dfflibmap_formal.ys`, `techmap/dfflibmap_noninv.ys`,
//!   `techmap/dfflibmap_proc_formal.ys`,
//!   `techmap/dfflibmap_resetval_clobber.ys`, `techmap/dfflibmap_wide.ys`
//!   (`sim/dff.v`): every design of each script, over the libraries
//!   `techmap/dfflibmap*.lib` and their models `techmap/dfflibmap-sim.v` and
//!   `techmap/dfflibmap_dffsr_mixedpol-sim.v`.
//! - `techmap/dlatchlibmap.ys`, `techmap/dlatchlibmap_formal.ys`,
//!   `techmap/dlatchlibmap_proc_formal.ys`, `techmap/dlatchlibmap_wide.ys`
//!   (`sim/dlatch.v`): every design of each script, over the libraries
//!   `techmap/dlatchlibmap*.lib` and their models.
//! - `techmap/dffunmap.ys`, `techmap/extractinv.ys`, `techmap/iopadmap.ys`:
//!   every design of each script.
//! - `techmap/lut2bmux.ys`, `techmap/lut2mux.ys`, `techmap/mcm.ys` (its seven
//!   designs, the two in comments left out), `techmap/module_not_derived.ys`,
//!   `techmap/mul2dsp_asymmetric.ys`, `techmap/pmux2mux.ys`,
//!   `techmap/shiftx2mux.ys`, `techmap/techmap_chtype.ys`,
//!   `techmap/techmap_replace.ys`: every design of each script.
//! - `techmap/wireinit.ys`, `techmap/xaiger2-5169.ys`,
//!   `techmap/xaiger2-keep-box.ys`, `techmap/zinit.ys` (its four designs):
//!   every design of each script.
//! - `techmap/aigmap.ys` (its three designs), `techmap/clkbufmap.ys`,
//!   `techmap/clockgate.tcl` (`techmap/clockgate.v`, `sim/sdffe.v`,
//!   `techmap/clockgate_bad.il`, `techmap/clockgate_wide.v`, over
//!   `techmap/clockgate*.lib`), `techmap/han-carlson.tcl`,
//!   `techmap/kogge-stone.tcl` and `techmap/sklansky.tcl` (`WIDTH` 1 to 16 over
//!   `techmap/lcu_refined.v`), `techmap/mem_simple_4x1_runtest.sh`
//!   (`techmap/mem_simple_4x1_uut.v`, `techmap/mem_simple_4x1_cells.v`,
//!   `techmap/mem_simple_4x1_map.v`), `techmap/recursive_runtest.sh`
//!   (`techmap/recursive.v`, `techmap/recursive_map.v`): every design of each
//!   script; the whole of `techmap` stands here.
//! - `abc_new/*.ys`: `box_no_input`, `box_no_output`, `bug2530`, `bug4291`,
//!   `bug4689`, `bug5220`, `bug5223`, `bug5445` (`abc_new/bug5445.lib`),
//!   `bug6179`, `classic_map`, `comb_equiv`, `duplicate_cell_libs`
//!   (`abc_new/dup_inv.lib`), `edge_cases`, `genlib_equiv`
//!   (`abc_new/cells.genlib`), `hier_check`, `init_attr`, `keep_wire`,
//!   `latch_boundary`, `mixed_cells_normal_lib`, `multiclk_equiv`,
//!   `paramod_equiv`, `partial_box_ports`, `scopeinfo`, `script_inline`,
//!   `selection`, `tribuf_boundary`, `twice`, `whitebox_equiv`,
//!   `whitebox_no_timing`, `wide_ports_equiv`; `abc_new/openroad/*.ys`:
//!   `cm_cases`, `dffrsn_equiv`, `dont_use`, `liberty_boxes_empty`,
//!   `liberty_boxes`, `macro_logic`, `remap_netlist`, `tie_box`, over
//!   `abc_new/openroad/cells_sim.v`; `abc_new/librelane`: the nine
//!   `abc_librelane_*.ys` of `abc_new/librelane/generate_mk.py`,
//!   `constr_delay.ys`, `read_liberty_lib.ys`, `script_file.ys`,
//!   `spm_dfflibmap_after.ys`, `spm_equiv.ys` and `spm_hier_equiv.ys` over
//!   `abc_new/librelane/spm.v`: every design of each script.
//! - `memlib/generate_mk.py`, each of its 466 tests `t_{name}.ys` under
//!   `autotest.sh` with the libraries `memlib/memlib_*.txt` and their models
//!   `memlib/memlib_*.v`: the templates `ASYNC`, `SYNC`, `LUT_INIT`,
//!   `RAM_9b1B`, `RAM_9b1B_init`, `SYNCCLOCK`, `MIXED_WRITE`, `TDP`,
//!   `SYNC_2CLK`, `SYNC_TRANS`, `SP_NO_CHANGE`, `SP_NEW`, `SP_OLD` and their
//!   `_BE` forms, `SP_INIT`, `SP_ARST`, `SP_SRST`, `SP_SRST_G`, `SYNC_ENABLE`,
//!   `ENABLES`, `GEOMETRIC`, `WIDE_SDP`, `WIDE_SP`, `WIDE_RW`, `QUAD_PORT`,
//!   `WIDE_READ`, `PRIORITY` and `ROM_CASE`, each test under the name the
//!   generator gives it, a name in mixed case read in snake case
//!   (`clock_a4_wANYrANYsFalse` reads `clock_a4_w_any_r_any_s_false`,
//!   `ram_18b2B` reads `ram_18b2b`).
//! - `bram/generate_mk.py` with `bram/run-single.sh`: the shape of the memories
//!   the generator writes from its seed, at its widest widths.
//! - `various/abc9.ys` (`various/abc9.v`), `various/barrier_abc9.ys`,
//!   `various/ice40_mince_abc9.ys`, `various/bug4865.ys`: every design of each
//!   script.
//!
//! A memory of the generators reads as an array of its words the caller
//! lends, `u64` words (`bool` for a memory of one bit per word) holding the
//! contents before the edge, which the body reads first and writes after,
//! the way the [`memory`](super::memory) family reads it; a read register
//! the process leaves alone on some paths stands as an argument beside the
//! inputs.
//!
//! Each script checks the mapping against the design before it
//! (`equiv_opt -assert`, `equiv_make` with `equiv_status -assert`, `miter
//! -equiv` with `sat -verify`) or the cells it leaves (`select -assert-count`,
//! `select -assert-none`), and every check passes: each design holds, except
//! where a block states the error Yosys ends with. A cell of a library reads
//! as the function the library gives it, and the output of a cell whose
//! module the design leaves out reads as an argument of the body, the value
//! that cell answers.
//!
//! A fine flip-flop, latch or set-reset cell of `simcells.v` reads as one
//! step of the `cell_*` function of its type: a clock of either edge reads
//! as the step itself, each other pin at the level its name gives it (`P`
//! acting at 1, `N` acting at 0), the reset winning over the set and the
//! enable, except in `$_SDFFCE_*`, whose enable gates the reset. The
//! outputs of a run of such cells read as an array of `bool`, bit 0 first,
//! and a module that gathers several instances answers the tuple of the
//! parts its instances drive, the lowest part first.

use super::*;

/// The six relations `<=`, `<`, `>=`, `>`, `==` and `!=` of `lhs` against
/// `rhs`, in the order `lut/map_cmp.v` lists them, over values that both
/// sides hold in a wider signed integer.
#[inline(always)]
fn related(lhs: i64, rhs: i64) -> [bool; 6] {
    [
        lhs <= rhs,
        lhs < rhs,
        lhs >= rhs,
        lhs > rhs,
        lhs == rhs,
        lhs != rhs,
    ]
}

/// The outputs `o1_*` to `o8_*` of `lut/map_cmp.v` at `LUT_WIDTH` `width`
/// and `CMP_VALUE` `cmp`: a comparison with one unsigned side compares the
/// two sides unsigned (`o1` to `o6`), and a comparison of two signed sides
/// compares them signed (`o7`, `o8`).
#[inline(always)]
fn outputs(a: u8, cmp: u8, width: u32) -> [[bool; 6]; 8] {
    let ua = low(u64::from(a), width).cast_signed();
    let uc = low(u64::from(cmp), width).cast_signed();
    let sa = sext(u64::from(a), width).cast_signed();
    let sc = sext(u64::from(cmp), width).cast_signed();
    [
        related(uc, ua),
        related(ua, uc),
        related(uc, ua),
        related(ua, uc),
        related(uc, ua),
        related(ua, uc),
        related(sc, sa),
        related(sa, sc),
    ]
}

/// `lut/lut.sh`, the design `top` of `lut/map_cmp.v` at `LUT_WIDTH` 4 under
/// `-D "CMP_VALUE=4'd${cmp}"` for `cmp` from 0 to 15 (`Running map_cmp.v
/// with CMP=4'd${cmp}..`, the log `map_cmp_${cmp}_eq.log`): 48 comparisons of
/// the 4-bit `a` against the constant. `check_map.ys` maps them through
/// `simplemap`, `techmap -D LUT_WIDTH=4 -map +/cmp2lut.v` and `techmap -map
/// +/gate2lut.v`, each under `equiv_opt -assert`, and leaves `$lut` cells
/// alone (`select -assert-count 0 t:* t:$lut %d`): each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro points($($name:ident => $cmp:literal),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(a: u8) -> [[bool; 6]; 8] {
                outputs(a, $cmp, 4)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    points!(
        map_cmp_0_eq => 0,
        map_cmp_1_eq => 1,
        map_cmp_2_eq => 2,
        map_cmp_3_eq => 3,
        map_cmp_4_eq => 4,
        map_cmp_5_eq => 5,
        map_cmp_6_eq => 6,
        map_cmp_7_eq => 7,
        map_cmp_8_eq => 8,
        map_cmp_9_eq => 9,
        map_cmp_10_eq => 10,
        map_cmp_11_eq => 11,
        map_cmp_12_eq => 12,
        map_cmp_13_eq => 13,
        map_cmp_14_eq => 14,
        map_cmp_15_eq => 15,
    );
};

/// `lut/lut.sh`, the design `top` of `lut/map_cmp.v` at its own `CMP_VALUE`
/// `{(LUT_WIDTH/2){2'b10}}`: under `check_map.ys` at `LUT_WIDTH` 4 the
/// constant reads `4'b1010` (`map_cmp`), and under `check_map_lut6.ys`, which
/// sets `chparam -set LUT_WIDTH 6 top` and maps with `-D LUT_WIDTH=6`, it
/// reads `6'b101010` (`map_cmp_lut6`). Every `equiv_opt -assert` passes and
/// the netlist keeps `$lut` cells alone: each design holds.
const _: () = {
    #[inline(never)]
    fn map_cmp(a: u8) -> [[bool; 6]; 8] {
        outputs(a, 0b1010, 4)
    }

    #[inline(never)]
    fn map_cmp_lut6(a: u8) -> [[bool; 6]; 8] {
        outputs(a, 0b101010, 6)
    }

    holds!(map_cmp, map_cmp_lut6 => [Verilog]);
};

/// `lut/lut.sh`, the designs `top` of `lut/map_and.v` (`y = a&b`),
/// `lut/map_mux.v` (`y = s?a:b`), `lut/map_not.v` (`y = ~a`),
/// `lut/map_or.v` (`y = a|b`) and `lut/map_xor.v` (`y = a^b`) under
/// `check_map.ys`: `techmap -map +/gate2lut.v` turns each gate into one
/// `$lut` under `equiv_opt -assert`: each design holds.
const _: () = {
    #[inline(never)]
    fn map_and(a: bool, b: bool) -> bool {
        a & b
    }

    #[inline(never)]
    fn map_mux(a: bool, b: bool, s: bool) -> bool {
        if s { a } else { b }
    }

    #[inline(never)]
    fn map_not(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn map_or(a: bool, b: bool) -> bool {
        a | b
    }

    #[inline(never)]
    fn map_xor(a: bool, b: bool) -> bool {
        a ^ b
    }

    holds!(map_and, map_mux, map_not, map_or, map_xor => [Verilog]);
};

/// `liberty/generate_mk.py`, the run of each library `liberty/*.lib`:
/// `read_verilog small.v; synth -top small; dfflibmap -info -liberty
/// {lib}` over the design `small` of `liberty/small.v`, the 8-bit `count`
/// that starts at 0 and takes `count + 1'b1` on `posedge clk`, and the runs
/// of `yosys-filterlib` whose output matches `{lib}.filtered.ok` and
/// `{lib}.verilogsim.ok`; `liberty/scl_cache.ys` synthesizes the same
/// design and maps it with `abc -liberty normal.lib` four times, once through
/// the merged SCL cache (`using cached merged SCL`), once with the cache off
/// (`SCL cache disabled, using liberty format`) and once more with it on.
/// Every run passes: each design holds.
const _: () = {
    #[inline(always)]
    fn small(count: u8) -> u8 {
        count.wrapping_add(1)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro runs($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(count: u8) -> u8 {
                small(count)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    runs!(
        busdef_lib,
        dff_lib,
        idranges_lib,
        issue3498_bad_lib,
        non_ascii_lib,
        normal_lib,
        processdefs_lib,
        retention_lib,
        semicolextra_lib,
        semicolmissing_lib,
        unquoted_lib,
        xnor2x1_lib,
        scl_cache,
    );
};

/// `liberty/normal.lib`, the cells `yosys-filterlib -verilogsim` writes into
/// `liberty/normal.lib.verilogsim.ok`: `inv` (`"A'"`), `tri_inv` (`Z =
/// (~A)`, `S` unread), `buffer`, `nand2`, `nor2`, `xor2` (`"(A *B') + (A' *
/// B)"`), `imux2` (`"( (A * S) + (B * S') )'"`), the flip-flop `dff` whose
/// `IQ` clears under `RESET` before it presets under `PRESET` and whose
/// `IQN` presets to 0 before it clears to 1, the latch `latch` open under
/// `G`, `aoi211` (`"((A * B) + C)'"`), `oai211` (`"((A + B) * C)'"`),
/// `halfadder` and `fulladder` (`CO = (((A&B)|(B&CI))|(CI&A))`, `Y =
/// ((A^B)^CI)`). The output matches the file: each cell holds.
const _: () = {
    #[inline(never)]
    fn inv(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn tri_inv(a: bool, _s: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn buffer(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn nand2(a: bool, b: bool) -> bool {
        !(a & b)
    }

    #[inline(never)]
    fn nor2(a: bool, b: bool) -> bool {
        !(a | b)
    }

    #[inline(never)]
    fn xor2(a: bool, b: bool) -> bool {
        (a & !b) | (!a & b)
    }

    #[inline(never)]
    fn imux2(a: bool, b: bool, s: bool) -> bool {
        !((a & s) | (b & !s))
    }

    #[inline(never)]
    fn dff(d: bool, reset: bool, preset: bool) -> (bool, bool) {
        let (iq_clear, iq_preset) = (reset, preset);
        let iq = if iq_clear {
            false
        } else if iq_preset {
            true
        } else {
            d
        };
        let iqn = if iq_preset {
            false
        } else if iq_clear {
            true
        } else {
            !d
        };
        (iq, iqn)
    }

    #[inline(never)]
    fn latch(d: bool, g: bool, (iq, iqn): (bool, bool)) -> (bool, bool) {
        if g { (d, !d) } else { (iq, iqn) }
    }

    #[inline(never)]
    fn aoi211(a: bool, b: bool, c: bool) -> bool {
        !((a & b) | c)
    }

    #[inline(never)]
    fn oai211(a: bool, b: bool, c: bool) -> bool {
        !((a | b) & c)
    }

    #[inline(never)]
    fn halfadder(a: bool, b: bool) -> (bool, bool) {
        (a & b, (a & !b) | (!a & b))
    }

    #[inline(never)]
    fn fulladder(a: bool, b: bool, ci: bool) -> (bool, bool) {
        (((a & b) | (b & ci)) | (ci & a), (a ^ b) ^ ci)
    }

    holds!(
        inv, tri_inv, buffer, nand2, nor2, xor2, imux2, dff, latch, aoi211,
        oai211, halfadder, fulladder
        => [Verilog]
    );
};

/// The cells of the other libraries, as `yosys-filterlib -verilogsim`
/// writes them into `{lib}.verilogsim.ok`: `SRAM` of `liberty/busdef.lib`,
/// one input `CE1` and no output; `dff` of `liberty/dff.lib`, `IQ <= D` on
/// `posedge CLK`; `bugbad` of `liberty/issue3498_bad.lib`, no port;
/// `buffer` of `liberty/non-ascii.lib`; `DFF` of `liberty/semicolextra.lib`,
/// whose output `Q` nothing drives; `fulladder` of
/// `liberty/semicolmissing.lib`; `dff1` and `dff2` of `liberty/unquoted.lib`,
/// `IQ <= (~D)`, and `dffe`, `IQ <= ((D&EN)|(IQ&(~EN)))` on `negedge CLK`;
/// `XNOR2X1` of `liberty/XNOR2X1.lib`, `"!(B&!A|!B&A)"`; and
/// `liberty/idranges.lib` and `liberty/processdefs.lib` write no cell. The
/// output matches each file: each cell holds.
const _: () = {
    #[inline(never)]
    fn sram(_ce1: bool) {}

    #[inline(never)]
    fn dff(d: bool) -> (bool, bool) {
        (d, !d)
    }

    #[inline(never)]
    fn bugbad() {}

    #[inline(never)]
    fn buffer(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn semicolextra_dff(d: bool) -> ((bool, bool), bool) {
        ((d, !d), false)
    }

    #[inline(never)]
    fn fulladder(a: bool, b: bool, ci: bool) -> (bool, bool) {
        (((a & b) | (b & ci)) | (ci & a), (a ^ b) ^ ci)
    }

    #[inline(never)]
    fn dff1(d: bool) -> (bool, bool) {
        (!d, !!d)
    }

    #[inline(never)]
    fn dff2(d: bool) -> (bool, bool) {
        (!d, !!d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, iq: bool) -> (bool, bool) {
        let next = (d & en) | (iq & !en);
        (next, !next)
    }

    #[inline(never)]
    fn xnor2x1(b: bool, a: bool) -> bool {
        !((b & !a) | (!b & a))
    }

    holds!(
        sram, dff, bugbad, buffer, semicolextra_dff, fulladder, dff1, dff2,
        dffe, xnor2x1
        => [Verilog]
    );
};

/// `liberty/read_liberty.ys`: `read_liberty retention.lib` builds
/// `retention_cell` from the library (`retention_cell_lib`) and `read_verilog
/// retention.lib.verilogsim` from the file `yosys-filterlib` writes
/// (`retention_cell_vlog`): the flip-flop `Q1` takes `((D&(~SE))|(SI&SE))`
/// on `posedge CK`, clears under `Q1_clear = (((~B2B)&(~Q2))|(~RD))` and
/// presets under `Q1_preset = ((~B2B)&Q2)`, `QN1` the complement with the
/// clear setting it to 1, and the latch `Q2` follows `Q1` under `B1`.
/// `async2sync`, `equiv_make`, `equiv_induct` and `equiv_status -assert`
/// prove the two cells equal: the design holds.
const _: () = {
    type State = (bool, bool, bool, bool);

    #[inline(always)]
    fn retention_cell(
        [b1, b2b, d, rd, se, si]: [bool; 6],
        (_q1, _qn1, q2, qn2): State,
    ) -> (State, bool) {
        let q1_clear = (!b2b & !q2) | !rd;
        let q1_preset = !b2b & q2;
        let data = (d & !se) | (si & se);
        let (next_q1, next_qn1) = if q1_clear {
            (false, true)
        } else if q1_preset {
            (true, false)
        } else {
            (data, !data)
        };
        let (next_q2, next_qn2) =
            if b1 { (next_q1, !next_q1) } else { (q2, qn2) };
        ((next_q1, next_qn1, next_q2, next_qn2), next_q1)
    }

    #[inline(never)]
    fn retention_cell_lib(inputs: [bool; 6], state: State) -> (State, bool) {
        retention_cell(inputs, state)
    }

    #[inline(never)]
    fn retention_cell_vlog(inputs: [bool; 6], state: State) -> (State, bool) {
        retention_cell(inputs, state)
    }

    #[inline(never)]
    fn equiv(inputs: [bool; 6], state: State) {
        asserted(
            retention_cell_lib(inputs, state)
                == retention_cell_vlog(inputs, state),
        );
    }

    holds!(retention_cell_lib, retention_cell_vlog, equiv => [Verilog]);
};

/// `liberty/options_test.ys`: the empty module
/// `RM_IHPSG13_1P_64x64_c2_bm_bist` beside the macro of
/// `foundry_data/RM_IHPSG13_1P_64x64_c2_bm_bist_typ_1p20V_25C.lib.filtered.gz`
/// read with `-lib -ignore_buses`, and the macro read with `-lib` alone,
/// whose blackbox carries `area=50489.1328` and the input `A_BIST_EN` of
/// `capacitance=0.00401111` (`select -assert-mod-count 1`, `select
/// -assert-any`): the design holds.
const _: () = {
    #[inline(never)]
    fn rm_ihpsg13_1p_64x64_c2_bm_bist() {}

    holds!(rm_ihpsg13_1p_64x64_c2_bm_bist => [Verilog]);
};

/// `liberty/options_test.ys`, the cells `read_liberty -wb -unit_delay
/// -ignore_miss_func` builds from
/// `foundry_data/sg13g2_stdcell_typ_1p20V_25C.lib.filtered.gz`: 75
/// whitebox cells, each output pin the `function` the library gives it, a
/// `ff` group a flip-flop on `clocked_on` with its `clear` and `preset`
/// (`sg13g2_sdfbbp_1` taking `clear_preset_var1 : "H"` and
/// `clear_preset_var2 : "L"` where both hold) and a `latch` group a latch
/// open under its `enable`; `sg13g2_lgcp_1`, `sg13g2_slgcp_1` and
/// `sg13g2_sighold` stay out (`missing function on output`). The unit arc
/// `A` to `Y` of `sg13g2_nand2_1` stands (`select -assert-any`) and
/// `sg13g2_sdfbbp_1` carries no arc from `D` (`select -assert-none`): each
/// cell holds.
const _: () = {
    type Ff = (bool, bool);

    #[inline(never)]
    fn sg13g2_a21o_1(a1: bool, a2: bool, b1: bool) -> bool {
        (a1 & a2) | b1
    }

    #[inline(never)]
    fn sg13g2_a21o_2(a1: bool, a2: bool, b1: bool) -> bool {
        (a1 & a2) | b1
    }

    #[inline(never)]
    fn sg13g2_a21oi_1(a1: bool, a2: bool, b1: bool) -> bool {
        !((a1 & a2) | b1)
    }

    #[inline(never)]
    fn sg13g2_a21oi_2(a1: bool, a2: bool, b1: bool) -> bool {
        !((a1 & a2) | b1)
    }

    #[inline(never)]
    fn sg13g2_a221oi_1([a1, a2, b1, b2, c1]: [bool; 5]) -> bool {
        !((a1 & a2) | (b1 & b2) | c1)
    }

    #[inline(never)]
    fn sg13g2_a22oi_1(a1: bool, a2: bool, b1: bool, b2: bool) -> bool {
        !((a1 & a2) | (b1 & b2))
    }

    #[inline(never)]
    fn sg13g2_and2_1(a: bool, b: bool) -> bool {
        a & b
    }

    #[inline(never)]
    fn sg13g2_and2_2(a: bool, b: bool) -> bool {
        a & b
    }

    #[inline(never)]
    fn sg13g2_and3_1(a: bool, b: bool, c: bool) -> bool {
        a & b & c
    }

    #[inline(never)]
    fn sg13g2_and3_2(a: bool, b: bool, c: bool) -> bool {
        a & b & c
    }

    #[inline(never)]
    fn sg13g2_and4_1(a: bool, b: bool, c: bool, d: bool) -> bool {
        a & b & c & d
    }

    #[inline(never)]
    fn sg13g2_and4_2(a: bool, b: bool, c: bool, d: bool) -> bool {
        a & b & c & d
    }

    #[inline(never)]
    fn sg13g2_antennanp(_a: bool) {}

    #[inline(never)]
    fn sg13g2_buf_1(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_buf_16(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_buf_2(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_buf_4(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_buf_8(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_decap_4() {}

    #[inline(never)]
    fn sg13g2_decap_8() {}

    #[inline(always)]
    fn cleared(d: bool, reset_b: bool) -> Ff {
        if !reset_b { (false, true) } else { (d, !d) }
    }

    #[inline(never)]
    fn sg13g2_dfrbp_1(d: bool, reset_b: bool) -> Ff {
        cleared(d, reset_b)
    }

    #[inline(never)]
    fn sg13g2_dfrbp_2(d: bool, reset_b: bool) -> Ff {
        cleared(d, reset_b)
    }

    #[inline(always)]
    fn latched(d: bool, enable: bool, reset_b: bool, held: Ff) -> Ff {
        if !reset_b {
            (false, true)
        } else if enable {
            (d, !d)
        } else {
            held
        }
    }

    #[inline(never)]
    fn sg13g2_dlhq_1(d: bool, gate: bool, held: Ff) -> Ff {
        latched(d, gate, true, held)
    }

    #[inline(never)]
    fn sg13g2_dlhr_1(d: bool, gate: bool, reset_b: bool, held: Ff) -> Ff {
        latched(d, gate, reset_b, held)
    }

    #[inline(never)]
    fn sg13g2_dlhrq_1(d: bool, gate: bool, reset_b: bool, held: Ff) -> Ff {
        latched(d, gate, reset_b, held)
    }

    #[inline(never)]
    fn sg13g2_dllr_1(d: bool, gate_n: bool, reset_b: bool, held: Ff) -> Ff {
        latched(d, !gate_n, reset_b, held)
    }

    #[inline(never)]
    fn sg13g2_dllrq_1(d: bool, gate_n: bool, reset_b: bool, held: Ff) -> Ff {
        latched(d, !gate_n, reset_b, held)
    }

    #[inline(never)]
    fn sg13g2_dlygate4sd1_1(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_dlygate4sd2_1(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_dlygate4sd3_1(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_ebufn_2(a: bool, _te_b: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_ebufn_4(a: bool, _te_b: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_ebufn_8(a: bool, _te_b: bool) -> bool {
        a
    }

    #[inline(never)]
    fn sg13g2_einvn_2(a: bool, _te_b: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn sg13g2_einvn_4(a: bool, _te_b: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn sg13g2_einvn_8(a: bool, _te_b: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn sg13g2_fill_1() {}

    #[inline(never)]
    fn sg13g2_fill_2() {}

    #[inline(never)]
    fn sg13g2_fill_4() {}

    #[inline(never)]
    fn sg13g2_fill_8() {}

    #[inline(never)]
    fn sg13g2_inv_1(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn sg13g2_inv_16(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn sg13g2_inv_2(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn sg13g2_inv_4(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn sg13g2_inv_8(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn sg13g2_mux2_1(a0: bool, a1: bool, s: bool) -> bool {
        (!s & a0) | (s & a1)
    }

    #[inline(never)]
    fn sg13g2_mux2_2(a0: bool, a1: bool, s: bool) -> bool {
        (!s & a0) | (s & a1)
    }

    #[inline(never)]
    fn sg13g2_mux4_1([a0, a1, a2, a3]: [bool; 4], s0: bool, s1: bool) -> bool {
        (a0 & (!s0 & !s1))
            | (a1 & (s0 & !s1))
            | (a2 & (!s0 & s1))
            | (a3 & (s0 & s1))
    }

    #[inline(never)]
    fn sg13g2_nand2_1(a: bool, b: bool) -> bool {
        !(a & b)
    }

    #[inline(never)]
    fn sg13g2_nand2_2(a: bool, b: bool) -> bool {
        !(a & b)
    }

    #[inline(never)]
    fn sg13g2_nand2b_1(a_n: bool, b: bool) -> bool {
        !(!a_n & b)
    }

    #[inline(never)]
    fn sg13g2_nand2b_2(a_n: bool, b: bool) -> bool {
        !(!a_n & b)
    }

    #[inline(never)]
    fn sg13g2_nand3_1(a: bool, b: bool, c: bool) -> bool {
        !(a & b & c)
    }

    #[inline(never)]
    fn sg13g2_nand3b_1(a_n: bool, b: bool, c: bool) -> bool {
        !(!a_n & b & c)
    }

    #[inline(never)]
    fn sg13g2_nand4_1(a: bool, b: bool, c: bool, d: bool) -> bool {
        !(a & b & c & d)
    }

    #[inline(never)]
    fn sg13g2_nor2_1(a: bool, b: bool) -> bool {
        !(a | b)
    }

    #[inline(never)]
    fn sg13g2_nor2_2(a: bool, b: bool) -> bool {
        !(a | b)
    }

    #[inline(never)]
    fn sg13g2_nor2b_1(a: bool, b_n: bool) -> bool {
        !(a | !b_n)
    }

    #[inline(never)]
    fn sg13g2_nor2b_2(a: bool, b_n: bool) -> bool {
        !(a | !b_n)
    }

    #[inline(never)]
    fn sg13g2_nor3_1(a: bool, b: bool, c: bool) -> bool {
        !(a | b | c)
    }

    #[inline(never)]
    fn sg13g2_nor3_2(a: bool, b: bool, c: bool) -> bool {
        !(a | b | c)
    }

    #[inline(never)]
    fn sg13g2_nor4_1(a: bool, b: bool, c: bool, d: bool) -> bool {
        !(a | b | c | d)
    }

    #[inline(never)]
    fn sg13g2_nor4_2(a: bool, b: bool, c: bool, d: bool) -> bool {
        !(a | b | c | d)
    }

    #[inline(never)]
    fn sg13g2_o21ai_1(a1: bool, a2: bool, b1: bool) -> bool {
        !((a1 | a2) & b1)
    }

    #[inline(never)]
    fn sg13g2_or2_1(a: bool, b: bool) -> bool {
        a | b
    }

    #[inline(never)]
    fn sg13g2_or2_2(a: bool, b: bool) -> bool {
        a | b
    }

    #[inline(never)]
    fn sg13g2_or3_1(a: bool, b: bool, c: bool) -> bool {
        a | b | c
    }

    #[inline(never)]
    fn sg13g2_or3_2(a: bool, b: bool, c: bool) -> bool {
        a | b | c
    }

    #[inline(never)]
    fn sg13g2_or4_1(a: bool, b: bool, c: bool, d: bool) -> bool {
        a | b | c | d
    }

    #[inline(never)]
    fn sg13g2_or4_2(a: bool, b: bool, c: bool, d: bool) -> bool {
        a | b | c | d
    }

    #[inline(never)]
    fn sg13g2_sdfbbp_1([d, reset_b, scd, sce, set_b]: [bool; 5]) -> Ff {
        let next_state = (sce & scd) | (!sce & d);
        match (!reset_b, !set_b) {
            (true, true) => (true, false),
            (true, false) => (false, true),
            (false, true) => (true, false),
            (false, false) => (next_state, !next_state),
        }
    }

    #[inline(never)]
    fn sg13g2_tiehi() -> bool {
        true
    }

    #[inline(never)]
    fn sg13g2_tielo() -> bool {
        false
    }

    #[inline(never)]
    fn sg13g2_xnor2_1(a: bool, b: bool) -> bool {
        !(a ^ b)
    }

    #[inline(never)]
    fn sg13g2_xor2_1(a: bool, b: bool) -> bool {
        a ^ b
    }

    holds!(
        sg13g2_a21o_1, sg13g2_a21o_2, sg13g2_a21oi_1, sg13g2_a21oi_2,
        sg13g2_a221oi_1, sg13g2_a22oi_1, sg13g2_and2_1, sg13g2_and2_2,
        sg13g2_and3_1, sg13g2_and3_2, sg13g2_and4_1, sg13g2_and4_2,
        sg13g2_antennanp, sg13g2_buf_1, sg13g2_buf_16, sg13g2_buf_2,
        sg13g2_buf_4, sg13g2_buf_8, sg13g2_decap_4, sg13g2_decap_8,
        sg13g2_dfrbp_1, sg13g2_dfrbp_2, sg13g2_dlhq_1, sg13g2_dlhr_1,
        sg13g2_dlhrq_1, sg13g2_dllr_1, sg13g2_dllrq_1, sg13g2_dlygate4sd1_1,
        sg13g2_dlygate4sd2_1, sg13g2_dlygate4sd3_1, sg13g2_ebufn_2,
        sg13g2_ebufn_4, sg13g2_ebufn_8, sg13g2_einvn_2, sg13g2_einvn_4,
        sg13g2_einvn_8, sg13g2_fill_1, sg13g2_fill_2, sg13g2_fill_4,
        sg13g2_fill_8, sg13g2_inv_1, sg13g2_inv_16, sg13g2_inv_2,
        sg13g2_inv_4, sg13g2_inv_8, sg13g2_mux2_1, sg13g2_mux2_2,
        sg13g2_mux4_1, sg13g2_nand2_1, sg13g2_nand2_2, sg13g2_nand2b_1,
        sg13g2_nand2b_2, sg13g2_nand3_1, sg13g2_nand3b_1, sg13g2_nand4_1,
        sg13g2_nor2_1, sg13g2_nor2_2, sg13g2_nor2b_1, sg13g2_nor2b_2,
        sg13g2_nor3_1, sg13g2_nor3_2, sg13g2_nor4_1, sg13g2_nor4_2,
        sg13g2_o21ai_1, sg13g2_or2_1, sg13g2_or2_2, sg13g2_or3_1,
        sg13g2_or3_2, sg13g2_or4_1, sg13g2_or4_2, sg13g2_sdfbbp_1,
        sg13g2_tiehi, sg13g2_tielo, sg13g2_xnor2_1, sg13g2_xor2_1
        => [Verilog]
    );
};

/// `simple_abc9/abc9.v`, the wires, gates and hierarchy of `abc9_test001`
/// to `abc9_test008`, `abc9_test015` to `abc9_test020` and `abc9_test024` to
/// `abc9_test026`: a buffer, a bit select, a parity and its complement, an
/// inverter through `abc9_test007_sub` and a double inverter through
/// `abc9_test008_sub`, the `(* keep *)` wires and registers beside
/// `b = ~a` (`d` of `abc9_test018`, `c` of `abc9_test019` and `abc9_test020`
/// undriven), the half-connected `abc9_test024_sub` (`o[3:2]` and `o[3]`,
/// `o[0]` undriven), and the constants `{ 1'b1, 1'bx }` and `{ 1'b1, 1'bx,
/// 1'b0 }` widened to 4 bits. `simple_abc9/generate_mk.py` runs
/// `autotest.sh -n 300` with `abc9 -lut 4`, `check -assert` and `select
/// -assert-none t:?_NOT_ t:?_AND_ %%`, and every netlist simulates as the
/// source does: each design holds.
const _: () = {
    #[inline(never)]
    fn abc9_test001(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn abc9_test002(a: u8) -> bool {
        (a >> 1) & 1 != 0
    }

    #[inline(never)]
    fn abc9_test003(a: u8) -> u8 {
        a & 0b11
    }

    #[inline(never)]
    fn abc9_test004(a: u8) -> bool {
        (a & 0b11).count_ones() & 1 != 0
    }

    #[inline(never)]
    fn abc9_test005(a: u8) -> (bool, bool) {
        let o = (a & 0b11).count_ones() & 1 != 0;
        (o, !o)
    }

    #[inline(never)]
    fn abc9_test006(a: u8) -> u8 {
        let o0 = u8::from((a & 0b11).count_ones() & 1 != 0);
        let o1 = !o0 & 1;
        let o2 = o1;
        o0 | (o1 << 1) | (o2 << 2)
    }

    #[inline(never)]
    fn abc9_test007_sub(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn abc9_test007(a: bool) -> bool {
        let c = !a;
        let b = c;
        abc9_test007_sub(b)
    }

    #[inline(never)]
    fn abc9_test008_sub(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn abc9_test008(a: bool) -> bool {
        let b = !a;
        let _c = b;
        abc9_test008_sub(b)
    }

    #[inline(never)]
    fn abc9_test015(a: bool, c: bool) -> bool {
        let _d = !c;
        !a
    }

    #[inline(never)]
    fn abc9_test016(a: bool) -> (bool, bool) {
        (!a, !a)
    }

    #[inline(never)]
    fn abc9_test017(a: bool) -> (bool, bool) {
        let b = !a;
        (b, b)
    }

    #[inline(never)]
    fn abc9_test018(a: bool) -> (bool, bool) {
        let d = 0_u8;
        (!a, d == 0b11)
    }

    #[inline(never)]
    fn abc9_test019(a: bool) -> bool {
        let c = 0_u8;
        let _d = c == 0b11;
        !a
    }

    #[inline(never)]
    fn abc9_test020(a: bool) -> (bool, bool) {
        let c = 0_u8;
        (!a, c == 0b11)
    }

    #[inline(never)]
    fn abc9_test024_sub(i: u8) -> u8 {
        i & 0b11
    }

    #[inline(never)]
    fn abc9_test024(i: u8) -> u8 {
        abc9_test024_sub(i & 0b11)
    }

    #[inline(never)]
    fn abc9_test025(i: u8) -> u8 {
        abc9_test024_sub((i >> 1) & 0b11) << 1
    }

    #[inline(never)]
    fn abc9_test026() -> (u8, u8) {
        (0b0010, 0b0100)
    }

    holds!(
        abc9_test001, abc9_test002, abc9_test003, abc9_test004, abc9_test005,
        abc9_test006, abc9_test007_sub, abc9_test007, abc9_test008_sub,
        abc9_test008, abc9_test015, abc9_test016, abc9_test017, abc9_test018,
        abc9_test019, abc9_test020, abc9_test024_sub, abc9_test024,
        abc9_test025, abc9_test026
        => [Verilog]
    );
};

/// `simple_abc9/abc9.v`, the latches, pads and flip-flops: `abc9_test009`
/// and `abc9_test010` latch the pad `io` while `oe` clears and drive `~latch`
/// onto it while `oe` holds; `abc9_test011` latches alone and drives
/// nothing; `abc9_test012` drives `~latch` from a latch nothing writes;
/// `abc9_test013` latches `io[3:0]` and drops the writes and drives past its
/// 4 bits; `abc9_test014` passes the 8-bit pad to `abc9_test012_sub`, which
/// latches the pad into `latch[3:0]` or `latch[7:4]` and drives `~latch[3:0]`
/// and `{latch[4], latch[7:3]}` cut to 4 bits; `abc9_test030` latches `d`
/// under `en`; `abc9_test031` and `abc9_test035` clock `q1` on a rising edge
/// and `q2` from it on a falling edge; `abc9_test032` and `abc9_test033` reset
/// and set `q` under `posedge r`; `abc9_test034` shifts `d` through `q1` into
/// `q2`; `abc9_test022` loads `i ? 8'hff : 8'h0f`. Every netlist simulates
/// as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn abc9_test009(io: bool, oe: bool, latch: bool) -> (bool, bool) {
        let pad = if oe { !latch } else { io };
        let next = if !oe { pad } else { latch };
        (next, if oe { !next } else { false })
    }

    #[inline(never)]
    fn abc9_test010(io: u8, oe: bool, latch: u8) -> (u8, u8) {
        let pad = if oe { !latch } else { io };
        let next = if !oe { pad } else { latch };
        (next, if oe { !next } else { 0 })
    }

    #[inline(never)]
    fn abc9_test011(io: bool, oe: bool, latch: bool) -> bool {
        if !oe { io } else { latch }
    }

    #[inline(never)]
    fn abc9_test012(_io: bool, oe: bool) -> bool {
        let latch = false;
        if oe { !latch } else { false }
    }

    #[inline(never)]
    fn abc9_test013(io: u8, oe: bool, latch: u8) -> (u8, u8) {
        let pad = if oe { !latch & 0xF } else { io & 0xF };
        let next = if !oe { pad } else { latch & 0xF };
        (next, if oe { !next & 0xF } else { 0 })
    }

    #[inline(never)]
    fn abc9_test012_sub(io: u8, oe: bool, latch: u8) -> (u8, u8) {
        let low = if oe { !latch & 0xF } else { io & 0xF };
        let high = if !oe { (latch >> 3) & 0xF } else { io >> 4 };
        let pad = low | (high << 4);
        let next = if !oe {
            (latch & 0xF0) | (pad & 0xF)
        } else {
            (latch & 0x0F) | ((pad & 0xF) << 4)
        };
        let drive_low = if oe { !next & 0xF } else { 0 };
        let drive_high = if !oe { (next >> 3) & 0xF } else { 0 };
        (next, drive_low | (drive_high << 4))
    }

    #[inline(never)]
    fn abc9_test014(io: u8, oe: bool, latch: u8) -> (u8, u8) {
        abc9_test012_sub(io, oe, latch)
    }

    #[inline(never)]
    fn abc9_test022(i: bool) -> u8 {
        if i { 0xff } else { 0x0f }
    }

    #[inline(never)]
    fn abc9_test030(d: u8, en: bool, q: u8) -> u8 {
        if en { d & 0xF } else { q }
    }

    #[inline(never)]
    fn abc9_test031(d: bool) -> (bool, bool) {
        let q1 = d;
        let q2 = q1;
        (q1, q2)
    }

    #[inline(never)]
    fn abc9_test032(d: bool, r: bool) -> bool {
        if r { false } else { d }
    }

    #[inline(never)]
    fn abc9_test033(d: bool, r: bool) -> bool {
        if r { true } else { d }
    }

    #[inline(never)]
    fn abc9_test034(d: bool, q1: bool) -> (bool, bool) {
        (d, q1)
    }

    #[inline(never)]
    fn abc9_test035(d: bool) -> u8 {
        let q0 = u8::from(d);
        let q1 = q0;
        q0 | (q1 << 1)
    }

    holds!(
        abc9_test009, abc9_test010, abc9_test011, abc9_test012, abc9_test013,
        abc9_test012_sub, abc9_test014, abc9_test022, abc9_test030,
        abc9_test031, abc9_test032, abc9_test033, abc9_test034, abc9_test035
        => [Verilog]
    );
};

/// `simple_abc9/abc9.v`, the boxes: `abc9_test021` (after
/// `verilog-ethernet`) inverts `grant[0]` of the empty `arbiter`, whose
/// outputs nothing drives, into `request[0] = s_eth_hdr_valid[0] & a`,
/// keeps a `MUXF8` of `1'bx` inputs, and drives none of its outputs;
/// `abc9_test023` (after `riscv-bitmanip`, `N = 2`, `M = 2`) answers `dout =
/// (mask << din[N-1:0]) >> M` of the 4-bit `mask = {M{1'b1}}`;
/// `abc9_test036` answers the outputs of two `(* abc9_box, blackbox *)`
/// `MUXF8`; `abc9_test037` closes the `(* abc9_box, whitebox *)` `MUXF7`, `O
/// = S ? I1 : I0`, onto itself through `S = o`, the loop `check -assert`
/// leaves out (`* abc9_test037 %d`). Every netlist simulates as the source
/// does: each design holds.
const _: () = {
    #[inline(never)]
    fn arbiter(_acknowledge: u8, _rst: bool, _request: u8) -> (u8, u8, bool) {
        (0, 0, false)
    }

    type Payload = (u32, u8, u8, u8, u32, u32, u8);
    type Answer = (u8, u8, bool, u64, u64, u16, (u8, bool, bool, bool));

    #[inline(never)]
    fn abc9_test021(
        rst: bool,
        s_eth_hdr_valid: u8,
        _macs: ([u64; 3], [u64; 3]),
        _s_eth_type: u64,
        _payload: Payload,
        _ready: (bool, bool),
        _muxf8_o: bool,
    ) -> (Answer, (u8, u8, bool)) {
        let (grant, _grant_encoded, _grant_valid) = arbiter(0, rst, 0);
        let a = grant & 1 == 0;
        let _request = (s_eth_hdr_valid & 1 != 0) & a;
        (
            (0, 0, false, 0, 0, 0, (0, false, false, false)),
            (0, 0, false),
        )
    }

    #[inline(never)]
    fn abc9_test023(din: u8) -> u8 {
        const N: u32 = 2;
        const M: u32 = 2;
        let mask = 0b0011_u8;
        let shifted = mask.wrapping_shl(u32::from(din) & ((1 << N) - 1)) & 0xF;
        (shifted >> M) & 0b11
    }

    #[inline(never)]
    fn abc9_test036(_a: bool, _b: bool, _s: bool, m: bool, m2: bool) -> u8 {
        u8::from(m) | (u8::from(m2) << 1)
    }

    #[inline(never)]
    fn muxf7(i0: bool, i1: bool, s: bool) -> bool {
        if s { i1 } else { i0 }
    }

    #[inline(never)]
    fn abc9_test037(o: bool) -> bool {
        muxf7(true, false, o)
    }

    holds!(
        arbiter, abc9_test021, abc9_test023, abc9_test036, muxf7, abc9_test037
        => [Verilog]
    );
};

/// `techmap/abc9_init_private.ys`, the design `top`: the 2-bit `r` of
/// initial value `2'b10` takes `r + a` on `posedge clk` and `o = ~r`.
/// `rename -hide w:r` makes the register wire private, and the netlists of
/// `abc9 -lut 4` and of `abc_new -liberty ../liberty/normal.lib` keep the
/// `init` (`select -assert-min 1 a:init`) and prove equal to the design
/// (`miter -equiv`, `sat -verify -prove-asserts -seq 3 -set-init-undef`):
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, r: u8) -> (u8, u8) {
        (r.wrapping_add(a & 0b11) & 0b11, !r & 0b11)
    }

    holds!(top => [Verilog]);
};

/// `techmap/abc9-nonbox-loop-with-box.ys`, the design `top`: the `$_AND_`
/// cells `a0`, `b0` and `c0` close the loop `a = b & i`, `b = a & c`, `c =
/// b & i`, and `o = c ^ z` reads the output `z` of the `(* abc9_box,
/// blackbox *)` `box1`. `abc9 -lut 4` maps the loop beside the box: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool, (b, c): (bool, bool), z: bool) -> (bool, (bool, bool)) {
        let a = b & i;
        let next_b = a & c;
        let next_c = next_b & i;
        (next_c ^ z, (next_b, next_c))
    }

    holds!(top => [Verilog]);
};

/// `techmap/abc9.ys`, the first design `top`: `` `define N 256 `` and the
/// chain `w[0] = a[0] & a[1]`, `w[i] = w[i-1] & a[i+1]` for `i` from 1 to
/// `` `N-2 ``, `o = w[`N-2]`, the conjunction of the 256 bits of `a`.
/// `abc9 -lut 4` maps it under its own script and under
/// `abc9.script.default.fast`, `abc9.script.default.area`,
/// `abc9.script.flow`, `abc9.script.flow2` and `abc9.script.flow3`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: &[u64; 4]) -> bool {
        let bit = |index: usize| {
            a[index / 64].wrapping_shr((index % 64) as u32) & 1 != 0
        };
        let mut w = bit(0) & bit(1);
        let mut i = 1_usize;
        while i < 256 - 1 {
            w &= bit(i.wrapping_add(1));
            i = i.wrapping_add(1);
        }
        w
    }

    pending!(top => [Verilog]);
};

/// `techmap/abc9.ys`, the second design `top`: the `(* keep *)` wire `w = a
/// & b` and `o = ~w`. `equiv_opt -assert abc9 -lut 4` keeps two `$lut`
/// (`select -assert-count 2 t:$lut`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        let w = a & b;
        !w
    }

    holds!(top => [Verilog]);
};

/// `techmap/abc9.ys`, the third design `top`: the `(* keep *)` `$_AND_`
/// `gate` answers `w` and `o = ~w`. `equiv_opt -assert abc9 -lut 4` keeps two
/// `$lut`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        let w = a & b;
        !w
    }

    holds!(top => [Verilog]);
};

/// `techmap/abc9.ys`, the fourth design `top`: `o = ~(a & b)`. `abc9 -lut
/// 4` and `clean` leave one `$lut` and nothing else (`select -assert-count 1
/// t:$lut`, `select -assert-none t:$lut t:* %D`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        !(a & b)
    }

    holds!(top => [Verilog]);
};

/// `techmap/abc_liberty_constid_port_names.ys`, the design `top`: `y = a &
/// b`. `abc -liberty abc_liberty_constid_port_names.lib` maps it onto one
/// `AND2` whose output `ZN` drives a wire (`check -assert -mapped`, `select
/// -assert-count 1 t:AND2`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        a & b
    }

    holds!(top => [Verilog]);
};

/// `techmap/abc_new_inout_pad.ys` and `techmap/bufnorm_inout_input.ys`, the
/// design `top`: `a = i` and `b = i`, and the `(* blackbox *)` `pad` takes
/// `a` on its `inout B` and answers `o`. `abc_new -liberty
/// ../liberty/normal.lib`, and `bufnorm -update` with `bufnorm -reset`, keep
/// `B` on `i` (`check -assert`, `select -assert-count 1 t:pad %x:+[B] w:i
/// %i`): each design holds.
const _: () = {
    #[inline(never)]
    fn abc_new_inout_pad(i: bool, pad_o: bool) -> bool {
        let (_a, _b) = (i, i);
        pad_o
    }

    #[inline(never)]
    fn bufnorm_inout_input(i: bool, pad_o: bool) -> bool {
        let (_a, _b) = (i, i);
        pad_o
    }

    holds!(abc_new_inout_pad, bufnorm_inout_input => [Verilog]);
};

/// `techmap/abc_new.ys`, the designs `sub`, `y = (a & b) | c`, and `top`,
/// `z = (a ^ b) & d` beside the instance `s_i` of `sub`. `abc_new -liberty
/// ../liberty/normal.lib -liberty ../liberty/dff.lib` maps both: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn sub(a: bool, b: bool, c: bool) -> bool {
        (a & b) | c
    }

    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> (bool, bool) {
        (sub(a, b, c), (a ^ b) & d)
    }

    holds!(sub, top => [Verilog]);
};

/// `techmap/abc_state.ys` and `techmap/abc_temp_dir_sanitization.ys`, the
/// design `simple`: `O = I1 | I2`. `abc -g all`, and `abc -g AND`, which
/// leaves no `$_OR_` and one `$_AND_`, map it; the log of `abc -g all`
/// names no ` /tmp/` path (`logger -werror " /tmp/"`): each design holds.
const _: () = {
    #[inline(never)]
    fn abc_state_all(i1: bool, i2: bool) -> bool {
        i1 | i2
    }

    #[inline(never)]
    fn abc_state_and(i1: bool, i2: bool) -> bool {
        i1 | i2
    }

    #[inline(never)]
    fn abc_temp_dir_sanitization(i1: bool, i2: bool) -> bool {
        i1 | i2
    }

    holds!(
        abc_state_all, abc_state_and, abc_temp_dir_sanitization => [Verilog]
    );
};

/// `techmap/adff2dff.ys`, the design `top`: the 2-bit wire `Q` that one
/// `always @(posedge C, posedge R)` clears under `R` and loads with `D`.
/// `proc` builds the `$adff` with two warnings (`wire '\Q' is assigned in a
/// block`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, r: bool) -> u8 {
        if r { 0 } else { d & 0b11 }
    }

    holds!(top => [Verilog]);
};

/// `techmap/autopurge.ys`, its three designs `top`: `techmap -map
/// %techmap` turns the instance `s0` of the blackbox `sub` into the blackbox
/// `foobar f(i, o, j)` of the stashed map, whose `(* techmap_autopurge *)`
/// input `j` of 1 bit, of 2 bits (YosysHQ/yosys issue 1391), and of the
/// undriven wire `j` drops out; `hierarchy` and `check -assert` pass. The
/// output `o` of `foobar` reads as an argument: each design holds.
const _: () = {
    #[inline(never)]
    fn top_1381(_i: bool, foobar_o: bool) -> bool {
        foobar_o
    }

    #[inline(never)]
    fn top_1391(_i: bool, foobar_o: bool) -> bool {
        foobar_o
    }

    #[inline(never)]
    fn top_overwrite(_i: bool, foobar_o: bool) -> bool {
        let _j = false;
        foobar_o
    }

    holds!(top_1381, top_1391, top_overwrite => [Verilog]);
};

/// `techmap/bmuxmap_pmux.ys`, the first RTLIL design `top`: the `$bmux` of
/// `WIDTH 5` and `S_WIDTH 4` over the 80-bit constant `A` answers the
/// 5-bit word `A[S*5 +: 5]`. `equiv_opt -assert bmuxmap -pmux` proves the
/// `$pmux` it writes: the design holds.
const _: () = {
    const A: u128 = 0b10110100011101110001110010001110101010111000110011111111111110100000110100111000;

    #[inline(never)]
    fn top(s: u8) -> u8 {
        A.wrapping_shr(u32::from(s & 0xF).wrapping_mul(5)) as u8 & 0x1F
    }

    holds!(top => [Verilog]);
};

/// `techmap/bmuxmap_pmux.ys`, the second RTLIL design `top`: the `$bmux` of
/// `WIDTH 5` and `S_WIDTH 1` answers `S ? A[9:5] : A[4:0]` of the 10-bit
/// input `A`. `equiv_opt -assert bmuxmap -pmux` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16, s: bool) -> u8 {
        (if s { a >> 5 } else { a } & 0x1F) as u8
    }

    holds!(top => [Verilog]);
};

/// `techmap/booth.ys`, the first design `test`: `y = a * b` of the 10-bit
/// `a` and the 7-bit `b` into the 21-bit `y`. `booth` maps the product, and
/// `sat -verify -set a 0 -set b 0 -prove y 0` proves the zero product
/// (`test_zero`): the design holds.
const _: () = {
    #[inline(never)]
    fn test(a: u16, b: u8) -> u32 {
        u32::from(a & 0x3FF).wrapping_mul(u32::from(b & 0x7F)) & 0x1F_FFFF
    }

    #[inline(never)]
    fn test_zero() {
        asserted(test(0, 0) == 0);
    }

    holds!(test, test_zero => [Verilog]);
};

/// `techmap/booth.ys`, the cells `test_cell -s 1694091355 -n 100 -script
/// booth_map_script.ys_ $mul` draws, at the widest widths it draws, an
/// 8-bit `A`, `B` and `Y`, where the signedness leaves the low 8 bits of the
/// product alike; `booth` maps each cell and the checks of `test_cell` pass:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn mul(a: u8, b: u8) -> u8 {
        a.wrapping_mul(b)
    }

    holds!(mul => [Verilog]);
};

/// `techmap/booth.ys`, the third design `top`: `y = a * b` of the 5-bit `a`
/// and the 6-bit `b` cut to the 7-bit `y`. `synth -run :fine` and
/// `equiv_opt -assert booth` map the `$macc` `alumacc` writes: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> u8 {
        (a & 0x1F).wrapping_mul(b & 0x3F) & 0x7F
    }

    holds!(top => [Verilog]);
};

/// `techmap/bufnorm.ys`, the design `top`: `y = 27` over 8 bits.
/// `equiv_opt -assert bufnorm` keeps the constant behind one `$buf` that
/// drives `y`: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> u8 {
        27
    }

    holds!(top => [Verilog]);
};

/// `techmap/buf.ys`, the design `top`: the `$buf` of `WIDTH 3` answers `y =
/// a`. `opt_clean` and `techmap` each remove it (`select -assert-none
/// t:$buf`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> u8 {
        a & 0b111
    }

    holds!(top => [Verilog]);
};

/// `techmap/bug2183.ys`, the designs `foo`, which drives its `inout a` with
/// its `inout b`, and `bar`, which connects `foo f(c, 1'b0)`, so `c` carries
/// `1'b0`. `hierarchy -auto-top` and `flatten` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn foo(_a: bool, b: bool) -> (bool, bool) {
        (b, false)
    }

    #[inline(never)]
    fn bar() -> bool {
        foo(false, false).0
    }

    holds!(foo, bar => [Verilog]);
};

/// `techmap/bug2321.ys`, the design `top`: the instance `m` of the module
/// `m`, whose output `o` nothing drives, loops `o` back into `i`; `techmap
/// -map %map` runs the `_TECHMAP_DO_00_` command `"CONSTMAP; "` of the map
/// module `m` and completes: the design holds.
const _: () = {
    #[inline(never)]
    fn m(_i: bool) -> bool {
        false
    }

    #[inline(never)]
    fn top() -> bool {
        m(false)
    }

    holds!(m, top => [Verilog]);
};

/// `techmap/bug2332.ys`, the design `top`: the 6-bit `t = x * 3` of the
/// signed 3-bit `x`, extended with its sign to 32 bits beside the signed
/// `3`, and `o = a >> t` of the 32-bit `a`, cut to 3 bits. `wreduce` and
/// `equiv_opt -assert peepopt` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u32, x: u8) -> u8 {
        let t = sext(u64::from(x), 3).wrapping_mul(3) & 0x3F;
        (a.checked_shr(t as u32).unwrap_or(0) & 0b111) as u8
    }

    holds!(top => [Verilog]);
};

/// `techmap/bug2759.ys`, the designs `box`, a `(* abc9_box, whitebox *)`
/// answering `o = ^i` of its 2-bit `i` under the arc `(i *> o) = 1`, and
/// `top`, its instance `i1`. `abc9 -lut 4` maps the box: the design holds.
const _: () = {
    #[inline(never)]
    fn r#box(i: u8) -> bool {
        (i & 0b11).count_ones() & 1 != 0
    }

    #[inline(never)]
    fn top(i: u8) -> bool {
        r#box(i)
    }

    holds!(r#box, top => [Verilog]);
};

/// `techmap/bug2972.ys`, the design `top`: the instance `i1` of the `(*
/// abc9_box, blackbox *)` `box`, whose registered `q` the arc `(posedge clk
/// => (q : d)) = 1` times, drives `q`. `hierarchy` and `abc9 -lut 4` twice
/// pass: the design holds.
const _: () = {
    #[inline(never)]
    fn top(_d: bool, box_q: bool) -> bool {
        box_q
    }

    holds!(top => [Verilog]);
};

/// `techmap/bug4349.ys`, the RTLIL design `top`: the 4-bit `$dff` `o` takes
/// `{ \payload [6] \payload [7] }` into each half on `posedge clk`, the
/// `SB_DFF` cells `dffsb0` and `dffsb1` clock `o[2]` and `o[3]` into `o1`,
/// and the `SB_IO` cells `buf0` and `buf1` of `PIN_TYPE 6'110001` drive the
/// pads `port_b_0__io__io` and `port_b_1__io__io` with `o[0]` and `o[1]`
/// through their rising-edge registers `D_OUT_0`. `synth_ice40` passes
/// without a warning (`logger -expect-no-warnings`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(payload: u8, (o, _o1): (u8, u8)) -> ((u8, u8), u8) {
        let p6 = (payload >> 6) & 1;
        let p7 = (payload >> 7) & 1;
        let next_o = p7 | (p6 << 1) | (p7 << 2) | (p6 << 3);
        let next_o1 = ((o >> 2) & 1) | (((o >> 3) & 1) << 1);
        ((next_o, next_o1), o & 0b11)
    }

    holds!(top => [Verilog]);
};

/// `techmap/bug5495.sh`, the design `simple` of `techmap/bug5495.v`: `O = I1
/// | I2`. `hierarchy; techmap; abc -script bug5495.abc` completes within
/// `timeout 10`: the design holds.
const _: () = {
    #[inline(never)]
    fn simple(i1: bool, i2: bool) -> bool {
        i1 | i2
    }

    holds!(simple => [Verilog]);
};

/// `techmap/bug5574.ys`, the design `fuzz_mwoqk`: `o0 = i0 ^ 1`. After
/// `synth`, `abc -script +resub,-K,8;` ends with `ABC: Error: This command
/// can only be applied to an AIG` (`logger -expect error "ABC" 1`), a
/// failure of the ABC script of the script: the design takes the verdict of the
/// flow of the Verilog lane, where it holds.
const _: () = {
    #[inline(never)]
    fn fuzz_mwoqk(i0: bool) -> bool {
        i0 ^ true
    }

    holds!(fuzz_mwoqk => [Verilog]);
};

/// `techmap/cellmatch.ys`, the gate library `bufgate` (`Y = A`),
/// `reducegate` (`X = &{A, B, C}`, `Y = |{A, B, C}`) and `fagate` (`X = t1 ^
/// C`, `Y = t2 | t3` of `t1 = A ^ B`, `t2 = A & B`, `t3 = C & t1`), and the
/// design `ripple_carry` of `WIDTH = 4`, a chain of the `(* gate *)` `FA`,
/// `{CO, Y} = A + B + CI`, from `carry[0] = 0`. `cellmatch -lib gatelib FA
/// A:gate` matches `FA` to `fagate`, `equiv_induct` and `equiv_status
/// -assert` prove the mapped chain, and `cellmatch -derive_luts` writes
/// `lut=2'b10`, `8'b10000000`, `8'b11111110`, `8'b10010110` and
/// `8'b11101000`: the design holds.
const _: () = {
    #[inline(never)]
    fn bufgate(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn reducegate(a: bool, b: bool, c: bool) -> (bool, bool) {
        (a & b & c, a | b | c)
    }

    #[inline(never)]
    fn fagate(a: bool, b: bool, c: bool) -> (bool, bool) {
        let t1 = a ^ b;
        let t2 = a & b;
        let t3 = c & t1;
        (t1 ^ c, t2 | t3)
    }

    #[inline(never)]
    fn fa(a: bool, b: bool, ci: bool) -> (bool, bool) {
        let sum = u8::from(a)
            .wrapping_add(u8::from(b))
            .wrapping_add(u8::from(ci));
        (sum >> 1 != 0, sum & 1 != 0)
    }

    #[inline(never)]
    fn ripple_carry(a: u8, b: u8) -> u8 {
        const WIDTH: u32 = 4;
        let mut carry = false;
        let mut y = 0_u8;
        let mut i = 0_u32;
        while i < WIDTH {
            let (co, sum) = fa(
                a.wrapping_shr(i) & 1 != 0,
                b.wrapping_shr(i) & 1 != 0,
                carry,
            );
            y |= u8::from(sum).wrapping_shl(i);
            carry = co;
            i = i.wrapping_add(1);
        }
        y
    }

    holds!(bufgate, reducegate, fagate, fa, ripple_carry => [Verilog]);
};

/// `techmap/cellname.ys`, the design `top`: four instances `s1`,
/// `subsubsub`, `s2` and `xxx` of the blackbox `sub`, which `techmap -map
/// %map` turns into the blackbox `namedsub` under `name` set to each
/// instance name (`_TECHMAP_CELLNAME_`); the outputs of `namedsub` read as
/// arguments. The four `namedsub` stand (`select -assert-count 4
/// t:namedsub`, one for each name): the design holds.
const _: () = {
    #[inline(never)]
    fn top(_i: u8, namedsub_o: [bool; 4]) -> u8 {
        let [s1, subsubsub, s2, xxx] = namedsub_o;
        u8::from(s1)
            | (u8::from(subsubsub) << 1)
            | (u8::from(s2) << 2)
            | (u8::from(xxx) << 3)
    }

    holds!(top => [Verilog]);
};

/// The comparisons of `techmap/cmp2lcu.ys`: `gtu`, `gts`, `ltu`, `lts`,
/// `geu`, `ges`, `leu` and `les` of `c` against `d` at `width` bits.
#[inline(always)]
fn compared(c: u64, d: u64, width: u32) -> [bool; 8] {
    let (uc, ud) = (low(c, width), low(d, width));
    let sc = sext(c, width).cast_signed();
    let sd = sext(d, width).cast_signed();
    [
        uc > ud,
        sc > sd,
        uc < ud,
        sc < sd,
        uc >= ud,
        sc >= sd,
        uc <= ud,
        sc <= sd,
    ]
}

/// `techmap/cmp2lcu.ys`, the first design `top`: the eight comparisons of
/// the 13-bit `a` and `b`, unsigned and `$signed`. `equiv_opt -assert techmap
/// -map +/cmp2lcu.v` at `-D LUT_WIDTH=6` writes eight `$lcu` of `WIDTH=5` and
/// at `-D LUT_WIDTH=4` eight of `WIDTH=7`, each without a `$gt`, `$ge`, `$lt`
/// or `$le`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16, b: u16) -> [bool; 8] {
        compared(u64::from(a), u64::from(b), 13)
    }

    holds!(top => [Verilog]);
};

/// `techmap/cmp2lcu.ys`, the second design `top`: the eight comparisons of
/// the 14-bit `c = {a[8:6], 3'b101, a[5:4], 2'b11, a[3:0]}` and `d = {b[8],
/// 3'b101, b[7:4], 2'b01, b[3:0]}` of the 9-bit `a` and `b`. `equiv_opt
/// -assert` at `-D LUT_WIDTH=5` writes eight `$lcu` of `WIDTH=2` and at `-D
/// LUT_WIDTH=3` eight of `WIDTH=4`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16, b: u16) -> [bool; 8] {
        let (a, b) = (u64::from(a), u64::from(b));
        let c = (((a >> 6) & 0b111) << 11)
            | (0b101 << 8)
            | (((a >> 4) & 0b11) << 6)
            | (0b11 << 4)
            | (a & 0xF);
        let d = (((b >> 8) & 1) << 13)
            | (0b101 << 10)
            | (((b >> 4) & 0xF) << 6)
            | (0b01 << 4)
            | (b & 0xF);
        compared(c, d, 14)
    }

    holds!(top => [Verilog]);
};

/// `techmap/constmap.ys`, the first design `test`: no port, `out = in + 16`
/// of the undriven 32-bit `in`. `constmap -cell const_cell O value` drives
/// the constant from one `const_cell` of `value=16`: the design holds.
const _: () = {
    #[inline(never)]
    fn test() {
        let r#in = 0_u32;
        let _out = r#in.wrapping_add(16);
    }

    holds!(test => [Verilog]);
};

/// `techmap/constmap.ys`, the second design `test`: `out1 = in + 16` and
/// `out2 = in + 32` beside the library cell `const_cell`. `constmap` drives
/// them from two `const_cell` of `value=16` and `value=32`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn test() {
        let r#in = 0_u32;
        let _out1 = r#in.wrapping_add(16);
        let _out2 = r#in.wrapping_add(32);
    }

    holds!(test => [Verilog]);
};

/// `techmap/dff2ff.ys`, the design `top`: the 2-bit `Q <= D` on `posedge
/// C`. `equiv_opt -assert techmap -map +/dff2ff.v` passes: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8) -> u8 {
        d & 0b11
    }

    holds!(top => [Verilog]);
};

/// `techmap/dffinit.ys`, the designs `ff`, whose output `q` nothing drives,
/// and `top`, its instances `my_ff1` and `my_ff2` driving `q1` and the `(*
/// init = 1'b1 *)` `q2`. `dffinit -ff ff q init` moves the `init` onto
/// `my_ff2` (`select -assert-count 1 t:ff r:init=1'b1 %i`), and
/// `fraig_store; fraig_restore` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn ff(_d: bool) -> bool {
        false
    }

    #[inline(never)]
    fn top(d: bool) -> (bool, bool) {
        (ff(d), ff(d))
    }

    holds!(ff, top => [Verilog]);
};

/// The active level of a pin of a fine cell of `simcells.v`: `P`, the pin
/// acts at 1, and `N`, the pin acts at 0.
const P: bool = true;

/// The active level `N` of a pin of a fine cell, the pin acting at 0.
const N: bool = false;

/// `$_DFFE_??_` and `$_DLATCH_?_` of `simcells.v`, one step: `d` where the
/// enable `e` stands at its level `ep`, and the held `q` elsewhere.
#[inline(always)]
fn cell_dffe(d: bool, e: bool, ep: bool, q: bool) -> bool {
    if e == ep { d } else { q }
}

/// `$_DFF_???_` and `$_SDFF_???_` of `simcells.v`, one step: the reset value
/// `rv` where the reset `r` stands at its level `rp`, and `d` elsewhere.
#[inline(always)]
fn cell_adff(d: bool, r: bool, rp: bool, rv: bool) -> bool {
    if r == rp { rv } else { d }
}

/// `$_DFFE_????_`, `$_SDFFE_????_` and `$_DLATCH_???_` of `simcells.v`, one
/// step: the reset value `rv` under the reset, then `d` under the enable,
/// then the held `q`.
#[inline(always)]
fn cell_adffe(
    d: bool,
    (e, ep): (bool, bool),
    (r, rp, rv): (bool, bool, bool),
    q: bool,
) -> bool {
    if r == rp {
        rv
    } else if e == ep {
        d
    } else {
        q
    }
}

/// `$_SDFFCE_????_` of `simcells.v`, one step: under the enable the reset
/// value `rv` under the reset and `d` elsewhere, and the held `q` without
/// the enable.
#[inline(always)]
fn cell_sdffce(
    d: bool,
    (e, ep): (bool, bool),
    (r, rp, rv): (bool, bool, bool),
    q: bool,
) -> bool {
    if e == ep {
        if r == rp { rv } else { d }
    } else {
        q
    }
}

/// `$_ALDFF_??_` of `simcells.v`, one step: `ad` under the load `l` at its
/// level `lp`, and `d` elsewhere.
#[inline(always)]
fn cell_aldff(d: bool, l: bool, lp: bool, ad: bool) -> bool {
    if l == lp { ad } else { d }
}

/// `$_ALDFFE_???_` of `simcells.v`, one step: `ad` under the load, then `d`
/// under the enable, then the held `q`.
#[inline(always)]
fn cell_aldffe(
    d: bool,
    (e, ep): (bool, bool),
    (l, lp, ad): (bool, bool, bool),
    q: bool,
) -> bool {
    if l == lp {
        ad
    } else if e == ep {
        d
    } else {
        q
    }
}

/// `$_DFFSR_???_` of `simcells.v`, one step: 0 under the reset, then 1 under
/// the set, then `d`.
#[inline(always)]
fn cell_dffsr(d: bool, (s, sp): (bool, bool), (r, rp): (bool, bool)) -> bool {
    if r == rp {
        false
    } else if s == sp {
        true
    } else {
        d
    }
}

/// `$_DFFSRE_????_` and `$_DLATCHSR_???_` of `simcells.v`, one step: 0 under
/// the reset, then 1 under the set, then `d` under the enable, then the held
/// `q`.
#[inline(always)]
fn cell_dffsre(
    d: bool,
    (e, ep): (bool, bool),
    ((s, sp), (r, rp)): ((bool, bool), (bool, bool)),
    q: bool,
) -> bool {
    if r == rp {
        false
    } else if s == sp {
        true
    } else if e == ep {
        d
    } else {
        q
    }
}

/// `$_SR_??_` of `simcells.v`, one step: 0 under the reset, then 1 under the
/// set, then the held `q`.
#[inline(always)]
fn cell_sr((s, sp): (bool, bool), (r, rp): (bool, bool), q: bool) -> bool {
    if r == rp {
        false
    } else if s == sp {
        true
    } else {
        q
    }
}

/// The modules `adff0`, `adff1`, `adffe0`, `adffe1` and `top` of
/// `techmap/dfflegalize_adff.ys` and `techmap/dfflegalize_adff_init.ys`.
#[rustc_macro_transparency = "semiopaque"]
macro adff_design() {
    #[inline(never)]
    fn adff0(r: bool, d: bool) -> [bool; 3] {
        [
            cell_adff(d, r, P, false),
            cell_adff(d, r, N, false),
            cell_adff(d, r, P, false),
        ]
    }

    #[inline(never)]
    fn adff1(r: bool, d: bool) -> [bool; 3] {
        [
            cell_adff(d, r, P, true),
            cell_adff(d, r, N, true),
            cell_adff(d, r, P, true),
        ]
    }

    #[inline(never)]
    fn adffe0(e: bool, r: bool, d: bool, [q0, q1, q2, q3]: [bool; 4]) -> [bool; 4] {
        [
            cell_adffe(d, (e, P), (r, P, false), q0),
            cell_adffe(d, (e, N), (r, P, false), q1),
            cell_adffe(d, (e, P), (r, N, false), q2),
            cell_adffe(d, (e, P), (r, P, false), q3),
        ]
    }

    #[inline(never)]
    fn adffe1(e: bool, r: bool, d: bool, [q0, q1, q2, q3]: [bool; 4]) -> [bool; 4] {
        [
            cell_adffe(d, (e, P), (r, P, true), q0),
            cell_adffe(d, (e, N), (r, P, true), q1),
            cell_adffe(d, (e, P), (r, N, true), q2),
            cell_adffe(d, (e, P), (r, P, true), q3),
        ]
    }

    #[inline(never)]
    fn top(
        e: bool,
        r: bool,
        d: bool,
        (q0, q1): ([bool; 4], [bool; 4]),
    ) -> ([bool; 3], [bool; 3], [bool; 4], [bool; 4]) {
        (adff0(r, d), adff1(r, d), adffe0(e, r, d, q0), adffe1(e, r, d, q1))
    }

    holds!(adff0, adff1, adffe0, adffe1, top => [Verilog]);
}

/// `techmap/dfflegalize_adff.ys`, the design `top` over `adff0` (`$_DFF_PP0_`,
/// `$_DFF_PN0_`, `$_DFF_NP0_`), `adff1` (the same cells resetting to 1),
/// `adffe0` (`$_DFFE_PP0P_`, `$_DFFE_PP0N_`, `$_DFFE_PN0P_`, `$_DFFE_NP0P_`)
/// and `adffe1`, all on `C`, `R` and `D`. `equiv_opt -assert -multiclock
/// dfflegalize` to `$_DFF_PP0_`, `$_DFFE_PP0P_`, `$_ALDFF_PP_`,
/// `$_ALDFFE_PPP_`, `$_DFFSR_PPP_` and `$_DFFSRE_PPPP_` passes, and each
/// legalization leaves the counts of `$_NOT_` and `$_MUX_` it states: the
/// design holds.
const _: () = {
    adff_design!();
};

/// `techmap/dfflegalize_adff_init.ys`, the design of
/// `techmap/dfflegalize_adff.ys` under `(* init = 3'b000 *)` and `(* init =
/// 4'b0000 *)` on the outputs of the four modules. The sixteen `equiv_opt
/// -assert -multiclock dfflegalize` runs to each target cell at init 0 and
/// 1, beside `$_DLATCH_P_` where the target asks, pass: the design holds.
const _: () = {
    adff_design!();
};

/// The modules `adlatch0`, `adlatch1` and `top` of
/// `techmap/dfflegalize_adlatch.ys` and
/// `techmap/dfflegalize_adlatch_init.ys`.
#[rustc_macro_transparency = "semiopaque"]
macro adlatch_design() {
    #[inline(never)]
    fn adlatch0(e: bool, r: bool, d: bool, [q0, q1, q2]: [bool; 3]) -> [bool; 3] {
        [
            cell_adffe(d, (e, P), (r, P, false), q0),
            cell_adffe(d, (e, P), (r, N, false), q1),
            cell_adffe(d, (e, N), (r, P, false), q2),
        ]
    }

    #[inline(never)]
    fn adlatch1(e: bool, r: bool, d: bool, [q0, q1, q2]: [bool; 3]) -> [bool; 3] {
        [
            cell_adffe(d, (e, P), (r, P, true), q0),
            cell_adffe(d, (e, P), (r, N, true), q1),
            cell_adffe(d, (e, N), (r, P, true), q2),
        ]
    }

    #[inline(never)]
    fn top(
        e: bool,
        r: bool,
        d: bool,
        (q0, q1): ([bool; 3], [bool; 3]),
    ) -> ([bool; 3], [bool; 3]) {
        (adlatch0(e, r, d, q0), adlatch1(e, r, d, q1))
    }

    holds!(adlatch0, adlatch1, top => [Verilog]);
}

/// `techmap/dfflegalize_adlatch.ys`, the design `top` over `adlatch0`
/// (`$_DLATCH_PP0_`, `$_DLATCH_PN0_`, `$_DLATCH_NP0_`) and `adlatch1` (the
/// same latches resetting to 1). `equiv_opt -assert -multiclock dfflegalize`
/// to `$_DLATCH_PP0_` and to `$_DLATCHSR_PPP_` passes: the design holds.
const _: () = {
    adlatch_design!();
};

/// `techmap/dfflegalize_adlatch_init.ys`, the design of
/// `techmap/dfflegalize_adlatch.ys` under `(* init = 3'b000 *)` on the
/// outputs of both modules. Every `equiv_opt -assert -multiclock
/// dfflegalize` run passes: the design holds.
const _: () = {
    adlatch_design!();
};

/// The modules `aldff`, `aldffe` and `top` of
/// `techmap/dfflegalize_aldff.ys` and `techmap/dfflegalize_aldff_init.ys`.
#[rustc_macro_transparency = "semiopaque"]
macro aldff_design() {
    #[inline(never)]
    fn aldff(l: bool, ad: bool, d: bool) -> [bool; 3] {
        [
            cell_aldff(d, l, P, ad),
            cell_aldff(d, l, N, ad),
            cell_aldff(d, l, P, ad),
        ]
    }

    #[inline(never)]
    fn aldffe(
        e: bool,
        l: bool,
        ad: bool,
        d: bool,
        [q0, q1, q2, q3]: [bool; 4],
    ) -> [bool; 4] {
        [
            cell_aldffe(d, (e, P), (l, P, ad), q0),
            cell_aldffe(d, (e, N), (l, P, ad), q1),
            cell_aldffe(d, (e, P), (l, N, ad), q2),
            cell_aldffe(d, (e, P), (l, P, ad), q3),
        ]
    }

    #[inline(never)]
    fn top(
        e: bool,
        l: bool,
        ad: bool,
        d: bool,
        q: [bool; 4],
    ) -> ([bool; 3], [bool; 4]) {
        (aldff(l, ad, d), aldffe(e, l, ad, d, q))
    }

    holds!(aldff, aldffe, top => [Verilog]);
}

/// `techmap/dfflegalize_aldff.ys`, the design `top` over `aldff`
/// (`$_ALDFF_PP_`, `$_ALDFF_PN_`, `$_ALDFF_NP_`) and `aldffe`
/// (`$_ALDFFE_PPP_`, `$_ALDFFE_PPN_`, `$_ALDFFE_PNP_`, `$_ALDFFE_NPP_`).
/// `equiv_opt -assert -multiclock dfflegalize` to `$_ALDFF_PP_`,
/// `$_ALDFFE_PPP_`, `$_DFFSR_PPP_` and `$_DFFSRE_PPPP_` passes: the design
/// holds.
const _: () = {
    aldff_design!();
};

/// `techmap/dfflegalize_aldff_init.ys`, the design of
/// `techmap/dfflegalize_aldff.ys` under `(* init = 3'b000 *)` and `(* init =
/// 4'b0000 *)`. Every `equiv_opt -assert -multiclock dfflegalize` run at
/// init 0 and 1 passes: the design holds.
const _: () = {
    aldff_design!();
};

/// The modules `dff`, `dffe`, `sdff0`, `sdff1`, `sdffe0`, `sdffe1`,
/// `sdffce0`, `sdffce1` and `top` of `techmap/dfflegalize_dff.ys` and
/// `techmap/dfflegalize_dff_init.ys`.
#[rustc_macro_transparency = "semiopaque"]
macro dff_design() {
    #[inline(never)]
    fn dff(d: bool) -> [bool; 2] {
        [d, d]
    }

    #[inline(never)]
    fn dffe(e: bool, d: bool, [q0, q1, q2]: [bool; 3]) -> [bool; 3] {
        [
            cell_dffe(d, e, P, q0),
            cell_dffe(d, e, N, q1),
            cell_dffe(d, e, P, q2),
        ]
    }

    #[inline(never)]
    fn sdff0(r: bool, d: bool) -> [bool; 3] {
        [
            cell_adff(d, r, P, false),
            cell_adff(d, r, N, false),
            cell_adff(d, r, P, false),
        ]
    }

    #[inline(never)]
    fn sdff1(r: bool, d: bool) -> [bool; 3] {
        [
            cell_adff(d, r, P, true),
            cell_adff(d, r, N, true),
            cell_adff(d, r, P, true),
        ]
    }

    #[inline(never)]
    fn sdffe0(e: bool, r: bool, d: bool, [q0, q1, q2, q3]: [bool; 4]) -> [bool; 4] {
        [
            cell_adffe(d, (e, P), (r, P, false), q0),
            cell_adffe(d, (e, N), (r, P, false), q1),
            cell_adffe(d, (e, P), (r, N, false), q2),
            cell_adffe(d, (e, P), (r, P, false), q3),
        ]
    }

    #[inline(never)]
    fn sdffe1(e: bool, r: bool, d: bool, [q0, q1, q2, q3]: [bool; 4]) -> [bool; 4] {
        [
            cell_adffe(d, (e, P), (r, P, true), q0),
            cell_adffe(d, (e, N), (r, P, true), q1),
            cell_adffe(d, (e, P), (r, N, true), q2),
            cell_adffe(d, (e, P), (r, P, true), q3),
        ]
    }

    #[inline(never)]
    fn sdffce0(e: bool, r: bool, d: bool, [q0, q1, q2, q3]: [bool; 4]) -> [bool; 4] {
        [
            cell_sdffce(d, (e, P), (r, P, false), q0),
            cell_sdffce(d, (e, N), (r, P, false), q1),
            cell_sdffce(d, (e, P), (r, N, false), q2),
            cell_sdffce(d, (e, P), (r, P, false), q3),
        ]
    }

    #[inline(never)]
    fn sdffce1(e: bool, r: bool, d: bool, [q0, q1, q2, q3]: [bool; 4]) -> [bool; 4] {
        [
            cell_sdffce(d, (e, P), (r, P, true), q0),
            cell_sdffce(d, (e, N), (r, P, true), q1),
            cell_sdffce(d, (e, P), (r, N, true), q2),
            cell_sdffce(d, (e, P), (r, P, true), q3),
        ]
    }

    type Parts = (
        [bool; 2],
        [bool; 3],
        [bool; 3],
        [bool; 3],
        [bool; 4],
        [bool; 4],
        [bool; 4],
        [bool; 4],
    );

    #[inline(never)]
    fn top(
        e: bool,
        r: bool,
        d: bool,
        (q0, q1, q2, q3, q4): ([bool; 3], [bool; 4], [bool; 4], [bool; 4], [bool; 4]),
    ) -> Parts {
        (
            dff(d),
            dffe(e, d, q0),
            sdff0(r, d),
            sdff1(r, d),
            sdffe0(e, r, d, q1),
            sdffe1(e, r, d, q2),
            sdffce0(e, r, d, q3),
            sdffce1(e, r, d, q4),
        )
    }

    holds!(
        dff, dffe, sdff0, sdff1, sdffe0, sdffe1, sdffce0, sdffce1, top
        => [Verilog]
    );
}

/// `techmap/dfflegalize_dff.ys`, the design `top` over `dff` (`$_DFF_P_`,
/// `$_DFF_N_`), `dffe` (`$_DFFE_PP_`, `$_DFFE_PN_`, `$_DFFE_NP_`), `sdff0`
/// and `sdff1` (`$_SDFF_PP?_`, `$_SDFF_PN?_`, `$_SDFF_NP?_`), `sdffe0` and
/// `sdffe1` (`$_SDFFE_PP?P_`, `$_SDFFE_PP?N_`, `$_SDFFE_PN?P_`,
/// `$_SDFFE_NP?P_`), whose reset wins over the enable, and `sdffce0` and
/// `sdffce1` (`$_SDFFCE_*`), whose enable gates the reset. `equiv_opt
/// -assert -multiclock dfflegalize` to each target, `$_DFF_P_`,
/// `$_DFFE_PP_`, `$_DFF_PP0_`, `$_DFFE_PP0P_`, `$_SDFF_PP0_`,
/// `$_SDFFE_PP0P_`, `$_SDFFCE_PP0P_` and the others the script names,
/// passes: the design holds.
const _: () = {
    dff_design!();
};

/// `techmap/dfflegalize_dff_init.ys`, the design of
/// `techmap/dfflegalize_dff.ys` under `(* init = 2'b00 *)`, `(* init =
/// 3'b000 *)` and `(* init = 4'b0000 *)`. Every `equiv_opt -assert
/// -multiclock dfflegalize` run at init 0 and 1 passes: the design holds.
const _: () = {
    dff_design!();
};

/// The cells of `dffsr` and `dffsre` in `techmap/dfflegalize_dffsr.ys`
/// (`dffsr0`, `dffsr1`, `dffsre0` and `dffsre1` in
/// `techmap/dfflegalize_dffsr_init.ys`): `$_DFFSR_PPP_`, `$_DFFSR_PPN_`,
/// `$_DFFSR_PNP_`, `$_DFFSR_NPP_`, and `$_DFFSRE_PPPP_`, `$_DFFSRE_PPPN_`,
/// `$_DFFSRE_PPNP_`, `$_DFFSRE_PNPP_`, `$_DFFSRE_NPPP_`.
#[inline(always)]
fn dffsr_cells(r: bool, s: bool, d: bool) -> [bool; 4] {
    [
        cell_dffsr(d, (s, P), (r, P)),
        cell_dffsr(d, (s, P), (r, N)),
        cell_dffsr(d, (s, N), (r, P)),
        cell_dffsr(d, (s, P), (r, P)),
    ]
}

/// The five `$_DFFSRE_*` cells of `dffsre` (see [`dffsr_cells`]).
#[inline(always)]
fn dffsre_cells(
    r: bool,
    s: bool,
    e: bool,
    d: bool,
    [q0, q1, q2, q3, q4]: [bool; 5],
) -> [bool; 5] {
    [
        cell_dffsre(d, (e, P), ((s, P), (r, P)), q0),
        cell_dffsre(d, (e, N), ((s, P), (r, P)), q1),
        cell_dffsre(d, (e, P), ((s, P), (r, N)), q2),
        cell_dffsre(d, (e, P), ((s, N), (r, P)), q3),
        cell_dffsre(d, (e, P), ((s, P), (r, P)), q4),
    ]
}

/// `techmap/dfflegalize_dffsr.ys`, the design `top` over `dffsr` and
/// `dffsre`, whose reset wins over the set. `equiv_opt -assert -multiclock
/// dfflegalize` to `$_DFFSR_PPP_` and to `$_DFFSRE_PPPP_` passes: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn dffsr(r: bool, s: bool, d: bool) -> [bool; 4] {
        dffsr_cells(r, s, d)
    }

    #[inline(never)]
    fn dffsre(r: bool, s: bool, e: bool, d: bool, q: [bool; 5]) -> [bool; 5] {
        dffsre_cells(r, s, e, d, q)
    }

    #[inline(never)]
    fn top(
        e: bool,
        r: bool,
        s: bool,
        d: bool,
        q: [bool; 5],
    ) -> ([bool; 4], [bool; 5]) {
        (dffsr(r, s, d), dffsre(r, s, e, d, q))
    }

    holds!(dffsr, dffsre, top => [Verilog]);
};

/// `techmap/dfflegalize_dffsr_init.ys`, the design `top` over `dffsr0` and
/// `dffsr1` under `(* init = 4'h0 *)` and `(* init = 4'hf *)`, and `dffsre0`
/// and `dffsre1` under `(* init = 5'h0 *)` and `(* init = 5'h1f *)`. Every
/// `equiv_opt -assert -multiclock dfflegalize` run passes: the design holds.
const _: () = {
    #[inline(never)]
    fn dffsr0(r: bool, s: bool, d: bool) -> [bool; 4] {
        dffsr_cells(r, s, d)
    }

    #[inline(never)]
    fn dffsr1(r: bool, s: bool, d: bool) -> [bool; 4] {
        dffsr_cells(r, s, d)
    }

    #[inline(never)]
    fn dffsre0(r: bool, s: bool, e: bool, d: bool, q: [bool; 5]) -> [bool; 5] {
        dffsre_cells(r, s, e, d, q)
    }

    #[inline(never)]
    fn dffsre1(r: bool, s: bool, e: bool, d: bool, q: [bool; 5]) -> [bool; 5] {
        dffsre_cells(r, s, e, d, q)
    }

    #[inline(never)]
    fn top(
        (e, r, s): (bool, bool, bool),
        d: bool,
        (q0, q1): ([bool; 5], [bool; 5]),
    ) -> ([bool; 4], [bool; 4], [bool; 5], [bool; 5]) {
        (
            dffsr0(r, s, d),
            dffsr1(r, s, d),
            dffsre0(r, s, e, d, q0),
            dffsre1(r, s, e, d, q1),
        )
    }

    holds!(dffsr0, dffsr1, dffsre0, dffsre1, top => [Verilog]);
};

/// `techmap/dfflegalize_dlatch.ys`, the design `dlatch`: `$_DLATCH_P_` and
/// `$_DLATCH_N_` on `E` and `D`. `equiv_opt -assert -multiclock dfflegalize`
/// to `$_DLATCH_P_` and the other targets the script names passes: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn dlatch(e: bool, d: bool, [q0, q1]: [bool; 2]) -> [bool; 2] {
        [cell_dffe(d, e, P, q0), cell_dffe(d, e, N, q1)]
    }

    holds!(dlatch => [Verilog]);
};

/// `techmap/dfflegalize_dlatch_init.ys`, the design `dlatch` of
/// `techmap/dfflegalize_dlatch.ys` under `(* init = 2'h0 *)`. Every
/// `equiv_opt -assert -multiclock dfflegalize` run passes: the design holds.
const _: () = {
    #[inline(never)]
    fn dlatch(e: bool, d: bool, [q0, q1]: [bool; 2]) -> [bool; 2] {
        [cell_dffe(d, e, P, q0), cell_dffe(d, e, N, q1)]
    }

    holds!(dlatch => [Verilog]);
};

/// `techmap/dfflegalize_dlatch_const.ys`, the design `dlatch`: eight
/// latches alternating `$_DLATCH_P_` and `$_DLATCH_N_` on `E`, of data
/// `1'b0`, `1'b0`, `1'b1`, `1'b1`, `1'b0`, `1'b0`, `1'b1`, `1'b1`, under `(*
/// init = 8'hf0 *)`. Every `equiv_opt -assert -multiclock dfflegalize` run
/// passes: the design holds.
const _: () = {
    #[inline(never)]
    fn dlatch(e: bool, q: [bool; 8]) -> [bool; 8] {
        [
            cell_dffe(false, e, P, q[0]),
            cell_dffe(false, e, N, q[1]),
            cell_dffe(true, e, P, q[2]),
            cell_dffe(true, e, N, q[3]),
            cell_dffe(false, e, P, q[4]),
            cell_dffe(false, e, N, q[5]),
            cell_dffe(true, e, P, q[6]),
            cell_dffe(true, e, N, q[7]),
        ]
    }

    holds!(dlatch => [Verilog]);
};

/// `techmap/dfflegalize_dlatch_emu.ys`, the design `top`: `$_DLATCH_PP0_`,
/// `$_DLATCH_PN0_`, `$_DLATCH_PP1_`, `$_DLATCH_PN1_`, `$_DLATCHSR_PPP_` and
/// `$_DLATCHSR_PNP_`. `equiv_opt -assert -multiclock dfflegalize -cell
/// $_DLATCH_P_ x` emulates each reset with a plain latch (`Emulating async
/// reset latch with a plain D latch` four times, `Emulating async set +
/// reset latch with a plain D latch` twice) and leaves six `$_DLATCH_P_`:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top(e: bool, s: bool, r: bool, d: bool, q: [bool; 6]) -> [bool; 6] {
        [
            cell_adffe(d, (e, P), (r, P, false), q[0]),
            cell_adffe(d, (e, P), (r, N, false), q[1]),
            cell_adffe(d, (e, P), (r, P, true), q[2]),
            cell_adffe(d, (e, P), (r, N, true), q[3]),
            cell_dffsre(d, (e, P), ((s, P), (r, P)), q[4]),
            cell_dffsre(d, (e, P), ((s, N), (r, P)), q[5]),
        ]
    }

    holds!(top => [Verilog]);
};

/// The four `$_DLATCHSR_*` cells of `dlatchsr` in
/// `techmap/dfflegalize_dlatchsr.ys` (`dlatchsr0` and `dlatchsr1` in
/// `techmap/dfflegalize_dlatchsr_init.ys`): `$_DLATCHSR_PPP_`,
/// `$_DLATCHSR_PPN_`, `$_DLATCHSR_PNP_` and `$_DLATCHSR_NPP_`.
#[inline(always)]
fn dlatchsr_cells(
    e: bool,
    r: bool,
    s: bool,
    d: bool,
    q: [bool; 4],
) -> [bool; 4] {
    [
        cell_dffsre(d, (e, P), ((s, P), (r, P)), q[0]),
        cell_dffsre(d, (e, P), ((s, P), (r, N)), q[1]),
        cell_dffsre(d, (e, P), ((s, N), (r, P)), q[2]),
        cell_dffsre(d, (e, N), ((s, P), (r, P)), q[3]),
    ]
}

/// `techmap/dfflegalize_dlatchsr.ys`, the design `dlatchsr`. `equiv_opt
/// -assert -multiclock dfflegalize` to `$_DLATCHSR_PPP_` and to
/// `$_DLATCH_PP0_` with `$_DLATCH_PP1_` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn dlatchsr(e: bool, r: bool, s: bool, d: bool, q: [bool; 4]) -> [bool; 4] {
        dlatchsr_cells(e, r, s, d, q)
    }

    holds!(dlatchsr => [Verilog]);
};

/// `techmap/dfflegalize_dlatchsr_init.ys`, the design `top` over
/// `dlatchsr0` under `(* init = 4'h0 *)` and `dlatchsr1` under `(* init =
/// 4'hf *)`. Every `equiv_opt -assert -multiclock dfflegalize` run passes:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn dlatchsr0(
        e: bool,
        r: bool,
        s: bool,
        d: bool,
        q: [bool; 4],
    ) -> [bool; 4] {
        dlatchsr_cells(e, r, s, d, q)
    }

    #[inline(never)]
    fn dlatchsr1(
        e: bool,
        r: bool,
        s: bool,
        d: bool,
        q: [bool; 4],
    ) -> [bool; 4] {
        dlatchsr_cells(e, r, s, d, q)
    }

    #[inline(never)]
    fn top(
        (e, r, s): (bool, bool, bool),
        d: bool,
        (q0, q1): ([bool; 4], [bool; 4]),
    ) -> ([bool; 4], [bool; 4]) {
        (dlatchsr0(e, r, s, d, q0), dlatchsr1(e, r, s, d, q1))
    }

    holds!(dlatchsr0, dlatchsr1, top => [Verilog]);
};

/// `techmap/dfflegalize_sr.ys`, the design `sr`, and
/// `techmap/dfflegalize_sr_init.ys`, the design `top` over `sr0` under `(*
/// init = 3'h0 *)` and `sr1` under `(* init = 3'h7 *)`: `$_SR_PP_`,
/// `$_SR_PN_` and `$_SR_NP_` on `S` and `R`. Every `equiv_opt -assert
/// -multiclock dfflegalize` run passes: each design holds.
const _: () = {
    #[inline(always)]
    fn sr_cells(r: bool, s: bool, [q0, q1, q2]: [bool; 3]) -> [bool; 3] {
        [
            cell_sr((s, P), (r, P), q0),
            cell_sr((s, P), (r, N), q1),
            cell_sr((s, N), (r, P), q2),
        ]
    }

    #[inline(never)]
    fn sr(r: bool, s: bool, q: [bool; 3]) -> [bool; 3] {
        sr_cells(r, s, q)
    }

    #[inline(never)]
    fn sr0(r: bool, s: bool, q: [bool; 3]) -> [bool; 3] {
        sr_cells(r, s, q)
    }

    #[inline(never)]
    fn sr1(r: bool, s: bool, q: [bool; 3]) -> [bool; 3] {
        sr_cells(r, s, q)
    }

    #[inline(never)]
    fn top(
        r: bool,
        s: bool,
        (q0, q1): ([bool; 3], [bool; 3]),
    ) -> ([bool; 3], [bool; 3]) {
        (sr0(r, s, q0), sr1(r, s, q1))
    }

    holds!(sr, sr0, sr1, top => [Verilog]);
};

/// `techmap/dfflegalize_mince.ys`, the design `top`: sixteen flip-flops on
/// `D`, `C`, `R` and `S`, `ff0` to `ff7` (`$_DFFE_PP_`, `$_DFFE_PP0P_`,
/// `$_DFFE_PP1P_`, `$_SDFFE_PP0P_`, `$_SDFFE_PP1P_`, `$_SDFFCE_PP0P_`,
/// `$_SDFFCE_PP1P_`, `$_DFFSRE_PPPP_`) on `E[0]`, and `ff8` to `ff15` of the
/// same types two by two on `E[1]` to `E[4]`. `equiv_opt -assert
/// -multiclock dfflegalize ... -mince 3` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, r: bool, s: bool, e: u8, q: [bool; 16]) -> [bool; 16] {
        let bit = |index: u32| e.wrapping_shr(index) & 1 != 0;
        [
            cell_dffe(d, bit(0), P, q[0]),
            cell_adffe(d, (bit(0), P), (r, P, false), q[1]),
            cell_adffe(d, (bit(0), P), (r, P, true), q[2]),
            cell_adffe(d, (bit(0), P), (r, P, false), q[3]),
            cell_adffe(d, (bit(0), P), (r, P, true), q[4]),
            cell_sdffce(d, (bit(0), P), (r, P, false), q[5]),
            cell_sdffce(d, (bit(0), P), (r, P, true), q[6]),
            cell_dffsre(d, (bit(0), P), ((s, P), (r, P)), q[7]),
            cell_dffe(d, bit(1), P, q[8]),
            cell_adffe(d, (bit(1), P), (r, P, false), q[9]),
            cell_adffe(d, (bit(2), P), (r, P, true), q[10]),
            cell_adffe(d, (bit(2), P), (r, P, false), q[11]),
            cell_adffe(d, (bit(3), P), (r, P, true), q[12]),
            cell_sdffce(d, (bit(3), P), (r, P, false), q[13]),
            cell_sdffce(d, (bit(4), P), (r, P, true), q[14]),
            cell_dffsre(d, (bit(4), P), ((s, P), (r, P)), q[15]),
        ]
    }

    pending!(top => [Verilog]);
};

/// `techmap/dfflegalize_minsrst.ys`, the design `top`: twelve flip-flops on
/// `D`, `C` and `E`, `ff0` to `ff5` (`$_SDFF_PP0_`, `$_SDFF_PP1_`,
/// `$_SDFFE_PP0P_`, `$_SDFFE_PP1P_`, `$_SDFFCE_PP0P_`, `$_SDFFCE_PP1P_`) on
/// `R[0]`, and `ff6` to `ff11` of the same types two by two on `R[1]` to
/// `R[3]`. `equiv_opt -assert -multiclock dfflegalize ... -minsrst 3`
/// passes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, e: bool, r: u8, q: [bool; 12]) -> [bool; 12] {
        let bit = |index: u32| r.wrapping_shr(index) & 1 != 0;
        [
            cell_adff(d, bit(0), P, false),
            cell_adff(d, bit(0), P, true),
            cell_adffe(d, (e, P), (bit(0), P, false), q[2]),
            cell_adffe(d, (e, P), (bit(0), P, true), q[3]),
            cell_sdffce(d, (e, P), (bit(0), P, false), q[4]),
            cell_sdffce(d, (e, P), (bit(0), P, true), q[5]),
            cell_adff(d, bit(1), P, false),
            cell_adff(d, bit(1), P, true),
            cell_adffe(d, (e, P), (bit(2), P, false), q[8]),
            cell_adffe(d, (e, P), (bit(2), P, true), q[9]),
            cell_sdffce(d, (e, P), (bit(3), P, false), q[10]),
            cell_sdffce(d, (e, P), (bit(3), P, true), q[11]),
        ]
    }

    pending!(top => [Verilog]);
};

/// `techmap/dfflegalize_inv.ys`, the first design `top`: the 72 cells `ff0`
/// to `ff71`, each fine flip-flop, latch and set-reset type of
/// `simcells.v` at every level of its pins, on `C`, `E`, `R`, `S`, `D`, `L`
/// and `AD`. `equiv_opt -assert -multiclock dfflegalize` to the cells of
/// active-high pins and to the cells of active-low pins passes: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(
        (e, r, s): (bool, bool, bool),
        d: bool,
        (l, ad): (bool, bool),
        q: [bool; 72],
    ) -> [bool; 72] {
        let (sp, sn, rp, rn) = ((s, P), (s, N), (r, P), (r, N));
        [
            d,
            d,
            cell_dffe(d, e, P, q[2]),
            cell_dffe(d, e, N, q[3]),
            cell_dffe(d, e, P, q[4]),
            cell_adff(d, r, P, false),
            cell_adff(d, r, N, false),
            cell_adff(d, r, P, false),
            cell_adff(d, r, P, true),
            cell_adff(d, r, N, true),
            cell_adff(d, r, P, true),
            cell_adffe(d, (e, P), (r, P, false), q[11]),
            cell_adffe(d, (e, N), (r, P, false), q[12]),
            cell_adffe(d, (e, P), (r, N, false), q[13]),
            cell_adffe(d, (e, P), (r, P, false), q[14]),
            cell_adffe(d, (e, P), (r, P, true), q[15]),
            cell_adffe(d, (e, N), (r, P, true), q[16]),
            cell_adffe(d, (e, P), (r, N, true), q[17]),
            cell_adffe(d, (e, P), (r, P, true), q[18]),
            cell_dffsr(d, sp, rp),
            cell_dffsr(d, sp, rn),
            cell_dffsr(d, sn, rp),
            cell_dffsr(d, sp, rp),
            cell_dffsre(d, (e, P), (sp, rp), q[23]),
            cell_dffsre(d, (e, N), (sp, rp), q[24]),
            cell_dffsre(d, (e, P), (sp, rn), q[25]),
            cell_dffsre(d, (e, P), (sn, rp), q[26]),
            cell_dffsre(d, (e, P), (sp, rp), q[27]),
            cell_adff(d, r, P, false),
            cell_adff(d, r, N, false),
            cell_adff(d, r, P, false),
            cell_adff(d, r, P, true),
            cell_adff(d, r, N, true),
            cell_adff(d, r, P, true),
            cell_adffe(d, (e, P), (r, P, false), q[34]),
            cell_adffe(d, (e, N), (r, P, false), q[35]),
            cell_adffe(d, (e, P), (r, N, false), q[36]),
            cell_adffe(d, (e, P), (r, P, false), q[37]),
            cell_adffe(d, (e, P), (r, P, true), q[38]),
            cell_adffe(d, (e, N), (r, P, true), q[39]),
            cell_adffe(d, (e, P), (r, N, true), q[40]),
            cell_adffe(d, (e, P), (r, P, true), q[41]),
            cell_sdffce(d, (e, P), (r, P, false), q[42]),
            cell_sdffce(d, (e, N), (r, P, false), q[43]),
            cell_sdffce(d, (e, P), (r, N, false), q[44]),
            cell_sdffce(d, (e, P), (r, P, false), q[45]),
            cell_sdffce(d, (e, P), (r, P, true), q[46]),
            cell_sdffce(d, (e, N), (r, P, true), q[47]),
            cell_sdffce(d, (e, P), (r, N, true), q[48]),
            cell_sdffce(d, (e, P), (r, P, true), q[49]),
            cell_dffe(d, e, P, q[50]),
            cell_dffe(d, e, N, q[51]),
            cell_adffe(d, (e, P), (r, P, false), q[52]),
            cell_adffe(d, (e, P), (r, N, false), q[53]),
            cell_adffe(d, (e, N), (r, P, false), q[54]),
            cell_adffe(d, (e, P), (r, P, true), q[55]),
            cell_adffe(d, (e, P), (r, N, true), q[56]),
            cell_adffe(d, (e, N), (r, P, true), q[57]),
            cell_dffsre(d, (e, P), (sp, rp), q[58]),
            cell_dffsre(d, (e, P), (sp, rn), q[59]),
            cell_dffsre(d, (e, P), (sn, rp), q[60]),
            cell_dffsre(d, (e, N), (sp, rp), q[61]),
            cell_sr(sp, rp, q[62]),
            cell_sr(sp, rn, q[63]),
            cell_sr(sn, rp, q[64]),
            cell_aldff(d, l, P, ad),
            cell_aldff(d, l, N, ad),
            cell_aldff(d, l, P, ad),
            cell_aldffe(d, (e, P), (l, P, ad), q[68]),
            cell_aldffe(d, (e, N), (l, P, ad), q[69]),
            cell_aldffe(d, (e, P), (l, N, ad), q[70]),
            cell_aldffe(d, (e, P), (l, P, ad), q[71]),
        ]
    }

    holds!(top => [Verilog]);
};

/// `techmap/dfflegalize_inv.ys`, the second design `top`: `$_DFFSRE_PPPP_`,
/// `$_DFFSRE_NPPP_`, `$_DFFSRE_PNNN_` and `$_DFFSRE_NNNN_` on `C`, `E`, `R`,
/// `S` and `D`. `equiv_opt -assert -multiclock dfflegalize -cell
/// $_DFFSRE_NNNN_ x -cell $_DFFSRE_PPPP_ x` inverts the set, reset and
/// enable before the clock: the design holds.
const _: () = {
    #[inline(never)]
    fn top(e: bool, r: bool, s: bool, d: bool, q: [bool; 4]) -> [bool; 4] {
        [
            cell_dffsre(d, (e, P), ((s, P), (r, P)), q[0]),
            cell_dffsre(d, (e, P), ((s, P), (r, P)), q[1]),
            cell_dffsre(d, (e, N), ((s, N), (r, N)), q[2]),
            cell_dffsre(d, (e, N), ((s, N), (r, N)), q[3]),
        ]
    }

    holds!(top => [Verilog]);
};

/// `techmap/dfflibmap_attributes.ys`, the design `top`: one `$_DFF_N_`
/// `ff0`. `dfflibmap -liberty dfflibmap.lib` maps it onto one `dffn` that
/// keeps `hdlname=top.ff0`, `src=top.sv:5` and `my_attr=custom_one`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool) -> bool {
        d
    }

    holds!(top => [Verilog]);
};

/// The step of the design `top` of `techmap/dfflibmap.ys` and of
/// `techmap/dfflibmap_formal.ys`: `ff0` `$_DFF_P_`, `ff1` `$_DFF_PP0_`, `ff2`
/// `$_DFF_PP1_`, `ff3` `$_DFFSR_PPP_`, `ff4` `$_DFFSR_NNN_` on `s4` and `r4`,
/// `ff5` `$_DFFE_PP_`, and `Q[11:6] = ~Q[5:0]`.
#[inline(always)]
fn dfflibmap_top(
    (d, e, s, r): (bool, bool, bool, bool),
    (s4, r4): (bool, bool),
    q5: bool,
) -> [bool; 12] {
    let low = [
        d,
        cell_adff(d, r, P, false),
        cell_adff(d, r, P, true),
        cell_dffsr(d, (s, P), (r, P)),
        cell_dffsr(d, (s4, N), (r4, N)),
        cell_dffe(d, e, P, q5),
    ];
    [
        low[0], low[1], low[2], low[3], low[4], low[5], !low[0], !low[1],
        !low[2], !low[3], !low[4], !low[5],
    ]
}

/// `techmap/dfflibmap.ys`, the design `top`, whose `ff4` `$_DFFSR_NNN_`
/// takes `R` and `S` as they stand. `equiv_opt -map dfflibmap-sim.v -assert
/// -multiclock dfflibmap -liberty dfflibmap.lib`, with `-prepare` and with
/// `-map-only`, passes; the mapping leaves five `$_NOT_`, one `dffn`, four
/// `dffsr` and one `dffe`, `-dont_use *ffn` leaves five `dffsr`, and
/// `dfflibmap_dffsr_mixedpol.lib` with `-dont_use dffsr` four
/// `dffsr_mixedpol` and one more `$_NOT_` on `ff2.CLEAR`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(c: (bool, bool, bool, bool), q5: bool) -> [bool; 12] {
        let (_, _, s, r) = c;
        dfflibmap_top(c, (s, r), q5)
    }

    holds!(top => [Verilog]);
};

/// The design `top` of `techmap/dfflibmap_formal.ys`, whose `ff4`
/// `$_DFFSR_NNN_` takes `~R` and `~S`, under `assume property (~R || ~S)`
/// where `assumed` holds: a step where both `R` and `S` hold ends the run
/// and keeps the registers.
#[inline(always)]
fn dfflibmap_formal_top(
    c: (bool, bool, bool, bool),
    q: [bool; 12],
    assumed: bool,
) -> [bool; 12] {
    let (_, _, s, r) = c;
    if assumed && r && s {
        return q;
    }
    dfflibmap_top(c, (!s, !r), q[5])
}

/// `techmap/dfflibmap_formal.ys`, the design `top` under the assumption,
/// mapped onto `dfflibmap_dffsr_s.lib`, `dfflibmap_dffsr_r.lib`,
/// `dfflibmap_dffsr_l.lib`, `dfflibmap_dffsr_h.lib` and
/// `dfflibmap_dffsr_not_next_l.lib`: after `clk2fflogic`, `sat -verify
/// -prove-asserts -set-assumes -enable_undef -set-init-undef -seq 3` proves
/// the miter of `top_unmapped` and `top`, and `sat -falsify` without the
/// assumption finds the step where both `R` and `S` hold: each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro libraries($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(c: (bool, bool, bool, bool), q: [bool; 12]) -> [bool; 12] {
                dfflibmap_formal_top(c, q, true)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    libraries!(dffsr_s, dffsr_r, dffsr_l, dffsr_h, dffsr_not_next_l,);
};

/// `techmap/dfflibmap_formal.ys`, the design `top` without the assumption,
/// mapped onto `dfflibmap_dffsr_x.lib` (`dffsr_x`), and onto
/// `dfflibmap_dffn_dffe.lib` with `dfflibmap_dffsr_not_next.lib`
/// (`dffsr_not_next`): `sat -verify -prove-asserts -set-init-undef -seq 3`
/// proves each miter: each design holds.
const _: () = {
    #[inline(never)]
    fn dffsr_x(c: (bool, bool, bool, bool), q: [bool; 12]) -> [bool; 12] {
        dfflibmap_formal_top(c, q, false)
    }

    #[inline(never)]
    fn dffsr_not_next(
        c: (bool, bool, bool, bool),
        q: [bool; 12],
    ) -> [bool; 12] {
        dfflibmap_formal_top(c, q, false)
    }

    holds!(dffsr_x, dffsr_not_next => [Verilog]);
};

/// `techmap/dfflibmap_formal.ys`, the last two designs `top`: the process
/// `Q <= 0` under `posedge R`, else `Q <= 1` under `posedge S`, else `Q <=
/// D` (`dffsr_priority`), and the preset `Q <= 1'b1` under `negedge R`,
/// else `Q <= D` (`dff_preset`). `simplemap`, `dfflibmap` onto
/// `dfflibmap_dffn_dffe.lib` with `dfflibmap_dffsr_not_next.lib` and with
/// `dfflibmap_dff_not_next.lib`, `equiv_induct -set-assumes` and
/// `equiv_status -assert` pass: each design holds.
const _: () = {
    #[inline(never)]
    fn dffsr_priority(d: bool, s: bool, r: bool) -> bool {
        if r {
            false
        } else if s {
            true
        } else {
            d
        }
    }

    #[inline(never)]
    fn dff_preset(d: bool, r: bool) -> bool {
        if !r { true } else { d }
    }

    holds!(dffsr_priority, dff_preset => [Verilog]);
};

/// `techmap/dfflibmap_noninv.ys`, the design `top`: one `$_DFF_P_`.
/// `dfflibmap -liberty dfflibmap_noninv.lib` picks `DFF_Q` without a
/// `$_NOT_`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool) -> bool {
        d
    }

    holds!(top => [Verilog]);
};

/// `techmap/dfflibmap_proc_formal.ys`, the design `top`: four processes on
/// `posedge C, posedge S, posedge R`, `Q[0]` the reset over the set, `Q[1]`
/// the set over the reset, `Q[2]` and `Q[3]` the same with the enable `E`,
/// and `Q[7:4] = ~Q[3:0]`. `dfflibmap` onto `dfflibmap_dffsr_s.lib`,
/// `dfflibmap_dffsr_r.lib`, `dfflibmap_dffsr_l.lib`,
/// `dfflibmap_dffsr_h.lib`, `dfflibmap_dffsr_mixedpol.lib`,
/// `dfflibmap_dffsr_not_next.lib` and `dfflibmap_dffsr_not_next_l.lib`
/// maps four flip-flops each time (`  mapped 4`) and `sat -verify -seq 3`
/// proves each miter: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, e: bool, s: bool, r: bool, q: [bool; 4]) -> [bool; 8] {
        let q0 = if r {
            false
        } else if s {
            true
        } else {
            d
        };
        let q1 = if s {
            true
        } else if r {
            false
        } else {
            d
        };
        let q2 = if r {
            false
        } else if s {
            true
        } else if e {
            d
        } else {
            q[2]
        };
        let q3 = if s {
            true
        } else if r {
            false
        } else if e {
            d
        } else {
            q[3]
        };
        [q0, q1, q2, q3, !q0, !q1, !q2, !q3]
    }

    holds!(top => [Verilog]);
};

/// `techmap/dfflibmap_resetval_clobber.ys`, the design `top`: one
/// `$_DFF_PP0_`. `dfflibmap -liberty dfflibmap_resetval_clobber.lib` keeps
/// the cell, whose library flip-flop resets to another value (`select
/// -assert-count 1 t:$_DFF_PP0_ top %i`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, r: bool) -> bool {
        cell_adff(d, r, P, false)
    }

    holds!(top => [Verilog]);
};

/// `techmap/dfflibmap_wide.ys`, the design `dff` of `sim/dff.v`: `q <= d` on
/// `posedge clk`. After `proc`, `dfflibmap -liberty dfflibmap.lib` ends with
/// an error on the coarse `$dff` (`logger -expect error "not supported"
/// 1`), a failure of the liberty file of the script: the design takes the
/// verdict of the flow of the Verilog lane, where it holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        d
    }

    holds!(dff => [Verilog]);
};

/// The step of the design `top` of `techmap/dlatchlibmap.ys` and of
/// `techmap/dlatchlibmap_formal.ys`: `latch0` `$_DLATCH_P_`, `latch1`
/// `$_DLATCH_PP0_`, `latch2` `$_DLATCH_PP1_`, `latch3` `$_DLATCHSR_PPP_`,
/// `latch4` `$_DLATCHSR_NNN_` on `s4` and `r4`, and `Q[9:5] = ~Q[4:0]`.
#[inline(always)]
fn dlatchlibmap_top(
    (e, d, s, r): (bool, bool, bool, bool),
    (s4, r4): (bool, bool),
    q: [bool; 10],
) -> [bool; 10] {
    let low = [
        cell_dffe(d, e, P, q[0]),
        cell_adffe(d, (e, P), (r, P, false), q[1]),
        cell_adffe(d, (e, P), (r, P, true), q[2]),
        cell_dffsre(d, (e, P), ((s, P), (r, P)), q[3]),
        cell_dffsre(d, (e, N), ((s4, N), (r4, N)), q[4]),
    ];
    [
        low[0], low[1], low[2], low[3], low[4], !low[0], !low[1], !low[2],
        !low[3], !low[4],
    ]
}

/// `techmap/dlatchlibmap.ys`, the design `top`, whose `latch4`
/// `$_DLATCHSR_NNN_` takes `R` and `S` as they stand. `equiv_opt -map
/// dlatchlibmap-sim.v -assert -multiclock dfflibmap -liberty
/// dlatchlibmap.lib`, with `-prepare` and with `-map-only`, passes, and the
/// maps onto `dlatchlibmap_dlatchn.lib` with `dlatchlibmap_dlatchsr_r.lib`,
/// under `-dont_use *latchn` and onto `dlatchlibmap_dlatchsr_mixedpol.lib`
/// leave the cells the script counts: the design holds.
const _: () = {
    #[inline(never)]
    fn top(c: (bool, bool, bool, bool), q: [bool; 10]) -> [bool; 10] {
        let (_, _, s, r) = c;
        dlatchlibmap_top(c, (s, r), q)
    }

    holds!(top => [Verilog]);
};

/// `techmap/dlatchlibmap_formal.ys`, the design `top`, whose `latch4`
/// `$_DLATCHSR_NNN_` takes `~R` and `~S`, under `assume property (~R ||
/// ~S)` mapped onto `dlatchlibmap_dlatchsr_s.lib`,
/// `dlatchlibmap_dlatchsr_r.lib`, `dlatchlibmap_dlatchsr_l.lib`,
/// `dlatchlibmap_dlatchsr_h.lib` and `dlatchlibmap_dlatchsr_not_data_l.lib`,
/// and without it onto `dlatchlibmap_dlatchsr_x.lib` (`dlatchsr_x`) and
/// `dlatchlibmap_dlatchn.lib` with `dlatchlibmap_dlatchsr_not_data.lib`
/// (`dlatchsr_not_data`): `sat -verify -seq 3` proves each miter, and `sat
/// -falsify` without the assumption finds the step where both `R` and `S`
/// hold: each design holds.
const _: () = {
    #[inline(always)]
    fn formal(
        c: (bool, bool, bool, bool),
        q: [bool; 10],
        assumed: bool,
    ) -> [bool; 10] {
        let (_, _, s, r) = c;
        if assumed && r && s {
            return q;
        }
        dlatchlibmap_top(c, (!s, !r), q)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro libraries($($name:ident => $assumed:literal),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(c: (bool, bool, bool, bool), q: [bool; 10]) -> [bool; 10] {
                formal(c, q, $assumed)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    libraries!(
        dlatchsr_s => true,
        dlatchsr_r => true,
        dlatchsr_l => true,
        dlatchsr_h => true,
        dlatchsr_x => false,
        dlatchsr_not_data => false,
        dlatchsr_not_data_l => true,
    );
};

/// `techmap/dlatchlibmap_formal.ys`, the last two designs `top`: the latch
/// `Q <= 1'b0` under `R`, else `Q <= 1'b1` under `S`, else `Q <= D` under
/// `E` (`dlatchsr_priority`), and the preset latch `Q <= 1'b1` under `~R`,
/// else `Q <= D` under `E` (`dlatch_preset`). `dfflibmap` onto
/// `dlatchlibmap_dlatchn.lib` with `dlatchlibmap_dlatchsr_not_data.lib` and
/// with `dlatchlibmap_dlatch_not_data.lib`, `equiv_induct -set-assumes` and
/// `equiv_status -assert` pass: each design holds.
const _: () = {
    #[inline(never)]
    fn dlatchsr_priority(e: bool, d: bool, s: bool, r: bool, q: bool) -> bool {
        if r {
            false
        } else if s {
            true
        } else if e {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn dlatch_preset(e: bool, d: bool, r: bool, q: bool) -> bool {
        if !r {
            true
        } else if e {
            d
        } else {
            q
        }
    }

    holds!(dlatchsr_priority, dlatch_preset => [Verilog]);
};

/// `techmap/dlatchlibmap_proc_formal.ys`, the design `top`: two
/// `always_latch` processes, `Q[0]` the reset over the set and `Q[1]` the
/// set over the reset, each `Q <= D` under `E`, and `Q[3:2] = ~Q[1:0]`.
/// `dfflibmap` onto `dlatchlibmap_dlatchsr_s.lib`, `_r`, `_l`, `_h`,
/// `_mixedpol`, `_not_data` and `_not_data_l` maps two latches each time
/// (`  mapped 2`) and `sat -verify -seq 3` proves each miter: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(e: bool, d: bool, s: bool, r: bool, q: [bool; 2]) -> [bool; 4] {
        let q0 = if r {
            false
        } else if s {
            true
        } else if e {
            d
        } else {
            q[0]
        };
        let q1 = if s {
            true
        } else if r {
            false
        } else if e {
            d
        } else {
            q[1]
        };
        [q0, q1, !q0, !q1]
    }

    holds!(top => [Verilog]);
};

/// `techmap/dlatchlibmap_wide.ys`, the design `dlatch` of `sim/dlatch.v`:
/// `q = d` under `en`. After `proc`, `dfflibmap -liberty dlatchlibmap.lib`
/// ends with an error on the coarse `$dlatch` (`logger -expect error "not
/// supported" 1`), a failure of the liberty file of the script: the design
/// takes the verdict of the flow of the Verilog lane, where it holds.
const _: () = {
    #[inline(never)]
    fn dlatch(d: bool, en: bool, q: bool) -> bool {
        if en { d } else { q }
    }

    holds!(dlatch => [Verilog]);
};

/// `techmap/dffunmap.ys`, the design `top`: the 2-bit coarse cells on the
/// falling edge of `C`, `ff0` `$dff`, `ff1` `$dffe` of `EN_POLARITY 1'b0`,
/// `ff2` `$sdff` of `SRST_POLARITY 1'b0` and `SRST_VALUE 2'h2`, `ff3`
/// `$sdffe` and `ff4` `$sdffce` of `SRST_VALUE 2'h2`, `ff5` `$adff` of
/// `ARST_POLARITY 1'b0` and `ff6` `$adffe` of `ARST_VALUE 2'h2`, `ff7`
/// `$dffsr` of `CLR({R, S})` at `CLR_POLARITY 1'b0` and `SET({S, R})`, and
/// `ff8` `$dffsre` of `CLR({R, R})` and `SET({S, S})` at `SET_POLARITY
/// 1'b0`, each bit clearing before it sets. `equiv_opt -assert -async2sync
/// dffunmap`, with `-ce-only` and with `-srst-only`, over the coarse and
/// the `simplemap` cells, passes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(r: bool, e: bool, s: bool, d: u8, q: u32) -> u32 {
        let d = u32::from(d & 0b11);
        let held = |index: u32| q.wrapping_shr(index) & 0b11;
        let ff0 = d;
        let ff1 = if !e { d } else { held(2) };
        let ff2 = if !r { 0b10 } else { d };
        let ff3 = if r {
            0b10
        } else if e {
            d
        } else {
            held(6)
        };
        let ff4 = if e { if r { 0b10 } else { d } } else { held(8) };
        let ff5 = if !r { 0b10 } else { d };
        let ff6 = if r {
            0b10
        } else if e {
            d
        } else {
            held(12)
        };
        let bit = |clear: bool, set: bool, data: u32| {
            if clear {
                0
            } else if set {
                1
            } else {
                data
            }
        };
        let ff7 = bit(!s, r, d & 1) | (bit(!r, s, d >> 1) << 1);
        let sre = |data: u32, old: u32| {
            if r {
                0
            } else if !s {
                1
            } else if e {
                data
            } else {
                old
            }
        };
        let ff8 = sre(d & 1, held(16) & 1) | (sre(d >> 1, held(17) & 1) << 1);
        ff0 | (ff1 << 2)
            | (ff2 << 4)
            | (ff3 << 6)
            | (ff4 << 8)
            | (ff5 << 10)
            | (ff6 << 12)
            | (ff7 << 14)
            | (ff8 << 16)
    }

    pending!(top => [Verilog]);
};

/// `techmap/extractinv.ys`, the designs `ff4`, whose 4-bit `q` nothing
/// drives, under `DATA_INV` and the `(* invertible_pin *)` inputs, `inv`,
/// whose `o` nothing drives, and `top`, the instance `ff_inst` of `ff4 #(.
/// DATA_INV(4'h5))` over `{d3, d2, d1, d0}` driving the 1-bit `q`.
/// `extractinv -inv inv o:i` puts an `inv` before `d0` and `d2` (`select
/// -assert-count 2 top/t:inv`): the design holds.
const _: () = {
    #[inline(never)]
    fn ff4(_clk: bool, _d: u8) -> u8 {
        0
    }

    #[inline(never)]
    fn inv(_i: bool) -> bool {
        false
    }

    #[inline(never)]
    fn top(d: [bool; 4], clk: bool) -> bool {
        let [d0, d1, d2, d3] = d;
        let bus = u8::from(d0)
            | (u8::from(d1) << 1)
            | (u8::from(d2) << 2)
            | (u8::from(d3) << 3);
        ff4(clk, bus) & 1 != 0
    }

    holds!(ff4, inv, top => [Verilog]);
};

/// `techmap/iopadmap.ys`, the first design: the empty pad modules `ibuf`,
/// `obuf`, `obuft` and `iobuf`, whose outputs nothing drives, `buf_inside`,
/// and the modules `a` to `k`: `a` passes `i`, `b`, `c`, `i` and `j` answer
/// the undriven output of a pad module, `d` drives `o = oe ? i : 1'bz` with
/// `o2 = o` and `o3 = ~o`, `e` the same onto its `inout io`, `f` drives `o =
/// 1'bz`, `g` reads its `inout io`, `h` drives `io = i` and reads it back,
/// and `k` drives its `inout o` with `1'bz`. `tribuf`, `simplemap`,
/// `iopadmap -bits` with `ibuf`, `obuf`, `obuft` and `iobuf`, `hierarchy
/// -check` and `check` pass with the pads the script counts: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn ibuf(_i: bool) -> bool {
        false
    }

    #[inline(never)]
    fn obuf(_i: bool) -> bool {
        false
    }

    #[inline(never)]
    fn obuft(_i: bool, _oe: bool) -> bool {
        false
    }

    #[inline(never)]
    fn iobuf(_i: bool, _oe: bool, _io: bool) -> (bool, bool) {
        (false, false)
    }

    #[inline(never)]
    fn buf_inside(i: bool) -> bool {
        obuf(i)
    }

    #[inline(never)]
    fn a(i: bool) -> bool {
        i
    }

    #[inline(never)]
    fn b(i: bool) -> bool {
        ibuf(i)
    }

    #[inline(never)]
    fn c(i: bool) -> bool {
        obuf(i)
    }

    #[inline(never)]
    fn d(i: bool, oe: bool) -> (bool, bool, bool) {
        let o = if oe { i } else { false };
        (o, o, !o)
    }

    #[inline(never)]
    fn e(i: bool, oe: bool, io: bool) -> (bool, bool, bool) {
        let net = if oe { i } else { io };
        (if oe { i } else { false }, net, !net)
    }

    #[inline(never)]
    fn f() -> (bool, bool) {
        (false, false)
    }

    #[inline(never)]
    fn g(io: bool) -> (bool, bool) {
        (false, io)
    }

    #[inline(never)]
    fn h(_io: bool, i: bool) -> (bool, bool) {
        (i, i)
    }

    #[inline(never)]
    fn i(i: bool) -> bool {
        buf_inside(i)
    }

    #[inline(never)]
    fn j(i: bool) -> bool {
        obuf(i)
    }

    #[inline(never)]
    fn k(_o: bool, _o2: bool) -> (bool, bool) {
        (false, false)
    }

    holds!(
        ibuf, obuf, obuft, iobuf, buf_inside, a, b, c, d, e, f, g, h, i, j, k
        => [Verilog]
    );
};

/// `techmap/iopadmap.ys`, the second design: the empty `obuf`, `obuft`,
/// `iobuf` and `sub`; `a` answers the output of `sub` under `(* init=1'b1
/// *)`, `b` drives `o = oe ? w : 2'bz` of the outputs `w` of two `sub` under
/// `(* init=2'b1x *)`, and `c` drives `io = oe ? i : 1'bz` under `(*
/// init=1'b0 *)` and answers `{o1, o2} = {io, io}`. `iopadmap` moves each
/// `init` onto the pad input: the design holds.
const _: () = {
    #[inline(never)]
    fn sub(_i: bool) -> bool {
        false
    }

    #[inline(never)]
    fn a(i: bool) -> bool {
        sub(i)
    }

    #[inline(never)]
    fn b(i: u8, oe: u8) -> u8 {
        let w = u8::from(sub(i & 1 != 0)) | (u8::from(sub(i & 0b10 != 0)) << 1);
        if oe & 0b11 != 0 { w } else { 0 }
    }

    #[inline(never)]
    fn c(i: bool, oe: bool, io: bool) -> (bool, bool, bool) {
        let net = if oe { i } else { io };
        (if oe { i } else { false }, net, net)
    }

    holds!(sub, a, b, c => [Verilog]);
};

/// `techmap/lut2bmux.ys`, the RTLIL design `top`: the `$lut` of `WIDTH 4`
/// and `LUT 16'0110100110010110` answers the bit of the table that `A`
/// indexes, the parity of `A`. `equiv_opt -assert lut2bmux` passes and
/// `lut2bmux` leaves one `$bmux` of `WIDTH=1` and `S_WIDTH=4`: the design
/// holds.
const _: () = {
    const LUT: u16 = 0b0110100110010110;

    #[inline(never)]
    fn top(a: u8) -> bool {
        LUT.wrapping_shr(u32::from(a & 0xF)) & 1 != 0
    }

    holds!(top => [Verilog]);
};

/// `techmap/lut2mux.ys`, the RTLIL design `top`: the `$lut` `u_lut` of
/// `WIDTH 2` and `LUT 4'0110` over `a`. `lut2mux` writes three `$_MUX_`
/// (`gate`) and `lut2mux -word` three `$mux` (`word`), and `equiv_make`,
/// `equiv_simple`, `equiv_induct` and `equiv_status -assert` prove the two
/// equal (`equiv`): the design holds.
const _: () = {
    const LUT: u8 = 0b0110;

    #[inline(never)]
    fn top(a: u8) -> bool {
        LUT.wrapping_shr(u32::from(a & 0b11)) & 1 != 0
    }

    #[inline(never)]
    fn gate(a: u8) -> bool {
        let (a0, a1) = (a & 1 != 0, a & 0b10 != 0);
        let low = if a0 { LUT & 0b10 != 0 } else { LUT & 0b01 != 0 };
        let high = if a0 {
            LUT & 0b1000 != 0
        } else {
            LUT & 0b0100 != 0
        };
        if a1 { high } else { low }
    }

    #[inline(never)]
    fn word(a: u8) -> bool {
        gate(a)
    }

    #[inline(never)]
    fn equiv(a: u8) {
        asserted(gate(a) == word(a));
    }

    holds!(top, gate, word, equiv => [Verilog]);
};

/// `techmap/mcm.ys`, `MCM normalized A-operation width`: `a = x * 17'd9`, `b
/// = x * 17'd397` and `c = x * 17'd505` of the 8-bit `x` over 17 bits.
/// `equiv_opt -assert mcm` leaves no `$mul`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8) -> (u32, u32, u32) {
        let x = u32::from(x);
        (
            x.wrapping_mul(9) & 0x1_FFFF,
            x.wrapping_mul(397) & 0x1_FFFF,
            x.wrapping_mul(505) & 0x1_FFFF,
        )
    }

    holds!(top => [Verilog]);
};

/// `techmap/mcm.ys`, `MCM handles wide coefficients`: `y = x *
/// 48'h1_0000_0003` over 48 bits. `equiv_opt -assert mcm` leaves no `$mul`
/// and two `$add` and `$sub`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8) -> u64 {
        u64::from(x).wrapping_mul(0x1_0000_0003) & 0xFFFF_FFFF_FFFF
    }

    holds!(top => [Verilog]);
};

/// `techmap/mcm.ys`, `MCM handles very wide coefficients`: `y = x * 128'h
/// ffff_ffff_ffff_ffff_ffff_ffff_ffff_fffd` of the signed 8-bit `x` into the
/// signed 136-bit `y`; the unsigned constant makes the product unsigned, so
/// `x` widens with zeros, and the product `x * 2**128 - 3 * x` takes its top
/// eight bits from `x` less the borrow. `equiv_opt -assert mcm -max_shift
/// 128` leaves no `$mul`, and the machine ends the 128-bit product (`this
/// Verilog design has no XMulHi64U unit`): the design breaks.
const _: () = {
    #[inline(never)]
    fn top(x: u8) -> [u64; 3] {
        let low = u128::from(x)
            .wrapping_mul(0xffff_ffff_ffff_ffff_ffff_ffff_ffff_fffd);
        let high = u64::from(x).wrapping_sub(u64::from(x != 0)) & 0xFF;
        [low as u64, (low >> 64) as u64, high]
    }

    breaks!(top => [Verilog]);
};

/// `techmap/mcm.ys`, `MCM prunes dead greedy-search intermediates`: `y = x
/// * 16'd397` over 16 bits. `equiv_opt -assert mcm` leaves no `$mul` and at
/// most three `$add` and `$sub`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8) -> u16 {
        u16::from(x).wrapping_mul(397)
    }

    holds!(top => [Verilog]);
};

/// `techmap/mcm.ys`, `MCM accepts a profitable shared graph`: `a = x *
/// 16'd3` and `b = x * 16'd21`. `equiv_opt -assert mcm` leaves no `$mul` and
/// two `$add` and `$sub`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8) -> (u16, u16) {
        (u16::from(x).wrapping_mul(3), u16::from(x).wrapping_mul(21))
    }

    holds!(top => [Verilog]);
};

/// `techmap/mcm.ys`, `MCM accounts negative-coefficients`: `negative = x *
/// -4'sd3` of the signed 4-bit `x` over 8 signed bits. `equiv_opt -assert
/// mcm` leaves no `$mul` and one `$add` or `$sub`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8) -> u8 {
        let x = sext(u64::from(x), 4);
        (x.wrapping_mul(3_u64.wrapping_neg()) & 0xFF) as u8
    }

    holds!(top => [Verilog]);
};

/// `techmap/mcm.ys`, `MCM accounts for negative-coefficient output depth`:
/// `positive = x * 4'sd3` and `negative = x * -4'sd3` of the signed 4-bit
/// `x`. `equiv_opt -assert mcm -depth 1` keeps one `$mul`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8) -> (u8, u8) {
        let x = sext(u64::from(x), 4);
        (
            (x.wrapping_mul(3) & 0xFF) as u8,
            (x.wrapping_mul(3_u64.wrapping_neg()) & 0xFF) as u8,
        )
    }

    holds!(top => [Verilog]);
};

/// `techmap/mcm.ys`, `MCM demanded widths preserve differently truncated
/// outputs`: `narrow = x * 9'sd21` over 9 signed bits and `wide = x *
/// 21'sd341` over 21 signed bits of the signed 12-bit `x`. `equiv_opt
/// -assert mcm` leaves no `$mul`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u16) -> (u16, u32) {
        let x = sext(u64::from(x), 12);
        (
            (x.wrapping_mul(21) & 0x1FF) as u16,
            (x.wrapping_mul(341) & 0x1F_FFFF) as u32,
        )
    }

    holds!(top => [Verilog]);
};

/// `techmap/module_not_derived.ys`, the first design `top`: `y = a + b`
/// over 8 bits. `prep`, `alumacc` and `techmap -max_iter 1` leave a `$lcu`
/// without `module_not_derived`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> u8 {
        a.wrapping_add(b)
    }

    holds!(top => [Verilog]);
};

/// `techmap/module_not_derived.ys`, the second design: `mycell`, `y = a`,
/// and `top`, its instance `u0`, which keeps `module_not_derived`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn mycell(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn top(a: bool) -> bool {
        mycell(a)
    }

    holds!(mycell, top => [Verilog]);
};

/// `techmap/mul2dsp_asymmetric.ys`, the design `top`: `y = a * b` of the
/// signed 4-bit `a` and 13-bit `b` over 17 signed bits. `techmap -map
/// +/mul2dsp.v` under `DSP_A_MINWIDTH=10` and `DSP_B_MINWIDTH=4` puts the
/// wide operand on `A` and maps one `$__MUL18X18`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u16) -> u32 {
        let product =
            sext(u64::from(a), 4).wrapping_mul(sext(u64::from(b), 13));
        (product & 0x1_FFFF) as u32
    }

    holds!(top => [Verilog]);
};

/// `techmap/pmux2mux.ys`, the design `top`: the `$pmux` `pm` of `WIDTH 4`
/// and `S_WIDTH 2` over `A` and `{B1, B0}`: `B0` under `S == 2'b01`, `B1`
/// under `S == 2'b10`, `A` under `S == 0`, and `x`, zero, under both bits.
/// `equiv_opt -assert techmap -map +/pmux2mux.v` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b0: u8, b1: u8, s: u8) -> u8 {
        match s & 0b11 {
            0b00 => a & 0xF,
            0b01 => b0 & 0xF,
            0b10 => b1 & 0xF,
            _ => 0,
        }
    }

    holds!(top => [Verilog]);
};

/// `techmap/shiftx2mux.ys`, the design `sc1`: `binary_out = 0`, and under
/// `enable` the input `i1` to `i11` that `encoder_in` names from `4'h1` to
/// `4'hb` (`i12` to `i15` stand in a comment). `pmux2shiftx`, `techmap`,
/// `abc -lut 6` and `abc9 -lut 6` leave 16 `$lut`, and `sat -verify
/// -prove-asserts` proves each miter: the design holds.
const _: () = {
    #[inline(never)]
    fn sc1(i: [u8; 15], encoder_in: u8, enable: bool) -> u8 {
        let mut binary_out = 0;
        if enable {
            binary_out = match encoder_in & 0xF {
                0x1 => i[0],
                0x2 => i[1],
                0x3 => i[2],
                0x4 => i[3],
                0x5 => i[4],
                0x6 => i[5],
                0x7 => i[6],
                0x8 => i[7],
                0x9 => i[8],
                0xa => i[9],
                0xb => i[10],
                _ => binary_out,
            } & 0xF;
        }
        binary_out
    }

    holds!(sc1 => [Verilog]);
};

/// `techmap/shiftx2mux.ys`, the design `top`: `AA = {1'bx, A}` of the 7-bit
/// `A` and `Y = AA[B*2 +: 2]`, the bit `x` reading zero. `opt`, `wreduce`
/// and `equiv_opt -assert techmap` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> u8 {
        let aa = a & 0x7F;
        aa.wrapping_shr(u32::from(b & 0b11).wrapping_mul(2)) & 0b11
    }

    holds!(top => [Verilog]);
};

/// `techmap/techmap_chtype.ys`, the first design `top`: the instance
/// `suuuub` of `foo #(.WIDTH(8))`, which `techmap -map %techmap` turns into
/// the cell `LCU_8` (`techmap_chtype=$sformatf("LCU_%0d", WIDTH)`), whose
/// output `co` reads as an argument; `select -assert-count 1 t:LCU_8`
/// passes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(_pi: u8, _gi: u8, _ci: bool, lcu_co: u8) -> u8 {
        lcu_co & 0xF
    }

    holds!(top => [Verilog]);
};

/// `techmap/techmap_chtype.ys`, the second design `top`: `Y = A ^ B`.
/// `chtype -publish_icells` completes (YosysHQ/yosys issue 5414): the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        a ^ b
    }

    holds!(top => [Verilog]);
};

/// `techmap/techmap_replace.ys`, the design `top` under each of the two
/// maps of `sub`: the instance `s0` turns into the cells `foobar` and
/// `s0.blah` of `barfoo` and the wire `s0.asdf = i` (`top_replace`), and
/// into `s0.blah` and `s0.asdf` alone (`top_blah`); the output `o` of the
/// unknown cells reads as an argument. `select -assert-any w:s0.asdf` and
/// `select -assert-any c:s0.blah` pass: each design holds.
const _: () = {
    #[inline(never)]
    fn top_replace(i: bool, cell_o: bool) -> bool {
        let _asdf = i;
        cell_o
    }

    #[inline(never)]
    fn top_blah(i: bool, cell_o: bool) -> bool {
        let _asdf = i;
        cell_o
    }

    holds!(top_replace, top_blah => [Verilog]);
};

/// `techmap/wireinit.ys`, the designs `ffbb`, whose `Q` nothing drives, and
/// `top`: `q0 <= d`, `q1 <= d`, `qq0 <= q0` and `qx <= d` on `posedge clk`
/// from the initial values 0, 1, 0 and none. `techmap -map %map` and `-map
/// %map_noremove` turn the flip-flops of init 0 and `x` into `ffbb` of
/// `INIT=1'b0` and `INIT=1'bx` and keep `q1` (`_TECHMAP_FAIL_` on
/// `_TECHMAP_WIREINIT_Q_ === 1'b1`), dropping the `init` under
/// `_TECHMAP_REMOVEINIT_Q_ = 1'b1` alone: the design holds.
const _: () = {
    #[inline(never)]
    fn ffbb(_d: bool, _c: bool) -> bool {
        false
    }

    #[inline(never)]
    fn top(d: bool, q0: bool) -> (bool, bool, bool, bool) {
        (d, d, q0, d)
    }

    holds!(ffbb, top => [Verilog]);
};

/// `techmap/xaiger2-5169.ys`, the RTLIL design `top`: `led = !w` of the
/// output `w` of the `(* abc9_box, lib_whitebox *)` `CC_MX4`, `Y = S1 ? (S0 ?
/// D3 : D2) : (S0 ? D1 : D0)`, over the inputs `1'x` and the empty `D3`, all
/// zero. `abc_new` with `normal.lib` and `dff.lib` keeps one `CC_MX4` and
/// `check -assert` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn cc_mx4([d0, d1, d2, d3]: [bool; 4], s0: bool, s1: bool) -> bool {
        if s1 {
            if s0 { d3 } else { d2 }
        } else if s0 {
            d1
        } else {
            d0
        }
    }

    #[inline(never)]
    fn top() -> bool {
        let w = cc_mx4([false; 4], false, false);
        !w
    }

    holds!(cc_mx4, top => [Verilog]);
};

/// `techmap/xaiger2-keep-box.ys`, the design `top`: the `(* abc9_box,
/// blackbox *)` `box` drives the `(* keep *)` wire `a`, and `y = ~d`. `abc9
/// -lut 4` and `opt_clean` keep the box on `a`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool, box_o: bool) -> bool {
        let _a = box_o;
        !d
    }

    holds!(top => [Verilog]);
};

/// The step of the first two designs `top` of `techmap/zinit.ys`: `dff0` to
/// `dff7`, `$_DFF_NN0_`, `$_DFF_NN1_`, `$_DFF_NP0_`, `$_DFF_NP1_`,
/// `$_DFF_PN0_`, `$_DFF_PN1_`, `$_DFF_PP0_` and `$_DFF_PP1_` on `D[0]`, `Q[8]
/// = 0`, and the 2-bit `$adff` `dff8` of `ARST_POLARITY 1'b0` and
/// `ARST_VALUE 2'b10` and `dff9` of `ARST_POLARITY 1'b1` and `ARST_VALUE
/// 2'b01` on `D`.
#[inline(always)]
fn zinit_adff(r: bool, d: u8) -> u16 {
    let d0 = d & 1 != 0;
    let cells = [
        cell_adff(d0, r, N, false),
        cell_adff(d0, r, N, true),
        cell_adff(d0, r, P, false),
        cell_adff(d0, r, P, true),
        cell_adff(d0, r, N, false),
        cell_adff(d0, r, N, true),
        cell_adff(d0, r, P, false),
        cell_adff(d0, r, P, true),
    ];
    let mut q = 0_u16;
    let mut index = 0_usize;
    while index < 8 {
        q |= u16::from(cells[index]).wrapping_shl(index as u32);
        index = index.wrapping_add(1);
    }
    let dff8 = if !r { 0b10 } else { u16::from(d & 0b11) };
    let dff9 = if r { 0b01 } else { u16::from(d & 0b11) };
    q | (dff8 << 9) | (dff9 << 11)
}

/// `techmap/zinit.ys`, the first design `top` under `(* init = {2'b10,
/// 2'b01, 1'b1, {8{1'b1}}} *)`. `equiv_opt -assert -multiclock zinit` turns
/// every flip-flop of init 1 into one of init 0 between `$_NOT_` and `$xor`
/// (16 `$_NOT_`, 4 `$xor`), leaving `init=13'bxxxx1xxxxxxxx`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(r: bool, d: u8) -> u16 {
        zinit_adff(r, d)
    }

    holds!(top => [Verilog]);
};

/// `techmap/zinit.ys`, the second design `top` under `(* init = {2'bx0,
/// 2'b0x, 1'b1, {8{1'b0}}} *)`. `equiv_opt -assert -multiclock zinit` adds
/// no `$_NOT_` and leaves `init=13'bx00x100000000`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(r: bool, d: u8) -> u16 {
        zinit_adff(r, d)
    }

    holds!(top => [Verilog]);
};

/// The step of the last two designs `top` of `techmap/zinit.ys`: `dff0` to
/// `dff7` the `$_DFFE_??0P_` and `$_DFFE_??1P_` at each level of `C` and
/// `R`, `dff8` to `dff15` the `$_SDFF_???_`, and `dff16` to `dff23` the
/// `$_SDFFE_???P_`, on `D`, `E` and `R`.
#[inline(always)]
fn zinit_dffe(r: bool, d: bool, e: bool, q: [bool; 24]) -> [bool; 24] {
    let mut next = [false; 24];
    let levels = [N, P, N, P];
    let mut index = 0_usize;
    while index < 8 {
        let rp = levels[(index / 2) % 4];
        let rv = index % 2 == 1;
        next[index] = cell_adffe(d, (e, P), (r, rp, rv), q[index]);
        next[index.wrapping_add(8)] = cell_adff(d, r, rp, rv);
        next[index.wrapping_add(16)] =
            cell_adffe(d, (e, P), (r, rp, rv), q[index.wrapping_add(16)]);
        index = index.wrapping_add(1);
    }
    next
}

/// `techmap/zinit.ys`, the third design `top` under `(* init = {24{1'b1}}
/// *)`. `equiv_opt -assert -multiclock zinit` inverts every flip-flop (48
/// `$_NOT_`) and clears the `init`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(r: bool, d: bool, e: bool, q: [bool; 24]) -> [bool; 24] {
        zinit_dffe(r, d, e, q)
    }

    holds!(top => [Verilog]);
};

/// `techmap/aigmap.ys`, the first design `test`: one cell of each gate
/// type, `$_BUF_`, `$_NOT_`, `$_AND_`, `$_NAND_`, `$_OR_`, `$_NOR_`,
/// `$_XOR_`, `$_XNOR_`, `$_ANDNOT_`, `$_ORNOT_`, `$_MUX_`, `$_NMUX_`,
/// `$_AOI3_`, `$_OAI3_`, `$_AOI4_` and `$_OAI4_`, its pins exposed as ports
/// (`expose -input`, `expose`). `aigmap` leaves `$_AND_` and `$_NOT_` alone
/// and `sat -verify -prove trigger 0` proves the miter against the copy
/// `gold`: the design holds.
const _: () = {
    #[inline(never)]
    fn test(
        (buf_a, not_a): (bool, bool),
        ab: [(bool, bool); 8],
        sab: [(bool, bool, bool); 2],
        abc: [(bool, bool, bool); 2],
        abcd: [(bool, bool, bool, bool); 2],
    ) -> [bool; 16] {
        let [and, nand, or, nor, xor, xnor, andnot, ornot] = ab;
        let [mux, nmux] = sab;
        let [aoi3, oai3] = abc;
        let [aoi4, oai4] = abcd;
        [
            buf_a,
            !not_a,
            and.0 & and.1,
            !(nand.0 & nand.1),
            or.0 | or.1,
            !(nor.0 | nor.1),
            xor.0 ^ xor.1,
            !(xnor.0 ^ xnor.1),
            andnot.0 & !andnot.1,
            ornot.0 | !ornot.1,
            if mux.2 { mux.1 } else { mux.0 },
            !(if nmux.2 { nmux.1 } else { nmux.0 }),
            !((aoi3.0 & aoi3.1) | aoi3.2),
            !((oai3.0 | oai3.1) & oai3.2),
            !((aoi4.0 & aoi4.1) | (aoi4.2 & aoi4.3)),
            !((oai4.0 | oai4.1) & (oai4.2 | oai4.3)),
        ]
    }

    holds!(test => [Verilog]);
};

/// `techmap/aigmap.ys`, the second design `test`: each operator of
/// `` `BIOP `` over an unsigned pair (`_y1`) and a signed pair (`_y2`) into
/// an unsigned target, `add1` and `sub1` of widths 2, 3 and 4, `add2` and
/// `sub2` of widths 6, 5 and 4, `and`, `or`, `xor` and `xnor` of 3 bits,
/// `logic_and`, `logic_or`, `eq`, `ne`, `lt`, `le`, `gt` and `ge` of 3 bits
/// into 1, each of `` `UNOP `` `pos` and `not` and of `` `UNOP_REDUCE ``
/// `logic_not`, `reduce_and`, `reduce_or`, `reduce_xor` and `reduce_xnor`
/// over 3 signed bits (`_y1`) and 3 unsigned bits (`_y2`), and `mux_y =
/// mux_s ? mux_b : mux_a` of 4 bits; a signed pair widens with its sign to
/// the width of the expression. `aigmap` and `sat -verify -prove trigger 0`
/// prove the miter: the design holds.
const _: () = {
    #[inline(always)]
    fn u(value: u8, width: u32) -> u64 {
        low(u64::from(value), width)
    }

    #[inline(always)]
    fn s(value: u8, width: u32) -> u64 {
        sext(u64::from(value), width)
    }

    #[inline(always)]
    fn i(value: u8, width: u32) -> i64 {
        s(value, width).cast_signed()
    }

    #[inline(never)]
    fn test(
        biop: [(u8, u8); 32],
        unop: [u8; 14],
        mux: (u8, u8, u8),
    ) -> ([u8; 32], [u8; 14], u8) {
        let mut y = [0_u8; 32];
        let b = |index: usize| biop[index];
        let add = |l: u64, r: u64| (l.wrapping_add(r) & 0xF) as u8;
        let sub = |l: u64, r: u64| (l.wrapping_sub(r) & 0xF) as u8;
        y[0] = add(u(b(0).0, 2), u(b(0).1, 3));
        y[1] = add(s(b(1).0, 2), s(b(1).1, 3));
        y[2] = add(u(b(2).0, 6), u(b(2).1, 5));
        y[3] = add(s(b(3).0, 6), s(b(3).1, 5));
        y[4] = sub(u(b(4).0, 2), u(b(4).1, 3));
        y[5] = sub(s(b(5).0, 2), s(b(5).1, 3));
        y[6] = sub(u(b(6).0, 6), u(b(6).1, 5));
        y[7] = sub(s(b(7).0, 6), s(b(7).1, 5));
        y[8] = b(8).0 & b(8).1 & 0b111;
        y[9] = b(9).0 & b(9).1 & 0b111;
        y[10] = (b(10).0 | b(10).1) & 0b111;
        y[11] = (b(11).0 | b(11).1) & 0b111;
        y[12] = (b(12).0 ^ b(12).1) & 0b111;
        y[13] = (b(13).0 ^ b(13).1) & 0b111;
        y[14] = !(b(14).0 ^ b(14).1) & 0b111;
        y[15] = !(b(15).0 ^ b(15).1) & 0b111;
        y[16] = u8::from(u(b(16).0, 3) != 0 && u(b(16).1, 3) != 0);
        y[17] = u8::from(u(b(17).0, 3) != 0 && u(b(17).1, 3) != 0);
        y[18] = u8::from(u(b(18).0, 3) != 0 || u(b(18).1, 3) != 0);
        y[19] = u8::from(u(b(19).0, 3) != 0 || u(b(19).1, 3) != 0);
        y[20] = u8::from(u(b(20).0, 3) == u(b(20).1, 3));
        y[21] = u8::from(u(b(21).0, 3) == u(b(21).1, 3));
        y[22] = u8::from(u(b(22).0, 3) != u(b(22).1, 3));
        y[23] = u8::from(u(b(23).0, 3) != u(b(23).1, 3));
        y[24] = u8::from(u(b(24).0, 3) < u(b(24).1, 3));
        y[25] = u8::from(i(b(25).0, 3) < i(b(25).1, 3));
        y[26] = u8::from(u(b(26).0, 3) <= u(b(26).1, 3));
        y[27] = u8::from(i(b(27).0, 3) <= i(b(27).1, 3));
        y[28] = u8::from(u(b(28).0, 3) > u(b(28).1, 3));
        y[29] = u8::from(i(b(29).0, 3) > i(b(29).1, 3));
        y[30] = u8::from(u(b(30).0, 3) >= u(b(30).1, 3));
        y[31] = u8::from(i(b(31).0, 3) >= i(b(31).1, 3));
        let a = |index: usize| unop[index] & 0b111;
        let un = [
            a(0),
            a(1),
            !a(2) & 0b111,
            !a(3) & 0b111,
            u8::from(a(4) == 0),
            u8::from(a(5) == 0),
            u8::from(a(6) == 0b111),
            u8::from(a(7) == 0b111),
            u8::from(a(8) != 0),
            u8::from(a(9) != 0),
            (a(10).count_ones() & 1) as u8,
            (a(11).count_ones() & 1) as u8,
            ((a(12).count_ones() & 1) ^ 1) as u8,
            ((a(13).count_ones() & 1) ^ 1) as u8,
        ];
        let (mux_a, mux_b, mux_s) = mux;
        let mux_y = if mux_s & 0xF != 0 { mux_b } else { mux_a } & 0xF;
        (y, un, mux_y)
    }

    pending!(test => [Verilog]);
};

/// `techmap/aigmap.ys`, the third design `top`: `o = s ? j : i` and `p =
/// ~i`. `aigmap -select` over the `$mux` leaves a selection: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(i: bool, j: bool, s: bool) -> (bool, bool) {
        (if s { j } else { i }, !i)
    }

    holds!(top => [Verilog]);
};

/// `techmap/clkbufmap.ys`, the design `top`: the empty cell modules
/// `clkbuf`, `inbuf`, `clkinbuf`, `dff`, `dffe`, `latch`, `clkgen` and
/// `inv`, whose outputs nothing drives, and `top` over `sub`, which wires the
/// clocks `sclk4` to `sclk6` from `clkgen`, `clkbuf` and `inv`. Every run of
/// `clkbufmap` with `-buf clkbuf o:i`, `-inpad inbuf o:i` and `-inpad
/// clkinbuf o:i`, under `clkbuf_inhibit` and `buffer_type`, places the
/// buffers the script counts: the design holds.
const _: () = {
    #[inline(never)]
    fn clkbuf(_i: bool) -> bool {
        false
    }

    #[inline(never)]
    fn inbuf(_i: bool) -> bool {
        false
    }

    #[inline(never)]
    fn clkinbuf(_i: bool) -> bool {
        false
    }

    #[inline(never)]
    fn dff(_clk: bool, _d: bool) -> bool {
        false
    }

    #[inline(never)]
    fn dffe(_c: bool, _d: bool, _e: bool) -> bool {
        false
    }

    #[inline(never)]
    fn latch(_e: bool, _d: bool) -> bool {
        false
    }

    #[inline(never)]
    fn clkgen() -> bool {
        false
    }

    #[inline(never)]
    fn inv(_i: bool) -> bool {
        false
    }

    #[inline(never)]
    fn sub(sd: bool) -> (bool, bool, bool, bool) {
        let sclk4 = clkgen();
        let sclk5 = clkgen();
        let tmp = clkgen();
        let sclk7 = clkbuf(tmp);
        let siq = dff(sclk4, sd);
        let sclk6 = inv(sclk7);
        let sclk8 = clkgen();
        let sclk9 = inv(sclk8);
        let sq = dff(sclk9, siq);
        (sclk4, sclk5, sclk6, sq)
    }

    #[inline(never)]
    fn top(clk: [bool; 3], d: bool, e: bool) -> u8 {
        let [clk1, clk2, clk3] = clk;
        let q0 = dff(clk1, d);
        let q1 = dffe(clk2, d, e);
        let q2 = latch(clk3, d);
        let (clk4, clk5, clk6, q3) = sub(d);
        let q4 = dff(clk4, d) | dff(clk5, d) | dff(clk6, d);
        u8::from(q0)
            | (u8::from(q1) << 1)
            | (u8::from(q2) << 2)
            | (u8::from(q3) << 3)
            | (u8::from(q4) << 4)
    }

    holds!(
        clkbuf, inbuf, clkinbuf, dff, dffe, latch, clkgen, inv, sub, top
        => [Verilog]
    );
};

/// Bit `k` of `value`.
#[inline(always)]
fn bit_of(value: u32, k: u32) -> bool {
    value.wrapping_shr(k) & 1 != 0
}

/// `value` with bit `k` set to `b`.
#[inline(always)]
fn with_bit(value: u32, k: u32, b: bool) -> u32 {
    (value & !1_u32.wrapping_shl(k)) | u32::from(b).wrapping_shl(k)
}

/// `$clog2(width)` of IEEE 1364-2005 17.11.1.
#[inline(always)]
fn clog2(width: u32) -> u32 {
    let mut c = 0_u32;
    while 1_u32.wrapping_shl(c) < width {
        c = c.wrapping_add(1);
    }
    c
}

/// `$lcu` of `simlib.v` at `WIDTH` `width`: `CO[0] = G[0] || (P[0] &&
/// CI)` and `CO[i] = G[i] || (P[i] && CO[i-1])`.
#[inline(always)]
fn lcu(p: u32, g: u32, ci: bool, width: u32) -> u32 {
    let mut co = 0_u32;
    let mut carry = ci;
    let mut i = 0_u32;
    while i < width {
        carry = bit_of(g, i) || (bit_of(p, i) && carry);
        co = with_bit(co, i, carry);
        i = i.wrapping_add(1);
    }
    co
}

/// `_80_lcu_kogge_stone` of `techlibs/common/choices/kogge-stone.v` at
/// `WIDTH` `width`.
#[inline(always)]
fn lcu_kogge_stone(mut p: u32, mut g: u32, ci: bool, width: u32) -> u32 {
    g = with_bit(g, 0, bit_of(g, 0) | (bit_of(p, 0) & ci));
    let mut i = 0_u32;
    while i < clog2(width) {
        let step = 1_u32.wrapping_shl(i);
        let mut j = width.wrapping_sub(1);
        while j >= step {
            let k = j.wrapping_sub(step);
            g = with_bit(g, j, bit_of(g, j) | (bit_of(p, j) & bit_of(g, k)));
            p = with_bit(p, j, bit_of(p, j) & bit_of(p, k));
            j = j.wrapping_sub(1);
        }
        i = i.wrapping_add(1);
    }
    g
}

/// `_80_lcu_sklansky` of `techlibs/common/choices/sklansky.v` at `WIDTH`
/// `width`.
#[inline(always)]
fn lcu_sklansky(mut p: u32, mut g: u32, ci: bool, width: u32) -> u32 {
    g = with_bit(g, 0, bit_of(g, 0) | (bit_of(p, 0) & ci));
    let mut i = 0_u32;
    while i < clog2(width) {
        let step = 1_u32.wrapping_shl(i);
        let mut count = width;
        while count > 0 {
            let j = count.wrapping_sub(1);
            if j & step != 0 {
                let k = (j & !step.wrapping_sub(1)).wrapping_sub(1);
                g = with_bit(
                    g,
                    j,
                    bit_of(g, j) | (bit_of(p, j) & bit_of(g, k)),
                );
                p = with_bit(p, j, bit_of(p, j) & bit_of(p, k));
            }
            count = count.wrapping_sub(1);
        }
        i = i.wrapping_add(1);
    }
    g
}

/// `_80_lcu_han_carlson` of `techlibs/common/choices/han-carlson.v` at
/// `WIDTH` `width`: a first Brent-Kung layer over the odd bits, the inner
/// Kogge-Stone layers over the odd bits, and a last Brent-Kung layer over
/// the even bits past bit 0.
#[inline(always)]
fn lcu_han_carlson(mut p: u32, mut g: u32, ci: bool, width: u32) -> u32 {
    let levels = clog2(width);
    g = with_bit(g, 0, bit_of(g, 0) | (bit_of(p, 0) & ci));
    if levels > 0 {
        let mut count = width;
        while count > 0 {
            let j = count.wrapping_sub(1);
            if j % 2 == 1 {
                let k = j.wrapping_sub(1);
                g = with_bit(
                    g,
                    j,
                    bit_of(g, j) | (bit_of(p, j) & bit_of(g, k)),
                );
                p = with_bit(p, j, bit_of(p, j) & bit_of(p, k));
            }
            count = count.wrapping_sub(1);
        }
        let mut i = 1_u32;
        while i < levels {
            let step = 1_u32.wrapping_shl(i);
            let mut j = width.wrapping_sub(1);
            while j >= step {
                if j % 2 == 1 {
                    let k = j.wrapping_sub(step);
                    g = with_bit(
                        g,
                        j,
                        bit_of(g, j) | (bit_of(p, j) & bit_of(g, k)),
                    );
                    p = with_bit(p, j, bit_of(p, j) & bit_of(p, k));
                }
                j = j.wrapping_sub(1);
            }
            i = i.wrapping_add(1);
        }
        let mut count = width;
        while count > 0 {
            let j = count.wrapping_sub(1);
            if j % 2 == 0 && j > 0 {
                let k = j.wrapping_sub(1);
                g = with_bit(
                    g,
                    j,
                    bit_of(g, j) | (bit_of(p, j) & bit_of(g, k)),
                );
                p = with_bit(p, j, bit_of(p, j) & bit_of(p, k));
            }
            count = count.wrapping_sub(1);
        }
    }
    g
}

/// The 16 widths `WIDTH` 1 to 16 of the loop `for {set i 1} {$i <= 16}
/// {incr i}` of `techmap/han-carlson.tcl`, `techmap/kogge-stone.tcl` and
/// `techmap/sklansky.tcl`, each the equivalence of `lcu` of
/// `techmap/lcu_refined.v`, the `$lcu` of `simlib.v`, and the map of the
/// script.
#[rustc_macro_transparency = "semiopaque"]
macro widths($map:ident; $($name:ident => $width:literal),+ $(,)?) {
    $(
        #[inline(never)]
        fn $name(p: u16, g: u16, ci: bool) {
            let mask = 1_u32.wrapping_shl($width).wrapping_sub(1);
            let (p, g) = (u32::from(p) & mask, u32::from(g) & mask);
            asserted(lcu(p, g, ci, $width) == $map(p, g, ci, $width));
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// `techmap/han-carlson.tcl`: `read_verilog +/choices/han-carlson.v` and
/// `techmap/lcu_refined.v`, and for each `WIDTH` from 1 to 16 `chparam -set
/// WIDTH $i`, `proc`, `equiv_make lcu _80_lcu_han_carlson equiv`,
/// `equiv_simple` and `equiv_status -assert`: each width holds.
const _: () = {
    widths!(
        lcu_han_carlson;
        width_1 => 1, width_2 => 2, width_3 => 3, width_4 => 4,
        width_5 => 5, width_6 => 6, width_7 => 7, width_8 => 8,
        width_9 => 9, width_10 => 10, width_11 => 11, width_12 => 12,
        width_13 => 13, width_14 => 14, width_15 => 15, width_16 => 16,
    );
};

/// `techmap/kogge-stone.tcl`: the same loop over `+/choices/kogge-stone.v`
/// and `_80_lcu_kogge_stone`: each width holds.
const _: () = {
    widths!(
        lcu_kogge_stone;
        width_1 => 1, width_2 => 2, width_3 => 3, width_4 => 4,
        width_5 => 5, width_6 => 6, width_7 => 7, width_8 => 8,
        width_9 => 9, width_10 => 10, width_11 => 11, width_12 => 12,
        width_13 => 13, width_14 => 14, width_15 => 15, width_16 => 16,
    );
};

/// `techmap/sklansky.tcl`: the same loop over `+/choices/sklansky.v` and
/// `_80_lcu_sklansky`: each width holds.
const _: () = {
    widths!(
        lcu_sklansky;
        width_1 => 1, width_2 => 2, width_3 => 3, width_4 => 4,
        width_5 => 5, width_6 => 6, width_7 => 7, width_8 => 8,
        width_9 => 9, width_10 => 10, width_11 => 11, width_12 => 12,
        width_13 => 13, width_14 => 14, width_15 => 15, width_16 => 16,
    );
};

/// `techmap/clockgate.tcl`, the designs of `techmap/clockgate.v` and
/// `sim/sdffe.v`: `dffe_00` and `dffe_01` load `q1 <= d1` on `negedge clk`
/// under `~en` and `en`, `dffe_10` and `dffe_11` on `posedge clk`,
/// `dffe_wide_11` loads 4 bits under `en`, and `sdffe` clears `q` under
/// `rst` before it loads `d` under `en`. `clockgate -pos` and `-neg` with
/// `pdk_icg`, over coarse and fine cells, `-min_net_size 2`, `clockgate
/// -liberty c*ckgate.lib` under `equiv_opt -map %map -multiclock`, and the
/// two libraries `clockgate_pos.lib` and `clockgate_neg.lib` place the
/// gates the script counts: the design holds.
const _: () = {
    #[inline(never)]
    fn dffe_00(en: bool, d1: bool, q1: bool) -> bool {
        if !en { d1 } else { q1 }
    }

    #[inline(never)]
    fn dffe_01(en: bool, d1: bool, q1: bool) -> bool {
        if en { d1 } else { q1 }
    }

    #[inline(never)]
    fn dffe_10(en: bool, d1: bool, q1: bool) -> bool {
        if !en { d1 } else { q1 }
    }

    #[inline(never)]
    fn dffe_11(en: bool, d1: bool, q1: bool) -> bool {
        if en { d1 } else { q1 }
    }

    #[inline(never)]
    fn dffe_wide_11(en: bool, d1: u8, q1: u8) -> u8 {
        if en { d1 & 0xF } else { q1 }
    }

    #[inline(never)]
    fn sdffe(d: bool, rst: bool, en: bool, q: bool) -> bool {
        if rst {
            false
        } else if en {
            d
        } else {
            q
        }
    }

    holds!(dffe_00, dffe_01, dffe_10, dffe_11, dffe_wide_11, sdffe => [Verilog]);
};

/// `techmap/clockgate.tcl`, the RTLIL designs `bad1`, a `$dffe` whose `EN`
/// is `1'1`, and `bad2`, a `$dffe` whose `CLK` is `1'1`, which no edge
/// reaches. `clockgate -pos` places no `pdk_icg` in either: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn bad1(_en: bool, d1: bool) -> bool {
        d1
    }

    #[inline(never)]
    fn bad2(_en: bool, _d1: bool, q1: bool) -> bool {
        q1
    }

    holds!(bad1, bad2 => [Verilog]);
};

/// `techmap/clockgate.tcl`, the design `dffe_wide_11` of
/// `techmap/clockgate_wide.v`: `q1 <= d1` of 4 bits under `en[0]` of the
/// 2-bit `en`. `clockgate -pos` places one `pdk_icg`: the design holds.
const _: () = {
    #[inline(never)]
    fn dffe_wide_11(en: u8, d1: u8, q1: u8) -> u8 {
        if en & 1 != 0 { d1 & 0xF } else { q1 }
    }

    holds!(dffe_wide_11 => [Verilog]);
};

/// `techmap/mem_simple_4x1_runtest.sh`, the design `uut` of
/// `techmap/mem_simple_4x1_uut.v`, which `autotest.sh` simulates after
/// `memory -nomap` and `techmap -map ../mem_simple_4x1_map.v` onto `MEM4X1`
/// of `techmap/mem_simple_4x1_cells.v`: the 5-bit `counter` counts 0 to 19
/// and clears under `rst`, writes itself into `memory[counter]` of 20 words
/// of 8 bits and reads the word before the edge into `out`; `MEM4X1` writes
/// one bit of its 16 under `WR_EN` and clocks `memory[RD_ADDR]` into
/// `RD_DATA`. The netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn uut(rst: bool, counter: u8, memory: &mut [u8; 20]) -> (u8, u8) {
        let index = usize::from(counter & 0x1F);
        let out = if index < 20 { memory[index] } else { 0 };
        if index < 20 {
            memory[index] = counter & 0x1F;
        }
        let next = if rst || counter & 0x1F == 19 {
            0
        } else {
            counter.wrapping_add(1) & 0x1F
        };
        (out, next)
    }

    #[inline(never)]
    fn mem4x1(
        rd_addr: u8,
        wr_addr: u8,
        wr_data: bool,
        wr_en: bool,
        memory: u16,
    ) -> (bool, u16) {
        let rd_data = memory.wrapping_shr(u32::from(rd_addr & 0xF)) & 1 != 0;
        let mut next = memory;
        if wr_en {
            let k = u32::from(wr_addr & 0xF);
            next = (next & !1_u16.wrapping_shl(k))
                | u16::from(wr_data).wrapping_shl(k);
        }
        (rd_data, next)
    }

    holds!(uut, mem4x1 => [Verilog]);
};

/// `techmap/recursive_runtest.sh`, the design `top` of `techmap/recursive.v`:
/// the instances `s0` of `sub` and `f0` of `foo`, itself one `sub`, no port.
/// `techmap -map recursive_map.v -max_iter 1` replaces each `sub` once with
/// a `sub` beside a `bar` (`select -assert-count 2 t:sub`, `select
/// -assert-count 2 t:bar`): the design holds.
const _: () = {
    #[inline(never)]
    fn foo() {}

    #[inline(never)]
    fn top() {
        foo();
    }

    holds!(foo, top => [Verilog]);
};

/// `abc_new/box_no_input.ys`, the design `top`: the `(* abc9_box, blackbox
/// *)` `SRC` drives `z` without an input, and `y = a`. `abc_new -liberty
/// openroad/cm_test_cells.lib` ends with an error (`logger -expect error
/// "has no input port" 1`), a failure of the box the script hands `abc_new`:
/// the design takes the verdict of the flow of the Verilog lane, where it
/// holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, src_y: bool) -> (bool, bool) {
        (a, src_y)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/box_no_output.ys`, the design `top`: the `(* abc9_box, blackbox
/// *)` `SINK` takes `a` and `b` without an output, and `y = a & b`.
/// `abc_new` ends with an error (`logger -expect error "has no output port"
/// 1`), a failure of the box the script hands `abc_new`: the design takes the
/// verdict of the flow of the Verilog lane, where it holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        a & b
    }

    holds!(top => [Verilog]);
};

/// `abc_new/bug2530.ys` (YosysHQ/yosys issue 2530), the design `top`: the
/// flip-flop `Rx_overflow_detected_o` clears under `rx_fifo_cntr_rst = _1_ |
/// Rx_overflow_detected_o`, its own output, and loads `_0_` on `posedge
/// WBs_CLK_i`. `dfflibmap` writes one `DFFR`, `abc_new` maps the rest, and
/// `equiv_simple -seq 5`, `equiv_induct -seq 5` and `equiv_status -assert`
/// prove the netlist: the design holds.
const _: () = {
    #[inline(never)]
    fn top(_1_: bool, _0_: bool, rx_overflow_detected_o: bool) -> bool {
        let rx_fifo_cntr_rst = _1_ | rx_overflow_detected_o;
        if rx_fifo_cntr_rst { false } else { _0_ }
    }

    holds!(top => [Verilog]);
};

/// `abc_new/bug4291.ys` (YosysHQ/yosys issue 4291), the design `top`: the
/// register `\GPIO_reg[1]` sets under `posedge _1_` and loads `_2_` on
/// `posedge _0_`, and drives bit 1 of the 12-bit `inout GPIO`. `abc_new`
/// keeps one `$_DFF_PP1_` and nothing else: the design holds.
const _: () = {
    #[inline(never)]
    fn top(_gpio: u16, _1_: bool, _2_: bool) -> (bool, u16) {
        let gpio_reg_1_ = if _1_ { true } else { _2_ };
        (gpio_reg_1_, u16::from(gpio_reg_1_) << 1)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/bug4689.ys` (YosysHQ/yosys issue 4689), the design `test`: `s =
/// c ? q[0] : q[1]` and `q = s ? a : b` close a loop through the select,
/// read as one pass over `q` before it. `abc_new` ends with an error
/// (`logger -expect error "Combinational cycle through" 1`), a failure of
/// the ABC flow of the script: the design takes the verdict of the flow of the
/// Verilog lane, where it holds.
const _: () = {
    #[inline(never)]
    fn test(a: u8, b: u8, c: bool, q: u8) -> u8 {
        let s = if c { q & 1 != 0 } else { q & 0b10 != 0 };
        if s { a & 0b11 } else { b & 0b11 }
    }

    holds!(test => [Verilog]);
};

/// `abc_new/bug5220.ys` (YosysHQ/yosys issue 5220), the design `top`: `y =
/// 2'bzz` and `z = a & 1'bz`, each `z` and `x` reading zero. `abc_new`
/// leaves no gate and `check -assert` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> (u8, bool) {
        let z = a & false;
        (0, z)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/bug5223.ys` (YosysHQ/yosys issue 5223), the design `top`: two
/// `(* blackbox *)` `foo` share the net `w` through their `inout x`, and `y =
/// a & w`. `abc_new` keeps both boxes and leaves no gate: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, w: bool) -> bool {
        a & w
    }

    holds!(top => [Verilog]);
};

/// `abc_new/bug5445.ys` (YosysHQ/yosys issue 5445), the design `top`: `r`
/// presets to `1'b1` under `negedge resetn` and loads `a` on `posedge clk`,
/// and `y = r ^ a`. `dfflibmap -liberty bug5445.lib` writes one `DFFRQN`,
/// and `equiv_induct -seq 5` with `equiv_status -assert` proves the netlist
/// against the model `DFFRQN`, `QN <= !D`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(resetn: bool, a: bool) -> (bool, bool) {
        let r = if !resetn { true } else { a };
        (r, r ^ a)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/bug6179.ys` (YosysHQ/yosys issue 6179), the design `tiny`: the
/// 16-bit `y <= a + b` on `posedge clk`. `wrapcell` wraps the `$alu` into
/// `ALU_16_16_16_HAN_CARLSON`, an `abc9_box`, and `abc_new -liberty
/// ../liberty/normal.lib` keeps it: the design holds.
const _: () = {
    #[inline(never)]
    fn tiny(a: u16, b: u16) -> u16 {
        a.wrapping_add(b)
    }

    holds!(tiny => [Verilog]);
};

/// `abc_new/classic_map.ys` (YosysHQ/yosys issue 6235), the design `top`:
/// `y = (a << s) | (b >> s)` of 8 bits. `abc_new -script
/// +&put;strash;map;&get` ends with an error (`logger -expect error "ABC
/// returned unmapped node" 1`), a failure of the ABC script of the script:
/// the design takes the verdict of the flow of the Verilog lane, where it
/// holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, s: u8) -> u8 {
        let s = u32::from(s & 0b111);
        a.wrapping_shl(s) | b.wrapping_shr(s)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/comb_equiv.ys`, the design `top`: `y = s ? a + b : a - b` of the
/// 4-bit `a` and `b` over 5 bits, `z = (a == b) ^ c` and `k = 1'b1`.
/// `abc_new` maps it onto at least 20 cells and `sat -verify` proves the
/// miter against `openroad/cells_sim.v`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, s: bool, c: bool) -> (u8, bool, bool) {
        let (a, b) = (a & 0xF, b & 0xF);
        let y = if s {
            a.wrapping_add(b)
        } else {
            a.wrapping_sub(b)
        } & 0x1F;
        (y, (a == b) ^ c, true)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/duplicate_cell_libs.ys` (YosysHQ/yosys issue 4977), the design
/// `top`: `y = ~(a & b)`. `abc_new` over `openroad/cm_test_cells.lib` and
/// `dup_inv.lib` stops at `There are two standard cells with the same name`
/// and ends with an error (`logger -expect error "output\.aig' not found"
/// 1`), a failure of the two liberty files of the script: the design takes the
/// verdict of the flow of the Verilog lane, where it holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        !(a & b)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/edge_cases.ys`, the design `top`: `y0 = a`, `y1 = y0`, `z0 =
/// 1'b0`, `z1 = 1'b1`, `z2 = 1'bx`, `z3 = b`, `z4 = a[1] & 1'bx`, `z5 = b |
/// 1'bx`, `w = {b, b}`, a dangling `a[0] & b` and an undriven `inout io`,
/// each `x` reading zero. `abc_new` leaves no gate and `sat -verify` proves
/// the miter under `-ignore_gold_x`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        a: u8,
        b: bool,
        _unused: bool,
        _io: bool,
    ) -> (u8, u8, [bool; 6], u8) {
        let y0 = a & 0xF;
        let y1 = y0;
        let _dangling = (a & 1 != 0) & b;
        let z = [false, true, false, b, (a & 0b10 != 0) & false, b | false];
        (y0, y1, z, u8::from(b) | (u8::from(b) << 1))
    }

    holds!(top => [Verilog]);
};

/// `abc_new/genlib_equiv.ys`, the design `top`: `y = s ? a ^ b : a & b` of 4
/// bits, `z = 1'b0` and `w = |a`. `abc_new -genlib cells.genlib` and `sat
/// -verify` prove the miter: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, s: bool) -> (u8, bool, bool) {
        let y = if s { a ^ b } else { a & b } & 0xF;
        (y, false, a & 0xF != 0)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/hier_check.ys`, the designs `sub`, `y = (a & b) | c`, and `top`,
/// `z = (a ^ b) & d` beside its instance `s_i`. `abc9 -lut 4` and `abc_new`
/// map both and `check -assert` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn sub(a: bool, b: bool, c: bool) -> bool {
        (a & b) | c
    }

    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> (bool, bool) {
        (sub(a, b, c), (a ^ b) & d)
    }

    holds!(sub, top => [Verilog]);
};

/// `abc_new/init_attr.ys`, the design `top`: `q` of initial value `1'b1`
/// takes `a ^ q` and the 2-bit `r` of initial value `2'b10` takes `r +
/// {1'b0, q}` on `posedge clk`, and `y = q & ^r`. `abc_new` keeps the
/// initial values: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, (q, r): (bool, u8)) -> ((bool, u8), bool) {
        let next_q = a ^ q;
        let next_r = r.wrapping_add(u8::from(q)) & 0b11;
        ((next_q, next_r), next_q & (next_r.count_ones() & 1 != 0))
    }

    holds!(top => [Verilog]);
};

/// `abc_new/keep_wire.ys`, the design `top`: the `(* keep *)` wires `t =
/// &a`, `u = |b` and `v = a[2:1] & b[2:1]`, and `y = t ^ u ^ ^v ^ (a[0] &
/// b[0])`. `abc_new` keeps the wires and `sat -verify` proves the miter: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> bool {
        let (a, b) = (a & 0xF, b & 0xF);
        let t = a == 0xF;
        let u = b != 0;
        let v = (a >> 1) & (b >> 1) & 0b11;
        t ^ u ^ (v.count_ones() & 1 != 0) ^ (a & b & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/latch_boundary.ys`, the design `top`: the 4-bit latch `q = d ^
/// {d[2:0], d[3]}` open under `en`, and `y = ^q`. `abc_new` maps the logic
/// around the latch: the design holds.
const _: () = {
    #[inline(never)]
    fn top(en: bool, d: u8, q: u8) -> (u8, bool) {
        let d = d & 0xF;
        let rotated = ((d << 1) | (d >> 3)) & 0xF;
        let next = if en { d ^ rotated } else { q };
        (next, next.count_ones() & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/mixed_cells_normal_lib.ys`, the design `top` over the cells of
/// `../liberty/normal.lib` and `../liberty/dff.lib`: `t = a ^ b`, the
/// `halfadder` `ha0` on `t[0]` and `b[1]` driving `c` and `s[0]`, the
/// `latch` `l0` of `t[1]` open under `g` driving `s[1]`, the `tri_inv` `ti`
/// of `a[0] & b[0]` driving `z`, and the `dff` `d0` of `t[0] | t[1]` driving
/// `q`. `abc_new` maps the logic between the cells: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        g: bool,
        en: bool,
        a: u8,
        b: u8,
        (latch_q, dff_q): (bool, bool),
    ) -> ((bool, bool), u8, bool, bool, bool) {
        let t = (a ^ b) & 0b11;
        let (t0, t1) = (t & 1 != 0, t & 0b10 != 0);
        let b1 = b & 0b10 != 0;
        let (c, s0) = (t0 & b1, t0 ^ b1);
        let s1 = if g { t1 } else { latch_q };
        let _ = en;
        let z = a & b & 1 == 0;
        let next_q = t0 | t1;
        let _ = dff_q;
        (
            (s1, next_q),
            u8::from(s0) | (u8::from(s1) << 1),
            c,
            z,
            next_q,
        )
    }

    holds!(top => [Verilog]);
};

/// `abc_new/multiclk_equiv.ys`, the design `top`: the 4-bit `p` clears under
/// `negedge rst_n` and takes `d + p` on `posedge c1`, `n` takes `p ^ d` on
/// `negedge c2`, and `y = p & n`, the rising edge before the falling edge.
/// `async2sync`, `equiv_simple -seq 5`, `equiv_induct -seq 5` and
/// `equiv_status -assert` prove the netlist: the design holds.
const _: () = {
    #[inline(never)]
    fn top(rst_n: bool, d: u8, p: u8) -> ((u8, u8), u8) {
        let d = d & 0xF;
        let next_p = if !rst_n { 0 } else { d.wrapping_add(p) & 0xF };
        let next_n = next_p ^ d;
        ((next_p, next_n), next_p & next_n)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/paramod_equiv.ys`, the designs `inc`, `y = a + 1` at `W` bits,
/// and `top`, its instances `i4` of `W = 4` and `i8` of `W = 8`. `abc_new`
/// and `sat -verify` prove the miter: the design holds.
const _: () = {
    #[inline(never)]
    fn inc_w4(a: u8) -> u8 {
        a.wrapping_add(1) & 0xF
    }

    #[inline(never)]
    fn inc_w8(a: u8) -> u8 {
        a.wrapping_add(1)
    }

    #[inline(never)]
    fn top(a: u8, b: u8) -> (u8, u8) {
        (inc_w4(a), inc_w8(b))
    }

    holds!(inc_w4, inc_w8, top => [Verilog]);
};

/// `abc_new/partial_box_ports.ys`, the design `top` over the cells of
/// `openroad/cm_test_cells.lib`: the `AND2` `g0` of `a` and an unconnected
/// `B`, which reads zero, drives `t`, the `OR2` `g1` of `t` and `b` drives
/// `y`, the `XOR2` `g2` drives the unused wire, and `z = t | a`. `abc_new`
/// maps around the boxes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> (bool, bool) {
        let t = a & false;
        let y = t | b;
        let _unused = (a & !b) | (!a & b);
        (y, t | a)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/scopeinfo.ys`, the designs `sub`, `y = &a` of 2 bits, and
/// `top`, `y = ^t` of the outputs of `s0` and `s1`. `abc_new` and `sat
/// -verify` prove the miter: the design holds.
const _: () = {
    #[inline(never)]
    fn sub(a: u8) -> bool {
        a & 0b11 == 0b11
    }

    #[inline(never)]
    fn top(a: u8) -> bool {
        sub(a) ^ sub(a >> 2)
    }

    holds!(sub, top => [Verilog]);
};

/// `abc_new/script_inline.ys`, the design `top`: `{c, y} = a + b` of 8
/// bits. `abc_new -script +&st;&if,-g,-K,6;&nf` logs `+ &if -g -K 6` and
/// `sat -verify` proves the miter: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> (u8, bool) {
        let (y, c) = a.overflowing_add(b);
        (y, c)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/selection.ys`, the designs `m1`, `y = &a`, `m2`, `y = |a`, and
/// `top`, `y = ^t` of their outputs. `abc_new ... m1` maps the selected
/// module alone: the design holds.
const _: () = {
    #[inline(never)]
    fn m1(a: u8) -> bool {
        a & 0b11 == 0b11
    }

    #[inline(never)]
    fn m2(a: u8) -> bool {
        a & 0b11 != 0
    }

    #[inline(never)]
    fn top(a: u8) -> bool {
        m1(a) ^ m2(a >> 2)
    }

    holds!(m1, m2, top => [Verilog]);
};

/// `abc_new/tribuf_boundary.ys`, the design `top`: `y = en ? a & b : 4'bz`
/// and `io = en ? a : 4'bz`. `tribuf` and `abc_new` keep the drivers: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(en: bool, a: u8, b: u8, _io: u8) -> (u8, u8) {
        if en { (a & b & 0xF, a & 0xF) } else { (0, 0) }
    }

    holds!(top => [Verilog]);
};

/// `abc_new/twice.ys`, the design `top`: `y = a & b`, which `abc_new` maps
/// twice: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> bool {
        a & b
    }

    holds!(top => [Verilog]);
};

/// The `(* abc9_box, lib_whitebox *)` `MX4` of `abc_new/whitebox_equiv.ys`
/// and `abc_new/whitebox_no_timing.ys`, `Y = S1 ? (S0 ? D3 : D2) : (S0 ? D1
/// : D0)`, under `top`, `y = m ^ a` and `z = m & d[0]` of its output `m`.
#[inline(always)]
fn mx4_top(d: u8, s: u8, a: bool) -> (bool, bool) {
    let bit = |k: u32| d.wrapping_shr(k) & 1 != 0;
    let m = if s & 0b10 != 0 {
        if s & 1 != 0 { bit(3) } else { bit(2) }
    } else if s & 1 != 0 {
        bit(1)
    } else {
        bit(0)
    };
    (m ^ a, m & bit(0))
}

/// `abc_new/whitebox_equiv.ys`, the design `top` over `MX4`. With the unit
/// arcs of `openroad/cm_test_cells.lib`, `abc_new` and `sat -verify` prove
/// the miter: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, s: u8, a: bool) -> (bool, bool) {
        mx4_top(d, s, a)
    }

    pending!(top => [Verilog]);
};

/// `abc_new/whitebox_no_timing.ys`, the design `top` over `MX4` without the
/// arcs of a library: `abc_new` ends with an error (`logger -expect error
/// "has no timing" 1`), a failure of the library the script leaves out:
/// the design takes the verdict of the flow of the Verilog lane, where it
/// holds.
const _: () = {
    #[inline(never)]
    fn top(d: u8, s: u8, a: bool) -> (bool, bool) {
        mx4_top(d, s, a)
    }

    pending!(top => [Verilog]);
};

/// `abc_new/wide_ports_equiv.ys`, the design `top`: `y = s ? {a[0],
/// a[15:1]} : {a[7:0], a[15:8]}` and `z = a[15:8] ^ a[7:0]`. `abc_new` and
/// `sat -verify` prove the miter: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16, s: bool) -> (u16, u8) {
        let y = if s {
            a.rotate_right(1)
        } else {
            a.rotate_left(8)
        };
        (y, ((a >> 8) as u8) ^ (a as u8))
    }

    holds!(top => [Verilog]);
};

/// `abc_new/openroad/cm_cases.ys`, the designs `SingleAnd`,
/// `NandFromAndThenNot`, `NorFromOrThenNot`, `Andnot`, `AoiPattern`,
/// `OrOfAnds`, `SharedFanin`, `FourInputAndTree`, `MuxFromAig`,
/// `ConstantOutput`, `InverterOnly`, `Adder12`, the 12-bit sum without its
/// carry, `Multiplier6`, the 6-bit product cut to 6 bits, and `top`, which
/// wires each of them to bits of `a`, `b`, `c`, `d` and `s`. `abc_new
/// -liberty cm_test_cells.lib` and `sat -verify` prove the miter against
/// the flat design: the design holds.
const _: () = {
    #[inline(never)]
    fn single_and(a: bool, b: bool) -> bool {
        a & b
    }

    #[inline(never)]
    fn nand_from_and_then_not(a: bool, b: bool) -> bool {
        !(a & b)
    }

    #[inline(never)]
    fn nor_from_or_then_not(a: bool, b: bool) -> bool {
        !(a | b)
    }

    #[inline(never)]
    fn andnot(a: bool, b: bool) -> bool {
        a & !b
    }

    #[inline(never)]
    fn aoi_pattern(a: bool, b: bool, c: bool) -> bool {
        !(a & (b | c))
    }

    #[inline(never)]
    fn or_of_ands(a: bool, b: bool, c: bool, d: bool) -> bool {
        (a & b) | (c & d)
    }

    #[inline(never)]
    fn shared_fanin(a: bool, b: bool, c: bool) -> (bool, bool) {
        (a & b, a & c)
    }

    #[inline(never)]
    fn four_input_and_tree(a: bool, b: bool, c: bool, d: bool) -> bool {
        (a & b) & (c & d)
    }

    #[inline(never)]
    fn mux_from_aig(a: bool, b: bool, s: bool) -> bool {
        (a & !s) | (b & s)
    }

    #[inline(never)]
    fn constant_output() -> (bool, bool) {
        (false, true)
    }

    #[inline(never)]
    fn inverter_only(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn adder12(a: u16, b: u16) -> u16 {
        a.wrapping_add(b) & 0xFFF
    }

    #[inline(never)]
    fn multiplier6(a: u8, b: u8) -> u8 {
        (a & 0x3F).wrapping_mul(b & 0x3F) & 0x3F
    }

    #[inline(never)]
    fn top(a: u16, b: u16, c: u8, d: u8, s: bool) -> (u16, u8, u16) {
        let x = |v: u16, k: u32| v.wrapping_shr(k) & 1 != 0;
        let mut o = [false; 11];
        o[0] = single_and(x(a, 0), x(b, 0));
        o[1] = nand_from_and_then_not(x(a, 1), x(b, 1));
        o[2] = nor_from_or_then_not(x(a, 2), x(b, 2));
        o[3] = andnot(x(a, 3), x(b, 3));
        o[4] = aoi_pattern(x(a, 4), x(b, 4), x(a, 5));
        o[5] = or_of_ands(x(a, 6), x(b, 6), x(a, 7), x(b, 7));
        (o[6], o[7]) = shared_fanin(x(a, 8), x(b, 8), x(b, 9));
        o[8] = four_input_and_tree(x(a, 9), x(b, 10), x(a, 10), x(b, 11));
        o[9] = mux_from_aig(x(a, 11), x(b, 0), s);
        let (k0, k1) = constant_output();
        o[10] = inverter_only(k0 ^ k1 ^ s);
        let mut packed = 0_u16;
        let mut k = 0_usize;
        while k < 11 {
            packed |= u16::from(o[k]).wrapping_shl(k as u32);
            k = k.wrapping_add(1);
        }
        (adder12(a, b), multiplier6(c, d), packed)
    }

    holds!(
        single_and,
        nand_from_and_then_not,
        nor_from_or_then_not,
        andnot,
        aoi_pattern,
        or_of_ands,
        shared_fanin,
        four_input_and_tree,
        mux_from_aig,
        constant_output,
        inverter_only,
        adder12,
        multiplier6,
        => [Verilog]
    );
    pending!(top => [Verilog]);
};

/// `abc_new/openroad/dffrsn_equiv.ys`, the design `top`: the 4-bit `qr`
/// clears under `negedge rst_n` and loads `d`, `qs` sets to `4'hf` under
/// `negedge set_n` and loads `d ^ qr`, `qrs` clears, else sets, else loads
/// `qr + qs`, each on `posedge clk`, and `y = ^qrs`. `dfflibmap -liberty
/// sm_test_cells.lib`, `abc_new` and `equiv_induct -seq 5` with
/// `equiv_status -assert` prove the netlist: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        rst_n: bool,
        set_n: bool,
        d: u8,
        (qr, qs, qrs): (u8, u8, u8),
    ) -> ((u8, u8, u8), bool) {
        let d = d & 0xF;
        let next_qr = if !rst_n { 0 } else { d };
        let next_qs = if !set_n { 0xf } else { d ^ qr };
        let next_qrs = if !rst_n {
            0
        } else if !set_n {
            0xf
        } else {
            qr.wrapping_add(qs) & 0xF
        };
        let _ = qrs;
        ((next_qr, next_qs, next_qrs), next_qrs.count_ones() & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/openroad/dont_use.ys`, the design `top`: `y = s ? a ^ b : ~(a &
/// b)` of 8 bits and `p = ^a`. `abc_new -dont_use X* -dont_use MUX2` and
/// `sat -verify` prove the miter: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, s: bool) -> (u8, bool) {
        (if s { a ^ b } else { !(a & b) }, a.count_ones() & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/openroad/liberty_boxes_empty.ys`, the design `top`: the `DFF`
/// `output_flop` of `sm_test_cells.lib` clocks `a` into `b`. `abc_new` and
/// `check -assert` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> bool {
        a
    }

    holds!(top => [Verilog]);
};

/// `abc_new/openroad/liberty_boxes.ys`, the design `top`: the `AND2` `_403_`
/// of `a` and `b` drives `flop_net`, which the `DFF` cells `output_flop` and
/// `output_flop2` clock into `c` and `d`. `abc_new` and `check -assert`
/// pass: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> (bool, bool) {
        let flop_net = a & b;
        (flop_net, flop_net)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/openroad/macro_logic.ys`, the design `top`: the macro
/// `fakeram_512x8` of `macro_test_cells.lib` takes `we & ce`, `ce`, `addr ^
/// {9{we}}` and `wd + 8'd3` and answers `q`, an argument of the body, and
/// `rd = q ^ wd`, `p = ^q`. `abc_new` maps the logic around the macro and
/// `equiv_status -assert` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(we: bool, ce: bool, addr: u16, wd: u8, q: u8) -> (u8, bool) {
        let _we_in = we & ce;
        let _addr_in = (addr ^ if we { 0x1FF } else { 0 }) & 0x1FF;
        let _wd_in = wd.wrapping_add(3);
        (q ^ wd, q.count_ones() & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `abc_new/openroad/remap_netlist.ys`, the design `top` over the models of
/// `openroad/cells_sim.v`: the `AND2` `_403_` of `a` and `b`, the `INV`
/// `_404_` of it, and the `DFFR` cells `output_flop` and `output_flop2` of
/// `RST_N(1'b1)` clocking the inverse into `c` and the conjunction into `d`.
/// `abc_new`, `dfflibmap` and `equiv_induct -seq 5` with `equiv_status
/// -assert` prove the netlist: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool) -> (bool, bool) {
        let flop_net = a & b;
        let inv_net = !flop_net;
        let rst_n = true;
        (
            if !rst_n { false } else { inv_net },
            if !rst_n { false } else { flop_net },
        )
    }

    holds!(top => [Verilog]);
};

/// `abc_new/openroad/tie_box.ys`, the design `top`: the `TIEHI` `_403_`
/// drives `flop_net`, which the `DFF` `output_flop` clocks into `c`.
/// `abc_new` and `check -assert` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> bool {
        true
    }

    holds!(top => [Verilog]);
};

/// One edge of `delayed_serial_adder` of `abc_new/librelane/spm.v`: `g = x &
/// a`, `{last_carry_next, y_out_next} = g + y_in + last_carry`, both
/// registers clearing under `negedge rst`.
#[inline(always)]
fn delayed_serial_adder(
    rst: bool,
    x: bool,
    a: bool,
    y_in: bool,
    (last_carry, _y_out): (bool, bool),
) -> (bool, bool) {
    if !rst {
        return (false, false);
    }
    let g = x & a;
    let sum = u8::from(g)
        .wrapping_add(u8::from(y_in))
        .wrapping_add(u8::from(last_carry));
    (sum & 0b10 != 0, sum & 1 != 0)
}

/// One edge of `spm` of `abc_new/librelane/spm.v` at `bits = 8`, the
/// unsigned serial-parallel multiplier: eight `delayed_serial_adder` in a
/// chain from `y_chain[0] = 0` over `a_flip[i] = a[bits - i - 1]`, each
/// reading the `y_out` of the one before it, and `y = y_chain[bits]`.
#[inline(always)]
fn spm(
    rst: bool,
    x: bool,
    a: u8,
    state: [(bool, bool); 8],
) -> ([(bool, bool); 8], bool) {
    let mut next = [(false, false); 8];
    let mut y_in = false;
    let mut i = 0_usize;
    while i < 8 {
        let a_flip = a.wrapping_shr(7_u32.wrapping_sub(i as u32)) & 1 != 0;
        next[i] = delayed_serial_adder(rst, x, a_flip, y_in, state[i]);
        y_in = state[i].1;
        i = i.wrapping_add(1);
    }
    (next, state[7].1)
}

/// `abc_new/librelane/generate_mk.py`, the scripts
/// `abc_librelane_{strategy}.ys` it writes from
/// `abc_new/librelane/abc_librelane.ys.in` for the strategies `AREA 0` to
/// `AREA 3` and `DELAY 0` to `DELAY 4`, and
/// `abc_new/librelane/read_liberty_lib.ys`, `abc_new/librelane/
/// spm_dfflibmap_after.ys`, `abc_new/librelane/spm_equiv.ys` and `abc_new/
/// librelane/spm_hier_equiv.ys`: the design `spm` of `abc_new/librelane/spm.v`
/// under `hierarchy -top spm -chparam bits 8`, mapped by `abc` with the
/// librelane script, `-D 10000` and `-constr abc.constr`, or by `abc_new`, onto
/// 15 `DFFR` of `openroad/sm_test_cells.lib` (one `y_out` of the first adder
/// folding away), and proven by `equiv_induct -seq 5` with `equiv_status
/// -assert`: each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro scripts($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(
                rst: bool,
                x: bool,
                a: u8,
                state: [(bool, bool); 8],
            ) -> ([(bool, bool); 8], bool) {
                spm(rst, x, a, state)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    scripts!(
        abc_librelane_area_0,
        abc_librelane_area_1,
        abc_librelane_area_2,
        abc_librelane_area_3,
        abc_librelane_delay_0,
        abc_librelane_delay_1,
        abc_librelane_delay_2,
        abc_librelane_delay_3,
        abc_librelane_delay_4,
        read_liberty_lib,
        spm_dfflibmap_after,
        spm_equiv,
        spm_hier_equiv,
    );
};

/// `abc_new/librelane/constr_delay.ys`, the design `top`: `y = a * b` of the
/// 6-bit `a` and `b` over 12 bits. `abc_new -constr abc.constr -D 1234` logs
/// `read_constr -v abc.constr` and `&nf -D 1234` twice, and `sat -verify`
/// proves the miter: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> u16 {
        u16::from(a & 0x3F).wrapping_mul(u16::from(b & 0x3F))
    }

    holds!(top => [Verilog]);
};

/// `abc_new/librelane/script_file.ys`, the design `top`: `y = (a << s) | (b
/// >> s)` of 8 bits. `abc_new -script abc_new_delay4.abc` sources the file
/// and `sat -verify` proves the miter: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8, s: u8) -> u8 {
        let s = u32::from(s & 0b111);
        a.wrapping_shl(s) | b.wrapping_shr(s)
    }

    holds!(top => [Verilog]);
};

/// The word of `mem` at `addr`, `x`, zero, past the last word.
#[inline(always)]
fn word<const N: usize>(mem: &[u64; N], addr: u64) -> u64 {
    if addr < N as u64 {
        mem[addr as usize]
    } else {
        0
    }
}

/// The write of `data` into the word of `mem` at `addr`, which lands
/// nowhere past the last word.
#[inline(always)]
fn put<const N: usize>(mem: &mut [u64; N], addr: u64, data: u64) {
    if addr < N as u64 {
        mem[addr as usize] = data;
    }
}

/// `ASYNC`, `SYNC`, `LUT_INIT`, `RAM_9b1B`, `RAM_9b1B_init`, `SYNCCLOCK` and
/// `SYNC_2CLK` of `memlib/generate_mk.py` at `ABITS` and `DBITS`, one edge:
/// `mem[wa] <= wd` under `we`, and the read `rd` of `mem[ra]` before the
/// edge, asynchronous or clocked alike.
#[inline(always)]
fn memlib_sdp<const N: usize>(
    (we, ra, wa, wd): (bool, u64, u64, u64),
    dbits: u32,
    mem: &mut [u64; N],
) -> u64 {
    let mask = (N as u64).wrapping_sub(1);
    let rd = word(mem, ra & mask);
    if we {
        put(mem, wa & mask, low(wd, dbits));
    }
    rd
}

/// The tests of `memlib/generate_mk.py` over one simple dual-port memory
/// of `N` words of `dbits` bits, each named as the generator names it.
#[rustc_macro_transparency = "semiopaque"]
macro sdp_tests($($name:ident => ($words:literal, $dbits:literal)),+ $(,)?) {
    $(
        #[inline(never)]
        fn $name(port: (bool, u64, u64, u64), mem: &mut [u64; $words]) -> u64 {
            memlib_sdp(port, $dbits, mem)
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// `memlib/generate_mk.py`, the simple dual-port designs `top`: `ASYNC`
/// (`async_big`, `async_big_block` at `abits=11, dbits=10`, `async_small`,
/// `async_small_block` at `abits=6, dbits=6`), `SYNC` (`sync_big`,
/// `sync_big_sdp`, `sync_big_lut` at 11 and 10, `sync_small`,
/// `sync_small_block` at 6 and 6, `sync_small_block_attr` under `(*
/// ram_style="block" *)`, `sync_shared` and the `SYNC_MID` of
/// `sync_trans_old_old`, `sync_trans_old_new` and `sync_trans_old_none` at
/// 6 and 16), `LUT_INIT` (`init_lut_*` at 4 and 4 of `ival` 0, 5 and
/// `4'hx`, at 6 and 6 of `6'h12`), `RAM_9b1B` (`ram_18b2B` at 3 and 18,
/// `ram_9b1B` at 4 and 9, `ram_4b1B` at 5 and 4, `ram_2b1B` at 6 and 2,
/// `ram_1b1B` at 7 and 1), `RAM_9b1B_init` (`init_9b1B_*` at 4 and 9 of
/// `ival` 0 and 275, `init_13b2B_val_any` at 3 and 13 of `13'h01f3`,
/// `init_18b2B_*` at 4 and 18 of `18'h1f39a`, `init_4b1B_x_*` at 5 and 4
/// of `4'hx`), `SYNCCLOCK` (the fourteen `clock_a4_w{wclk}r{rclk}s{shared}`
/// at 4 and 8) and `SYNC_2CLK` (`sync_2clk`, `sync_2clk_shared` at 6 and
/// 16). The initial contents of `LUT_INIT` and `RAM_9b1B_init`, words 0 to
/// `2**ABITS-2`, stand as the contents the caller lends at the first edge.
/// `memory_libmap` with the libraries and defines of each test maps the
/// memory onto the cells it counts and `autotest.sh` simulates the netlist
/// against the source: each design holds.
const _: () = {
    sdp_tests!(
        async_big => (2048, 10),
        async_big_block => (2048, 10),
        async_small => (64, 6),
        async_small_block => (64, 6),
        sync_big => (2048, 10),
        sync_big_sdp => (2048, 10),
        sync_big_lut => (2048, 10),
        sync_small => (64, 6),
        sync_small_block => (64, 6),
        sync_small_block_attr => (64, 6),
        sync_shared => (64, 16),
        sync_trans_old_old => (64, 16),
        sync_trans_old_new => (64, 16),
        sync_trans_old_none => (64, 16),
        init_lut_zeros_zero => (16, 4),
        init_lut_zeros_any => (16, 4),
        init_lut_val_zero => (16, 4),
        init_lut_val_any => (16, 4),
        init_lut_val_no_undef => (16, 4),
        init_lut_val2_any => (64, 6),
        init_lut_val2_no_undef => (64, 6),
        init_lut_x_none => (16, 4),
        init_lut_x_zero => (16, 4),
        init_lut_x_any => (16, 4),
        init_lut_x_no_undef => (16, 4),
        ram_18b2b => (8, 18),
        ram_9b1b => (16, 9),
        ram_4b1b => (32, 4),
        ram_2b1b => (64, 2),
        ram_1b1b => (128, 1),
        init_9b1b_zeros_zero => (16, 9),
        init_9b1b_zeros_any => (16, 9),
        init_9b1b_val_zero => (16, 9),
        init_9b1b_val_any => (16, 9),
        init_9b1b_val_no_undef => (16, 9),
        init_13b2b_val_any => (8, 13),
        init_18b2b_val_any => (16, 18),
        init_18b2b_val_no_undef => (16, 18),
        init_4b1b_x_none => (32, 4),
        init_4b1b_x_zero => (32, 4),
        init_4b1b_x_any => (32, 4),
        init_4b1b_x_no_undef => (32, 4),
        clock_a4_w_any_r_any_s_false => (16, 8),
        clock_a4_w_any_r_neg_s_false => (16, 8),
        clock_a4_w_any_r_pos_s_false => (16, 8),
        clock_a4_w_neg_r_any_s_false => (16, 8),
        clock_a4_w_neg_r_pos_s_false => (16, 8),
        clock_a4_w_neg_r_neg_s_false => (16, 8),
        clock_a4_w_pos_r_any_s_false => (16, 8),
        clock_a4_w_pos_r_neg_s_false => (16, 8),
        clock_a4_w_pos_r_pos_s_false => (16, 8),
        clock_a4_w_any_r_any_s_true => (16, 8),
        clock_a4_w_neg_r_pos_s_true => (16, 8),
        clock_a4_w_neg_r_neg_s_true => (16, 8),
        clock_a4_w_pos_r_neg_s_true => (16, 8),
        clock_a4_w_pos_r_pos_s_true => (16, 8),
        sync_2clk => (64, 16),
        sync_2clk_shared => (64, 16),
    );
};

/// `memlib/generate_mk.py`, `MIXED_WRITE` at `WABITS`, `WDBITS`, `RABITS`
/// and `RDBITS`, the memory of `2**WABITS` words of `WDBITS` bits under `(*
/// syn_ramstyle = "block_ram" *)` written at `wa`: `unmixed` (4, 9, 4, 9)
/// reads `rd <= mem[ra]`; `mixed_9_18` (5, 9, 4, 18), `OFFSET = -1`, reads
/// `rd <= {mem[ra], mem[ra+1]}`; `mixed_18_9` (3, 18, 4, 9), `mixed_36_9`
/// (3, 36, 5, 9) and `mixed_4_2` (5, 4, 6, 2), `OFFSET > 0`, clock
/// `mem_read <= mem[ra[RABITS-1:OFFSET]]` and `subaddr_r <= ra[OFFSET-1:0]`
/// and read `rd <= mem_read[subaddr_r*RDBITS+:RDBITS]` from them. Each
/// design maps onto the `RAM_9b1B` it counts and simulates as the source
/// does: each design holds.
const _: () = {
    #[inline(never)]
    fn unmixed(port: (bool, u64, u64, u64), mem: &mut [u64; 16]) -> u64 {
        memlib_sdp(port, 9, mem)
    }

    #[inline(never)]
    fn mixed_9_18(
        (we, ra, wa, wd): (bool, u64, u64, u64),
        mem: &mut [u64; 32],
    ) -> u64 {
        let ra = ra & 0xF;
        let rd = (word(mem, ra) << 9) | word(mem, ra.wrapping_add(1));
        if we {
            put(mem, wa & 0x1F, low(wd, 9));
        }
        rd & 0x3_FFFF
    }

    #[inline(always)]
    fn narrow<const N: usize>(
        (we, ra, wa, wd): (bool, u64, u64, u64),
        (wdbits, offset, rdbits): (u32, u32, u32),
        mem: &mut [u64; N],
    ) -> (u64, u64, u64) {
        let mask = (N as u64).wrapping_sub(1);
        let mem_read = word(mem, (ra >> offset) & mask);
        let subaddr_r = low(ra, offset);
        if we {
            put(mem, wa & mask, low(wd, wdbits));
        }
        let rd = low(
            mem_read.wrapping_shr((subaddr_r as u32).wrapping_mul(rdbits)),
            rdbits,
        );
        (mem_read, subaddr_r, rd)
    }

    #[inline(never)]
    fn mixed_18_9(
        port: (bool, u64, u64, u64),
        mem: &mut [u64; 8],
    ) -> (u64, u64, u64) {
        narrow(port, (18, 1, 9), mem)
    }

    #[inline(never)]
    fn mixed_36_9(
        port: (bool, u64, u64, u64),
        mem: &mut [u64; 8],
    ) -> (u64, u64, u64) {
        narrow(port, (36, 2, 9), mem)
    }

    #[inline(never)]
    fn mixed_4_2(
        port: (bool, u64, u64, u64),
        mem: &mut [u64; 32],
    ) -> (u64, u64, u64) {
        narrow(port, (4, 1, 2), mem)
    }

    holds!(unmixed, mixed_9_18, mixed_18_9, mixed_36_9, mixed_4_2 => [Verilog]);
};

/// `memlib/generate_mk.py`, `TDP` (`tdp`): the 64 words of 6 bits, port A
/// on `clka` writing `mem[addra] <= wda` under `wea` and else reading `rda
/// <= mem[addra]`, port B the same on `clkb`, both reading the contents
/// before the edges and B writing after A. The design maps onto one
/// `RAM_BLOCK_TDP`: the design holds.
const _: () = {
    #[inline(never)]
    fn tdp(
        (wea, addra, wda): (bool, u64, u64),
        (web, addrb, wdb): (bool, u64, u64),
        (rda, rdb): (u64, u64),
        mem: &mut [u64; 64],
    ) -> (u64, u64) {
        let (addra, addrb) = (addra & 0x3F, addrb & 0x3F);
        let next_rda = if wea { rda } else { word(mem, addra) };
        let next_rdb = if web { rdb } else { word(mem, addrb) };
        if wea {
            put(mem, addra, low(wda, 6));
        }
        if web {
            put(mem, addrb, low(wdb, 6));
        }
        (next_rda, next_rdb)
    }

    holds!(tdp => [Verilog]);
};

/// `memlib/generate_mk.py`, `SYNC_TRANS` (`sync_trans_new_old`,
/// `sync_trans_new_new`, `sync_trans_new_none`): the 64 words of 16 bits on
/// `negedge clk`, `rd <= mem[ra]` and `rd <= wd` where `we && ra == wa`,
/// the write-first read. Each design maps onto one `RAM_BLOCK_SDP_1CLK`:
/// each design holds.
const _: () = {
    #[inline(always)]
    fn sync_trans(
        (we, ra, wa, wd): (bool, u64, u64, u64),
        mem: &mut [u64; 64],
    ) -> u64 {
        let (ra, wa, wd) = (ra & 0x3F, wa & 0x3F, low(wd, 16));
        let mut rd = word(mem, ra);
        if we && ra == wa {
            rd = wd;
        }
        if we {
            put(mem, wa, wd);
        }
        rd
    }

    #[inline(never)]
    fn sync_trans_new_old(
        port: (bool, u64, u64, u64),
        mem: &mut [u64; 64],
    ) -> u64 {
        sync_trans(port, mem)
    }

    #[inline(never)]
    fn sync_trans_new_new(
        port: (bool, u64, u64, u64),
        mem: &mut [u64; 64],
    ) -> u64 {
        sync_trans(port, mem)
    }

    #[inline(never)]
    fn sync_trans_new_none(
        port: (bool, u64, u64, u64),
        mem: &mut [u64; 64],
    ) -> u64 {
        sync_trans(port, mem)
    }

    holds!(sync_trans_new_old, sync_trans_new_new, sync_trans_new_none => [Verilog]);
};

/// The single-port memories of `memlib/generate_mk.py`, 16 words of 16
/// bits on `negedge clk` at `addr`, one edge from the read register `rd`:
/// `SP_NO_CHANGE` (`nc`) writes under `we` and else reads, `SP_NEW` (`new`)
/// writes and reads `wd` under `we` and else reads, `SP_OLD` (`old`) writes
/// under `we` and reads the word before the edge; the `_BE` forms take the
/// 2-bit `we` and write and read `wd` byte by byte.
#[inline(always)]
fn memlib_sp<const SHAPE: u8>(
    (we, addr, wd): (u8, u64, u64),
    rd: u64,
    mem: &mut [u64; 16],
) -> u64 {
    let addr = addr & 0xF;
    let wd = low(wd, 16);
    let old = word(mem, addr);
    let byte = |k: u32| 0xFF_u64.wrapping_shl(k.wrapping_mul(8));
    match SHAPE {
        0 => {
            if we & 1 != 0 {
                put(mem, addr, wd);
                rd
            } else {
                old
            }
        }
        1 => {
            if we & 1 != 0 {
                put(mem, addr, wd);
                wd
            } else {
                old
            }
        }
        2 => {
            if we & 1 != 0 {
                put(mem, addr, wd);
            }
            old
        }
        3 => {
            if we & 0b11 != 0 {
                let mut next = old;
                if we & 1 != 0 {
                    next = (next & !byte(0)) | (wd & byte(0));
                }
                if we & 0b10 != 0 {
                    next = (next & !byte(1)) | (wd & byte(1));
                }
                put(mem, addr, next);
                rd
            } else {
                old
            }
        }
        4 => {
            let mut next = old;
            let mut read = old;
            if we & 1 != 0 {
                next = (next & !byte(0)) | (wd & byte(0));
                read = (read & !byte(0)) | (wd & byte(0));
            }
            if we & 0b10 != 0 {
                next = (next & !byte(1)) | (wd & byte(1));
                read = (read & !byte(1)) | (wd & byte(1));
            }
            put(mem, addr, next);
            read
        }
        _ => {
            let mut next = old;
            if we & 1 != 0 {
                next = (next & !byte(0)) | (wd & byte(0));
            }
            if we & 0b10 != 0 {
                next = (next & !byte(1)) | (wd & byte(1));
            }
            put(mem, addr, next);
            old
        }
    }
}

/// `memlib/generate_mk.py`, the `rdwr checks` over `block_sp`: `SP_NO_CHANGE`
/// (shape 0), `SP_NEW` (1), `SP_OLD` (2), `SP_NO_CHANGE_BE` (3),
/// `SP_NEW_BE` (4) and `SP_OLD_BE` (5) under the defines `RDWR_NO_CHANGE`,
/// `RDWR_OLD`, `RDWR_NEW`, `RDWR_NEW_ONLY` and all three (`auto`); each
/// maps onto the `RAM_BLOCK_SP` it counts, none where the library offers no
/// read-first port, and simulates as the source does: each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro sp_tests($($name:ident => $shape:literal),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(port: (u8, u64, u64), rd: u64, mem: &mut [u64; 16]) -> u64 {
                memlib_sp::<$shape>(port, rd, mem)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    sp_tests!(
        sp_nc_none => 0,
        sp_new_none => 1,
        sp_old_none => 2,
        sp_nc_nc => 0,
        sp_new_nc => 1,
        sp_old_nc => 2,
        sp_nc_new => 0,
        sp_new_new => 1,
        sp_old_new => 2,
        sp_nc_old => 0,
        sp_new_old => 1,
        sp_old_old => 2,
        sp_nc_new_only => 0,
        sp_new_new_only => 1,
        sp_old_new_only => 2,
        sp_nc_new_only_be => 3,
        sp_new_new_only_be => 4,
        sp_old_new_only_be => 5,
        sp_nc_new_be => 3,
        sp_new_new_be => 4,
        sp_old_new_be => 5,
        sp_nc_old_be => 3,
        sp_new_old_be => 4,
        sp_old_old_be => 5,
        sp_nc_nc_be => 3,
        sp_new_nc_be => 4,
        sp_old_nc_be => 5,
        sp_nc_auto => 0,
        sp_new_auto => 1,
        sp_old_auto => 2,
        sp_nc_auto_be => 3,
        sp_new_auto_be => 4,
        sp_old_auto_be => 5,
    );
};

/// `memlib/generate_mk.py`, `SP_INIT` (`sp_init_*`), `SP_ARST`
/// (`sp_arst_*`), `SP_SRST` (`sp_srst_*`) and `SP_SRST_G` (`sp_srst_gv_*`):
/// 16 words of 16 bits on `posedge clk`, `mem[addr] <= wd` under `we`, and
/// the read register `rd` of initial value `ival` (`16'hxxxx`, `16'h0000`,
/// `16'h55aa` or `16'h1234`) that takes `mem[addr]` under `re`, cleared or
/// set to `aval` under `posedge ar`, to `sval` under `sr` before the enable,
/// or, in `SP_SRST_G`, under `sr` within the enable; `x` reads zero. Each
/// design maps onto one `RAM_BLOCK_SP` under its defines (`RDEN`, `CLKEN`,
/// `RDINIT_*`, `RDARST_*`, `RDSRST_*`, `RDWR_OLD`) and simulates as the
/// source does: each design holds.
const _: () = {
    /// The reset of the read register: none (0), asynchronous or synchronous
    /// before the enable (1), and synchronous within the enable (2).
    #[inline(always)]
    fn sp_reset<const KIND: u8>(
        (we, addr, wd, re): (bool, u64, u64, bool),
        (reset, value): (bool, u64),
        rd: u64,
        mem: &mut [u64; 16],
    ) -> u64 {
        let addr = addr & 0xF;
        let old = word(mem, addr);
        if we {
            put(mem, addr, low(wd, 16));
        }
        match KIND {
            0 => {
                if re {
                    old
                } else {
                    rd
                }
            }
            1 => {
                if reset {
                    value
                } else if re {
                    old
                } else {
                    rd
                }
            }
            _ => {
                if re {
                    if reset { value } else { old }
                } else {
                    rd
                }
            }
        }
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro reset_tests($($name:ident => ($kind:literal, $value:literal)),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(
                port: (bool, u64, u64, bool),
                reset: bool,
                rd: u64,
                mem: &mut [u64; 16],
            ) -> u64 {
                sp_reset::<$kind>(port, (reset, $value), rd, mem)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    reset_tests!(
        sp_init_x_x => (0, 0),
        sp_init_x_x_re => (0, 0),
        sp_init_x_x_ce => (0, 0),
        sp_init_0_x => (0, 0),
        sp_init_0_x_re => (0, 0),
        sp_init_0_0 => (0, 0),
        sp_init_0_0_re => (0, 0),
        sp_init_0_any => (0, 0),
        sp_init_0_any_re => (0, 0),
        sp_init_v_x => (0, 0),
        sp_init_v_x_re => (0, 0),
        sp_init_v_0 => (0, 0),
        sp_init_v_0_re => (0, 0),
        sp_init_v_any => (0, 0),
        sp_init_v_any_re => (0, 0),
        sp_arst_x_x => (1, 0x0000),
        sp_arst_x_x_re => (1, 0x0000),
        sp_arst_0_x => (1, 0x0000),
        sp_arst_0_x_re => (1, 0x0000),
        sp_arst_0_0 => (1, 0x0000),
        sp_arst_0_0_re => (1, 0x0000),
        sp_arst_0_any => (1, 0x0000),
        sp_arst_0_any_re => (1, 0x0000),
        sp_arst_0_init => (1, 0x0000),
        sp_arst_0_init_re => (1, 0x0000),
        sp_arst_v_x => (1, 0x55aa),
        sp_arst_v_x_re => (1, 0x55aa),
        sp_arst_v_0 => (1, 0x55aa),
        sp_arst_v_0_re => (1, 0x55aa),
        sp_arst_v_any => (1, 0x55aa),
        sp_arst_v_any_re => (1, 0x55aa),
        sp_arst_v_init => (1, 0x55aa),
        sp_arst_v_init_re => (1, 0x55aa),
        sp_arst_e_x => (1, 0x55aa),
        sp_arst_e_x_re => (1, 0x55aa),
        sp_arst_e_0 => (1, 0x55aa),
        sp_arst_e_0_re => (1, 0x55aa),
        sp_arst_e_any => (1, 0x55aa),
        sp_arst_e_any_re => (1, 0x55aa),
        sp_arst_e_init => (1, 0x55aa),
        sp_arst_e_init_re => (1, 0x55aa),
        sp_arst_n_x => (1, 0x55aa),
        sp_arst_n_x_re => (1, 0x55aa),
        sp_arst_n_0 => (1, 0x55aa),
        sp_arst_n_0_re => (1, 0x55aa),
        sp_arst_n_any => (1, 0x55aa),
        sp_arst_n_any_re => (1, 0x55aa),
        sp_arst_n_init => (1, 0x55aa),
        sp_arst_n_init_re => (1, 0x55aa),
        sp_srst_x_x => (1, 0x0000),
        sp_srst_x_x_re => (1, 0x0000),
        sp_srst_0_x => (1, 0x0000),
        sp_srst_0_x_re => (1, 0x0000),
        sp_srst_0_0 => (1, 0x0000),
        sp_srst_0_0_re => (1, 0x0000),
        sp_srst_0_any => (1, 0x0000),
        sp_srst_0_any_re => (1, 0x0000),
        sp_srst_0_init => (1, 0x0000),
        sp_srst_0_init_re => (1, 0x0000),
        sp_srst_v_x => (1, 0x55aa),
        sp_srst_v_x_re => (1, 0x55aa),
        sp_srst_v_0 => (1, 0x55aa),
        sp_srst_v_0_re => (1, 0x55aa),
        sp_srst_v_any => (1, 0x55aa),
        sp_srst_v_any_re => (1, 0x55aa),
        sp_srst_v_any_re_gated => (1, 0x55aa),
        sp_srst_v_any_ce => (1, 0x55aa),
        sp_srst_v_any_ce_gated => (1, 0x55aa),
        sp_srst_v_init => (1, 0x55aa),
        sp_srst_v_init_re => (1, 0x55aa),
        sp_srst_e_x => (1, 0x55aa),
        sp_srst_e_x_re => (1, 0x55aa),
        sp_srst_e_0 => (1, 0x55aa),
        sp_srst_e_0_re => (1, 0x55aa),
        sp_srst_e_any => (1, 0x55aa),
        sp_srst_e_any_re => (1, 0x55aa),
        sp_srst_e_init => (1, 0x55aa),
        sp_srst_e_init_re => (1, 0x55aa),
        sp_srst_n_x => (1, 0x55aa),
        sp_srst_n_x_re => (1, 0x55aa),
        sp_srst_n_0 => (1, 0x55aa),
        sp_srst_n_0_re => (1, 0x55aa),
        sp_srst_n_any => (1, 0x55aa),
        sp_srst_n_any_re => (1, 0x55aa),
        sp_srst_n_init => (1, 0x55aa),
        sp_srst_n_init_re => (1, 0x55aa),
        sp_srst_gv_x => (2, 0x55aa),
        sp_srst_gv_x_re => (2, 0x55aa),
        sp_srst_gv_0 => (2, 0x55aa),
        sp_srst_gv_0_re => (2, 0x55aa),
        sp_srst_gv_any => (2, 0x55aa),
        sp_srst_gv_any_re => (2, 0x55aa),
        sp_srst_gv_any_re_gated => (2, 0x55aa),
        sp_srst_gv_any_ce => (2, 0x55aa),
        sp_srst_gv_any_ce_gated => (2, 0x55aa),
        sp_srst_gv_init => (2, 0x55aa),
        sp_srst_gv_init_re => (2, 0x55aa),
    );
};

/// `SYNC_ENABLE` and `GEOMETRIC` of `memlib/generate_mk.py` at `ABITS` and
/// `DBITS`, one edge: `mem[rwa] <= wd` under `we`, and else `rd <=
/// mem[rwa]`, the register keeping its value under `we`.
#[inline(always)]
fn memlib_rw<const N: usize>(
    (we, rwa, wd): (bool, u64, u64),
    dbits: u32,
    rd: u64,
    mem: &mut [u64; N],
) -> u64 {
    let rwa = rwa & (N as u64).wrapping_sub(1);
    if we {
        put(mem, rwa, low(wd, dbits));
        rd
    } else {
        word(mem, rwa)
    }
}

/// `memlib/generate_mk.py`, `SYNC_ENABLE` (`wren_a{abits}d{dbits}_{def}`,
/// with `_separate` under `WRBE_SEPARATE`) and `GEOMETRIC`
/// (`geom_a{abits}d{dbits}_{lib}`, under `(* ram_style="block" *)`): each
/// design maps onto the `RAM_WREN` or `RAM_9b1B` cells it counts and
/// simulates as the source does: each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro rw_tests($($name:ident => ($words:literal, $dbits:literal)),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(port: (bool, u64, u64), rd: u64, mem: &mut [u64; $words]) -> u64 {
                memlib_rw(port, $dbits, rd, mem)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    rw_tests!(
        wren_a4d4_no_byte => (16, 4),
        wren_a5d4_no_byte => (32, 4),
        wren_a6d4_no_byte => (64, 4),
        wren_a3d8_no_byte => (8, 8),
        wren_a4d8_no_byte => (16, 8),
        wren_a4d4_w4_b4 => (16, 4),
        wren_a4d8_w4_b4_separate => (16, 8),
        wren_a4d8_w8_b4 => (16, 8),
        wren_a4d8_w8_b4_separate => (16, 8),
        wren_a4d8_w8_b8 => (16, 8),
        wren_a4d8_w8_b8_separate => (16, 8),
        geom_a4d64_wren => (16, 64),
        geom_a5d32_wren => (32, 32),
        geom_a5d64_wren => (32, 64),
        geom_a6d16_wren => (64, 16),
        geom_a6d30_wren => (64, 30),
        geom_a6d64_wren => (64, 64),
        geom_a7d4_wren => (128, 4),
        geom_a7d6_wren => (128, 6),
        geom_a7d8_wren => (128, 8),
        geom_a7d17_wren => (128, 17),
        geom_a8d4_wren => (256, 4),
        geom_a8d6_wren => (256, 6),
        geom_a9d4_wren => (512, 4),
        geom_a9d8_wren => (512, 8),
        geom_a9d5_wren => (512, 5),
        geom_a9d6_wren => (512, 6),
        geom_a3d18_9b1b => (8, 18),
        geom_a4d4_9b1b => (16, 4),
        geom_a4d18_9b1b => (16, 18),
        geom_a5d32_9b1b => (32, 32),
        geom_a6d4_9b1b => (64, 4),
        geom_a7d11_9b1b => (128, 11),
        geom_a7d18_9b1b => (128, 18),
        geom_a11d1_9b1b => (2048, 1),
    );
};

/// `ENABLES` of `memlib/generate_mk.py` at `ABITS`, `WBITS` and `WORDS`,
/// one edge: each slice `mem[rwa][i*WBITS+:WBITS] <= wd[i*WBITS+:WBITS]`
/// under `we && be[i]`, and `rd <= mem[rwa]` under `!we`.
#[inline(always)]
fn memlib_enables<const N: usize>(
    (we, be, rwa, wd): (bool, u64, u64, u64),
    (wbits, words): (u32, u32),
    rd: u64,
    mem: &mut [u64; N],
) -> u64 {
    let rwa = rwa & (N as u64).wrapping_sub(1);
    let old = word(mem, rwa);
    let mut next = old;
    let mut i = 0_u32;
    while i < words {
        if we && be.wrapping_shr(i) & 1 != 0 {
            let slice =
                low(u64::MAX, wbits).wrapping_shl(i.wrapping_mul(wbits));
            next = (next & !slice) | (wd & slice);
        }
        i = i.wrapping_add(1);
    }
    put(mem, rwa, next);
    if !we { old } else { rd }
}

/// `memlib/generate_mk.py`, `ENABLES` (`wren_a{abits}d{wbits}w{words}_{def}`
/// and its `_separate` twin): each design maps onto the `RAM_WREN` cells it
/// counts and simulates as the source does: each design holds.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro enables_tests(
        $($name:ident => ($words:literal, $wbits:literal, $count:literal)),+ $(,)?
    ) {
        $(
            #[inline(never)]
            fn $name(port: (bool, u64, u64, u64), rd: u64, mem: &mut [u64; $words]) -> u64 {
                memlib_enables(port, ($wbits, $count), rd, mem)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    enables_tests!(
        wren_a4d2w8_w16_b4 => (16, 2, 8),
        wren_a4d2w8_w16_b4_separate => (16, 2, 8),
        wren_a4d4w4_w16_b4 => (16, 4, 4),
        wren_a4d4w4_w16_b4_separate => (16, 4, 4),
        wren_a5d4w2_w16_b4 => (32, 4, 2),
        wren_a5d4w2_w16_b4_separate => (32, 4, 2),
        wren_a5d4w4_w16_b4 => (32, 4, 4),
        wren_a5d4w4_w16_b4_separate => (32, 4, 4),
        wren_a4d8w2_w16_b4 => (16, 8, 2),
        wren_a4d8w2_w16_b4_separate => (16, 8, 2),
        wren_a5d8w1_w16_b4 => (32, 8, 1),
        wren_a5d8w1_w16_b4_separate => (32, 8, 1),
        wren_a5d8w2_w16_b4 => (32, 8, 2),
        wren_a5d8w2_w16_b4_separate => (32, 8, 2),
        wren_a4d16w1_w16_b4 => (16, 16, 1),
        wren_a4d16w1_w16_b4_separate => (16, 16, 1),
        wren_a4d4w2_w8_b8 => (16, 4, 2),
        wren_a4d4w2_w8_b8_separate => (16, 4, 2),
        wren_a4d4w1_w8_b8 => (16, 4, 1),
        wren_a4d4w1_w8_b8_separate => (16, 4, 1),
        wren_a4d8w2_w8_b8 => (16, 8, 2),
        wren_a4d8w2_w8_b8_separate => (16, 8, 2),
        wren_a3d8w2_w8_b8 => (8, 8, 2),
        wren_a3d8w2_w8_b8_separate => (8, 8, 2),
        wren_a4d4w2_w8_b4 => (16, 4, 2),
        wren_a4d4w2_w8_b4_separate => (16, 4, 2),
        wren_a4d2w4_w8_b4 => (16, 2, 4),
        wren_a4d2w4_w8_b4_separate => (16, 2, 4),
        wren_a4d4w4_w8_b4 => (16, 4, 4),
        wren_a4d4w4_w8_b4_separate => (16, 4, 4),
        wren_a4d4w4_w4_b4 => (16, 4, 4),
        wren_a4d4w4_w4_b4_separate => (16, 4, 4),
        wren_a4d4w5_w4_b4 => (16, 4, 5),
        wren_a4d4w5_w4_b4_separate => (16, 4, 5),
    );
};

/// `WIDE_SDP`, `WIDE_SP` and `WIDE_RW` of `memlib/generate_mk.py`, the
/// memory `mem` of `2**aw` bits of initial contents `mem[3] = 0`, `mem[17]
/// = 1`, `mem[23] = 0` and `mem[24] = 1`, one edge: for each group `i` of
/// `2**bw` bits of the `2**ww` bits of `wd` under `we[i >> bw]`, the bits
/// `mem[wa << ww | i | j]` (`WIDE_SDP`) or `mem[a & ~((1 << ww) - 1) | i |
/// j]` (`shared`), a write past the last bit landing nowhere; then `rd <=
/// sval` under `rr`, and else under `re` the `2**rw` bits `rd[i] <= mem[ra
/// << rw | i]` or `mem[a & ~((1 << rw) - 1) | i]` of the contents before the
/// edge, a bit past the last reading `x`, zero.
#[inline(always)]
fn memlib_wide<const N: usize>(
    (we, wa, wd): (u64, u64, u64),
    (re, rr, ra): (bool, bool, u64),
    (rw, ww, bw, sval, shared): (u32, u32, u32, u64, bool),
    rd: u64,
    mem: &mut [bool; N],
) -> u64 {
    let bits = N as u64;
    let mut read = 0_u64;
    let mut i = 0_u32;
    while i < 1_u32.wrapping_shl(rw) {
        let addr = if shared {
            (ra & !low(u64::MAX, rw)) | u64::from(i)
        } else {
            ra.wrapping_shl(rw) | u64::from(i)
        };
        let bit = addr < bits && mem[addr as usize];
        read |= u64::from(bit).wrapping_shl(i);
        i = i.wrapping_add(1);
    }
    let mut i = 0_u32;
    while i < 1_u32.wrapping_shl(ww) {
        if we.wrapping_shr(i.wrapping_shr(bw)) & 1 != 0 {
            let mut j = 0_u32;
            while j < 1_u32.wrapping_shl(bw) {
                let base = if shared {
                    wa & !low(u64::MAX, ww)
                } else {
                    wa.wrapping_shl(ww)
                };
                let addr = base | u64::from(i | j);
                if addr < bits {
                    mem[addr as usize] = wd.wrapping_shr(i | j) & 1 != 0;
                }
                j = j.wrapping_add(1);
            }
        }
        i = i.wrapping_add(1u32.wrapping_shl(bw));
    }
    if rr {
        low(sval, 1_u32.wrapping_shl(rw))
    } else if re {
        read
    } else {
        rd
    }
}

/// The tests of `WIDE_SDP` (`wide_sdp_a{aw}r{rw}w{ww}b{bw}x{xw}`, `wa` and
/// `ra` of `aw - ww + xw` and `aw - rw + xw` bits, each test of `xw = 1`
/// reaching past the last bit), `WIDE_SP` (`wide_sp_mix_*` under
/// `WIDTH_MIX` and `wide_sp_tied_*`, one address `a` of `aw` bits) and
/// `WIDE_RW` (`wide_read_*` and `wide_write_*`, `rr` tied low).
#[rustc_macro_transparency = "semiopaque"]
macro wide_tests(
    $shared:literal, $rr:literal;
    $($name:ident => ($words:literal, $aw:literal, $rw:literal, $ww:literal, $bw:literal, $xw:literal, $sval:literal)),+
    $(,)?
) {
    $(
        #[inline(never)]
        fn $name(
            (we, wa, wd): (u64, u64, u64),
            (re, rr, ra): (bool, bool, u64),
            rd: u64,
            mem: &mut [bool; $words],
        ) -> u64 {
            let (wbits, rbits) = if $shared {
                ($aw, $aw)
            } else {
                ($aw - $ww + $xw, $aw - $rw + $xw)
            };
            memlib_wide(
                (low(we, 1 << ($ww - $bw)), low(wa, wbits), low(wd, 1 << $ww)),
                (re, rr && $rr, low(ra, rbits)),
                ($rw, $ww, $bw, $sval, $shared),
                rd,
                mem,
            )
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// `memlib/generate_mk.py`, `WIDE_SDP`: the 29 designs of the separate
/// write and read clocks `wclk` and `rclk`. Each maps onto the
/// `RAM_WIDE_SDP` cells it counts and simulates as the source does: each
/// design holds.
const _: () = {
    wide_tests!(
        false, true;
        wide_sdp_a6r1w1b1x1 => (64, 6, 1, 1, 1, 1, 0x1),
        wide_sdp_a7r1w1b1x1 => (128, 7, 1, 1, 1, 1, 0x2),
        wide_sdp_a8r1w1b1x1 => (256, 8, 1, 1, 1, 1, 0x3),
        wide_sdp_a6r0w0b0x0 => (64, 6, 0, 0, 0, 0, 0x0),
        wide_sdp_a6r1w0b0x0 => (64, 6, 1, 0, 0, 0, 0x0),
        wide_sdp_a6r2w0b0x0 => (64, 6, 2, 0, 0, 0, 0x0),
        wide_sdp_a6r3w0b0x0 => (64, 6, 3, 0, 0, 0, 0x0),
        wide_sdp_a6r4w0b0x0 => (64, 6, 4, 0, 0, 0, 0x0),
        wide_sdp_a6r5w0b0x0 => (64, 6, 5, 0, 0, 0, 0x0),
        wide_sdp_a6r0w1b0x0 => (64, 6, 0, 1, 0, 0, 0x0),
        wide_sdp_a6r0w1b1x0 => (64, 6, 0, 1, 1, 0, 0x0),
        wide_sdp_a6r0w2b0x0 => (64, 6, 0, 2, 0, 0, 0x0),
        wide_sdp_a6r0w2b2x0 => (64, 6, 0, 2, 2, 0, 0x0),
        wide_sdp_a6r0w3b2x0 => (64, 6, 0, 3, 2, 0, 0x0),
        wide_sdp_a6r0w4b2x0 => (64, 6, 0, 4, 2, 0, 0x0),
        wide_sdp_a6r0w5b2x0 => (64, 6, 0, 5, 2, 0, 0x0),
        wide_sdp_a7r0w0b0x0 => (128, 7, 0, 0, 0, 0, 0x0),
        wide_sdp_a7r1w0b0x0 => (128, 7, 1, 0, 0, 0, 0x0),
        wide_sdp_a7r2w0b0x0 => (128, 7, 2, 0, 0, 0, 0x0),
        wide_sdp_a7r3w0b0x0 => (128, 7, 3, 0, 0, 0, 0x0),
        wide_sdp_a7r4w0b0x0 => (128, 7, 4, 0, 0, 0, 0x0),
        wide_sdp_a7r5w0b0x0 => (128, 7, 5, 0, 0, 0, 0x0),
        wide_sdp_a7r0w1b0x0 => (128, 7, 0, 1, 0, 0, 0x0),
        wide_sdp_a7r0w1b1x0 => (128, 7, 0, 1, 1, 0, 0x0),
        wide_sdp_a7r0w2b0x0 => (128, 7, 0, 2, 0, 0, 0x0),
        wide_sdp_a7r0w2b2x0 => (128, 7, 0, 2, 2, 0, 0x0),
        wide_sdp_a7r0w3b2x0 => (128, 7, 0, 3, 2, 0, 0x0),
        wide_sdp_a7r0w4b2x0 => (128, 7, 0, 4, 2, 0, 0x0),
        wide_sdp_a7r0w5b2x0 => (128, 7, 0, 5, 2, 0, 0x0),
    );
};

/// `memlib/generate_mk.py`, `WIDE_SP` under `WIDTH_MIX`: the 29 designs
/// `wide_sp_mix_*` of one clock and one address. Each maps onto the
/// `RAM_WIDE_SP` cells it counts and simulates as the source does: each
/// design holds.
const _: () = {
    wide_tests!(
        true, true;
        wide_sp_mix_a6r1w1b1 => (64, 6, 1, 1, 1, 0, 0x1),
        wide_sp_mix_a7r1w1b1 => (128, 7, 1, 1, 1, 0, 0x2),
        wide_sp_mix_a8r1w1b1 => (256, 8, 1, 1, 1, 0, 0x3),
        wide_sp_mix_a6r0w0b0 => (64, 6, 0, 0, 0, 0, 0x0),
        wide_sp_mix_a6r1w0b0 => (64, 6, 1, 0, 0, 0, 0x0),
        wide_sp_mix_a6r2w0b0 => (64, 6, 2, 0, 0, 0, 0x0),
        wide_sp_mix_a6r3w0b0 => (64, 6, 3, 0, 0, 0, 0x0),
        wide_sp_mix_a6r4w0b0 => (64, 6, 4, 0, 0, 0, 0x0),
        wide_sp_mix_a6r5w0b0 => (64, 6, 5, 0, 0, 0, 0x0),
        wide_sp_mix_a6r0w1b0 => (64, 6, 0, 1, 0, 0, 0x0),
        wide_sp_mix_a6r0w1b1 => (64, 6, 0, 1, 1, 0, 0x0),
        wide_sp_mix_a6r0w2b0 => (64, 6, 0, 2, 0, 0, 0x0),
        wide_sp_mix_a6r0w2b2 => (64, 6, 0, 2, 2, 0, 0x0),
        wide_sp_mix_a6r0w3b2 => (64, 6, 0, 3, 2, 0, 0x0),
        wide_sp_mix_a6r0w4b2 => (64, 6, 0, 4, 2, 0, 0x0),
        wide_sp_mix_a6r0w5b2 => (64, 6, 0, 5, 2, 0, 0x0),
        wide_sp_mix_a7r0w0b0 => (128, 7, 0, 0, 0, 0, 0x0),
        wide_sp_mix_a7r1w0b0 => (128, 7, 1, 0, 0, 0, 0x0),
        wide_sp_mix_a7r2w0b0 => (128, 7, 2, 0, 0, 0, 0x0),
        wide_sp_mix_a7r3w0b0 => (128, 7, 3, 0, 0, 0, 0x0),
        wide_sp_mix_a7r4w0b0 => (128, 7, 4, 0, 0, 0, 0x0),
        wide_sp_mix_a7r5w0b0 => (128, 7, 5, 0, 0, 0, 0x0),
        wide_sp_mix_a7r0w1b0 => (128, 7, 0, 1, 0, 0, 0x0),
        wide_sp_mix_a7r0w1b1 => (128, 7, 0, 1, 1, 0, 0x0),
        wide_sp_mix_a7r0w2b0 => (128, 7, 0, 2, 0, 0, 0x0),
        wide_sp_mix_a7r0w2b2 => (128, 7, 0, 2, 2, 0, 0x0),
        wide_sp_mix_a7r0w3b2 => (128, 7, 0, 3, 2, 0, 0x0),
        wide_sp_mix_a7r0w4b2 => (128, 7, 0, 4, 2, 0, 0x0),
        wide_sp_mix_a7r0w5b2 => (128, 7, 0, 5, 2, 0, 0x0),
    );
};

/// `memlib/generate_mk.py`, `WIDE_SP` without `WIDTH_MIX`: the 29 designs
/// `wide_sp_tied_*`. Each maps onto the `RAM_WIDE_SP` cells it counts and
/// simulates as the source does: each design holds.
const _: () = {
    wide_tests!(
        true, true;
        wide_sp_tied_a6r1w1b1 => (64, 6, 1, 1, 1, 0, 0x1),
        wide_sp_tied_a7r1w1b1 => (128, 7, 1, 1, 1, 0, 0x2),
        wide_sp_tied_a8r1w1b1 => (256, 8, 1, 1, 1, 0, 0x3),
        wide_sp_tied_a6r0w0b0 => (64, 6, 0, 0, 0, 0, 0x0),
        wide_sp_tied_a6r1w0b0 => (64, 6, 1, 0, 0, 0, 0x0),
        wide_sp_tied_a6r2w0b0 => (64, 6, 2, 0, 0, 0, 0x0),
        wide_sp_tied_a6r3w0b0 => (64, 6, 3, 0, 0, 0, 0x0),
        wide_sp_tied_a6r4w0b0 => (64, 6, 4, 0, 0, 0, 0x0),
        wide_sp_tied_a6r5w0b0 => (64, 6, 5, 0, 0, 0, 0x0),
        wide_sp_tied_a6r0w1b0 => (64, 6, 0, 1, 0, 0, 0x0),
        wide_sp_tied_a6r0w1b1 => (64, 6, 0, 1, 1, 0, 0x0),
        wide_sp_tied_a6r0w2b0 => (64, 6, 0, 2, 0, 0, 0x0),
        wide_sp_tied_a6r0w2b2 => (64, 6, 0, 2, 2, 0, 0x0),
        wide_sp_tied_a6r0w3b2 => (64, 6, 0, 3, 2, 0, 0x0),
        wide_sp_tied_a6r0w4b2 => (64, 6, 0, 4, 2, 0, 0x0),
        wide_sp_tied_a6r0w5b2 => (64, 6, 0, 5, 2, 0, 0x0),
        wide_sp_tied_a7r0w0b0 => (128, 7, 0, 0, 0, 0, 0x0),
        wide_sp_tied_a7r1w0b0 => (128, 7, 1, 0, 0, 0, 0x0),
        wide_sp_tied_a7r2w0b0 => (128, 7, 2, 0, 0, 0, 0x0),
        wide_sp_tied_a7r3w0b0 => (128, 7, 3, 0, 0, 0, 0x0),
        wide_sp_tied_a7r4w0b0 => (128, 7, 4, 0, 0, 0, 0x0),
        wide_sp_tied_a7r5w0b0 => (128, 7, 5, 0, 0, 0, 0x0),
        wide_sp_tied_a7r0w1b0 => (128, 7, 0, 1, 0, 0, 0x0),
        wide_sp_tied_a7r0w1b1 => (128, 7, 0, 1, 1, 0, 0x0),
        wide_sp_tied_a7r0w2b0 => (128, 7, 0, 2, 0, 0, 0x0),
        wide_sp_tied_a7r0w2b2 => (128, 7, 0, 2, 2, 0, 0x0),
        wide_sp_tied_a7r0w3b2 => (128, 7, 0, 3, 2, 0, 0x0),
        wide_sp_tied_a7r0w4b2 => (128, 7, 0, 4, 2, 0, 0x0),
        wide_sp_tied_a7r0w5b2 => (128, 7, 0, 5, 2, 0, 0x0),
    );
};

/// `memlib/generate_mk.py`, `WIDE_RW` under `(* ram_block *)`: the 29
/// designs `wide_read_*` over `wide_read` and the 29 `wide_write_*` over
/// `wide_write`, `rr` tied low. Each maps onto the `RAM_WIDE_READ` or
/// `RAM_WIDE_WRITE` cells it counts and simulates as the source does: each
/// design holds.
const _: () = {
    wide_tests!(
        true, false;
        wide_read_a6r1w1b1 => (64, 6, 1, 1, 1, 0, 0x0),
        wide_read_a7r1w1b1 => (128, 7, 1, 1, 1, 0, 0x0),
        wide_read_a8r1w1b1 => (256, 8, 1, 1, 1, 0, 0x0),
        wide_read_a6r0w0b0 => (64, 6, 0, 0, 0, 0, 0x0),
        wide_read_a6r1w0b0 => (64, 6, 1, 0, 0, 0, 0x0),
        wide_read_a6r2w0b0 => (64, 6, 2, 0, 0, 0, 0x0),
        wide_read_a6r3w0b0 => (64, 6, 3, 0, 0, 0, 0x0),
        wide_read_a6r4w0b0 => (64, 6, 4, 0, 0, 0, 0x0),
        wide_read_a6r5w0b0 => (64, 6, 5, 0, 0, 0, 0x0),
        wide_read_a6r0w1b0 => (64, 6, 0, 1, 0, 0, 0x0),
        wide_read_a6r0w1b1 => (64, 6, 0, 1, 1, 0, 0x0),
        wide_read_a6r0w2b0 => (64, 6, 0, 2, 0, 0, 0x0),
        wide_read_a6r0w2b2 => (64, 6, 0, 2, 2, 0, 0x0),
        wide_read_a6r0w3b2 => (64, 6, 0, 3, 2, 0, 0x0),
        wide_read_a6r0w4b2 => (64, 6, 0, 4, 2, 0, 0x0),
        wide_read_a6r0w5b2 => (64, 6, 0, 5, 2, 0, 0x0),
        wide_read_a7r0w0b0 => (128, 7, 0, 0, 0, 0, 0x0),
        wide_read_a7r1w0b0 => (128, 7, 1, 0, 0, 0, 0x0),
        wide_read_a7r2w0b0 => (128, 7, 2, 0, 0, 0, 0x0),
        wide_read_a7r3w0b0 => (128, 7, 3, 0, 0, 0, 0x0),
        wide_read_a7r4w0b0 => (128, 7, 4, 0, 0, 0, 0x0),
        wide_read_a7r5w0b0 => (128, 7, 5, 0, 0, 0, 0x0),
        wide_read_a7r0w1b0 => (128, 7, 0, 1, 0, 0, 0x0),
        wide_read_a7r0w1b1 => (128, 7, 0, 1, 1, 0, 0x0),
        wide_read_a7r0w2b0 => (128, 7, 0, 2, 0, 0, 0x0),
        wide_read_a7r0w2b2 => (128, 7, 0, 2, 2, 0, 0x0),
        wide_read_a7r0w3b2 => (128, 7, 0, 3, 2, 0, 0x0),
        wide_read_a7r0w4b2 => (128, 7, 0, 4, 2, 0, 0x0),
        wide_read_a7r0w5b2 => (128, 7, 0, 5, 2, 0, 0x0),
        wide_write_a6r1w1b1 => (64, 6, 1, 1, 1, 0, 0x0),
        wide_write_a7r1w1b1 => (128, 7, 1, 1, 1, 0, 0x0),
        wide_write_a8r1w1b1 => (256, 8, 1, 1, 1, 0, 0x0),
        wide_write_a6r0w0b0 => (64, 6, 0, 0, 0, 0, 0x0),
        wide_write_a6r1w0b0 => (64, 6, 1, 0, 0, 0, 0x0),
        wide_write_a6r2w0b0 => (64, 6, 2, 0, 0, 0, 0x0),
        wide_write_a6r3w0b0 => (64, 6, 3, 0, 0, 0, 0x0),
        wide_write_a6r4w0b0 => (64, 6, 4, 0, 0, 0, 0x0),
        wide_write_a6r5w0b0 => (64, 6, 5, 0, 0, 0, 0x0),
        wide_write_a6r0w1b0 => (64, 6, 0, 1, 0, 0, 0x0),
        wide_write_a6r0w1b1 => (64, 6, 0, 1, 1, 0, 0x0),
        wide_write_a6r0w2b0 => (64, 6, 0, 2, 0, 0, 0x0),
        wide_write_a6r0w2b2 => (64, 6, 0, 2, 2, 0, 0x0),
        wide_write_a6r0w3b2 => (64, 6, 0, 3, 2, 0, 0x0),
        wide_write_a6r0w4b2 => (64, 6, 0, 4, 2, 0, 0x0),
        wide_write_a6r0w5b2 => (64, 6, 0, 5, 2, 0, 0x0),
        wide_write_a7r0w0b0 => (128, 7, 0, 0, 0, 0, 0x0),
        wide_write_a7r1w0b0 => (128, 7, 1, 0, 0, 0, 0x0),
        wide_write_a7r2w0b0 => (128, 7, 2, 0, 0, 0, 0x0),
        wide_write_a7r3w0b0 => (128, 7, 3, 0, 0, 0, 0x0),
        wide_write_a7r4w0b0 => (128, 7, 4, 0, 0, 0, 0x0),
        wide_write_a7r5w0b0 => (128, 7, 5, 0, 0, 0, 0x0),
        wide_write_a7r0w1b0 => (128, 7, 0, 1, 0, 0, 0x0),
        wide_write_a7r0w1b1 => (128, 7, 0, 1, 1, 0, 0x0),
        wide_write_a7r0w2b0 => (128, 7, 0, 2, 0, 0, 0x0),
        wide_write_a7r0w2b2 => (128, 7, 0, 2, 2, 0, 0x0),
        wide_write_a7r0w3b2 => (128, 7, 0, 3, 2, 0, 0x0),
        wide_write_a7r0w4b2 => (128, 7, 0, 4, 2, 0, 0x0),
        wide_write_a7r0w5b2 => (128, 7, 0, 5, 2, 0, 0x0),
    );
};

/// `memlib/generate_mk.py`, `QUAD_PORT` (`quad_port_a{abits}d{dbits}` under
/// `PORTS_QUAD`): `mem[rwa] <= wd` under `we` and the four asynchronous
/// reads `rd = mem[rwa]`, `r0d = mem[r0a]`, `r1d = mem[r1a]` and `r2d =
/// mem[r2a]` of the contents before the edge. Each design maps onto the
/// `LUT_MULTI` cells it counts and simulates as the source does: each
/// design holds.
const _: () = {
    #[inline(always)]
    fn quad<const N: usize>(
        (we, wd): (bool, u64),
        [rwa, r0a, r1a, r2a]: [u64; 4],
        dbits: u32,
        mem: &mut [u64; N],
    ) -> [u64; 4] {
        let mask = (N as u64).wrapping_sub(1);
        let reads = [
            word(mem, rwa & mask),
            word(mem, r0a & mask),
            word(mem, r1a & mask),
            word(mem, r2a & mask),
        ];
        if we {
            put(mem, rwa & mask, low(wd, dbits));
        }
        reads
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro quad_tests($($name:ident => ($words:literal, $dbits:literal)),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(write: (bool, u64), addr: [u64; 4], mem: &mut [u64; $words]) -> [u64; 4] {
                quad(write, addr, $dbits, mem)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    quad_tests!(
        quad_port_a2d2 => (4, 2),
        quad_port_a4d2 => (16, 2),
        quad_port_a5d2 => (32, 2),
        quad_port_a4d4 => (16, 4),
        quad_port_a6d2 => (64, 2),
        quad_port_a4d8 => (16, 8),
    );
};

/// `memlib/generate_mk.py`, `WIDE_READ` (`wide_quad_a{abits}w{wbits}r{rwords}`
/// under `PORTS_QUAD` and `wide_oct_*` under `PORTS_OCT`): `mem[rwa] <= wd`
/// under `we` and the generate loop `rd[i*WBITS+:WBITS] = mem[rwa + i]` for
/// `i` below `RWORDS`, the index `rwa + i` at 32 bits reaching past the last
/// word, `x`, zero. Each design maps onto the `LUT_MULTI` cells it counts
/// and simulates as the source does: each design holds.
const _: () = {
    #[inline(always)]
    fn wide_read<const N: usize>(
        (we, rwa, wd): (bool, u64, u64),
        (wbits, rwords): (u32, u32),
        mem: &mut [u64; N],
    ) -> u64 {
        let rwa = rwa & (N as u64).wrapping_sub(1);
        let mut rd = 0_u64;
        let mut i = 0_u32;
        while i < rwords {
            let data = word(mem, rwa.wrapping_add(u64::from(i)));
            rd |= data.wrapping_shl(i.wrapping_mul(wbits));
            i = i.wrapping_add(1);
        }
        if we {
            put(mem, rwa, low(wd, wbits));
        }
        rd
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro wide_read_tests(
        $($name:ident => ($words:literal, $wbits:literal, $rwords:literal)),+ $(,)?
    ) {
        $(
            #[inline(never)]
            fn $name(port: (bool, u64, u64), mem: &mut [u64; $words]) -> u64 {
                wide_read(port, ($wbits, $rwords), mem)
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    wide_read_tests!(
        wide_quad_a4w2r1 => (16, 2, 1),
        wide_oct_a4w2r1 => (16, 2, 1),
        wide_quad_a4w2r2 => (16, 2, 2),
        wide_oct_a4w2r2 => (16, 2, 2),
        wide_quad_a4w2r3 => (16, 2, 3),
        wide_oct_a4w2r3 => (16, 2, 3),
        wide_quad_a4w2r4 => (16, 2, 4),
        wide_oct_a4w2r4 => (16, 2, 4),
        wide_quad_a4w2r5 => (16, 2, 5),
        wide_oct_a4w2r5 => (16, 2, 5),
        wide_quad_a4w2r6 => (16, 2, 6),
        wide_oct_a4w2r6 => (16, 2, 6),
        wide_quad_a4w2r7 => (16, 2, 7),
        wide_oct_a4w2r7 => (16, 2, 7),
        wide_quad_a4w2r8 => (16, 2, 8),
        wide_oct_a4w2r8 => (16, 2, 8),
        wide_quad_a4w2r9 => (16, 2, 9),
        wide_oct_a4w2r9 => (16, 2, 9),
        wide_quad_a4w4r1 => (16, 4, 1),
        wide_oct_a4w4r1 => (16, 4, 1),
        wide_quad_a4w4r4 => (16, 4, 4),
        wide_oct_a4w4r4 => (16, 4, 4),
        wide_quad_a4w4r6 => (16, 4, 6),
        wide_oct_a4w4r6 => (16, 4, 6),
        wide_quad_a4w4r9 => (16, 4, 9),
        wide_oct_a4w4r9 => (16, 4, 9),
        wide_quad_a5w2r1 => (32, 2, 1),
        wide_oct_a5w2r1 => (32, 2, 1),
        wide_quad_a5w2r4 => (32, 2, 4),
        wide_oct_a5w2r4 => (32, 2, 4),
        wide_quad_a5w2r9 => (32, 2, 9),
        wide_oct_a5w2r9 => (32, 2, 9),
    );
};

/// `memlib/generate_mk.py`, `PRIORITY` at `abits=4, wbits=8, words=2` over
/// `block_sp_full` under `USE_SRST`: the code each line of the table
/// writes, one edge over 16 words of 16 bits from the read register
/// `rdata`: `no_reset`, `gclken` (`rst`), `ungated` (`if (rst) rdata <= 0;
/// else` around the write and the read), `gclken_ce` and `grden_ce` (under
/// `if (clken)`), `grden` (`rden && rst`), `exclwr` and `excl_rst` (the read
/// under `else` of the write), `transwr` and `trans_rst` (`rdata <= wdata`
/// under `rden` and `wren`). Each design maps onto one `RAM_BLOCK_SP`
/// beside the cells it counts (`$*`) and simulates as the source does: each
/// design holds.
const _: () = {
    type Port = (bool, bool, bool, bool, u64, u64);

    #[inline(always)]
    fn edge(
        (clken, wren, rden, rst, addr, wdata): Port,
        (reset_gate, rdwr, clk_en, ungated): (u8, u8, bool, bool),
        rdata: u64,
        mem: &mut [u64; 16],
    ) -> u64 {
        let addr = addr & 0xF;
        let wdata = low(wdata, 16);
        let old = word(mem, addr);
        if ungated && rst {
            return 0;
        }
        if clk_en && !clken {
            return rdata;
        }
        let reset = match reset_gate {
            0 => false,
            1 => rst,
            _ => rden && rst,
        };
        let read = |rdata: u64| {
            if reset {
                0
            } else if rden {
                if rdwr == 2 && wren { wdata } else { old }
            } else {
                rdata
            }
        };
        if wren {
            put(mem, addr, wdata);
            if rdwr == 0 { rdata } else { read(rdata) }
        } else {
            read(rdata)
        }
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro priority_tests(
        $($name:ident => ($gate:literal, $rdwr:literal, $ce:literal, $ungated:literal)),+
        $(,)?
    ) {
        $(
            #[inline(never)]
            fn $name(port: Port, rdata: u64, mem: &mut [u64; 16]) -> u64 {
                edge(port, ($gate, $rdwr, $ce, $ungated), rdata, mem)
            }
        )+

        pending!($($name),+ => [Verilog]);
    }

    priority_tests!(
        no_reset => (0, 1, false, false),
        gclken => (1, 1, false, false),
        ungated => (0, 1, false, true),
        gclken_ce => (1, 1, true, false),
        grden => (2, 1, false, false),
        grden_ce => (2, 1, true, false),
        exclwr => (0, 0, false, false),
        excl_rst => (1, 0, false, false),
        transwr => (0, 2, false, false),
        trans_rst => (1, 2, false, false),
    );
};

/// `memlib/generate_mk.py`, `PRIORITY` at `abits=4, wbits=1, words=2`: 16
/// words of 2 bits written bit by bit under `wben[i]`, `wr_byte`
/// (`USE_SRST_BLOCKING`) reading `rdata = mem[addr]` under `rden` before the
/// edge, `trans_byte` reading each bit `rdata[i] <= wdata[i]` where `wben[i]`
/// writes it and `mem[addr][i]` elsewhere, and `wr_rst_byte` (`USE_SRST`),
/// `rst_wr_byte` (`USE_SRST_BLOCKING`) and `rdenrst_wr_byte` clearing
/// `rdata` under `rst` or `rden && rst` before the read and the write. Each
/// design maps onto one `RAM_BLOCK_SP` beside the cells it counts: each
/// design holds.
const _: () = {
    type Port = (u8, bool, bool, u64, u64);

    #[inline(always)]
    fn bytes(
        (wben, rden, rst, addr, wdata): Port,
        (reset_gate, new): (u8, bool),
        rdata: u64,
        mem: &mut [u64; 16],
    ) -> u64 {
        let addr = addr & 0xF;
        let reset = match reset_gate {
            0 => false,
            1 => rst,
            _ => rden && rst,
        };
        if reset {
            return 0;
        }
        let old = word(mem, addr);
        let mut next = old;
        let mut read = if new || rden { old } else { rdata };
        let mut i = 0_u32;
        while i < 2 {
            let bit = 1_u64.wrapping_shl(i);
            if wben.wrapping_shr(i) & 1 != 0 {
                next = (next & !bit) | (wdata & bit);
                if new {
                    read = (read & !bit) | (wdata & bit);
                }
            }
            i = i.wrapping_add(1);
        }
        put(mem, addr, next);
        read
    }

    #[inline(never)]
    fn wr_byte(port: Port, rdata: u64, mem: &mut [u64; 16]) -> u64 {
        bytes(port, (0, false), rdata, mem)
    }

    #[inline(never)]
    fn trans_byte(port: Port, rdata: u64, mem: &mut [u64; 16]) -> u64 {
        bytes(port, (0, true), rdata, mem)
    }

    #[inline(never)]
    fn wr_rst_byte(port: Port, rdata: u64, mem: &mut [u64; 16]) -> u64 {
        bytes(port, (1, false), rdata, mem)
    }

    #[inline(never)]
    fn rst_wr_byte(port: Port, rdata: u64, mem: &mut [u64; 16]) -> u64 {
        bytes(port, (1, false), rdata, mem)
    }

    #[inline(never)]
    fn rdenrst_wr_byte(port: Port, rdata: u64, mem: &mut [u64; 16]) -> u64 {
        bytes(port, (2, false), rdata, mem)
    }

    holds!(wr_byte, trans_byte, wr_rst_byte, rst_wr_byte, rdenrst_wr_byte => [Verilog]);
};

/// `memlib/generate_mk.py`, `ROM_CASE`, the design `rom`: `data <= 8'h12`,
/// `8'hAB`, `8'h42`, `8'h23`, `8'h66`, `8'hC0`, `8'h3F` and `8'h95` for
/// `addr` from `3'b000` to `3'b111` on `posedge clk`, as it stands
/// (`rom_case`, no `RAM_BLOCK_SDP`) and under `(* rom_style = "block" *)`
/// (`rom_case_block`, one `RAM_BLOCK_SDP`): each design holds.
const _: () = {
    #[inline(always)]
    fn rom(addr: u8) -> u8 {
        match addr & 0b111 {
            0b000 => 0x12,
            0b001 => 0xAB,
            0b010 => 0x42,
            0b011 => 0x23,
            0b100 => 0x66,
            0b101 => 0xC0,
            0b110 => 0x3F,
            _ => 0x95,
        }
    }

    #[inline(never)]
    fn rom_case(addr: u8) -> u8 {
        rom(addr)
    }

    #[inline(never)]
    fn rom_case_block(addr: u8) -> u8 {
        rom(addr)
    }

    holds!(rom_case, rom_case_block => [Verilog]);
};

/// `bram/generate_mk.py` with `bram/run-single.sh`, the shape the generator
/// writes from its seed at the widest widths it draws, `abits` 8 and `dbits`
/// 8, the 256 words of `(* nomem2reg *) reg [7:0] memory`: a write group of
/// up to two ports `A1` and `A2`, each writing `memory[AADDR][i:i] =
/// ADATA[i:i]` under each of the 8 bits of its enable, the later port
/// winning, before the read group `B1`, read once as a clocked read of the
/// word before the edge (`read_first`, `transp 0`) and once through the
/// registered address `B1ADDR_Q`, which reads the word after the edge
/// (`transparent`, `transp 1`). `memory -nomap -bram temp/brams_${2}.txt`
/// maps each design onto the brams of another configuration and the
/// testbench of Icarus Verilog prints no `ERROR`: each design holds.
const _: () = {
    type Write = (u64, u64, u64);

    #[inline(always)]
    fn written((addr, data, en): Write, mem: &mut [u64; 256]) {
        let addr = addr & 0xFF;
        let mut next = word(mem, addr);
        let mut i = 0_u32;
        while i < 8 {
            if en.wrapping_shr(i) & 1 != 0 {
                let bit = 1_u64.wrapping_shl(i);
                next = (next & !bit) | (data & bit);
            }
            i = i.wrapping_add(1);
        }
        put(mem, addr, next);
    }

    #[inline(never)]
    fn read_first(
        a1: Write,
        a2: Write,
        b1addr: u64,
        mem: &mut [u64; 256],
    ) -> u64 {
        let b1data = word(mem, b1addr & 0xFF);
        written(a1, mem);
        written(a2, mem);
        b1data
    }

    #[inline(never)]
    fn transparent(
        a1: Write,
        a2: Write,
        b1addr: u64,
        mem: &mut [u64; 256],
    ) -> (u64, u64) {
        written(a1, mem);
        written(a2, mem);
        let b1addr_q = b1addr & 0xFF;
        (b1addr_q, word(mem, b1addr_q))
    }

    holds!(read_first, transparent => [Verilog]);
};

/// `various/abc9.ys`, the design `abc9_test032` of `various/abc9.v`: `q` of
/// initial value `1'b0` clears under `negedge r` and loads `d` on `negedge
/// clk`. `clk2fflogic`, `abc9 -lut 4` and `sat -seq 10 -verify` prove the
/// miter: the design holds.
const _: () = {
    #[inline(never)]
    fn abc9_test032(d: bool, r: bool) -> bool {
        if !r { false } else { d }
    }

    holds!(abc9_test032 => [Verilog]);
};

/// `various/abc9.ys`, the designs `abc9_test036`, a `$_DFF_P_` driving the
/// `(* keep, init=1'b0 *)` wire `w` and `q = w`, which `equiv_opt -assert
/// abc9 -lut 4 -dff` keeps as one `$_DFF_P_`; `abc9_test037`, the output of
/// the `(* abc9_lut=1, blackbox *)` `LUT2` of `mask(4'b0)`; `abc9_test038`,
/// four `$_DFF_N_` loading `1'b1`, `1'b0`, `1'b0` and `1'b1` into `w`, `x`,
/// `y` and `z` of initial values `1'b1`, `1'bx`, `1'b0` and `1'b0`, three of
/// which `abc9 -dff` keeps; `abc9_test039`, the kept `(* abc9_box, blackbox
/// *)` `mux_with_param` on `O`; and `abc9_test040`, the same box on a
/// dangling wire, which `abc9` sweeps, `O` undriven. Each script passes:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn abc9_test036(d: bool) -> bool {
        d
    }

    #[inline(never)]
    fn abc9_test037(_i: u8, lut_o: bool) -> bool {
        lut_o
    }

    #[inline(never)]
    fn abc9_test038() -> (bool, bool, bool, bool) {
        (true, false, false, true)
    }

    #[inline(never)]
    fn abc9_test039(mux_o: bool) -> bool {
        mux_o
    }

    #[inline(never)]
    fn abc9_test040() -> bool {
        false
    }

    holds!(
        abc9_test036, abc9_test037, abc9_test038, abc9_test039, abc9_test040
        => [Verilog]
    );
};

/// `various/barrier_abc9.ys`, the first design `top`: the `$barrier` `bar`
/// of `WIDTH 1` passes `&a` of the 64-bit `a` into `t`, and `y = &{t, b}`
/// of the 63-bit `b`. `abc9 -lut 4` keeps the barrier and `ltp -noff` logs
/// `Longest topological path in top (length=6)`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u64, b: u64) -> bool {
        let t = a == u64::MAX;
        t & (b & 0x7FFF_FFFF_FFFF_FFFF == 0x7FFF_FFFF_FFFF_FFFF)
    }

    holds!(top => [Verilog]);
};

/// `various/barrier_abc9.ys`, the second design `top`: the `$barrier` `b`
/// drives the `(* keep *)` wire `a` from `d`, and `y = ~d`. `abc9 -lut 4`
/// and `opt_clean` keep the barrier on `a`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(d: bool) -> bool {
        let _a = d;
        !d
    }

    holds!(top => [Verilog]);
};

/// `various/barrier_abc9.ys`, the third design `top`: the `$barrier` `bar`
/// of `WIDTH 4` passes `a & b` into `t`, and `y = t & a`. `abc9 -lut 4`
/// keeps four `$barrier` and eight `$lut`, `abc_new` one `$barrier` and no
/// `$and`, and `sat -verify` proves both miters after `optbarriers -remove`:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, b: u8) -> u8 {
        let t = a & b & 0xF;
        t & a
    }

    holds!(top => [Verilog]);
};

/// `various/ice40_mince_abc9.ys`, the design `top`: on `posedge clk` the
/// 3-bit `aa <= a` under `ce`, `bb <= b` and `q <= aa + bb` from the values
/// before the edge. `synth_ice40 -abc9 -dffe_min_ce_use 4` passes: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(ce: bool, a: u8, b: u8, (aa, bb): (u8, u8)) -> ((u8, u8), u8) {
        let next_aa = if ce { a & 0b111 } else { aa };
        ((next_aa, b & 0b111), aa.wrapping_add(bb) & 0b111)
    }

    holds!(top => [Verilog]);
};

/// `various/bug4865.ys` (YosysHQ/yosys issue 4865), the RTLIL design `main`:
/// no port, an `SB_MAC16` of `16'x` inputs driving `$test`,
/// `$delete_wire$514` and the partial product, and two `$add` over `x`
/// operands. `ice40_dsp` completes: the design holds.
const _: () = {
    #[inline(never)]
    fn main() {}

    holds!(main => [Verilog]);
};

/// `techmap/zinit.ys`, the fourth design `top` under `(* init = {24{1'b0}}
/// *)`. `equiv_opt -assert -multiclock zinit` adds no `$_NOT_` and keeps
/// `init=24'b0`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(r: bool, d: bool, e: bool, q: [bool; 24]) -> [bool; 24] {
        zinit_dffe(r, d, e, q)
    }

    holds!(top => [Verilog]);
};
