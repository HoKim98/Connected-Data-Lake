//! Architecture: the synthesis scripts of each FPGA and ASIC target of
//! `tests/arch`, each design the rows the machine spells for the netlist
//! before the target mapping, which the mapping keeps.
//!
//! The family gathers, below `tests/arch`:
//!
//! - `common`: the designs every target reads, `add_sub.v`, `adffs.v`,
//!   `blockram.v`, `blockrom.v`, `counter.v`, `dffs.v`, `fsm.v`, `latches.v`,
//!   `logic.v`, `lutram.v`, `mul.v`, `mux.v`, `shifter.v`, `tribuf.v` and
//!   `memory_attributes/attributes_test.v`, each module once in [`common`] and
//!   once for each script that reads it.
//! - `analogdevices`: `add_sub.ys`, `adffs.ys`, `asym_ram_sdp.ys`
//!   (`asym_ram_sdp_read_wider.v`, `asym_ram_sdp_write_wider.v`),
//!   `attributes_test.ys`, `blockram.ys`, `bug1460.ys`, `bug1462.ys`,
//!   `bug1480.ys`, `bug1598.ys`, `counter.ys`, `dffs.ys`, `dsp_abc9.ys`,
//!   `fsm.ys`, `logic.ys`, `lutram.ys`, `mul_unsigned.ys` (`mul_unsigned.v`),
//!   `mul.ys`, `mux.ys`, `opt_lut_ins.ys`, `shifter.ys` and the scripts
//!   `t_mem0.ys` to `t_mem2.ys` of `mem_gen.py`.
//! - `anlogic`: `add_sub.ys`, `blockram.ys`, `counter.ys`, `dffs.ys`, `fsm.ys`,
//!   `latches.ys`, `logic.ys`, `lutram.ys`, `mux.ys`, `shifter.ys`,
//!   `tribuf.ys`.
//! - `ecp5`: `abc9_inout_pad_input.ys`, `add_sub.ys`, `adffs.ys`, `bug1459.ys`,
//!   `bug1598.ys`, `bug1630.ys` (`bug1630.il.gz`), `bug1836.ys`
//!   (`bug1836.mem`), `bug2409.ys`, `bug2731.ys`, `counter.ys`, `dffs.ys`,
//!   `dpram.ys` (`dpram.v`), `fsm.ys`, `latches_abc9.ys`, `latches.ys`,
//!   `logic.ys`, `lutram.ys`, `macc.ys` (`macc.v`), `memories.ys`, `mul.ys`,
//!   `mux.ys`, `opt_lut_ins.ys`, `rom.ys` (`rom.v`), `shifter.ys`, `tribuf.ys`.
//! - `efinix`: `add_sub.ys`, `adffs.ys`, `counter.ys`, `dffs.ys`, `fsm.ys`,
//!   `latches.ys`, `logic.ys`, `lutram.ys`, `mux.ys`, `shifter.ys`,
//!   `tribuf.ys`.
//! - `fabulous`: `carry.ys`, `complexflop.ys`, `counter.ys`, `customisation.ys`
//!   (`custom_prims.v`, `custom_map.v`), `fsm.ys`, `logic.ys`, `regfile.ys`
//!   (`ram_regfile.txt`, `regfile_map.v`), `tribuf.ys`, over `prims.v`,
//!   `cells_map.v`, `arith_map.v`, `ff_map.v`, `latches_map.v` and `io_map.v`.
//! - `gatemate`: `add_sub.ys`, `adffs.ys`, `counter.ys`, `dffs.ys`, `fsm.ys`,
//!   `keep_hierarchy.ys`, `latches.ys`, `logic.ys`, `luttrees.ys` (`luttrees.v`
//!   of `gen_luttrees.py`), `memory.ys`, `mul.ys` (`mul.v`), `mux.ys`,
//!   `noflatten.ys`, `shifter.ys`, `tribuf.ys`.
//! - `gowin`: `abc9_unused_bits.ys`, `add_sub.ys`, `adffs.ys`, `bug5688.ys`,
//!   `compare.ys` (`compare.v`), `counter.ys`, `dffs.ys`, `fsm.ys`,
//!   `init-error.ys` and `init.ys` (`init.v`), `latches.ys`, `logic.ys`,
//!   `lutram.ys`, `mul_gw1n.ys`, `mul_gw2a.ys`, `mux.ys`, `shifter.ys`,
//!   `tribuf.ys`.
//! - `ice40`: `add_sub.ys`, `adffs.ys`, `bug1597.ys`, `bug1598.ys`,
//!   `bug1626.ys`, `bug1644.ys` (`bug1644.il.gz`), `bug2030.ys`, `bug2061.ys`,
//!   `counter.ys`, `dffs.ys`, `dpram.ys` (`dpram.v`), `fsm.ys`,
//!   `ice40_dsp_const.ys`, `ice40_dsp.ys`, `ice40_opt.ys`,
//!   `ice40_wrapcarry.ys`, `latches.ys`, `logic.ys`, `macc.ys` (`macc.v`),
//!   `memories.ys`, `mul.ys`, `mux.ys`, `rom.ys` (`rom.v`), `shifter.ys`,
//!   `spram.ys` (`spram.v`), `tribuf.ys`.
//! - `intel_alm`: `add_sub.ys`, `adffs.ys`, `blockram.ys`, `counter.ys`,
//!   `dffs.ys`, `fsm.ys`, `logic.ys`, `lutram.ys`, `mul.ys`, `mux.ys`,
//!   `shifter.ys`, `tribuf.ys`.
//! - `machxo2`: `add_sub.ys`, `adffs.ys`, `counter.ys`, `dffs.ys`, `fsm.ys`,
//!   `logic.ys`, `lutram.ys`, `mux.ys`, `shifter.ys`, `tribuf.ys`.
//! - `microchip`: `dff_opt.ys`, `dff.ys`, `dsp.ys`, `mult.ys`, `ram_SDP.ys`,
//!   `ram_TDP.ys`, `reduce.ys`, `simple_ram.ys`, `uram_ar.ys`, `uram_sr.ys`,
//!   `widemux.ys`.
//! - `nanoxplore`: `add_sub.ys`, `adffs.ys`, `dffs.ys`, `fsm.ys`, `latches.ys`,
//!   `logic.ys`, `lutram.ys`, `meminit.ys` (`meminit.v`), `mux.ys`,
//!   `shifter.ys`, `tribuf.ys`.
//! - `nexus`: `add_sub.ys`, `adffs.ys`, `blockram.ys` (`blockram_dc.v`),
//!   `counter.ys`, `dffs.ys`, `fsm.ys`, `fuse_mac.ys` (`fuse_mac.sv`),
//!   `logic.ys`, `lutram.ys`, `mul.ys`, `mux.ys`, `pipe_mul.ys`
//!   (`pipe_mul.sv`), `shifter.ys`, `tribuf.ys`; `dsp_equiv.ys.disabled`
//!   (`dsp_equiv.sv`) stands outside the runs of the suite.
//! - `quicklogic/pp3`: `add_sub.ys`, `adffs.ys`, `counter.ys`, `dffs.ys`,
//!   `fsm.ys`, `latches.ys`, `logic.ys`, `mux.ys`, `tribuf.ys`.
//! - `quicklogic/qlf_k6n10f`: `add_sub.ys`, `adffs.ys`, `counter.ys`,
//!   `dffs.ys`, `div.ys`, `dsp.ys`, `fsm.ys`, `ioff.ys`, `latches.ys`,
//!   `logic.ys`, `meminit.ys` (`meminit.v`), `mux.ys`, and the scripts
//!   `t_mem0.ys` to `t_mem6.ys` of `mem_gen.py` with the bench `mem_tb.v`.
//! - `xilinx`: `abc9_dff.ys`, `abc9_unused_bits.ys`, `add_sub.ys`, `adffs.ys`,
//!   `asym_ram_sdp.ys` (`asym_ram_sdp_read_wider.v`,
//!   `asym_ram_sdp_write_wider.v`), `attributes_test.ys`, `blockram.ys`,
//!   `bug1460.ys`, `bug1462.ys`, `bug1480.ys`, `bug1598.ys`, `bug1605.ys`,
//!   `bug2030.ys`, `bug3670.ys` (`bug3670.v`), `bug6186.ys`, `counter.ys`,
//!   `dffs.ys`, `dsp_abc9.ys`, `dsp_cascade.ys`, `dsp_fastfir.ys`,
//!   `dsp_preadder_sub.ys`, `dsp_simd.ys`, `dynamic_upto_select.ys`, `fsm.ys`,
//!   `latches.ys`, `logic.ys`, `lutram.ys`, `macc.ys` and `macc.sh` (`macc.v`,
//!   `macc_tb.v`), `mul.ys`, `mul_unsigned.ys` (`mul_unsigned.v`), `mux.ys`,
//!   `mux_lut4.ys`, `nosrl.ys`, `opt_lut_ins.ys`, `pmgen_xilinx_srl.ys`,
//!   `priority_memory.ys` (`priority_memory.v`), `shifter.ys`, `tribuf.ys` and
//!   `tribuf.sh`, `xilinx_dffopt.ys` (`xilinx_dffopt_blacklist.txt`),
//!   `xilinx_dsp.ys`, `xilinx_srl_enable.ys`, `xilinx_srl.ys` (`xilinx_srl.v`).
//! - `generate_mk.py` of `arch` runs Icarus Verilog over the cell models
//!   `cells_sim.v` of every library and over `simcells.v` and `simlib.v`; each
//!   model stands in this family as the function a block reads where a design
//!   instantiates its cell.
//!
//! The RTLIL netlist `ice40/bug1644.il.gz` (thirteen modules of an audio
//! path, `synth_ice40 -dsp -run :map_bram`) reads as the module `top` over
//! its instances: one rising edge of `MCLK` and the edge of the divided
//! clock `BICK` it makes.
//!
//! Each script maps a design onto the cells of its target (`synth_ecp5`,
//! `synth_xilinx` and the others) and checks the netlist against the design
//! (`equiv_opt -assert`, `equiv_opt -run :prove` with `miter -equiv` and
//! `sat -verify -prove-asserts`) and the cells it leaves (`select
//! -assert-count`, `select -assert-max`, `select -assert-none`), and every
//! check passes: each design holds, except where a block states the error
//! Yosys ends with.
//!
//! A script that reads one module several times, under other parameter
//! values (`chparam`, `hierarchy -chparam`), attributes (`setattr`) or
//! options of its synthesis command, reads as one body for each run in the
//! order of the script: the first run under the name of the module and each
//! later run under that name and its ordinal (`sync_ram_sdp`,
//! `sync_ram_sdp_2`, `sync_ram_sdp_3`), the doc of the block naming what
//! each run sets.
//!
//! A memory reads as an array of its words the caller lends, `u64` words
//! (`u128` for a word of more than 64 bits) holding the contents before the
//! edge, which the body reads first and writes after; a read past the last
//! word reads `x`, zero, and a write past it leaves the memory as it stands.
//! The processes of several clocks over one memory read as one edge of
//! every clock together, the way a simulation of tied clocks runs them: each
//! read takes the word before the edge, and the writes land in the order of
//! the processes in the source.

use super::*;

/// The word at `addr` of `mem`, and `x`, zero, past its last word.
#[inline(always)]
fn word<T: Copy + Default, const N: usize>(mem: &[T; N], addr: u64) -> T {
    if addr < N as u64 {
        mem[addr as usize]
    } else {
        T::default()
    }
}

/// Writes `data` into the word at `addr` of `mem`, and leaves `mem` as it
/// stands past its last word.
#[inline(always)]
fn put<T: Copy, const N: usize>(mem: &mut [T; N], addr: u64, data: T) {
    if addr < N as u64 {
        mem[addr as usize] = data;
    }
}

/// The address `addr` of a memory of `N` words, `N` a power of two, at the
/// width of its address port.
#[inline(always)]
fn index<const N: usize>(addr: u64) -> u64 {
    addr & (N as u64).wrapping_sub(1)
}

/// The designs of `arch/common`, which the scripts of every target read,
/// each module as the function of its outputs, under the name of its file
/// where several files share the module name `top`.
mod common {
    use super::*;

    /// `add_sub.v`, `top`: `A = x + y` and `B = x - y` over the 4-bit `x`
    /// and `y`.
    #[inline(always)]
    pub(super) fn add_sub(x: u8, y: u8) -> (u8, u8) {
        let (x, y) = (x & 0xF, y & 0xF);
        (x.wrapping_add(y) & 0xF, x.wrapping_sub(y) & 0xF)
    }

    /// `adffs.v`, `adff`: `q` of initial value 0 clears under `posedge clr`
    /// and loads `d` on `posedge clk`.
    #[inline(always)]
    pub(super) fn adff(d: bool, clr: bool) -> bool {
        if clr { false } else { d }
    }

    /// `adffs.v`, `adffn`: `q` clears under `negedge clr` and loads `d` on
    /// `posedge clk`.
    #[inline(always)]
    pub(super) fn adffn(d: bool, clr: bool) -> bool {
        if !clr { false } else { d }
    }

    /// `adffs.v`, `dffs`: on `posedge clk` `q` sets under `pre` and loads
    /// `d` on the other edges; `clr` stays unread.
    #[inline(always)]
    pub(super) fn dffs(d: bool, pre: bool) -> bool {
        if pre { true } else { d }
    }

    /// `adffs.v`, `ndffnr`: on `negedge clk` `q` clears under `!clr` and
    /// loads `d` on the other edges; `pre` stays unread.
    #[inline(always)]
    pub(super) fn ndffnr(d: bool, clr: bool) -> bool {
        if !clr { false } else { d }
    }

    /// `counter.v`, `top`: the 8-bit `out` clears under `posedge reset` and
    /// counts up by one on `posedge clk`.
    #[inline(always)]
    pub(super) fn counter(reset: bool, out: u8) -> u8 {
        if reset { 0 } else { out.wrapping_add(1) }
    }

    /// `dffs.v`, `dff`: `q <= d` on `posedge clk`.
    #[inline(always)]
    pub(super) fn dff(d: bool) -> bool {
        d
    }

    /// `dffs.v`, `dffe`: `q <= d` under `en` on `posedge clk`.
    #[inline(always)]
    pub(super) fn dffe(d: bool, en: bool, q: bool) -> bool {
        if en { d } else { q }
    }

    /// `fsm.v`, `fsm`: the 3-bit `state` over `IDLE = 3'b001`, `GNT0 =
    /// 3'b010`, `GNT1 = 3'b100` and `GNT2 = 3'b101`, with the grants
    /// `gnt_0` and `gnt_1`, in one clocked process: `reset` loads `IDLE` and
    /// clears both grants; `IDLE` grants `req_0` (`GNT0`, `gnt_0 <= 1`) and
    /// else `req_1` (`gnt_1 <= 1`, `GNT0`); `GNT0` stays while `req_0` and
    /// else clears `gnt_0` into `IDLE`; `GNT1` moves to `GNT2` under `req_1`
    /// with `gnt_1 <= req_0`; `GNT2` moves to `GNT1` under `req_0` with
    /// `gnt_1 <= req_1`; every other state loads `IDLE`. The delays `#1`
    /// read as nothing.
    #[inline(always)]
    pub(super) fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        (state, gnt_0, gnt_1): (u8, bool, bool),
    ) -> (u8, bool, bool) {
        const IDLE: u8 = 0b001;
        const GNT0: u8 = 0b010;
        const GNT1: u8 = 0b100;
        const GNT2: u8 = 0b101;

        if reset {
            return (IDLE, false, false);
        }
        let mut next = (state & 0b111, gnt_0, gnt_1);
        match state & 0b111 {
            IDLE => {
                if req_0 {
                    next.0 = GNT0;
                    next.1 = true;
                } else if req_1 {
                    next.2 = true;
                    next.0 = GNT0;
                } else {
                    next.0 = IDLE;
                }
            }
            GNT0 => {
                if req_0 {
                    next.0 = GNT0;
                } else {
                    next.1 = false;
                    next.0 = IDLE;
                }
            }
            GNT1 => {
                if req_1 {
                    next.0 = GNT2;
                    next.2 = req_0;
                }
            }
            GNT2 => {
                if req_0 {
                    next.0 = GNT1;
                    next.2 = req_1;
                }
            }
            _ => next.0 = IDLE,
        }
        next
    }

    /// `latches.v`, `latchp`: `q` follows `d` while `en` holds.
    #[inline(always)]
    pub(super) fn latchp(d: bool, en: bool, q: bool) -> bool {
        if en { d } else { q }
    }

    /// `latches.v`, `latchn`: `q` follows `d` while `en` stays low.
    #[inline(always)]
    pub(super) fn latchn(d: bool, en: bool, q: bool) -> bool {
        if !en { d } else { q }
    }

    /// `latches.v`, `latchsr`: `q` clears under `clr`, else sets under
    /// `pre`, else follows `d` under `en`.
    #[inline(always)]
    pub(super) fn latchsr(
        d: bool,
        en: bool,
        clr: bool,
        pre: bool,
        q: bool,
    ) -> bool {
        if clr {
            false
        } else if pre {
            true
        } else if en {
            d
        } else {
            q
        }
    }

    /// `logic.v`, `top`: the ten gates `B1` to `B10` over `in[0:7]`, `in[0]`
    /// the leftmost bit, bit 7 of the integer: `&`, `|`, `~&`, `~|`, `^`,
    /// `~^`, `~` and the buffer over `in[0]` and `in[1]`, and `in[0:1] &&
    /// in[2:3]` and `in[0:1] || in[2:3]`.
    #[inline(always)]
    pub(super) fn logic(r#in: u8) -> [bool; 10] {
        let in0 = r#in & 0x80 != 0;
        let in1 = r#in & 0x40 != 0;
        let in01 = r#in >> 6 != 0;
        let in23 = (r#in >> 4) & 0b11 != 0;
        [
            in0 & in1,
            in0 | in1,
            !(in0 & in1),
            !(in0 | in1),
            in0 ^ in1,
            !(in0 ^ in1),
            !in0,
            in0,
            in01 && in23,
            in01 || in23,
        ]
    }

    /// `mul.v`, `top`: `A = x * y` at `A_WIDTH` over the `X_WIDTH`-bit `x`
    /// and the `Y_WIDTH`-bit `y`, 6, 6 and 12 bits as the module states
    /// them.
    #[inline(always)]
    pub(super) fn mul(
        x: u64,
        y: u64,
        (x_width, y_width, a_width): (u32, u32, u32),
    ) -> u64 {
        low(low(x, x_width).wrapping_mul(low(y, y_width)), a_width)
    }

    /// `mux.v`, `mux2`: `Y = S ? B : A`.
    #[inline(always)]
    pub(super) fn mux2(s: bool, a: bool, b: bool) -> bool {
        if s { b } else { a }
    }

    /// `mux.v`, `mux4`: `Y = D[S]` through a `case` over the 2-bit `S`.
    #[inline(always)]
    pub(super) fn mux4(s: u8, d: u8) -> bool {
        (d & 0xF).wrapping_shr(u32::from(s & 0b11)) & 1 != 0
    }

    /// `mux.v`, `mux8`: `Y = D[S]` through a `case` over the 3-bit `S`.
    #[inline(always)]
    pub(super) fn mux8(s: u8, d: u8) -> bool {
        d.wrapping_shr(u32::from(s & 0b111)) & 1 != 0
    }

    /// `mux.v`, `mux16`: `Y = D[S]` over the 16-bit `D` and the 4-bit `S`.
    #[inline(always)]
    pub(super) fn mux16(d: u16, s: u8) -> bool {
        d.wrapping_shr(u32::from(s & 0xF)) & 1 != 0
    }

    /// `shifter.v`, `top`: on `posedge clk` the 8-bit `out` shifts right
    /// by one and takes `in` into `out[7]`, the later nonblocking assignment
    /// winning on that bit; `>>` of the `signed` `out` fills with zeros.
    #[inline(always)]
    pub(super) fn shifter(r#in: bool, out: u8) -> u8 {
        (out >> 1) | (u8::from(r#in) << 7)
    }

    /// `tribuf.v`, `tristate`: `o = en ? i : 1'bz`, `z` reading zero.
    #[inline(always)]
    pub(super) fn tristate(en: bool, i: bool) -> bool {
        if en { i } else { false }
    }

    /// `lutram.v`, `lutram_1w1r`: on `posedge clk` `q_a` reads the word at
    /// `addr_a` before the edge and `we_a` writes `data_a` there; the memory
    /// holds `2**A_WIDTH` words of `D_WIDTH` bits.
    #[inline(always)]
    pub(super) fn lutram_1w1r<const N: usize>(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        d_width: u32,
        mem: &mut [u64; N],
    ) -> u64 {
        let addr = index::<N>(addr_a);
        let q_a = word(mem, addr);
        if we_a {
            put(mem, addr, low(data_a, d_width));
        }
        q_a
    }

    /// `lutram.v`, `lutram_1w3r`: `lutram_1w1r` with the reads `q_b` and
    /// `q_c` at `addr_b` and `addr_c`; `data_b` and `data_c` stay unread.
    #[inline(always)]
    pub(super) fn lutram_1w3r<const N: usize>(
        [data_a, _, _]: [u64; 3],
        [addr_a, addr_b, addr_c]: [u64; 3],
        we_a: bool,
        d_width: u32,
        mem: &mut [u64; N],
    ) -> [u64; 3] {
        let addr_a = index::<N>(addr_a);
        let q = [
            word(mem, addr_a),
            word(mem, index::<N>(addr_b)),
            word(mem, index::<N>(addr_c)),
        ];
        if we_a {
            put(mem, addr_a, low(data_a, d_width));
        }
        q
    }

    /// The ports `write_enable`, `data_in` and `address_in` of
    /// `sync_ram_sp`.
    pub(super) type Sp = (bool, u64, u64);

    /// `blockram.v`, `sync_ram_sp`: on `posedge clk` `data_out_r` reads the
    /// word at `address_in` before the edge and `write_enable` writes
    /// `data_in` there; the memory holds `2**ADDRESS_WIDTH` words of
    /// `DATA_WIDTH` bits.
    #[inline(always)]
    pub(super) fn sync_ram_sp<const N: usize>(
        (write_enable, data_in, address_in): Sp,
        data_width: u32,
        mem: &mut [u64; N],
    ) -> u64 {
        let addr = index::<N>(address_in);
        let data_out = word(mem, addr);
        if write_enable {
            put(mem, addr, low(data_in, data_width));
        }
        data_out
    }

    /// `blockram.v`, `sync_ram_sp_nochange`: `sync_ram_sp` whose read
    /// register keeps its value on the edges that write.
    #[inline(always)]
    pub(super) fn sync_ram_sp_nochange<const N: usize>(
        (write_enable, data_in, address_in): Sp,
        data_out_r: u64,
        data_width: u32,
        mem: &mut [u64; N],
    ) -> u64 {
        let addr = index::<N>(address_in);
        if write_enable {
            put(mem, addr, low(data_in, data_width));
            data_out_r
        } else {
            word(mem, addr)
        }
    }

    /// The ports `write_enable`, `data_in`, `address_in_r` and
    /// `address_in_w` of `sync_ram_sdp`.
    pub(super) type Sdp = (bool, u64, u64, u64);

    /// `blockram.v`, `sync_ram_sdp`: on `posedge clk` `data_out_r` reads the
    /// word at `address_in_r` before the edge and `write_enable` writes
    /// `data_in` at `address_in_w`.
    #[inline(always)]
    pub(super) fn sync_ram_sdp<const N: usize>(
        (write_enable, data_in, address_in_r, address_in_w): Sdp,
        data_width: u32,
        mem: &mut [u64; N],
    ) -> u64 {
        let data_out = word(mem, index::<N>(address_in_r));
        if write_enable {
            put(mem, index::<N>(address_in_w), low(data_in, data_width));
        }
        data_out
    }

    /// The ports of `sync_ram_tdp` in pairs, port `a` first:
    /// `write_enable_*`, `read_enable_*`, `write_data_*` and `addr_*`.
    pub(super) type Tdp = ([bool; 2], [bool; 2], [u64; 2], [u64; 2]);

    /// `blockram.v`, `sync_ram_tdp`: the processes of `posedge clk_a` and
    /// `posedge clk_b`, each writing `write_data_*` at `addr_*` under
    /// `write_enable_*` and else reading the word at `addr_*` before the edge
    /// into `read_data_*`, port `b` writing after port `a`; `read_enable_*`
    /// stays unread.
    #[inline(always)]
    pub(super) fn sync_ram_tdp<const N: usize>(
        ([we_a, we_b], _, [wd_a, wd_b], [addr_a, addr_b]): Tdp,
        [read_data_a, read_data_b]: [u64; 2],
        data_width: u32,
        mem: &mut [u64; N],
    ) -> [u64; 2] {
        let (at_a, at_b) = (index::<N>(addr_a), index::<N>(addr_b));
        let read_data_a = if we_a { read_data_a } else { word(mem, at_a) };
        let read_data_b = if we_b { read_data_b } else { word(mem, at_b) };
        if we_a {
            put(mem, at_a, low(wd_a, data_width));
        }
        if we_b {
            put(mem, at_b, low(wd_b, data_width));
        }
        [read_data_a, read_data_b]
    }

    /// The geometry of `sync_ram_sdp_wwr` and `sync_ram_sdp_wrr`:
    /// `ADDRESS_WIDTH`, `DATA_WIDTH` and `SHIFT_VAL`.
    pub(super) type Shift = (u32, u32, u32);

    /// The lanes of the `DATA_WIDTH << SHIFT_VAL` bits of a wide port of
    /// `sync_ram_sdp_wwr` or `sync_ram_sdp_wrr` held in a `u128`, lane `i`
    /// at bits `i*DATA_WIDTH +: DATA_WIDTH`.
    #[inline(always)]
    pub(super) fn lanes<const D: u32>(data: u128) -> [u64; 4] {
        [
            low(data as u64, D),
            low((data >> D) as u64, D),
            low((data >> (2 * D)) as u64, D),
            low((data >> (3 * D)) as u64, D),
        ]
    }

    /// The `u128` a wide port holds from its four lanes.
    #[inline(always)]
    pub(super) fn joined<const D: u32>([l0, l1, l2, l3]: [u64; 4]) -> u128 {
        u128::from(l0)
            | u128::from(l1) << D
            | u128::from(l2) << (2 * D)
            | u128::from(l3) << (3 * D)
    }

    /// `blockram.v`, `sync_ram_sdp_wwr`: the memory of `2**(ADDRESS_WIDTH -
    /// SHIFT_VAL)` words of `DATA_WIDTH` bits; on `posedge clk_r`
    /// `data_out_r` reads the word at `address_in_r` before the edge, and on
    /// `posedge clk_w` `write_enable` writes lane `i` of `data_in` into the
    /// word `{address_in_w, i}` for `i` from 0 to `2**SHIFT_VAL - 1`; `i`
    /// stands as the 32-bit `integer` of the loop, so the concatenation puts
    /// `address_in_w` above bit 31 and reaches a word for `address_in_w` 0
    /// alone, every other address lying past the last word.
    #[inline(always)]
    pub(super) fn sync_ram_sdp_wwr<const N: usize>(
        (write_enable, address_in_w, address_in_r): (bool, u64, u64),
        data_in: [u64; 4],
        (address_width, data_width, shift_val): Shift,
        mem: &mut [u64; N],
    ) -> u64 {
        let data_out = word(mem, low(address_in_r, address_width));
        let base = low(address_in_w, address_width.wrapping_sub(shift_val))
            .wrapping_shl(32);
        let [l0, l1, l2, l3] = data_in;
        if write_enable {
            put(mem, base, low(l0, data_width));
            if shift_val >= 1 {
                put(mem, base | 1, low(l1, data_width));
            }
            if shift_val >= 2 {
                put(mem, base | 2, low(l2, data_width));
                put(mem, base | 3, low(l3, data_width));
            }
        }
        data_out
    }

    /// `blockram.v`, `sync_ram_sdp_wrr`: the memory of `2**ADDRESS_WIDTH`
    /// words of `DATA_WIDTH` bits; on `posedge clk_r` lane `i` of
    /// `data_out_r` reads the word `{address_in_r, i}` before the edge for
    /// `i` from 0 to `2**SHIFT_VAL - 1`, the 32-bit `integer` `i` below
    /// `address_in_r`, and on `posedge clk_w` `write_enable` writes `data_in`
    /// at `address_in_w`. Each lane past `2**SHIFT_VAL - 1` reads zero.
    #[inline(always)]
    pub(super) fn sync_ram_sdp_wrr<const N: usize>(
        (write_enable, data_in, address_in_w, address_in_r): (
            bool,
            u64,
            u64,
            u64,
        ),
        (address_width, data_width, shift_val): Shift,
        mem: &mut [u64; N],
    ) -> [u64; 4] {
        let base = low(address_in_r, address_width.wrapping_sub(shift_val))
            .wrapping_shl(32);
        let l0 = word(mem, base);
        let l1 = if shift_val >= 1 {
            word(mem, base | 1)
        } else {
            0
        };
        let (l2, l3) = if shift_val >= 2 {
            (word(mem, base | 2), word(mem, base | 3))
        } else {
            (0, 0)
        };
        if write_enable {
            put(
                mem,
                low(address_in_w, address_width),
                low(data_in, data_width),
            );
        }
        [l0, l1, l2, l3]
    }

    /// `blockram.v`, `double_sync_ram_sdp`: the instances `a_ram` and
    /// `b_ram` of `sync_ram_sdp`, each over its own memory, at `DATA_WIDTH_A`
    /// and `DATA_WIDTH_B`.
    #[inline(always)]
    pub(super) fn double_sync_ram_sdp<const A: usize, const B: usize>(
        ports_a: Sdp,
        ports_b: Sdp,
        (data_width_a, data_width_b): (u32, u32),
        mem_a: &mut [u64; A],
        mem_b: &mut [u64; B],
    ) -> [u64; 2] {
        [
            sync_ram_sdp(ports_a, data_width_a, mem_a),
            sync_ram_sdp(ports_b, data_width_b, mem_b),
        ]
    }

    /// `blockram.v`, `double_sync_ram_tdp`: the instances `ram_0` and
    /// `ram_1` of `sync_ram_tdp`, each over its own memory.
    #[inline(always)]
    pub(super) fn double_sync_ram_tdp<const N: usize>(
        [ports_0, ports_1]: [Tdp; 2],
        [read_data_0, read_data_1]: [[u64; 2]; 2],
        data_width: u32,
        [mem_0, mem_1]: [&mut [u64; N]; 2],
    ) -> [[u64; 2]; 2] {
        [
            sync_ram_tdp(ports_0, read_data_0, data_width, mem_0),
            sync_ram_tdp(ports_1, read_data_1, data_width, mem_1),
        ]
    }

    /// `blockrom.v`, `sync_rom`: the `2**ADDRESS_WIDTH` words the `initial`
    /// block fills, constants of the body: the 32-bit `integer` `j` starts at
    /// the low half `32'h27865242` of `64'hF4B1CA8127865242`, word `i` takes
    /// `j * 64'h2545F4914F6CDD1D` at `DATA_WIDTH` bits (`j` extended with
    /// zeros, the constant unsigned), and `j` steps through `j ^ (j >> 12)`,
    /// `j ^ (j << 25)` and `j ^ (j >> 27)` between the words. On `posedge
    /// clk` `data_out_r` reads the word at `address_in`.
    pub(super) const fn sync_rom<const N: usize>(data_width: u32) -> [u64; N] {
        let mut words = [0_u64; N];
        let mut j = 0x2786_5242_u32;
        let mut i = 0;
        while i < N {
            words[i] = (j as u64).wrapping_mul(0x2545_F491_4F6C_DD1D)
                & u64::MAX.wrapping_shr(64_u32.wrapping_sub(data_width));
            j ^= j >> 12;
            j ^= j << 25;
            j ^= j >> 27;
            i += 1;
        }
        words
    }

    /// `blockrom.v`, `sync_rom` at a `DATA_WIDTH` of 65 to 128 bits.
    pub(super) const fn sync_rom_wide<const N: usize>(
        data_width: u32,
    ) -> [u128; N] {
        let mut words = [0_u128; N];
        let mut j = 0x2786_5242_u32;
        let mut i = 0;
        while i < N {
            words[i] = (j as u128).wrapping_mul(0x2545_F491_4F6C_DD1D)
                & u128::MAX.wrapping_shr(128_u32.wrapping_sub(data_width));
            j ^= j >> 12;
            j ^= j << 25;
            j ^= j >> 27;
            i += 1;
        }
        words
    }
}

/// One body for each run of `sync_ram_sp` of `common/blockram.v` a block
/// lists, at the `ADDRESS_WIDTH` and `DATA_WIDTH` of its run.
#[rustc_macro_transparency = "semiopaque"]
macro sp($($name:ident => ($address_width:literal, $data_width:literal)),+ $(,)?) {
    $(
        #[inline(never)]
        fn $name(ports: common::Sp, mem: &mut [u64; 1 << $address_width]) -> u64 {
            common::sync_ram_sp(ports, $data_width, mem)
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// One body for each run of `sync_ram_sdp` of `common/blockram.v` a block
/// lists, at the `ADDRESS_WIDTH` and `DATA_WIDTH` of its run.
#[rustc_macro_transparency = "semiopaque"]
macro sdp($($name:ident => ($address_width:literal, $data_width:literal)),+ $(,)?) {
    $(
        #[inline(never)]
        fn $name(ports: common::Sdp, mem: &mut [u64; 1 << $address_width]) -> u64 {
            common::sync_ram_sdp(ports, $data_width, mem)
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// One body for each run of `sync_ram_tdp` of `common/blockram.v` a block
/// lists, at the `ADDRESS_WIDTH` and `DATA_WIDTH` of its run.
#[rustc_macro_transparency = "semiopaque"]
macro tdp($($name:ident => ($address_width:literal, $data_width:literal)),+ $(,)?) {
    $(
        #[inline(never)]
        fn $name(
            ports: common::Tdp,
            read_data: [u64; 2],
            mem: &mut [u64; 1 << $address_width],
        ) -> [u64; 2] {
            common::sync_ram_tdp(ports, read_data, $data_width, mem)
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// One body for each run of `sync_rom` of `common/blockrom.v` a block
/// lists, at the `ADDRESS_WIDTH` and `DATA_WIDTH` of its run.
#[rustc_macro_transparency = "semiopaque"]
macro rom($($name:ident => ($address_width:literal, $data_width:literal)),+ $(,)?) {
    $(
        #[inline(never)]
        fn $name(address_in: u64) -> u64 {
            const MEMORY: [u64; 1 << $address_width] = common::sync_rom($data_width);
            word(&MEMORY, low(address_in, $address_width))
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// `asym_ram_sdp_read_wider.v` and `asym_ram_sdp_write_wider.v` of
/// `analogdevices` and `xilinx`, the ports `enaA`, `weA`, `enaB`, `addrA`,
/// `addrB` and `diA`.
type Asym = (bool, bool, bool, u64, u64, u64);

/// The geometry of an asymmetric memory: `minWIDTH`, `ADDRWIDTHA`,
/// `ADDRWIDTHB`, `RATIO` and `log2RATIO`.
type Geometry = (u32, u32, u32, u32, u32);

/// `asym_ram_sdp_read_wider`: the process of `posedge clkB` reads, under
/// `enaB`, the `RATIO` words `{addrB, lsbaddr}` before the edge for
/// `lsbaddr` from 0 into the lanes of `readB`, lane `i` at bits
/// `(i+1)*minWIDTH-1 -: minWIDTH`, and the process of `posedge clkA` writes
/// `diA` at `addrA` under `enaA` and `weA`; `doB = readB`.
#[inline(always)]
fn read_wider<const N: usize>(
    (ena_a, we_a, ena_b, addr_a, addr_b, di_a): Asym,
    (min_width, addrwidth_a, addrwidth_b, ratio, log2ratio): Geometry,
    read_b: u64,
    mem: &mut [u64; N],
) -> u64 {
    let mut next = read_b;
    let mut i = 0_u32;
    while ena_b && i < ratio {
        let at =
            low(addr_b, addrwidth_b).wrapping_shl(log2ratio) | u64::from(i);
        let shift = i.wrapping_mul(min_width);
        let lane = low(u64::MAX, min_width).wrapping_shl(shift);
        next = (next & !lane) | word(mem, at).wrapping_shl(shift);
        i = i.wrapping_add(1);
    }
    if ena_a && we_a {
        put(mem, low(addr_a, addrwidth_a), low(di_a, min_width));
    }
    next
}

/// `asym_ram_sdp_write_wider`: the process of `posedge clkB` reads the word
/// at `addrB` before the edge into `readB` under `enaB`, and the process of
/// `posedge clkA` writes, under `enaA` and `weA`, lane `i` of `diA`, bits
/// `(i+1)*minWIDTH-1 -: minWIDTH`, into the word `{addrA, lsbaddr}` for
/// `lsbaddr` from 0 to `RATIO - 1`; `doB = readB`.
#[inline(always)]
fn write_wider<const N: usize>(
    (ena_a, we_a, ena_b, addr_a, addr_b, di_a): Asym,
    (min_width, addrwidth_a, addrwidth_b, ratio, log2ratio): Geometry,
    read_b: u64,
    mem: &mut [u64; N],
) -> u64 {
    let next = if ena_b {
        word(mem, low(addr_b, addrwidth_b))
    } else {
        read_b
    };
    let mut i = 0_u32;
    while i < ratio {
        if ena_a && we_a {
            let at =
                low(addr_a, addrwidth_a).wrapping_shl(log2ratio) | u64::from(i);
            put(
                mem,
                at,
                low(di_a.wrapping_shr(i.wrapping_mul(min_width)), min_width),
            );
        }
        i = i.wrapping_add(1);
    }
    next
}

/// `arch/analogdevices/add_sub.ys:2`, the design `top` of
/// `common/add_sub.v`: `equiv_opt -assert` over `synth_analogdevices
/// -noiopad` maps it onto 8 `LUT2`, 2 `CRY4` and 2 `CRY4INIT` and nothing
/// else (`select -assert-count`, `select -assert-none`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    holds!(top => [Verilog]);
};

/// `arch/analogdevices/adffs.ys:4`, `:15`, `:27` and `:39`, the designs
/// `adff`, `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt
/// -async2sync -assert` over `synth_analogdevices -noiopad` maps them onto
/// one `FFCE`, one `FFCE` and one `LUT1`, one `FFRE` and one `LUT2`, and one
/// `FFRE_N` and one `LUT1`: each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/analogdevices/asym_ram_sdp.ys`, seven runs under
/// `synth_analogdevices -noiopad`, each counting its `RBRAM2`: `:6`
/// `asym_ram_sdp_read_wider` as it stands (`WIDTHA 4`, `SIZEA 1024`,
/// `ADDRWIDTHA 10`, `WIDTHB 16`, `SIZEB 256`, `ADDRWIDTHB 8`), one; `:13`
/// `asym_ram_sdp_read_wider_2` under `WIDTHA 8`, `SIZEA 512`, `ADDRWIDTHA
/// 9`, one; `:20` `asym_ram_sdp_read_wider_3` under `WIDTHB 32`, `SIZEB
/// 128`, `ADDRWIDTHB 7`, two; `:26` `asym_ram_sdp_write_wider` as it stands
/// (`WIDTHB 4`, `SIZEB 1024`, `ADDRWIDTHB 10`, `WIDTHA 16`, `SIZEA 256`,
/// `ADDRWIDTHA 8`), one; `:33` and `:40` `asym_ram_sdp_write_wider_2` and
/// `asym_ram_sdp_write_wider_3`, whose `chparam` names the absent module
/// `asym_ram_sdp_read_wider` and leaves the design as it stands, one each;
/// `:48` `asym_ram_sdp_read_wider_4` under `SIZEA 768`, `WIDTHB 24`,
/// `SIZEB 128`, `ADDRWIDTHB 7`, `RATIO` 6 and `log2RATIO` 3, whose
/// addresses past word 767 read `x`, two: each design holds.
const _: () = {
    #[inline(never)]
    fn asym_ram_sdp_read_wider(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 1024],
    ) -> u64 {
        read_wider(ports, (4, 10, 8, 4, 2), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_read_wider_2(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 512],
    ) -> u64 {
        read_wider(ports, (8, 9, 8, 2, 1), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_read_wider_3(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 1024],
    ) -> u64 {
        read_wider(ports, (4, 10, 7, 8, 3), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_write_wider(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 1024],
    ) -> u64 {
        write_wider(ports, (4, 8, 10, 4, 2), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_write_wider_2(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 1024],
    ) -> u64 {
        write_wider(ports, (4, 8, 10, 4, 2), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_write_wider_3(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 1024],
    ) -> u64 {
        write_wider(ports, (4, 8, 10, 4, 2), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_read_wider_4(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 768],
    ) -> u64 {
        read_wider(ports, (4, 10, 7, 6, 3), read_b, mem)
    }

    holds!(
        asym_ram_sdp_read_wider,
        asym_ram_sdp_read_wider_2,
        asym_ram_sdp_read_wider_3,
        asym_ram_sdp_write_wider,
        asym_ram_sdp_write_wider_2,
        asym_ram_sdp_write_wider_3,
        asym_ram_sdp_read_wider_4
        => [Verilog]
    );
};

/// `arch/analogdevices/attributes_test.ys` over
/// `common/memory_attributes/attributes_test.v`, five runs of
/// `synth_analogdevices -noiopad`: `:3` `block_ram` (`DATA_WIDTH 4`,
/// `ADDRESS_WIDTH 10`); `:11` `distributed_ram` (`DATA_WIDTH 8`,
/// `ADDRESS_WIDTH 4`), 8 `RAMS64X1` and 8 `FFRE`; `:21` `block_ram_2` under
/// `ram_style "distributed"`, 64 `RAMS64X1` and 4 `FFRE`; `:30`
/// `block_ram_3` under `logic_block 1`, zero `RBRAM2`; `:37`
/// `distributed_ram_manual` (`(* ram_style = "block" *)`): each module the
/// shape of `sync_ram_sp`, and each design holds.
const _: () = {
    sp!(
        block_ram => (10, 4),
        distributed_ram => (4, 8),
        block_ram_2 => (10, 4),
        block_ram_3 => (10, 4),
        distributed_ram_manual => (4, 8),
    );
};

/// `arch/analogdevices/blockram.ys`, nine runs of `sync_ram_sdp` of
/// `common/blockram.v` under `synth_analogdevices -noiopad`, each at its
/// `ADDRESS_WIDTH` and `DATA_WIDTH`: `:5` 12 and 1 under `ram_style
/// "block"`, one `RBRAM2`; `:13` 8 and 18 under `ram_style "block"`, one;
/// `:21` 14 and 1 under `ram_style "block"`, one; `:29` 9 and 36, one; `:37`
/// 8 and 2, zero `RBRAM2`, 8 `RAMD64X1` and 2 `FFRE`; `:47` 10 and 36, one;
/// `:57` 12 and 1 (`hierarchy -chparam`) under `ram_style "block"`, one;
/// `:65` 12 and 1 under `logic_block 1`, zero; `:73` 8 and 1 under
/// `ram_style "block"`, one: each design holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (12, 1),
        sync_ram_sdp_2 => (8, 18),
        sync_ram_sdp_3 => (14, 1),
        sync_ram_sdp_4 => (9, 36),
        sync_ram_sdp_5 => (8, 2),
        sync_ram_sdp_6 => (10, 36),
        sync_ram_sdp_7 => (12, 1),
        sync_ram_sdp_8 => (12, 1),
        sync_ram_sdp_9 => (8, 1),
    );
};

/// `arch/analogdevices/bug1460.ys:1` (YosysHQ/yosys issue 1460), the design
/// `register_file`: on `posedge clk` `write_enable` writes the 64-bit
/// `write_data` into word `write_reg` of the 32 `registers`, and the process
/// `always @(all)`, which Yosys reads as a combinational process, drives
/// `read1_data`, `read2_data` and `read3_data` from the words at
/// `read1_reg`, `read2_reg` and `read3_reg` after the edge.
/// `synth_analogdevices -noiopad` maps it onto 192 `RAMD32X1` and nothing
/// else: the design holds.
const _: () = {
    #[inline(never)]
    fn register_file(
        write_enable: bool,
        write_data: u64,
        write_reg: u8,
        [read1_reg, read2_reg, read3_reg]: [u8; 3],
        registers: &mut [u64; 32],
    ) -> [u64; 3] {
        if write_enable {
            put(registers, u64::from(write_reg & 0x1F), write_data);
        }
        [
            word(registers, u64::from(read1_reg & 0x1F)),
            word(registers, u64::from(read2_reg & 0x1F)),
            word(registers, u64::from(read3_reg & 0x1F)),
        ]
    }

    holds!(register_file => [Verilog]);
};

/// `arch/analogdevices/bug1462.ys:1` (YosysHQ/yosys issue 1462), the design
/// `top`: `P = A * 32'h12300000` over the 32-bit `A`. `synth_analogdevices`
/// completes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u32) -> u32 {
        a.wrapping_mul(0x1230_0000)
    }

    holds!(top => [Verilog]);
};

/// `arch/analogdevices/bug1480.ys:1` (YosysHQ/yosys issue 1480), the design
/// `top`: the 36-bit `P = A * B` of the `signed` 18-bit `A` and `B`, `X =
/// P[0]` and `Y = P[35]`. `synth_analogdevices` completes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u32, b: u32) -> (bool, bool) {
        let p = sext(u64::from(a), 18).wrapping_mul(sext(u64::from(b), 18));
        (p & 1 != 0, p >> 35 & 1 != 0)
    }

    holds!(top => [Verilog]);
};

/// `arch/analogdevices/bug1598.ys:1` (YosysHQ/yosys issue 1598), the design
/// `led_blink`: the 7-bit `led_counter` of initial value 0 counts up by one
/// on `posedge clk`, and `ledc = !led_counter[6:3]`. `equiv_opt -assert`
/// over `synth_analogdevices` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn led_blink(led_counter: u8) -> (u8, bool) {
        let next = led_counter.wrapping_add(1) & 0x7F;
        (next, next >> 3 == 0)
    }

    holds!(led_blink => [Verilog]);
};

/// `arch/analogdevices/counter.ys:2`, the design `top` of
/// `common/counter.v`: `equiv_opt -async2sync -assert` over
/// `synth_analogdevices -noiopad` maps it onto 8 `FFCE`, one `LUT1`, 2
/// `CRY4` and one `CRY4INIT` and nothing else: the design holds.
const _: () = {
    #[inline(never)]
    fn top(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    holds!(top => [Verilog]);
};

/// `arch/analogdevices/dffs.ys`, the designs of `common/dffs.v` under
/// `equiv_opt -assert` over `synth_analogdevices -noiopad`: `:4` `dff` and
/// `:14` `dffe`, and again under `-dff`, `:24` `dff_2` and `:34` `dffe_2`,
/// each one `FFRE` and nothing else: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    #[inline(never)]
    fn dff_2(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe_2(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe, dff_2, dffe_2 => [Verilog]);
};

/// `arch/analogdevices/dsp_abc9.ys`, three designs `top`. `:4` `top`: one
/// `DSP48E1` of `PREG 0` over the 25-bit `A` and the 18-bit `B` into the
/// 48-bit `P`, its `OPMODE`, `ALUMODE`, `CARRYINSEL` and every other port
/// left undriven, zero, so the multiplexers `X`, `Y` and `Z` select zero
/// and `P` reads zero; the whitebox of `cells_sim.v` leaves zero loops (`scc
/// -expect 0`). `:15` `top_2`: `P = A * B` of the `signed` 25-bit `A` and
/// 18-bit `B` at 48 bits; `synth_analogdevices` and the whitebox leave 2
/// `$mul` and nothing else. `:28` `top_3`: the `$__MUL22X22` of `42` and
/// `42` into the 44-bit `P` under `assert property (P == 42*42)`, which
/// `sat -verify -prove-asserts` proves after the DSP mapping: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(_a: u32, _b: u32) -> u64 {
        0
    }

    #[inline(never)]
    fn top_2(a: u32, b: u32) -> u64 {
        low(
            sext(u64::from(a), 25).wrapping_mul(sext(u64::from(b), 18)),
            48,
        )
    }

    #[inline(never)]
    fn top_3() -> u64 {
        let p = low(42_u64.wrapping_mul(42), 44);
        asserted(p == 42 * 42);
        p
    }

    holds!(top, top_2, top_3 => [Verilog]);
};

/// `arch/analogdevices/fsm.ys:2`, the design `fsm` of `common/fsm.v`:
/// `equiv_opt -run :prove` over `synth_analogdevices -noiopad`, `miter
/// -equiv` and `sat -verify -prove-asserts -set-at 1 in_reset 1 -seq 20
/// -prove-skip 1` prove the netlist, 6 `FFRE`, one `LUT1`, one `LUT3`, one
/// `LUT4` and 5 `LUT5`: the design holds.
const _: () = {
    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(fsm => [Verilog]);
};

/// `arch/analogdevices/logic.ys:2`, the design `top` of `common/logic.v`:
/// `equiv_opt -assert` over `synth_analogdevices -noiopad` maps it onto 4
/// `LUT1`, 3 `LUT2` and 2 `LUT4`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    holds!(top => [Verilog]);
};

/// `arch/analogdevices/lutram.ys`, six runs of `common/lutram.v`, each
/// under `equiv_opt -run :prove` over `synth_analogdevices -noiopad`,
/// `miter -equiv` and `sat -verify -prove-asserts -seq 3 -set-init-zero`:
/// `:3` `lutram_1w1r` at `A_WIDTH 5`, 8 `FFRE` and 8 `RAMS64X1`; `:22`
/// `lutram_1w1r_2` as it stands (`A_WIDTH 6`), the same; `:42`
/// `lutram_1w3r` as it stands (`A_WIDTH 5`), 24 `FFRE` and 16 `RAMD32X1`;
/// `:61` `lutram_1w3r_2` at `A_WIDTH 6`, 24 `FFRE` and 16 `RAMD64X1`; `:80`
/// `lutram_1w1r_3` at `A_WIDTH 5` and `D_WIDTH 6`, 6 `FFRE` and 6
/// `RAMS64X1`; `:99` `lutram_1w1r_4` at `A_WIDTH 6` and `D_WIDTH 6`, the
/// same: each design holds.
const _: () = {
    #[inline(never)]
    fn lutram_1w1r(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 32],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    #[inline(never)]
    fn lutram_1w1r_2(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    #[inline(never)]
    fn lutram_1w3r(
        data: [u64; 3],
        addr: [u64; 3],
        we_a: bool,
        mem: &mut [u64; 32],
    ) -> [u64; 3] {
        common::lutram_1w3r(data, addr, we_a, 8, mem)
    }

    #[inline(never)]
    fn lutram_1w3r_2(
        data: [u64; 3],
        addr: [u64; 3],
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> [u64; 3] {
        common::lutram_1w3r(data, addr, we_a, 8, mem)
    }

    #[inline(never)]
    fn lutram_1w1r_3(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 32],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 6, mem)
    }

    #[inline(never)]
    fn lutram_1w1r_4(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 6, mem)
    }

    holds!(
        lutram_1w1r,
        lutram_1w1r_2,
        lutram_1w3r,
        lutram_1w3r_2,
        lutram_1w1r_3,
        lutram_1w1r_4
        => [Verilog]
    );
};

/// `arch/analogdevices/mul_unsigned.ys:2`, the design `mul_unsigned` of
/// `analogdevices/mul_unsigned.v` (`WIDTHA 6`, `WIDTHB 9`): on `posedge clk`
/// `rA <= A`, `rB <= B`, `M[0] <= rA * rB` at 15 bits and `M[i+1] <= M[i]`
/// for `i` from 0 to 2, and `RES = M[3]`. `equiv_opt -assert` over
/// `synth_analogdevices -noiopad` maps it onto one `RBBDSP` and 75 `FFRE`:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn mul_unsigned(
        a: u8,
        b: u16,
        (r_a, r_b, [m0, m1, m2, _]): (u8, u16, [u16; 4]),
    ) -> ((u8, u16, [u16; 4]), u16) {
        let product = u16::from(r_a & 0x3F).wrapping_mul(r_b & 0x1FF) & 0x7FFF;
        ((a & 0x3F, b & 0x1FF, [product, m0, m1, m2]), m2)
    }

    holds!(mul_unsigned => [Verilog]);
};

/// `arch/analogdevices/mul.ys:2`, the design `top` of `common/mul.v`:
/// `equiv_opt -assert` over `synth_analogdevices -noiopad` maps it onto one
/// `RBBDSP` and nothing else: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8, y: u8) -> u16 {
        common::mul(u64::from(x), u64::from(y), (6, 6, 12)) as u16
    }

    holds!(top => [Verilog]);
};

/// `arch/analogdevices/mux.ys:4`, `:15`, `:26` and `:38`, the designs
/// `mux2`, `mux4`, `mux8` and `mux16` of `common/mux.v`: `equiv_opt
/// -assert` over `synth_analogdevices -noiopad` maps them onto one `LUT3`,
/// one `LUT6`, one `LUT3` and 2 `LUT6`, and at most 2 `LUT3`, 2 `LUT4`, 7
/// `LUT6` and 2 `LUTMUX7`: each design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    holds!(mux2, mux4, mux8, mux16 => [Verilog]);
};

/// `arch/analogdevices/opt_lut_ins.ys:1`, the RTLIL design `top`: one `LUT4`
/// of `INIT 16'1111110011000000` over `A[3:0]` into `O`. `equiv_opt
/// -assert` over `opt_lut_ins -tech analogdevices` leaves one `LUT3`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> bool {
        0b1111_1100_1100_0000_u16.wrapping_shr(u32::from(a & 0xF)) & 1 != 0
    }

    holds!(top => [Verilog]);
};

/// `arch/analogdevices/shifter.ys:2`, the design `top` of
/// `common/shifter.v`: `equiv_opt -assert` over `synth_analogdevices
/// -noiopad` maps it onto 8 `FFRE` and nothing else: the design holds.
const _: () = {
    #[inline(never)]
    fn top(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(top => [Verilog]);
};

/// `arch/analogdevices/mem_gen.py`, the scripts `t_mem0.ys`, `t_mem1.ys`
/// and `t_mem2.ys` it writes, 16 runs a script, each `synth_analogdevices
/// -tech {tech} -top {top} -run :map_ffram` of `common/blockram.v` at its
/// `ADDRESS_WIDTH` and `DATA_WIDTH`, a top `sync_ram_*dp` running once as
/// `sync_ram_sdp` and once as `sync_ram_tdp`, and each counting its
/// `RBRAM2` (`t16ffc`), `RBRAM` (`t40lp -nolutram`) or `RAMD64X1`.
/// `t_mem0.ys`: 13 and 5, `t16ffc`, one `RBRAM2` for `sync_ram_sdp` and
/// `sync_ram_tdp`; 12 and 9, one for `sync_ram_sdp_2` and `sync_ram_tdp_2`;
/// 11 and 40, one for `sync_ram_sdp_3` and `sync_ram_tdp_3`; 6 and 1, one
/// `RAMD64X1` (`sync_ram_sdp_4`); 6 and 8, 8 (`sync_ram_sdp_5`); 10 and 8,
/// 128 (`sync_ram_sdp_6`); 10 and 16, 256 (`sync_ram_sdp_7`); `t40lp`, 13
/// and 5, two `RBRAM` (`sync_ram_sdp_8`); 12 and 5, one (`sync_ram_sdp_9`);
/// 11 and 9, one (`sync_ram_sdp_10`); 10 and 40, one (`sync_ram_sdp_11`);
/// `t16ffc`, 11 and 32, one `RBRAM2` (`sync_ram_sdp_12`, `sync_ram_tdp_4`):
/// each design holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (13, 5),
        sync_ram_sdp_2 => (12, 9),
        sync_ram_sdp_3 => (11, 40),
        sync_ram_sdp_4 => (6, 1),
        sync_ram_sdp_5 => (6, 8),
        sync_ram_sdp_6 => (10, 8),
        sync_ram_sdp_7 => (10, 16),
        sync_ram_sdp_8 => (13, 5),
        sync_ram_sdp_9 => (12, 5),
        sync_ram_sdp_10 => (11, 9),
        sync_ram_sdp_11 => (10, 40),
        sync_ram_sdp_12 => (11, 32),
    );
    tdp!(
        sync_ram_tdp => (13, 5),
        sync_ram_tdp_2 => (12, 9),
        sync_ram_tdp_3 => (11, 40),
        sync_ram_tdp_4 => (11, 32),
    );
};

/// `arch/analogdevices/mem_gen.py`, `t_mem1.ys`: `t16ffc`, 11 and 36, one
/// `RBRAM2` (`sync_ram_sdp`, `sync_ram_tdp`); `t40lp`, 10 and 32, one
/// `RBRAM` (`sync_ram_sdp_2`); 10 and 36, one (`sync_ram_sdp_3`); `t16ffc`,
/// 12 and 16, one `RBRAM2` (`sync_ram_sdp_4`, `sync_ram_tdp_2`); 12 and 18,
/// one (`sync_ram_sdp_5`, `sync_ram_tdp_3`); `t40lp`, 11 and 16, one `RBRAM`
/// (`sync_ram_sdp_6`); 11 and 18, one (`sync_ram_sdp_7`); `t16ffc`, 13 and
/// 8, one `RBRAM2` (`sync_ram_sdp_8`, `sync_ram_tdp_4`); 13 and 9, one
/// (`sync_ram_sdp_9`, `sync_ram_tdp_5`); `t40lp`, 12 and 8, one `RBRAM`
/// (`sync_ram_sdp_10`); 12 and 9, one (`sync_ram_sdp_11`): each design
/// holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (11, 36),
        sync_ram_sdp_2 => (10, 32),
        sync_ram_sdp_3 => (10, 36),
        sync_ram_sdp_4 => (12, 16),
        sync_ram_sdp_5 => (12, 18),
        sync_ram_sdp_6 => (11, 16),
        sync_ram_sdp_7 => (11, 18),
        sync_ram_sdp_8 => (13, 8),
        sync_ram_sdp_9 => (13, 9),
        sync_ram_sdp_10 => (12, 8),
        sync_ram_sdp_11 => (12, 9),
    );
    tdp!(
        sync_ram_tdp => (11, 36),
        sync_ram_tdp_2 => (12, 16),
        sync_ram_tdp_3 => (12, 18),
        sync_ram_tdp_4 => (13, 8),
        sync_ram_tdp_5 => (13, 9),
    );
};

/// `arch/analogdevices/mem_gen.py`, `t_mem2.ys`: `t16ffc`, 12 and 20, two
/// `RBRAM2`, the 8-bit byte enables of the 40-bit port dividing 20 bits
/// unevenly (`sync_ram_sdp`); `t40lp`, 11 and 20, two `RBRAM`
/// (`sync_ram_sdp_2`): each design holds.
const _: () = {
    sdp!(sync_ram_sdp => (12, 20), sync_ram_sdp_2 => (11, 20));
};

/// `arch/anlogic/add_sub.ys:2`, `arch/anlogic/logic.ys:2` and
/// `arch/anlogic/shifter.ys:2`, the designs `top` of `common/add_sub.v`,
/// `common/logic.v` and `common/shifter.v` (`add_sub`, `logic`, `shifter`):
/// `equiv_opt -assert` over `synth_anlogic` passes and leaves the cells the
/// `select` lines of each script count: each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(add_sub, logic, shifter => [Verilog]);
};

/// `arch/anlogic/blockram.ys:2`, the design `sync_ram_sp` of
/// `common/blockram.v` as it stands (`ADDRESS_WIDTH 10`, `DATA_WIDTH 8`):
/// `memory -nomap` and `equiv_opt -run :prove` over `synth_anlogic` map it
/// onto one `EG_PHY_BRAM` and nothing else: the design holds.
const _: () = {
    sp!(sync_ram_sp => (10, 8));
};

/// `arch/anlogic/counter.ys:2`, the design `top` of `common/counter.v`:
/// `equiv_opt -assert -multiclock` over `synth_anlogic` passes and leaves
/// the cells its `select` lines count: the design holds.
const _: () = {
    #[inline(never)]
    fn top(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    holds!(top => [Verilog]);
};

/// `arch/anlogic/dffs.ys:4` and `:13`, the designs `dff` and `dffe` of
/// `common/dffs.v`: `equiv_opt -assert` over `synth_anlogic` maps each onto
/// one `AL_MAP_SEQ`: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe => [Verilog]);
};

/// `arch/anlogic/fsm.ys:2`, the design `fsm` of `common/fsm.v`:
/// `equiv_opt -run :prove` over `synth_anlogic`, `miter -equiv` and `sat
/// -verify -prove-asserts -set-at 1 in_reset 1 -seq 20 -prove-skip 1`
/// prove the netlist: the design holds.
const _: () = {
    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(fsm => [Verilog]);
};

/// `arch/anlogic/latches.ys:4`, `:16` and `:27`, the designs `latchp`,
/// `latchn` and `latchsr` of `common/latches.v`: `equiv_opt -assert
/// -multiclock` over `synth_anlogic` maps them onto one `AL_MAP_SEQ` and one
/// `AL_MAP_LUT1`, one `AL_MAP_SEQ`, and one `AL_MAP_SEQ` and 2
/// `AL_MAP_LUT3`: each design holds.
const _: () = {
    #[inline(never)]
    fn latchp(d: bool, en: bool, q: bool) -> bool {
        common::latchp(d, en, q)
    }

    #[inline(never)]
    fn latchn(d: bool, en: bool, q: bool) -> bool {
        common::latchn(d, en, q)
    }

    #[inline(never)]
    fn latchsr(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    holds!(latchp, latchn, latchsr => [Verilog]);
};

/// `arch/anlogic/lutram.ys:2`, the design `lutram_1w1r` of
/// `common/lutram.v` as it stands (`A_WIDTH 6`, `D_WIDTH 8`): `equiv_opt
/// -run :prove` over `synth_anlogic -nobram` and `miter -equiv` build the
/// miter, its `sat` run standing in a comment, and the netlist holds 4
/// `AL_MAP_LUT3`, 8 `AL_MAP_LUT6`, 8 `AL_MAP_SEQ` and 8
/// `EG_LOGIC_DRAM16X4`: the design holds.
const _: () = {
    #[inline(never)]
    fn lutram_1w1r(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    holds!(lutram_1w1r => [Verilog]);
};

/// `arch/anlogic/mux.ys:4`, `:14`, `:24` and `:35`, the designs `mux2`,
/// `mux4`, `mux8` and `mux16` of `common/mux.v`: `equiv_opt -assert` over
/// `synth_anlogic` maps the first three onto one `AL_MAP_LUT3`, one
/// `AL_MAP_LUT6`, and at most 4 `AL_MAP_LUT4` and one `AL_MAP_LUT5`, and
/// `proc` elaborates the fourth, its mapping standing in a comment: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    holds!(mux2, mux4, mux8, mux16 => [Verilog]);
};

/// `arch/anlogic/tribuf.ys:2`, the design `tristate` of `common/tribuf.v`:
/// `equiv_opt -assert` over `synth_anlogic` with the models of `simcells.v`
/// leaves one `$_TBUF_` and nothing else: the design holds.
const _: () = {
    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(tristate => [Verilog]);
};

/// `arch/ecp5/abc9_inout_pad_input.ys:1`, the design `top`: the instance
/// `u_in` of `inpad`, an `IB` from `i` into `t`, and the instance `u_out` of
/// `outpad`, an `OB` from `~t` into `o`. `synth_lattice -family ecp5 -top
/// top`, `hierarchy -check` and `check -assert` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn inpad(i: bool) -> bool {
        i
    }

    #[inline(never)]
    fn outpad(i: bool) -> bool {
        !i
    }

    #[inline(never)]
    fn top(i: bool) -> bool {
        outpad(inpad(i))
    }

    holds!(inpad, outpad, top => [Verilog]);
};

/// `arch/ecp5/add_sub.ys:2`, `arch/ecp5/logic.ys:2` and
/// `arch/ecp5/shifter.ys:2`, the designs `top` of `common/add_sub.v`,
/// `common/logic.v` and `common/shifter.v` (`add_sub`, `logic`, `shifter`):
/// `equiv_opt -assert` over `synth_ecp5` maps them onto 25 or 26 `LUT4`, 10
/// `PFUMX` and 6 `L6MUX21`, onto 9 `LUT4`, and onto the cells the `select`
/// lines of `shifter.ys` count: each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(add_sub, logic, shifter => [Verilog]);
};

/// `arch/ecp5/adffs.ys:4`, `:13`, `:23` and `:33`, the designs `adff`,
/// `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt -async2sync
/// -assert` over `synth_ecp5` maps each onto one `TRELLIS_FF` and, for the
/// last three, one `LUT4`: each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/ecp5/bug1459.ys:1` (YosysHQ/yosys issue 1459), the design
/// `register_file`: on `posedge clk` `write_enable` writes the 64-bit
/// `write_data` into word `write_reg` of the 32 `registers`, and the process
/// `always @(all)` drives `read1_data` from the word at `read1_reg` after
/// the edge. `synth_ecp5 -abc9` completes: the design holds.
const _: () = {
    #[inline(never)]
    fn register_file(
        write_enable: bool,
        write_data: u64,
        write_reg: u8,
        read1_reg: u8,
        registers: &mut [u64; 32],
    ) -> u64 {
        if write_enable {
            put(registers, u64::from(write_reg & 0x1F), write_data);
        }
        word(registers, u64::from(read1_reg & 0x1F))
    }

    holds!(register_file => [Verilog]);
};

/// `arch/ecp5/bug1598.ys:1` (YosysHQ/yosys issue 1598), the design
/// `led_blink` of `arch/analogdevices/bug1598.ys`: `equiv_opt -assert` over
/// `synth_ecp5 -abc9` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn led_blink(led_counter: u8) -> (u8, bool) {
        let next = led_counter.wrapping_add(1) & 0x7F;
        (next, next >> 3 == 0)
    }

    holds!(led_blink => [Verilog]);
};

/// `arch/ecp5/bug1630.ys:1` (YosysHQ/yosys issue 1630), the RTLIL netlist `top`
/// of `bug1630.il.gz`, which `bugpoint` left from an nMigen design
/// (`chess.py:229`): 117 fine cells, 113 `$_MUX_`, one `$_AND_`, one `$_OR_`,
/// one `$_DFF_P_` and one `$__DFFS_PP0_`, over 275 input ports and 221 output
/// ports. One input bit, `$auto$bugpoint.cc:222:simplify_something$12867`,
/// reaches a cell; the 444 other nets the cells and the outputs read are nets
/// nothing drives, each reading zero, and the clock `clk` and the reset `rst`
/// of both flip-flops are such nets, so both flip-flops stay still and keep
/// the values they hold. A net
/// `$auto$bugpoint.cc:222:simplify_something$N` reads as `sN`, the bit `[i]` of
/// a net `$N` or `\name` as `nN_i` or `name_i`, and the bit `[i]` of
/// `$techmap$4462.$k\buffer[78:0]` as `bufferk_i`; the body answers the 64-bit
/// output `s219` and the 220 one-bit outputs in the order of their ports.
/// `read_rtlil bug1630.il.gz` and `abc9 -lut 4` map the netlist onto 4-input
/// LUTs and end: the design holds.
const _: () = {
    /// `$_MUX_`: `Y = S ? B : A`.
    #[inline(always)]
    const fn mux(s: bool, a: bool, b: bool) -> bool {
        if s { b } else { a }
    }

    #[inline(never)]
    fn bug1630(s12867: bool, state: (bool, bool)) -> (u64, [bool; 220]) {
        let (s8174, _i_nbk_next_0) = state;
        let s12887 = false;
        let s7831 = false;
        let s12530 = false;
        let s8328 = false;
        let s8898 = false;
        let s9025 = false;
        let s6784 = false;
        let s9120 = false;
        let s12800 = false;
        let s8533 = false;
        let s8509 = false;
        let s8510 = false;
        let s12846 = false;
        let s7959 = false;
        let s8989 = false;
        let s10189 = false;
        let s8986 = false;
        let s8987 = false;
        let s9919 = false;
        let s7957 = false;
        let s7958 = false;
        let s8502 = false;
        let s6423 = false;
        let s6424 = false;
        let s6425 = false;
        let s7949 = false;
        let s8982 = false;
        let s7951 = false;
        let s7946 = false;
        let s7947 = false;
        let s7948 = false;
        let s10360 = false;
        let s7940 = false;
        let s7941 = false;
        let s8492 = false;
        let s8493 = false;
        let s12824 = false;
        let s9117 = false;
        let s8486 = false;
        let s12775 = false;
        let s8478 = false;
        let s8479 = false;
        let s12750 = false;
        let s8967 = false;
        let s12724 = false;
        let s9622 = false;
        let s8473 = false;
        let s12696 = false;
        let s8966 = false;
        let s7182 = false;
        let s7183 = false;
        let s7913 = false;
        let s9219 = false;
        let s8964 = false;
        let s7909 = false;
        let s7910 = false;
        let s7911 = false;
        let s7907 = false;
        let s9523 = false;
        let s8960 = false;
        let s9110 = false;
        let s9111 = false;
        let s7906 = false;
        let s9109 = false;
        let s3306 = false;
        let s7902 = false;
        let s9216 = false;
        let s9321 = false;
        let s3297 = false;
        let s7895 = false;
        let s7896 = false;
        let s3294 = false;
        let s7892 = false;
        let s7893 = false;
        let s7894 = false;
        let s7889 = false;
        let s8456 = false;
        let s7891 = false;
        let s7884 = false;
        let n4459_0 = false;
        let s7886 = false;
        let s8452 = false;
        let s8453 = false;
        let s7882 = false;
        let s7876 = false;
        let s8451 = false;
        let s7877 = false;
        let s8450 = false;
        let s7874 = false;
        let s7875 = false;
        let s8448 = false;
        let s8449 = false;
        let s7870 = false;
        let s8445 = false;
        let s8446 = false;
        let s7101 = false;
        let s8444 = false;
        let s7092 = false;
        let s7093 = false;
        let s8442 = false;
        let s6275 = false;
        let s6276 = false;
        let s8440 = false;
        let s6271 = false;
        let s6272 = false;
        let s7843 = false;
        let s8435 = false;
        let s7844 = false;
        let s8949 = false;
        let s7840 = false;
        let s7841 = false;
        let s8947 = false;
        let s8722 = false;
        let s8723 = false;
        let s7824 = false;
        let s6240 = false;
        let s12492 = false;
        let s7821 = false;
        let s8419 = false;
        let s12413 = false;
        let s8413 = false;
        let s8938 = false;
        let s12328 = false;
        let s7808 = false;
        let s7039 = false;
        let s7809 = false;
        let s8410 = false;
        let s8411 = false;
        let s7807 = false;
        let s8408 = false;
        let s6209 = false;
        let s12284 = false;
        let s12095 = false;
        let s6205 = false;
        let s12191 = false;
        let s8402 = false;
        let s12093 = false;
        let s12143 = false;
        let s11990 = false;
        let s8400 = false;
        let s12042 = false;
        let s8397 = false;
        let s11989 = false;
        let s3117 = false;
        let s8383 = false;
        let s8384 = false;
        let s3087 = false;
        let s3082 = false;
        let s8382 = false;
        let s3083 = false;
        let s3078 = false;
        let s3079 = false;
        let s3080 = false;
        let s8923 = false;
        let s6160 = false;
        let s6161 = false;
        let s8377 = false;
        let s8921 = false;
        let s1865 = false;
        let s7757 = false;
        let s8376 = false;
        let s6153 = false;
        let s7756 = false;
        let s1856 = false;
        let s6150 = false;
        let s8919 = false;
        let s8374 = false;
        let s6146 = false;
        let s8371 = false;
        let s8372 = false;
        let s7752 = false;
        let s8365 = false;
        let s8917 = false;
        let s6134 = false;
        let s6128 = false;
        let s8364 = false;
        let s6130 = false;
        let s8916 = false;
        let s5170 = false;
        let s6126 = false;
        let s6121 = false;
        let s12691 = false;
        let s11819 = false;
        let s9078 = false;
        let s7736 = false;
        let s8350 = false;
        let s8352 = false;
        let s12594 = false;
        let s8904 = false;
        let s11693 = false;
        let s8332 = false;
        let s12627 = false;
        let s8901 = false;
        let s8896 = false;
        let s7694 = false;
        let s11627 = false;
        let s12402 = false;
        let s12482 = false;
        let s8894 = false;
        let s6067 = false;
        let s8889 = false;
        let s8890 = false;
        let s6064 = false;
        let s11562 = false;
        let s6065 = false;
        let s6060 = false;
        let s8886 = false;
        let s6062 = false;
        let s8308 = false;
        let s8309 = false;
        let s11431 = false;
        let s6045 = false;
        let s8882 = false;
        let s8883 = false;
        let s6041 = false;
        let s12272 = false;
        let s6043 = false;
        let s8299 = false;
        let s8628 = false;
        let s8300 = false;
        let s11158 = false;
        let s8297 = false;
        let s11363 = false;
        let s8293 = false;
        let s8294 = false;
        let s11295 = false;
        let s8290 = false;
        let s11155 = false;
        let s11226 = false;
        let s11011 = false;
        let s6022 = false;
        let s6023 = false;
        let s7651 = false;
        let s11009 = false;
        let s11083 = false;
        let s5050 = false;
        let s8283 = false;
        let s10934 = false;
        let s8282 = false;
        let s5046 = false;
        let s5047 = false;
        let s11976 = false;
        let s9051 = false;
        let s10858 = false;
        let s8610 = false;
        let s8274 = false;
        let s1673 = false;
        let s8268 = false;
        let s8269 = false;
        let s8862 = false;
        let s9047 = false;
        let s8265 = false;
        let s10700 = false;
        let s8857 = false;
        let s8259 = false;
        let s10620 = false;
        let s8853 = false;
        let s11920 = false;
        let s10539 = false;
        let s1624 = false;
        let s8850 = false;
        let s8851 = false;
        let s9043 = false;
        let s8848 = false;
        let s1616 = false;
        let s8245 = false;
        let s10455 = false;
        let s5942 = false;
        let s6808 = false;
        let s1614 = false;
        let s8587 = false;
        let s9039 = false;
        let s10372 = false;
        let s11803 = false;
        let s6804 = false;
        let s1606 = false;
        let s9035 = false;
        let s8235 = false;
        let s10200 = false;
        let s8230 = false;
        let s9931 = false;
        let s10022 = false;
        let s9029 = false;
        let s9030 = false;
        let s1586 = false;
        let s8225 = false;
        let s9028 = false;
        let s5920 = false;
        let s9024 = false;
        let s8219 = false;
        let s8830 = false;
        let s8216 = false;
        let s1561 = false;
        let s1562 = false;
        let s9022 = false;
        let s8825 = false;
        let s8826 = false;
        let s7558 = false;
        let s11554 = false;
        let s9741 = false;
        let s8207 = false;
        let s1549 = false;
        let s9644 = false;
        let s7552 = false;
        let s1541 = false;
        let s1542 = false;
        let s8201 = false;
        let s1537 = false;
        let s9345 = false;
        let s8191 = false;
        let s1517 = false;
        let s1518 = false;
        let s9012 = false;
        let s1513 = false;
        let s1514 = false;
        let s8544 = false;
        let s1501 = false;
        let s1502 = false;
        let s1498 = false;
        let s8184 = false;
        let s9009 = false;
        let s1491 = false;
        let s8540 = false;
        let s1492 = false;
        let s8179 = false;
        let s1484 = false;
        let s1485 = false;
        let s8178 = false;
        let s1480 = false;
        let s1481 = false;
        let s10850 = false;
        let s8176 = false;
        let s1477 = false;
        let s1679 = false;
        let s1884 = false;
        let s1931 = false;
        let s2199 = false;
        let s2265 = false;
        let s2268 = false;
        let s2292 = false;
        let s2295 = false;
        let s2299 = false;
        let s2302 = false;
        let s2568 = false;
        let s2574 = false;
        let s2577 = false;
        let s2874 = false;
        let s4195 = false;
        let s4569 = false;
        let s4671 = false;
        let s4743 = false;
        let s4746 = false;
        let s4748 = false;
        let s4751 = false;
        let s4754 = false;
        let s4757 = false;
        let s4760 = false;
        let s4763 = false;
        let s4766 = false;
        let s4769 = false;
        let s4772 = false;
        let s4775 = false;
        let s4780 = false;
        let s4783 = false;
        let s4788 = false;
        let s4794 = false;
        let s4797 = false;
        let s4849 = false;
        let s4859 = false;
        let s4863 = false;
        let s4866 = false;
        let s4869 = false;
        let s4877 = false;
        let s4879 = false;
        let s4882 = false;
        let s5184 = false;
        let s5223 = false;
        let s5240 = false;
        let s5256 = false;
        let s5409 = false;
        let s5533 = false;
        let s5540 = false;
        let s5564 = false;
        let s5917 = false;
        let s6430 = false;
        let s6520 = false;
        let s7856 = false;
        let s7863 = false;
        let s7866 = false;
        let s7900 = false;
        let s7938 = false;
        let s7945 = false;
        let s7956 = false;
        let s7960 = false;
        let s7965 = false;
        let s7968 = false;
        let s7981 = false;
        let s7987 = false;
        let s7994 = false;
        let s7997 = false;
        let s8000 = false;
        let s8003 = false;
        let s8006 = false;
        let s8009 = false;
        let s8012 = false;
        let s8015 = false;
        let s8018 = false;
        let s8021 = false;
        let s8024 = false;
        let s8027 = false;
        let s8030 = false;
        let s8033 = false;
        let s8036 = false;
        let s8039 = false;
        let s8042 = false;
        let s8045 = false;
        let s8048 = false;
        let s8051 = false;
        let s8054 = false;
        let s8057 = false;
        let s8060 = false;
        let s8086 = false;
        let s8101 = false;
        let s8108 = false;
        let s8111 = false;
        let s8121 = false;
        let s8124 = false;
        let s8127 = false;
        let s8130 = false;
        let s8134 = false;
        let s8140 = false;
        let s8143 = false;
        let s8146 = false;
        let s8149 = false;
        let s8152 = false;
        let s8157 = false;
        let s8160 = false;
        let s8165 = false;
        let s8168 = false;
        let s8183 = false;
        let s8263 = false;
        let s8996 = false;
        let s9000 = false;
        let s11755 = false;
        let n4459_23 = s12867 & s12887;
        let buffer1_24 = mux(s12530, s7831, n4459_23);
        let buffer3_26 = mux(s8898, s8328, buffer1_24);
        let buffer5_30 = mux(s6784, s9025, buffer3_26);
        let king_norea_30 = mux(s12800, buffer5_30, s9120);
        let s9003 = s8533 | king_norea_30;
        let s5531 = mux(s12846, s8509, s8510);
        let s5527 = mux(s10189, s7959, s8989);
        let s5523 = mux(s9919, s8986, s8987);
        let s8985 = mux(s8502, s7957, s7958);
        let s7952 = mux(s6425, s6423, s6424);
        let s6422 = mux(s7951, s7949, s8982);
        let s6418 = mux(s7948, s7946, s7947);
        let s7942 = mux(s7941, s10360, s7940);
        let s7934 = mux(s12824, s8492, s8493);
        let s2181 = mux(s12775, s9117, s8486);
        let s2173 = mux(s12750, s8478, s8479);
        let s7916 = mux(s12724, s8967, buffer5_30);
        let s2165 = mux(s12696, s9622, s8473);
        let s2161 = mux(s7183, s8966, s7182);
        let s8965 = mux(s8964, s7913, s9219);
        let s8962 = mux(s7911, s7909, s7910);
        let s8961 = mux(s8960, s7907, s9523);
        let s2145 = mux(s7906, s9110, s9111);
        let s7903 = mux(s7902, s9109, s3306);
        let s8957 = mux(s3297, s9216, s9321);
        let s5420 = mux(s3294, s7895, s7896);
        let s5417 = mux(s7894, s7892, s7893);
        let s5413 = mux(s7891, s7889, s8456);
        let s7887 = mux(s7886, s7884, n4459_0);
        let s7883 = mux(s7882, s8452, s8453);
        let s7878 = mux(s7877, s7876, s8451);
        let s6320 = mux(s7875, s8450, s7874);
        let s7871 = mux(s7870, s8448, s8449);
        let s7102 = mux(s7101, s8445, s8446);
        let s12666 = mux(s7093, s8444, s7092);
        let s7853 = mux(s6276, s8442, s6275);
        let buffer1_17 = mux(s6272, s8440, s6271);
        let s12635 = mux(s7844, s7843, s8435);
        let s12602 = mux(s7841, s8949, s7840);
        let s12567 = mux(s8723, s8947, s8722);
        let s7826 = mux(s12492, s7824, s6240);
        let s12453 = mux(s12413, s7821, s8419);
        let s12371 = mux(s12328, s8413, s8938);
        let s6222 = mux(s7809, s7808, s7039);
        let s5278 = mux(s7807, s8410, s8411);
        let s7804 = mux(s12284, s8408, s6209);
        let s12238 = mux(s12191, s12095, s6205);
        let s1958 = mux(s12143, s8402, s12093);
        let s6191 = mux(s12042, s11990, s8400);
        let s5249 = mux(s3117, s8397, s11989);
        let s11934 = mux(s3087, s8383, s8384);
        let s5226 = mux(s3083, s3082, s8382);
        let s8924 = mux(s3080, s3078, s3079);
        let s5214 = mux(s6161, s8923, s6160);
        let s8922 = mux(s1865, s8377, s8921);
        let s6154 = mux(s6153, s7757, s8376);
        let s5202 = mux(s6150, s7756, s1856);
        let s11877 = mux(s6146, s8919, s8374);
        let s6143 = mux(s7752, s8371, s8372);
        let s8918 = mux(s6134, s8365, s8917);
        let s6131 = mux(s6130, s6128, s8364);
        let s6127 = mux(s6126, s8916, s5170);
        let s8915 = mux(s11819, s6121, s12691);
        let buffer3_17 = mux(s7736, buffer1_17, s9078);
        let s1811 = mux(s8352, s8350, buffer1_17);
        let s8906 = mux(s11693, s12594, s8904);
        let s8902 = mux(s8901, s8332, s12627);
        let s7696 = mux(s11627, s8896, s7694);
        let s8895 = mux(s8894, s12402, s12482);
        let s8891 = mux(s8890, s6067, s8889);
        let s8888 = mux(s6065, s6064, s11562);
        let s11497 = mux(s6062, s6060, s8886);
        let s6059 = mux(s11431, s8308, s8309);
        let s7675 = mux(s8883, s6045, s8882);
        let s8881 = mux(s6043, s6041, s12272);
        let s6040 = mux(s8300, s8299, s8628);
        let s6036 = mux(s11363, s11158, s8297);
        let s6032 = mux(s11295, s8293, s8294);
        let s6028 = mux(s11226, s8290, s11155);
        let s6024 = mux(s6023, s11011, s6022);
        let s6016 = mux(s11083, s7651, s11009);
        let s7648 = mux(s10934, s5050, s8283);
        let s5048 = mux(s5047, s8282, s5046);
        let s6006 = mux(s10858, s11976, s9051);
        let s10779 = mux(s1673, s8610, s8274);
        let s8863 = mux(s8862, s8268, s8269);
        let s8861 = mux(s10700, s9047, s8265);
        let s8858 = mux(s10620, s8857, s8259);
        let s8856 = mux(s10539, s8853, s11920);
        let s8852 = mux(s8851, s1624, s8850);
        let s8849 = mux(s8848, buffer3_17, s9043);
        let s5947 = mux(s10455, s1616, s8245);
        let s6809 = mux(s1614, s5942, s6808);
        let s5941 = mux(s10372, s8587, s9039);
        let s5937 = mux(s1606, s11803, s6804);
        let s10286 = mux(s10200, s9035, s8235);
        let s10112 = mux(s10022, s8230, s9931);
        let s9838 = mux(s1586, s9029, s9030);
        let s4957 = mux(s5920, s8225, s9028);
        let s5911 = mux(s8830, s9024, s8219);
        let s9023 = mux(s1562, s8216, s1561);
        let s8827 = mux(s8826, s9022, s8825);
        let s9021 = mux(s9741, s7558, s11554);
        let s5897 = mux(s9644, s8207, s1549);
        let s9546 = mux(s1542, s7552, s1541);
        let s9446 = mux(s9345, s8201, s1537);
        let s1519 = mux(s1518, s8191, s1517);
        let s9242 = mux(s1514, s9012, s1513);
        let s9011 = mux(s1502, s8544, s1501);
        let s9010 = mux(s9009, s1498, s8184);
        let s9136 = mux(s1492, s1491, s8540);
        let s1486 = mux(s1485, s8179, s1484);
        let s1482 = mux(s1481, s8178, s1480);
        let s9007 = mux(s1477, s10850, s8176);
        let s219 = 0;
        (
            s219,
            [
                s1482, s1486, s1519, s1679, s1811, s1884, s1931, s1958, s2145,
                s2161, s2165, s2173, s2181, s2199, s2265, s2268, s2292, s2295,
                s2299, s2302, s2568, s2574, s2577, s2874, s4195, s4569, s4671,
                s4743, s4746, s4748, s4751, s4754, s4757, s4760, s4763, s4766,
                s4769, s4772, s4775, s4780, s4783, s4788, s4794, s4797, s4849,
                s4859, s4863, s4866, s4869, s4877, s4879, s4882, s4957, s5048,
                s5184, s5202, s5214, s5223, s5226, s5240, s5249, s5256, s5278,
                s5409, s5413, s5417, s5420, s5523, s5527, s5531, s5533, s5540,
                s5564, s5897, s5911, s5917, s5937, s5941, s5947, s6006, s6016,
                s6024, s6028, s6032, s6036, s6040, s6059, s6127, s6131, s6143,
                s6154, s6191, s6222, s6320, s6418, s6422, s6430, s6520, s6809,
                s7102, s7648, s7675, s7696, s7804, s7826, s7853, s7856, s7863,
                s7866, s7871, s7878, s7883, s7887, s7900, s7903, s7916, s7934,
                s7938, s7942, s7945, s7952, s7956, s7960, s7965, s7968, s7981,
                s7987, s7994, s7997, s8000, s8003, s8006, s8009, s8012, s8015,
                s8018, s8021, s8024, s8027, s8030, s8033, s8036, s8039, s8042,
                s8045, s8048, s8051, s8054, s8057, s8060, s8086, s8101, s8108,
                s8111, s8121, s8124, s8127, s8130, s8134, s8140, s8143, s8146,
                s8149, s8152, s8157, s8160, s8165, s8168, s8174, s8183, s8263,
                s8827, s8849, s8852, s8856, s8858, s8861, s8863, s8881, s8888,
                s8891, s8895, s8902, s8906, s8915, s8918, s8922, s8924, s8957,
                s8961, s8962, s8965, s8985, s8996, s9000, s9003, s9007, s9010,
                s9011, s9021, s9023, s9136, s9242, s9446, s9546, s9838, s10112,
                s10286, s10779, s11497, s11755, s11877, s11934, s12238, s12371,
                s12453, s12567, s12602, s12635, s12666,
            ],
        )
    }

    holds!(bug1630 => [Verilog]);
};

/// `arch/ecp5/bug1836.ys:1` (YosysHQ/yosys issue 1836), the design `top`:
/// on `posedge clk` `sig1 <= mem[ptr1]`, `ptr1 <= ptr1 + 3`, `sig2 <=
/// mem[ptr2]` and `ptr2 <= ptr2 + 7` over the 256 16-bit words of `mem`,
/// which `$readmemh("bug1836.mem", mem)` fills. Each line of `bug1836.mem`
/// holds eight values joined by commas alone, so `$readmemh` reads
/// each line as one token, its commas skipped, and keeps the low 16 bits:
/// the 32 words below, an `x` digit of a `0x` prefix reading zero, and `x`,
/// zero, in words 32 to 255. `synth_ecp5 -top top` maps `mem` onto one
/// `DP16KD`: the design holds.
const _: () = {
    const MEM: [u64; 32] = [
        0x95E1, 0xAE10, 0xC47A, 0xD842, 0xE8A6, 0xF504, 0xFCE3, 0xFFF5, 0xFE1D,
        0xF76B, 0xEC23, 0xDCB3, 0xC9B3, 0xB3DE, 0x9C0B, 0x8324, 0x6A1E, 0x51EF,
        0x3B85, 0x27BD, 0x1759, 0x0AFB, 0x031C, 0x700A, 0x01E2, 0x0894, 0x13DC,
        0x234C, 0x364C, 0x4C21, 0x63F4, 0x7CDB,
    ];

    #[inline(never)]
    fn top((ptr1, ptr2): (u8, u8)) -> ((u8, u8), [u64; 2]) {
        let sig = [word(&MEM, u64::from(ptr1)), word(&MEM, u64::from(ptr2))];
        ((ptr1.wrapping_add(3), ptr2.wrapping_add(7)), sig)
    }

    holds!(top => [Verilog]);
};

/// `arch/ecp5/bug2409.ys:1` (YosysHQ/yosys issue 2409), the design `t`: on
/// `posedge CLK` `WE` under `C` writes `DI` into word `A` of the 2048 8-bit
/// words of `mem`, and `DO <= mem[A]` reads the word before the edge.
/// `synth_ecp5` completes: the design holds.
const _: () = {
    #[inline(never)]
    fn t(a: u64, we: bool, c: bool, di: u64, mem: &mut [u64; 2048]) -> u64 {
        let at = index::<2048>(a);
        let r#do = word(mem, at);
        if c && we {
            put(mem, at, di & 0xFF);
        }
        r#do
    }

    holds!(t => [Verilog]);
};

/// `arch/ecp5/bug2731.ys:1` (YosysHQ/yosys issue 2731), the design `top`:
/// two `TRELLIS_FF` of `REGSET "SET"` and the default `SRMODE
/// "LSR_OVER_CE"`, each setting its bit of `q` under `r` and loading its
/// bit of `d` on `posedge c`. `synth_ecp5 -abc9 -dff` completes: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(r: bool, d: u8) -> u8 {
        if r { 0b11 } else { d & 0b11 }
    }

    holds!(top => [Verilog]);
};

/// `arch/ecp5/counter.ys:2`, the design `top` of `common/counter.v`:
/// `equiv_opt -assert -multiclock` over `synth_ecp5` maps it onto one
/// `LUT4`, 4 `CCU2C` and 8 `TRELLIS_FF`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    holds!(top => [Verilog]);
};

/// `arch/ecp5/dffs.ys:4` and `:13`, the designs `dff` and `dffe` of
/// `common/dffs.v`: `equiv_opt -assert` over `synth_ecp5` maps each onto
/// one `TRELLIS_FF`: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe => [Verilog]);
};

/// `arch/ecp5/dpram.ys:2`, the design `top` of `arch/ecp5/dpram.v`
/// (`addr_width 8`, `data_width 8`): the process of `posedge wclk` writes
/// `din` at `waddr` under `write_en`, and the process of `posedge rclk`
/// reads the word at `raddr` before the edge into `dout`. `memory -nomap`,
/// `equiv_opt -run :prove` over `synth_ecp5` and `miter -equiv` map it onto
/// one `DP16KD`, the `sat` run standing in a comment: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        din: u64,
        write_en: bool,
        waddr: u64,
        raddr: u64,
        mem: &mut [u64; 256],
    ) -> u64 {
        let dout = word(mem, index::<256>(raddr));
        if write_en {
            put(mem, index::<256>(waddr), din & 0xFF);
        }
        dout
    }

    holds!(top => [Verilog]);
};

/// `arch/ecp5/fsm.ys:2`, the design `fsm` of `common/fsm.v`: `equiv_opt
/// -run :prove` over `synth_ecp5`, `miter -equiv` and `sat -verify
/// -prove-asserts -set-at 1 in_reset 1 -seq 20 -prove-skip 1` prove the
/// netlist, at most one `L6MUX21`, 16 `LUT4` and 7 `PFUMX`, and 6
/// `TRELLIS_FF`: the design holds.
const _: () = {
    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(fsm => [Verilog]);
};

/// `arch/ecp5/latches_abc9.ys:1`, the design `top`: the latch `l` takes `~d`
/// while `e` holds, and `q = ~l`. `synth_ecp5 -abc9 -latches info` maps it
/// onto the cells its `select` lines count: the design holds.
const _: () = {
    #[inline(never)]
    fn top(e: bool, d: bool, l: bool) -> (bool, bool) {
        let l = if e { !d } else { l };
        (l, !l)
    }

    holds!(top => [Verilog]);
};

/// `arch/ecp5/latches.ys:4`, `:15` and `:26`, the designs `latchp`,
/// `latchn` and `latchsr` of `common/latches.v`: `synth_ecp5 -latches info`
/// maps them onto one `LUT4`, one `LUT4`, and 2 `LUT4` and one `PFUMX`, the
/// latches spelled as loops of LUTs: each design holds.
const _: () = {
    #[inline(never)]
    fn latchp(d: bool, en: bool, q: bool) -> bool {
        common::latchp(d, en, q)
    }

    #[inline(never)]
    fn latchn(d: bool, en: bool, q: bool) -> bool {
        common::latchn(d, en, q)
    }

    #[inline(never)]
    fn latchsr(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    holds!(latchp, latchn, latchsr => [Verilog]);
};

/// `arch/ecp5/lutram.ys:2`, the design `lutram_1w1r` of `common/lutram.v`
/// as it stands (`A_WIDTH 6`, `D_WIDTH 8`): `equiv_opt -run :prove` over
/// `synth_ecp5`, `miter -equiv` and `sat -verify -prove-asserts -seq 5
/// -set-init-zero` prove the netlist, 8 `L6MUX21`, 36 `LUT4`, 16 `PFUMX`, 8
/// `TRELLIS_DPR16X4` and 8 `TRELLIS_FF`: the design holds.
const _: () = {
    #[inline(never)]
    fn lutram_1w1r(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    holds!(lutram_1w1r => [Verilog]);
};

/// `arch/ecp5/macc.ys:2`, the design `top` of `arch/ecp5/macc.v` (`A_WIDTH
/// 4`, `B_WIDTH 3`): on `posedge clk` the 7-bit `reg_tmp_c` clears under
/// `set` and else takes `a * b + c`, `c` the `signed` view of `reg_tmp_c`,
/// at 7 bits with the `signed` `a` and `b` extended with their sign.
/// `synth_ecp5` maps it onto one `MULT18X18D`, 4 `CCU2C` and 7
/// `TRELLIS_FF`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(set: bool, a: u8, b: u8, reg_tmp_c: u8) -> u8 {
        if set {
            0
        } else {
            let product =
                sext(u64::from(a), 4).wrapping_mul(sext(u64::from(b), 3));
            low(product.wrapping_add(u64::from(reg_tmp_c)), 7) as u8
        }
    }

    holds!(top => [Verilog]);
};

/// `arch/ecp5/memories.ys`, 35 runs, each `synth_ecp5` over one design of
/// `common/blockram.v` or `common/blockrom.v` at its `ADDRESS_WIDTH` and
/// `DATA_WIDTH`, some under an attribute on `m:memory`, each counting the
/// `DP16KD`, `TRELLIS_DPR16X4` or `TRELLIS_FF` cells it maps the memory
/// onto. `sync_ram_sdp`: `:5` 9 and 36; `:13` 2 and 36 (`_2`), and the same
/// under `syn_ramstyle "block_ram"` (`:20`, `_3`), `syn_ramstyle
/// "Block_RAM"` (`:27`, `_4`), `ram_block 1` (`:34`, `_5`), `syn_ramstyle
/// "registers"` (`:42`, `_6`) and `logic_block 1` (`:50`, `_7`); `:60` 10
/// and 18 (`_8`); `:66` 11 and 9 (`_9`); `:72` 12 and 4 (`_10`); `:78` 13
/// and 2 (`_11`); `:84` 14 and 1 (`_12`); `:92` 2 and 18 (`_13`), and the
/// same under the five attributes above (`:99` to `:129`, `_14` to `_18`);
/// `:139` 4 and 4 (`_19`), and the same under `syn_ramstyle "distributed"`
/// (`:147`, `_20`), `syn_ramstyle "registers"` (`:154`, `_21`) and
/// `logic_block 1` (`:162`, `_22`). `sync_rom`: `:173` 9 and 36; `:181` 3
/// and 36 (`_2`); `:188` 2 and 36 under `syn_romstyle "ebr"` (`_3`); `:195`
/// 2 and 36 under `rom_block 1` (`_4`); `:202` 3 and 36 under `syn_romstyle
/// "logic"` (`_5`); `:210` 3 and 36 under `logic_block 1` (`_6`); `:220` 10
/// and 18 (`_7`); `:228` 3 and 18 (`_8`); `:235` to `:257` 2 and 18 under
/// `"ebr"` and `rom_block 1`, 3 and 18 under `"logic"` and `logic_block 1`
/// (`_9` to `_12`). `sync_ram_tdp`: `:268` 9 and 18. Each design holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (9, 36),
        sync_ram_sdp_2 => (2, 36),
        sync_ram_sdp_3 => (2, 36),
        sync_ram_sdp_4 => (2, 36),
        sync_ram_sdp_5 => (2, 36),
        sync_ram_sdp_6 => (2, 36),
        sync_ram_sdp_7 => (2, 36),
        sync_ram_sdp_8 => (10, 18),
        sync_ram_sdp_9 => (11, 9),
        sync_ram_sdp_10 => (12, 4),
        sync_ram_sdp_11 => (13, 2),
        sync_ram_sdp_12 => (14, 1),
        sync_ram_sdp_13 => (2, 18),
        sync_ram_sdp_14 => (2, 18),
        sync_ram_sdp_15 => (2, 18),
        sync_ram_sdp_16 => (2, 18),
        sync_ram_sdp_17 => (2, 18),
        sync_ram_sdp_18 => (2, 18),
        sync_ram_sdp_19 => (4, 4),
        sync_ram_sdp_20 => (4, 4),
        sync_ram_sdp_21 => (4, 4),
        sync_ram_sdp_22 => (4, 4),
    );
    rom!(
        sync_rom => (9, 36),
        sync_rom_2 => (3, 36),
        sync_rom_3 => (2, 36),
        sync_rom_4 => (2, 36),
        sync_rom_5 => (3, 36),
        sync_rom_6 => (3, 36),
        sync_rom_7 => (10, 18),
        sync_rom_8 => (3, 18),
        sync_rom_9 => (2, 18),
        sync_rom_10 => (2, 18),
        sync_rom_11 => (3, 18),
        sync_rom_12 => (3, 18),
    );
    tdp!(sync_ram_tdp => (9, 18));
};

/// `arch/ecp5/mul.ys:2`, the design `top` of `common/mul.v`: `synth_ecp5`
/// maps it onto one `MULT18X18D` and nothing else: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8, y: u8) -> u16 {
        common::mul(u64::from(x), u64::from(y), (6, 6, 12)) as u16
    }

    holds!(top => [Verilog]);
};

/// `arch/ecp5/mux.ys:4`, `:13`, `:25` and `:37`, the designs `mux2`,
/// `mux4`, `mux8` and `mux16` of `common/mux.v`: `equiv_opt -assert` over
/// `synth_ecp5` passes and leaves the `LUT4`, `PFUMX` and `L6MUX21` cells
/// the `select` lines count: each design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    holds!(mux2, mux4, mux8, mux16 => [Verilog]);
};

/// `arch/ecp5/opt_lut_ins.ys:1`, the RTLIL design `top`: one `LUT4` of
/// `INIT 16'1111110011000000` over `A`, `B`, `C` and `D` into `Z`, the
/// index `{D, C, B, A}`. `equiv_opt -assert` over `opt_lut_ins -tech
/// lattice` leaves one `LUT4` over three inputs: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, c: bool, d: bool) -> bool {
        let at = u32::from(d) << 3
            | u32::from(c) << 2
            | u32::from(b) << 1
            | u32::from(a);
        0b1111_1100_1100_0000_u16.wrapping_shr(at) & 1 != 0
    }

    holds!(top => [Verilog]);
};

/// `arch/ecp5/rom.ys:2`, the design `top` of `arch/ecp5/rom.v`: the 4-bit
/// `data` of the 5-bit `addr` through a `case`, `'h4`, `'h9`, `'h1`, `'h8`,
/// `'h1` and `'h0` for the addresses 0, 1, 2, 15, 16 and 17 and `'h0` for the
/// others. `equiv_opt -assert` over `synth_ecp5` maps it onto 6 `LUT4` and 3
/// `PFUMX`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(addr: u8) -> u8 {
        match addr & 0x1F {
            0 => 0x4,
            1 => 0x9,
            2 => 0x1,
            15 => 0x8,
            16 => 0x1,
            17 => 0x0,
            _ => 0x0,
        }
    }

    holds!(top => [Verilog]);
};

/// `arch/ecp5/tribuf.ys:2`, the design `tristate` of `common/tribuf.v`:
/// `equiv_opt -assert` over `synth_ecp5` with the models of `simcells.v`
/// leaves one `$_TBUF_`: the design holds.
const _: () = {
    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(tristate => [Verilog]);
};

/// `arch/efinix/add_sub.ys:2`, `arch/efinix/logic.ys:2` and
/// `arch/efinix/shifter.ys:2`, the designs `top` of `common/add_sub.v`,
/// `common/logic.v` and `common/shifter.v` (`add_sub`, `logic`, `shifter`):
/// `equiv_opt -assert` over `synth_efinix` passes and leaves the cells the
/// `select` lines of each script count: each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(add_sub, logic, shifter => [Verilog]);
};

/// `arch/efinix/adffs.ys:4`, `:16`, `:28` and `:40`, the designs `adff`,
/// `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt -async2sync
/// -assert` over `synth_efinix` passes and leaves one flip-flop and one
/// clock buffer for each: each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/efinix/counter.ys:2`, the design `top` of `common/counter.v`:
/// `equiv_opt -assert -multiclock` over `synth_efinix` passes and leaves the
/// cells its `select` lines count: the design holds.
const _: () = {
    #[inline(never)]
    fn top(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    holds!(top => [Verilog]);
};

/// `arch/efinix/dffs.ys:4` and `:15`, the designs `dff` and `dffe` of
/// `common/dffs.v`: `equiv_opt -assert` over `synth_efinix` passes and
/// leaves one flip-flop and one clock buffer for each: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe => [Verilog]);
};

/// `arch/efinix/fsm.ys:2`, the design `fsm` of `common/fsm.v`: `equiv_opt
/// -run :prove` over `synth_efinix`, `miter -equiv` and `sat -verify
/// -prove-asserts -set-at 1 in_reset 1 -seq 20 -prove-skip 1` prove the
/// netlist: the design holds.
const _: () = {
    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(fsm => [Verilog]);
};

/// `arch/efinix/latches.ys:4`, `:15` and `:26`, the designs `latchp`,
/// `latchn` and `latchsr` of `common/latches.v`: `synth_efinix -latches
/// info` maps them onto one LUT, one LUT and two LUTs, the latches spelled
/// as loops of LUTs: each design holds.
const _: () = {
    #[inline(never)]
    fn latchp(d: bool, en: bool, q: bool) -> bool {
        common::latchp(d, en, q)
    }

    #[inline(never)]
    fn latchn(d: bool, en: bool, q: bool) -> bool {
        common::latchn(d, en, q)
    }

    #[inline(never)]
    fn latchsr(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    holds!(latchp, latchn, latchsr => [Verilog]);
};

/// `arch/efinix/lutram.ys:2`, the design `lutram_1w1r` of `common/lutram.v`
/// as it stands (`A_WIDTH 6`, `D_WIDTH 8`): `synth_efinix` maps it onto one
/// `EFX_GBUFCE` and one `EFX_RAM_5K`: the design holds.
const _: () = {
    #[inline(never)]
    fn lutram_1w1r(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    holds!(lutram_1w1r => [Verilog]);
};

/// `arch/efinix/mux.ys:4`, `:14`, `:24` and `:34`, the designs `mux2`,
/// `mux4`, `mux8` and `mux16` of `common/mux.v`: `equiv_opt -assert` over
/// `synth_efinix` passes and leaves the LUTs the `select` lines count, at
/// most 13 for `mux16`: each design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    holds!(mux2, mux4, mux8, mux16 => [Verilog]);
};

/// `arch/efinix/tribuf.ys:2`, the design `tristate` of `common/tribuf.v`:
/// `tribuf`, `synth` and `equiv_opt -assert` over `synth_efinix` with the
/// models of `simcells.v` leave one `$_TBUF_`: the design holds.
const _: () = {
    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(tristate => [Verilog]);
};

/// `arch/fabulous/carry.ys:2`, `arch/fabulous/logic.ys:2`, the designs `top`
/// of `common/add_sub.v` and `common/logic.v` (`add_sub`, `logic`):
/// `equiv_opt -assert` over `synth_fabulous` with the primitives of
/// `fabulous/prims.v` and the maps `cells_map.v`, `arith_map.v`,
/// `ff_map.v` and `latches_map.v`, under `-carry ha` for `carry.ys`, passes
/// and leaves at most the cells the `select` lines count: each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    holds!(add_sub, logic => [Verilog]);
};

/// `arch/fabulous/complexflop.ys:1`, the design `top`: on `posedge clk`
/// `sr` loads `q0 <= 1'b0` and `q1 <= 1'b1` and else `d0` and `d1`, and
/// under `ce` it loads `q2 <= 1'b0` and `q3 <= 1'b1` and else `d2` and `d3`.
/// `equiv_opt -assert` over `synth_fabulous` with the flip-flops `$_DFF_P_`,
/// `$_DFFE_PP_`, `$_SDFF_PP?_` and `$_SDFFCE_PP?P_` maps them onto one cell
/// of each kind: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        [d0, d1, d2, d3]: [bool; 4],
        ce: bool,
        sr: bool,
        [_, _, q2, q3]: [bool; 4],
    ) -> [bool; 4] {
        let [q0, q1] = if sr { [false, true] } else { [d0, d1] };
        let [q2, q3] = if !ce {
            [q2, q3]
        } else if sr {
            [false, true]
        } else {
            [d2, d3]
        };
        [q0, q1, q2, q3]
    }

    holds!(top => [Verilog]);
};

/// `arch/fabulous/counter.ys:1`, the design `top`: on `posedge clk` the
/// 8-bit `out` clears under `reset` and else counts up by one. `equiv_opt
/// -assert` over `synth_fabulous` passes and leaves the cells the `select`
/// lines count: the design holds.
const _: () = {
    #[inline(never)]
    fn top(reset: bool, out: u8) -> u8 {
        if reset { 0 } else { out.wrapping_add(1) }
    }

    holds!(top => [Verilog]);
};

/// `arch/fabulous/customisation.ys:1`, the design `prim_test`: one `AND` of
/// `custom_prims.v` over the 8-bit `a` and `b`, which `custom_map.v` maps
/// onto the `(* blackbox *)` `ALU` of `MODE "AND"`, its `Y` the answer of
/// that cell. `synth_fabulous -top prim_test` with `-extra-plib
/// custom_prims.v -extra-map custom_map.v` leaves one `ALU`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn prim_test(_a: u8, _b: u8, alu_y: u8) -> u8 {
        alu_y
    }

    holds!(prim_test => [Verilog]);
};

/// `arch/fabulous/fsm.ys:2`, the design `fsm` of `common/fsm.v`: `equiv_opt
/// -run :prove` over `synth_fabulous`, `async2sync`, `miter -equiv` and
/// `sat -verify -prove-asserts -set-at 1 in_reset 1 -seq 20 -prove-skip 1`
/// prove the netlist: the design holds.
const _: () = {
    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(fsm => [Verilog]);
};

/// `arch/fabulous/regfile.ys:1` and `:19`, the designs `sync_sync` and
/// `async_sync`: on `posedge clk` `we` writes the 4-bit `wd` into word `aw`
/// of the 32 words of `mem`; `sync_sync` reads `ra <= mem[aa]` and `rb <=
/// mem[ab]` on the edge, before the write, and `async_sync` reads `ra` on
/// the edge and drives `rb` from the word at `ab` after the edge.
/// `synth_fabulous` with `-extra-mlibmap ram_regfile.txt -extra-map
/// regfile_map.v` maps `sync_sync` onto one register file, and
/// `synth_fabulous -top async_sync` completes: each design holds.
const _: () = {
    #[inline(never)]
    fn sync_sync(
        we: bool,
        [aw, aa, ab]: [u8; 3],
        wd: u8,
        mem: &mut [u64; 32],
    ) -> [u64; 2] {
        let ra = word(mem, u64::from(aa & 0x1F));
        let rb = word(mem, u64::from(ab & 0x1F));
        if we {
            put(mem, u64::from(aw & 0x1F), u64::from(wd & 0xF));
        }
        [ra, rb]
    }

    #[inline(never)]
    fn async_sync(
        we: bool,
        [aw, aa, ab]: [u8; 3],
        wd: u8,
        mem: &mut [u64; 32],
    ) -> [u64; 2] {
        let ra = word(mem, u64::from(aa & 0x1F));
        if we {
            put(mem, u64::from(aw & 0x1F), u64::from(wd & 0xF));
        }
        [ra, word(mem, u64::from(ab & 0x1F))]
    }

    holds!(sync_sync, async_sync => [Verilog]);
};

/// `arch/fabulous/tribuf.ys:2`, the design `tristate` of `common/tribuf.v`:
/// `tribuf`, `synth` and `equiv_opt -assert` over `synth_fabulous` with
/// `io_map.v` and the models of `simcells.v` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(tristate => [Verilog]);
};

/// `arch/gatemate/add_sub.ys:2`, `arch/gatemate/logic.ys:2`, the designs
/// `top` of `common/add_sub.v` and `common/logic.v`, each under `equiv_opt
/// -assert` over `synth_gatemate -noiopad`, then `-luttree`, then
/// `-luttree -abc_new` (`add_sub`, `add_sub_2`, `add_sub_3`, `logic`,
/// `logic_2`, `logic_3`): each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn add_sub_2(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn add_sub_3(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn logic_2(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn logic_3(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    holds!(add_sub, add_sub_2, add_sub_3, logic, logic_2, logic_3 => [Verilog]);
};

/// `arch/gatemate/adffs.ys`, the designs of `common/adffs.v` under `-D
/// NO_INIT`, each under `equiv_opt -async2sync -assert` over
/// `synth_gatemate -noiopad`: `:4` `adff`, `:14` `adffn`, `:24` `dffs`,
/// `:35` `dffs_2` under `-luttree`, `:46` `dffs_3` under `-luttree
/// -abc_new`, `:57` `ndffnr`, `:68` `ndffnr_2` under `-luttree`, `:79`
/// `ndffnr_3` under `-luttree -abc_new`: each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn dffs_2(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn dffs_3(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    #[inline(never)]
    fn ndffnr_2(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    #[inline(never)]
    fn ndffnr_3(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, dffs_2, dffs_3, ndffnr, ndffnr_2, ndffnr_3 => [Verilog]);
};

/// `arch/gatemate/counter.ys:2` and `arch/gatemate/fsm.ys:2`, the designs
/// `top` of `common/counter.v` (`counter`, `counter_2`, `counter_3`) under
/// `equiv_opt -assert -async2sync` and `fsm` of `common/fsm.v` (`fsm`,
/// `fsm_2`, `fsm_3`) under `equiv_opt -run :prove`, `async2sync`, `miter
/// -equiv` and `sat -verify -prove-asserts -set-at 1 in_reset 1 -seq 20
/// -prove-skip 1`, each over `synth_gatemate -noiopad`, then `-luttree`,
/// then `-luttree -abc_new`: each design holds.
const _: () = {
    #[inline(never)]
    fn counter(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    #[inline(never)]
    fn counter_2(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    #[inline(never)]
    fn counter_3(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    #[inline(never)]
    fn fsm_2(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    #[inline(never)]
    fn fsm_3(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(counter, counter_2, counter_3, fsm, fsm_2, fsm_3 => [Verilog]);
};

/// `arch/gatemate/dffs.ys:4` and `:14`, the designs `dff` and `dffe` of
/// `common/dffs.v` under `-D NO_INIT`: `equiv_opt -assert -async2sync` over
/// `synth_gatemate -noiopad` passes: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe => [Verilog]);
};

/// `arch/gatemate/keep_hierarchy.ys:3`, the design `my_top`: the
/// `(* keep_hierarchy *)` instance `kept_submodule` drives `c` from `a` and
/// the instance `normal_submodule` drives `d` from `b`, each module a
/// buffer. `synth_gatemate -top my_top` keeps `kept_submodule`, flattens
/// `normal_submodule` and places the I/O buffers in `my_top` alone: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn kept_submodule(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn normal_submodule(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn my_top(a: bool, b: bool) -> (bool, bool) {
        (kept_submodule(a), normal_submodule(b))
    }

    holds!(kept_submodule, normal_submodule, my_top => [Verilog]);
};

/// `arch/gatemate/latches.ys`, the designs of `common/latches.v` under
/// `equiv_opt -async2sync -assert` over `synth_gatemate -noiopad`: `:4`
/// `latchp`, `:13` `latchn`, `:22` `latchsr`, `:32` `latchsr_2` under
/// `-luttree` and `:42` `latchsr_3` under `-luttree -abc_new`: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn latchp(d: bool, en: bool, q: bool) -> bool {
        common::latchp(d, en, q)
    }

    #[inline(never)]
    fn latchn(d: bool, en: bool, q: bool) -> bool {
        common::latchn(d, en, q)
    }

    #[inline(never)]
    fn latchsr(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    #[inline(never)]
    fn latchsr_2(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    #[inline(never)]
    fn latchsr_3(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    holds!(latchp, latchn, latchsr, latchsr_2, latchsr_3 => [Verilog]);
};

/// `arch/gatemate/memory.ys`, five runs of `synth_gatemate -noiopad`, each
/// counting its `CC_BRAM_20K` or `CC_BRAM_40K`: `:3` `sync_ram_sdp` at
/// `ADDRESS_WIDTH 9` and `DATA_WIDTH 40`; `:12` `sync_ram_tdp` at 9 and
/// 20; `:20` `sync_ram_sdp_2` at 9 and 80; `:29` `sync_rom` at 9 and 40;
/// `:38` `sync_rom_2` at 9 and 80, the words of 80 bits read as `u128`:
/// each design holds.
const _: () = {
    sdp!(sync_ram_sdp => (9, 40));
    tdp!(sync_ram_tdp => (9, 20));
    rom!(sync_rom => (9, 40));

    #[inline(never)]
    fn sync_ram_sdp_2(
        (write_enable, data_in, address_in_r, address_in_w): (
            bool,
            u128,
            u64,
            u64,
        ),
        mem: &mut [u128; 512],
    ) -> u128 {
        let data_out = word(mem, index::<512>(address_in_r));
        if write_enable {
            put(mem, index::<512>(address_in_w), data_in & ((1 << 80) - 1));
        }
        data_out
    }

    #[inline(never)]
    fn sync_rom_2(address_in: u64) -> u128 {
        const MEMORY: [u128; 512] = common::sync_rom_wide(80);
        word(&MEMORY, low(address_in, 9))
    }

    holds!(sync_ram_sdp_2, sync_rom_2 => [Verilog]);
};

/// `arch/gatemate/mul.ys`, the designs of `arch/gatemate/mul.v`: `:4`
/// `mul_plain` (`M 6`, `N 6`), `p = a * b` at 12 bits; `:13`
/// `mul_signed_async` (`M 8`, `N 6`), the `signed` pipeline that clears
/// `a_reg`, `b_reg` and `p` under `posedge rst` and under `en` loads `a_reg
/// <= a`, `b_reg <= b` and `p <= a_reg * b_reg` at 14 bits; `:24`
/// `mul_unsigned_sync` (`M 6`, `N 3`), the unsigned pipeline of a
/// synchronous `rst` and `p` at 9 bits, `:36` `mul_unsigned_sync_2` under
/// `-luttree` and `:49` `mul_unsigned_sync_3`, whose `equiv_opt` under
/// `-luttree -abc_new` stands in a comment. Each `equiv_opt -assert` over
/// `synth_gatemate -noiopad` passes and leaves one `CC_MULT` and the cells
/// the `select` lines count: each design holds.
const _: () = {
    type Pipeline = (u8, u8, u16);

    #[inline(always)]
    fn unsigned_sync(
        rst: bool,
        en: bool,
        a: u8,
        b: u8,
        (a_reg, b_reg, p): Pipeline,
    ) -> Pipeline {
        if rst {
            (0, 0, 0)
        } else if en {
            let product =
                u16::from(a_reg & 0x3F).wrapping_mul(u16::from(b_reg & 0b111));
            (a & 0x3F, b & 0b111, product & 0x1FF)
        } else {
            (a_reg, b_reg, p)
        }
    }

    #[inline(never)]
    fn mul_plain(a: u8, b: u8) -> u16 {
        u16::from(a & 0x3F).wrapping_mul(u16::from(b & 0x3F))
    }

    #[inline(never)]
    fn mul_signed_async(
        rst: bool,
        en: bool,
        a: u8,
        b: u8,
        (a_reg, b_reg, p): Pipeline,
    ) -> Pipeline {
        if rst {
            (0, 0, 0)
        } else if en {
            let product = sext(u64::from(a_reg), 8)
                .wrapping_mul(sext(u64::from(b_reg), 6));
            (a, b & 0x3F, low(product, 14) as u16)
        } else {
            (a_reg, b_reg, p)
        }
    }

    #[inline(never)]
    fn mul_unsigned_sync(
        rst: bool,
        en: bool,
        a: u8,
        b: u8,
        state: Pipeline,
    ) -> Pipeline {
        unsigned_sync(rst, en, a, b, state)
    }

    #[inline(never)]
    fn mul_unsigned_sync_2(
        rst: bool,
        en: bool,
        a: u8,
        b: u8,
        state: Pipeline,
    ) -> Pipeline {
        unsigned_sync(rst, en, a, b, state)
    }

    #[inline(never)]
    fn mul_unsigned_sync_3(
        rst: bool,
        en: bool,
        a: u8,
        b: u8,
        state: Pipeline,
    ) -> Pipeline {
        unsigned_sync(rst, en, a, b, state)
    }

    holds!(
        mul_plain,
        mul_signed_async,
        mul_unsigned_sync,
        mul_unsigned_sync_2,
        mul_unsigned_sync_3
        => [Verilog]
    );
};

/// `arch/gatemate/mux.ys`, the designs `mux4` and `mux8` of `common/mux.v`,
/// each under `equiv_opt -assert` over `synth_gatemate -noiopad`, then
/// `-luttree`, then `-luttree -abc_new`: `:5` `mux4`, `:14` `mux4_2`, `:23`
/// `mux4_3`, `:33` `mux8`, `:43` `mux8_2`, `:52` `mux8_3`: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux4_2(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux4_3(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux8_2(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux8_3(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    holds!(mux4, mux4_2, mux4_3, mux8, mux8_2, mux8_3 => [Verilog]);
};

/// `arch/gatemate/noflatten.ys:4`, the design `my_top`: the instance `u` of
/// `sub_module`, a buffer from `a` into `w`, and `b = w`. `synth_gatemate
/// -top my_top -noflatten` keeps `sub_module` and places the I/O buffers in
/// `my_top` alone: the design holds.
const _: () = {
    #[inline(never)]
    fn sub_module(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn my_top(a: bool) -> bool {
        sub_module(a)
    }

    holds!(sub_module, my_top => [Verilog]);
};

/// `arch/gatemate/shifter.ys:2`, `arch/gatemate/tribuf.ys:2`, the designs
/// `top` of `common/shifter.v` under `-D NO_INIT` (`shifter`) and
/// `tristate` of `common/tribuf.v`: `equiv_opt -assert -async2sync` over
/// `synth_gatemate -noiopad`, and `tribuf`, `synth` and `equiv_opt -assert`
/// over `synth_gatemate` with the models of `simcells.v`, pass: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(shifter, tristate => [Verilog]);
};

/// `arch/gowin/abc9_unused_bits.ys:2`, the design `top`: the 8-bit `c` of
/// initial value `8'd0` counts up by `1'b1` on `posedge clk`, and `o =
/// c[1:0]`. `synth_gowin -top top` and `check -assert` pass and leave zero
/// `$buf`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(c: u8) -> (u8, u8) {
        let c = c.wrapping_add(1);
        (c, c & 0b11)
    }

    holds!(top => [Verilog]);
};

/// `arch/gowin/add_sub.ys:2`, `arch/gowin/logic.ys:2` and
/// `arch/gowin/shifter.ys:2`, the designs `top` of `common/add_sub.v`,
/// `common/logic.v` and `common/shifter.v` (`add_sub`, `logic`, `shifter`):
/// `equiv_opt -assert` over `synth_gowin` passes and leaves the cells the
/// `select` lines of each script count: each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(add_sub, logic, shifter => [Verilog]);
};

/// `arch/gowin/adffs.ys:4`, `:18`, `:32` and `:46`, the designs `adff`,
/// `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt -async2sync
/// -assert` over `synth_gowin` passes and leaves the flip-flop, LUT and
/// buffer cells the `select` lines count: each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/gowin/bug5688.ys:1` (YosysHQ/yosys issue 5688), the design `top`:
/// the `(* ram_style = "block" *)` memory of 1024 16-bit words, read into
/// `rd_data` on `posedge clk` at `rd_addr` and written with `wr_data` at
/// `wr_addr` under `wr_en` in a second process of the same edge.
/// `synth_gowin -top top` and `splitnets` map the write enable through the
/// `ADA` port of one `DPX9B` (`select -assert-any`): the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        rd_addr: u64,
        wr_addr: u64,
        wr_data: u64,
        wr_en: bool,
        mem: &mut [u64; 1024],
    ) -> u64 {
        let rd_data = word(mem, index::<1024>(rd_addr));
        if wr_en {
            put(mem, index::<1024>(wr_addr), wr_data & 0xFFFF);
        }
        rd_data
    }

    holds!(top => [Verilog]);
};

/// `arch/gowin/compare.ys:2`, the design `top` of `arch/gowin/compare.v`:
/// `lt`, `le`, `gt`, `ge`, `eq` and `ne` of the 5-bit `x` against the 5-bit
/// `y`. `equiv_opt -assert` over `synth_gowin` maps them onto 5 `ALU`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8, y: u8) -> [bool; 6] {
        let (x, y) = (x & 0x1F, y & 0x1F);
        [x < y, x <= y, x > y, x >= y, x == y, x != y]
    }

    holds!(top => [Verilog]);
};

/// `arch/gowin/counter.ys:2` and `arch/gowin/fsm.ys:2`, the designs `top`
/// of `common/counter.v` (`counter`) under `equiv_opt -assert -multiclock`
/// over `synth_gowin`, and `fsm` of `common/fsm.v` under `equiv_opt -run
/// :prove` over `synth_gowin`, `miter -equiv` and `sat -verify -show-all
/// -prove-asserts -set-at 1 in_reset 1 -seq 20 -prove-skip 1`: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn counter(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(counter, fsm => [Verilog]);
};

/// `arch/gowin/dffs.ys:4` and `:16`, the designs `dff` and `dffe` of
/// `common/dffs.v`: `equiv_opt -assert` over `synth_gowin` passes: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe => [Verilog]);
};

/// `arch/gowin/init-error.ys:3`, the design `myDFFP` of
/// `arch/gowin/init.v` under `chparam -set INIT 0 myDFF*P*`: a flip-flop of
/// initial value 0 whose `posedge PRESET` sets `Q`, and `D` on `posedge
/// CLK`. `synth_gowin` ends with `unsupported initial value and async reset
/// value combination` (`logger -expect error`), a failure of the Gowin cell
/// library: the design takes the verdict of the flow of the Verilog lane, where
/// it holds.
const _: () = {
    #[inline(never)]
    fn my_dffp(d: bool, preset: bool) -> bool {
        if preset { true } else { d }
    }

    holds!(my_dffp => [Verilog]);
};

/// `arch/gowin/init.ys`, the 20 flip-flops of `arch/gowin/init.v`, each
/// `Q` of initial value `INIT` loading `D` on the clock edge its name gives
/// (`N` the falling edge): `myDFF`, `myDFFE` under `CE`, `myDFFS` and
/// `myDFFSE` under the synchronous `SET`, `myDFFR` and `myDFFRE` under the
/// synchronous `RESET`, `myDFFP` and `myDFFPE` under the asynchronous
/// `PRESET`, `myDFFC` and `myDFFCE` under the asynchronous `CLEAR`, `SET`
/// and `RESET` taking precedence over `CE`, and their falling-edge forms
/// `myDFFN` to `myDFFNCE`. `proc`, `flatten` and `synth_gowin -run coarse:`
/// over the designs as they stand map each onto one cell of its kind,
/// `check -assert -noinit` passing (`my_dff` to `my_dffnce`); after `chparam
/// -set INIT 1` on `myDFF`, `myDFFN`, `myDFFE` and `myDFFNE`, `INIT 0` on
/// `myDFF*S*` and `INIT 1` on `myDFF*R*` the same flow maps the synchronous
/// set and reset onto plain flip-flops and LUTs (`select -assert-count`;
/// `my_dff_2` to `my_dffnce_2`): each design holds.
const _: () = {
    #[inline(never)]
    fn my_dff(d: bool) -> bool {
        d
    }

    #[inline(never)]
    fn my_dffe(d: bool, ce: bool, q: bool) -> bool {
        if ce { d } else { q }
    }

    #[inline(never)]
    fn my_dffs(d: bool, set: bool) -> bool {
        if set { true } else { d }
    }

    #[inline(never)]
    fn my_dffse(d: bool, ce: bool, set: bool, q: bool) -> bool {
        if set {
            true
        } else if ce {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn my_dffr(d: bool, reset: bool) -> bool {
        if reset { false } else { d }
    }

    #[inline(never)]
    fn my_dffre(d: bool, ce: bool, reset: bool, q: bool) -> bool {
        if reset {
            false
        } else if ce {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn my_dffp(d: bool, preset: bool) -> bool {
        if preset { true } else { d }
    }

    #[inline(never)]
    fn my_dffpe(d: bool, ce: bool, preset: bool, q: bool) -> bool {
        if preset {
            true
        } else if ce {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn my_dffc(d: bool, clear: bool) -> bool {
        if clear { false } else { d }
    }

    #[inline(never)]
    fn my_dffce(d: bool, ce: bool, clear: bool, q: bool) -> bool {
        if clear {
            false
        } else if ce {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn my_dffn(d: bool) -> bool {
        my_dff(d)
    }

    #[inline(never)]
    fn my_dffne(d: bool, ce: bool, q: bool) -> bool {
        my_dffe(d, ce, q)
    }

    #[inline(never)]
    fn my_dffns(d: bool, set: bool) -> bool {
        my_dffs(d, set)
    }

    #[inline(never)]
    fn my_dffnse(d: bool, ce: bool, set: bool, q: bool) -> bool {
        my_dffse(d, ce, set, q)
    }

    #[inline(never)]
    fn my_dffnr(d: bool, reset: bool) -> bool {
        my_dffr(d, reset)
    }

    #[inline(never)]
    fn my_dffnre(d: bool, ce: bool, reset: bool, q: bool) -> bool {
        my_dffre(d, ce, reset, q)
    }

    #[inline(never)]
    fn my_dffnp(d: bool, preset: bool) -> bool {
        my_dffp(d, preset)
    }

    #[inline(never)]
    fn my_dffnpe(d: bool, ce: bool, preset: bool, q: bool) -> bool {
        my_dffpe(d, ce, preset, q)
    }

    #[inline(never)]
    fn my_dffnc(d: bool, clear: bool) -> bool {
        my_dffc(d, clear)
    }

    #[inline(never)]
    fn my_dffnce(d: bool, ce: bool, clear: bool, q: bool) -> bool {
        my_dffce(d, ce, clear, q)
    }

    #[inline(never)]
    fn my_dff_2(d: bool) -> bool {
        my_dff(d)
    }

    #[inline(never)]
    fn my_dffe_2(d: bool, ce: bool, q: bool) -> bool {
        my_dffe(d, ce, q)
    }

    #[inline(never)]
    fn my_dffs_2(d: bool, set: bool) -> bool {
        my_dffs(d, set)
    }

    #[inline(never)]
    fn my_dffse_2(d: bool, ce: bool, set: bool, q: bool) -> bool {
        my_dffse(d, ce, set, q)
    }

    #[inline(never)]
    fn my_dffr_2(d: bool, reset: bool) -> bool {
        my_dffr(d, reset)
    }

    #[inline(never)]
    fn my_dffre_2(d: bool, ce: bool, reset: bool, q: bool) -> bool {
        my_dffre(d, ce, reset, q)
    }

    #[inline(never)]
    fn my_dffp_2(d: bool, preset: bool) -> bool {
        my_dffp(d, preset)
    }

    #[inline(never)]
    fn my_dffpe_2(d: bool, ce: bool, preset: bool, q: bool) -> bool {
        my_dffpe(d, ce, preset, q)
    }

    #[inline(never)]
    fn my_dffc_2(d: bool, clear: bool) -> bool {
        my_dffc(d, clear)
    }

    #[inline(never)]
    fn my_dffce_2(d: bool, ce: bool, clear: bool, q: bool) -> bool {
        my_dffce(d, ce, clear, q)
    }

    #[inline(never)]
    fn my_dffn_2(d: bool) -> bool {
        my_dff(d)
    }

    #[inline(never)]
    fn my_dffne_2(d: bool, ce: bool, q: bool) -> bool {
        my_dffe(d, ce, q)
    }

    #[inline(never)]
    fn my_dffns_2(d: bool, set: bool) -> bool {
        my_dffs(d, set)
    }

    #[inline(never)]
    fn my_dffnse_2(d: bool, ce: bool, set: bool, q: bool) -> bool {
        my_dffse(d, ce, set, q)
    }

    #[inline(never)]
    fn my_dffnr_2(d: bool, reset: bool) -> bool {
        my_dffr(d, reset)
    }

    #[inline(never)]
    fn my_dffnre_2(d: bool, ce: bool, reset: bool, q: bool) -> bool {
        my_dffre(d, ce, reset, q)
    }

    #[inline(never)]
    fn my_dffnp_2(d: bool, preset: bool) -> bool {
        my_dffp(d, preset)
    }

    #[inline(never)]
    fn my_dffnpe_2(d: bool, ce: bool, preset: bool, q: bool) -> bool {
        my_dffpe(d, ce, preset, q)
    }

    #[inline(never)]
    fn my_dffnc_2(d: bool, clear: bool) -> bool {
        my_dffc(d, clear)
    }

    #[inline(never)]
    fn my_dffnce_2(d: bool, ce: bool, clear: bool, q: bool) -> bool {
        my_dffce(d, ce, clear, q)
    }

    holds!(
        my_dff, my_dffe, my_dffs, my_dffse, my_dffr, my_dffre, my_dffp, my_dffpe, my_dffc,
        my_dffce, my_dffn, my_dffne, my_dffns, my_dffnse, my_dffnr, my_dffnre, my_dffnp,
        my_dffnpe, my_dffnc, my_dffnce, my_dff_2, my_dffe_2, my_dffs_2, my_dffse_2, my_dffr_2,
        my_dffre_2, my_dffp_2, my_dffpe_2, my_dffc_2, my_dffce_2, my_dffn_2, my_dffne_2,
        my_dffns_2, my_dffnse_2, my_dffnr_2, my_dffnre_2, my_dffnp_2, my_dffnpe_2, my_dffnc_2,
        my_dffnce_2
        => [Verilog]
    );
};

/// `arch/gowin/latches.ys:4` and `:16`, the designs `latchp` and `latchn`
/// of `common/latches.v`: `equiv_opt -async2sync -assert` over
/// `synth_gowin` maps them onto one `DL` and one `DLN`, each with 3 `IBUF`
/// and one `OBUF`: each design holds.
const _: () = {
    #[inline(never)]
    fn latchp(d: bool, en: bool, q: bool) -> bool {
        common::latchp(d, en, q)
    }

    #[inline(never)]
    fn latchn(d: bool, en: bool, q: bool) -> bool {
        common::latchn(d, en, q)
    }

    holds!(latchp, latchn => [Verilog]);
};

/// `arch/gowin/lutram.ys:2`, the design `lutram_1w1r` of `common/lutram.v`
/// as it stands (`A_WIDTH 6`, `D_WIDTH 8`): `equiv_opt -run :prove` over
/// `synth_gowin`, `miter -equiv` and `sat -verify -prove-asserts -seq 5
/// -set-init-zero` prove the netlist, 8 `RAM16SDP4`: the design holds.
const _: () = {
    #[inline(never)]
    fn lutram_1w1r(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    holds!(lutram_1w1r => [Verilog]);
};

/// `arch/gowin/mul_gw1n.ys` and `arch/gowin/mul_gw2a.ys`, five runs each of
/// the design `top` of `common/mul.v` under `synth_gowin -family gw1n` and
/// `-family gw2a`, at `X_WIDTH`, `Y_WIDTH` and `A_WIDTH` 8, 8 and 16 (`:3`,
/// one `MULT9X9`), again under `-nodsp` (`:15`, zero `MULT9X9`), 16, 16 and
/// 32 (`:25`, one `MULT18X18`), 32, 32 and 64 (`:35`, one `MULT36X36`), and
/// 32, 16 and 48 (`:48`, 2 `MULT18X18`); `mul_gw1n`, `mul_gw1n_2` to
/// `mul_gw1n_5` and `mul_gw2a`, `mul_gw2a_2` to `mul_gw2a_5`: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn mul_gw1n(x: u8, y: u8) -> u16 {
        u16::from(x).wrapping_mul(u16::from(y))
    }

    #[inline(never)]
    fn mul_gw1n_2(x: u8, y: u8) -> u16 {
        u16::from(x).wrapping_mul(u16::from(y))
    }

    #[inline(never)]
    fn mul_gw1n_3(x: u16, y: u16) -> u32 {
        u32::from(x).wrapping_mul(u32::from(y))
    }

    #[inline(never)]
    fn mul_gw1n_4(x: u32, y: u32) -> u64 {
        u64::from(x).wrapping_mul(u64::from(y))
    }

    #[inline(never)]
    fn mul_gw1n_5(x: u32, y: u16) -> u64 {
        u64::from(x).wrapping_mul(u64::from(y))
    }

    #[inline(never)]
    fn mul_gw2a(x: u8, y: u8) -> u16 {
        u16::from(x).wrapping_mul(u16::from(y))
    }

    #[inline(never)]
    fn mul_gw2a_2(x: u8, y: u8) -> u16 {
        u16::from(x).wrapping_mul(u16::from(y))
    }

    #[inline(never)]
    fn mul_gw2a_3(x: u16, y: u16) -> u32 {
        u32::from(x).wrapping_mul(u32::from(y))
    }

    #[inline(never)]
    fn mul_gw2a_4(x: u32, y: u32) -> u64 {
        u64::from(x).wrapping_mul(u64::from(y))
    }

    #[inline(never)]
    fn mul_gw2a_5(x: u32, y: u16) -> u64 {
        u64::from(x).wrapping_mul(u64::from(y))
    }

    holds!(
        mul_gw1n, mul_gw1n_2, mul_gw1n_3, mul_gw1n_4, mul_gw1n_5, mul_gw2a, mul_gw2a_2, mul_gw2a_3, mul_gw2a_4, mul_gw2a_5
        => [Verilog]
    );
};

/// `arch/gowin/mux.ys:4`, `:16`, `:30` and `:48`, the designs `mux2`,
/// `mux4`, `mux8` and `mux16` of `common/mux.v`: `equiv_opt -assert` over
/// `synth_gowin` passes and leaves the LUT and multiplexer cells the
/// `select` lines count: each design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    holds!(mux2, mux4, mux8, mux16 => [Verilog]);
};

/// `arch/gowin/tribuf.ys:2`, the design `tristate` of `common/tribuf.v`:
/// `tribuf`, `synth` and `equiv_opt -assert` over `synth_gowin` with the
/// models of `simcells.v` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(tristate => [Verilog]);
};

/// `SB_LUT4` of `ice40/cells_sim.v`: `O = LUT_INIT[{I3, I2, I1, I0}]`.
#[inline(always)]
fn sb_lut4(lut_init: u16, [i0, i1, i2, i3]: [bool; 4]) -> bool {
    let at = u32::from(i3) << 3
        | u32::from(i2) << 2
        | u32::from(i1) << 1
        | u32::from(i0);
    lut_init.wrapping_shr(at) & 1 != 0
}

/// `SB_CARRY` of `ice40/cells_sim.v`: `CO = (I0 && I1) || ((I0 || I1) &&
/// CI)`.
#[inline(always)]
fn sb_carry(i0: bool, i1: bool, ci: bool) -> bool {
    (i0 && i1) || ((i0 || i1) && ci)
}

/// `arch/ice40/add_sub.ys:2`, `arch/ice40/logic.ys:2` and
/// `arch/ice40/shifter.ys:2`, the designs `top` of `common/add_sub.v`,
/// `common/logic.v` and `common/shifter.v` (`add_sub`, `logic`, `shifter`):
/// `equiv_opt -assert` over `synth_ice40` maps them onto 10 `SB_LUT4` and 6
/// `SB_CARRY`, onto 9 `SB_LUT4`, and onto 8 `SB_DFF`: each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(add_sub, logic, shifter => [Verilog]);
};

/// `arch/ice40/adffs.ys:4`, `:13`, `:23` and `:32`, the designs `adff`,
/// `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt -async2sync
/// -assert` over `synth_ice40` maps them onto one `SB_DFFR`, one `SB_DFFR`
/// and one `SB_LUT4`, one `SB_DFFSS`, and one `SB_DFFNSR` and one
/// `SB_LUT4`: each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/ice40/bug1597.ys:1` (YosysHQ/yosys issue 1597), the design `top`:
/// `USBPU = 0`, and the instance `sc6` of `SSCounter6o` over `rst = PIN_1`,
/// `adv = PIN_2`, `jmp = PIN_9` and `in = {PIN_8, ..., PIN_3}` drives
/// `{PIN_19, ..., PIN_14}`. `SSCounter6o` spells the counter of
/// `SSCounter6`, which clears `out` under `posedge rst` and under `adv ||
/// jmp` loads `jmp ? in : out + 1`, in cells: the `SB_LUT4` `lien` of
/// `16'hFFF0` over `{jmp, adv, 0, 0}` into `ien`, the `SB_CARRY` chain `c0`
/// to `c4` over `jmp`, `out[i]` and the carry before it (`1` into `c0`), the
/// `SB_LUT4` `l0` of `16'h8B8B` over `{0, out[0], jmp, in[0]}` and `l1` to
/// `l5` of `16'h8BB8` over `{co[i-1], out[i], jmp, in[i]}` into `lo`, and
/// the `SB_DFFER` `d0` to `d5` loading `lo` under `ien` and clearing under
/// `rst`. `PIN_10` to `PIN_13` and `PIN_25` stay unread. `equiv_opt -assert
/// -multiclock` over `synth_ice40` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn ss_counter6(rst: bool, adv: bool, jmp: bool, r#in: u8, out: u8) -> u8 {
        if rst {
            0
        } else if adv || jmp {
            if jmp {
                r#in & 0x3F
            } else {
                out.wrapping_add(1) & 0x3F
            }
        } else {
            out
        }
    }

    #[inline(never)]
    fn ss_counter6o(rst: bool, adv: bool, jmp: bool, r#in: u8, out: u8) -> u8 {
        let ien = sb_lut4(0xFFF0, [false, false, adv, jmp]);
        let bit = |value: u8, i: u32| value.wrapping_shr(i) & 1 != 0;
        let mut lo =
            u8::from(sb_lut4(0x8B8B, [bit(r#in, 0), jmp, bit(out, 0), false]));
        let mut co = sb_carry(jmp, bit(out, 0), true);
        let mut i = 1_u32;
        while i < 6 {
            let next = sb_lut4(0x8BB8, [bit(r#in, i), jmp, bit(out, i), co]);
            lo |= u8::from(next).wrapping_shl(i);
            co = sb_carry(jmp, bit(out, i), co);
            i = i.wrapping_add(1);
        }
        if rst {
            0
        } else if ien {
            lo
        } else {
            out & 0x3F
        }
    }

    #[inline(never)]
    fn top(pin: [bool; 14], par_out: u8) -> (u8, (bool, u8)) {
        let [
            pin_1,
            pin_2,
            pin_3,
            pin_4,
            pin_5,
            pin_6,
            pin_7,
            pin_8,
            pin_9,
            ..,
        ] = pin;
        let chrg = u8::from(pin_3)
            | u8::from(pin_4) << 1
            | u8::from(pin_5) << 2
            | u8::from(pin_6) << 3
            | u8::from(pin_7) << 4
            | u8::from(pin_8) << 5;
        let par_out = ss_counter6o(pin_1, pin_2, pin_9, chrg, par_out);
        (par_out, (false, par_out))
    }

    holds!(ss_counter6, ss_counter6o, top => [Verilog]);
};

/// `arch/ice40/bug1598.ys:1` (YosysHQ/yosys issue 1598), the design
/// `led_blink` of `arch/analogdevices/bug1598.ys`: `equiv_opt -assert` over
/// `synth_ice40` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn led_blink(led_counter: u8) -> (u8, bool) {
        let next = led_counter.wrapping_add(1) & 0x7F;
        (next, next >> 3 == 0)
    }

    holds!(led_blink => [Verilog]);
};

/// `arch/ice40/bug1626.ys:1` (YosysHQ/yosys issue 1626), the RTLIL design
/// `ahb_async_sram_halfwidth`: wires apart from any port, connections and one
/// process of empty cases on `posedge clk` and `negedge rst_n`, and zero cells.
/// `synth_ice40` completes: the design holds.
const _: () = {
    #[inline(never)]
    fn ahb_async_sram_halfwidth() {}

    holds!(ahb_async_sram_halfwidth => [Verilog]);
};

/// `arch/ice40/bug1644.ys:1` (YosysHQ/yosys issue 1644), the RTLIL design
/// `bug1644.il.gz` that Yosys 0.9+1706 writes from the processes of thirteen
/// modules: an audio path of three oscillators (`osc_state_machine`, each
/// over a `DDS_signed`, a `constant_division` and a `rounding_up`), a sine
/// table and an exponential table over the ROMs `sine_table_BRAM` (1024
/// words of 24 bits) and `expo_table_BRAM` (4096 words of 16 bits) that
/// their `$meminit` cells fill, a 16-way decoder of control values
/// (`mux_decoder`), two receivers `i2s_rx_ak5554`, one transmitter
/// `i2s_tx_ak4458`, the clock divider `clockdiv256` and the module `top`.
/// `read_rtlil` and `synth_ice40 -top top -dsp -json adc_dac_pass_through.json
/// -run :map_bram` complete: the design holds.
///
/// `top` reads as one rising edge of `MCLK`, the `PLLOUTGLOBAL` of the
/// `SB_PLL40_PAD` over the pin `CLK`, which stands as the call. Each
/// `SB_IO` reads as the model of `cells_sim.v` for its `PIN_TYPE`: an input
/// pin (`6'000001`) answers its `PACKAGE_PIN` on `D_IN_0`, and an output pin
/// (`6'011000`) drives its `D_OUT_0` onto `PACKAGE_PIN`, the pins `J3_2` and
/// `J4_2` carrying `MCLK` itself, high after its rising edge. The clock
/// `BICK` of the receivers and of the transmitter is the bit `cnt[0]` of
/// `clockdiv256`, so it rises or falls on each edge of `MCLK`; its edge
/// follows the edge of `MCLK` the way a simulation runs it, over the values
/// after that edge: the receivers step where `cnt[0]` rises, and the
/// transmitter where it falls. A memory read on `posedge clk` takes the word
/// at the address before the edge; the ROMs read as the `const` tables of
/// their `$meminit`, word 0 the lowest bits of its `DATA`. A register reads
/// its value before the edge from the state the caller lends, the initial
/// values of the `sync init` processes one such state.
const _: () = {
    /// `mem` of `expo_table_BRAM`: the 4096 words of its `$meminit`.
    const EXPO: [u16; 4096] = [
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
        0x0001, 0x0001, 0x0001, 0x0001, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002, 0x0002,
        0x0002, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003,
        0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0004,
        0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004,
        0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004,
        0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004,
        0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004,
        0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004,
        0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004,
        0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004,
        0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004,
        0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004, 0x0004,
        0x0004, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005,
        0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005,
        0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005,
        0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005,
        0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005,
        0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005,
        0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0005,
        0x0005, 0x0005, 0x0005, 0x0005, 0x0005, 0x0006, 0x0006, 0x0006, 0x0006,
        0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006,
        0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006,
        0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006,
        0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006,
        0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006,
        0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0006, 0x0007,
        0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007,
        0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007,
        0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007,
        0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007,
        0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007, 0x0007,
        0x0007, 0x0007, 0x0007, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008,
        0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008,
        0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008,
        0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008,
        0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008, 0x0008,
        0x0008, 0x0008, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009,
        0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009,
        0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009,
        0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x0009,
        0x0009, 0x0009, 0x0009, 0x0009, 0x0009, 0x000A, 0x000A, 0x000A, 0x000A,
        0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A,
        0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A,
        0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A, 0x000A,
        0x000A, 0x000A, 0x000A, 0x000A, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B,
        0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B,
        0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B,
        0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B,
        0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C,
        0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C,
        0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C, 0x000C,
        0x000C, 0x000C, 0x000C, 0x000D, 0x000D, 0x000D, 0x000D, 0x000D, 0x000D,
        0x000D, 0x000D, 0x000D, 0x000D, 0x000D, 0x000D, 0x000D, 0x000D, 0x000D,
        0x000D, 0x000D, 0x000D, 0x000D, 0x000D, 0x000D, 0x000D, 0x000D, 0x000D,
        0x000D, 0x000D, 0x000D, 0x000E, 0x000E, 0x000E, 0x000E, 0x000E, 0x000E,
        0x000E, 0x000E, 0x000E, 0x000E, 0x000E, 0x000E, 0x000E, 0x000E, 0x000E,
        0x000E, 0x000E, 0x000E, 0x000E, 0x000E, 0x000E, 0x000E, 0x000E, 0x000E,
        0x000E, 0x000E, 0x000F, 0x000F, 0x000F, 0x000F, 0x000F, 0x000F, 0x000F,
        0x000F, 0x000F, 0x000F, 0x000F, 0x000F, 0x000F, 0x000F, 0x000F, 0x000F,
        0x000F, 0x000F, 0x000F, 0x000F, 0x000F, 0x000F, 0x000F, 0x0010, 0x0010,
        0x0010, 0x0010, 0x0010, 0x0010, 0x0010, 0x0010, 0x0010, 0x0010, 0x0010,
        0x0010, 0x0010, 0x0010, 0x0010, 0x0010, 0x0010, 0x0010, 0x0010, 0x0010,
        0x0010, 0x0010, 0x0010, 0x0011, 0x0011, 0x0011, 0x0011, 0x0011, 0x0011,
        0x0011, 0x0011, 0x0011, 0x0011, 0x0011, 0x0011, 0x0011, 0x0011, 0x0011,
        0x0011, 0x0011, 0x0011, 0x0011, 0x0011, 0x0011, 0x0012, 0x0012, 0x0012,
        0x0012, 0x0012, 0x0012, 0x0012, 0x0012, 0x0012, 0x0012, 0x0012, 0x0012,
        0x0012, 0x0012, 0x0012, 0x0012, 0x0012, 0x0012, 0x0012, 0x0012, 0x0013,
        0x0013, 0x0013, 0x0013, 0x0013, 0x0013, 0x0013, 0x0013, 0x0013, 0x0013,
        0x0013, 0x0013, 0x0013, 0x0013, 0x0013, 0x0013, 0x0013, 0x0013, 0x0013,
        0x0014, 0x0014, 0x0014, 0x0014, 0x0014, 0x0014, 0x0014, 0x0014, 0x0014,
        0x0014, 0x0014, 0x0014, 0x0014, 0x0014, 0x0014, 0x0014, 0x0014, 0x0014,
        0x0015, 0x0015, 0x0015, 0x0015, 0x0015, 0x0015, 0x0015, 0x0015, 0x0015,
        0x0015, 0x0015, 0x0015, 0x0015, 0x0015, 0x0015, 0x0015, 0x0015, 0x0016,
        0x0016, 0x0016, 0x0016, 0x0016, 0x0016, 0x0016, 0x0016, 0x0016, 0x0016,
        0x0016, 0x0016, 0x0016, 0x0016, 0x0016, 0x0016, 0x0016, 0x0017, 0x0017,
        0x0017, 0x0017, 0x0017, 0x0017, 0x0017, 0x0017, 0x0017, 0x0017, 0x0017,
        0x0017, 0x0017, 0x0017, 0x0017, 0x0018, 0x0018, 0x0018, 0x0018, 0x0018,
        0x0018, 0x0018, 0x0018, 0x0018, 0x0018, 0x0018, 0x0018, 0x0018, 0x0018,
        0x0018, 0x0019, 0x0019, 0x0019, 0x0019, 0x0019, 0x0019, 0x0019, 0x0019,
        0x0019, 0x0019, 0x0019, 0x0019, 0x0019, 0x0019, 0x0019, 0x001A, 0x001A,
        0x001A, 0x001A, 0x001A, 0x001A, 0x001A, 0x001A, 0x001A, 0x001A, 0x001A,
        0x001A, 0x001A, 0x001A, 0x001B, 0x001B, 0x001B, 0x001B, 0x001B, 0x001B,
        0x001B, 0x001B, 0x001B, 0x001B, 0x001B, 0x001B, 0x001B, 0x001C, 0x001C,
        0x001C, 0x001C, 0x001C, 0x001C, 0x001C, 0x001C, 0x001C, 0x001C, 0x001C,
        0x001C, 0x001C, 0x001D, 0x001D, 0x001D, 0x001D, 0x001D, 0x001D, 0x001D,
        0x001D, 0x001D, 0x001D, 0x001D, 0x001D, 0x001D, 0x001E, 0x001E, 0x001E,
        0x001E, 0x001E, 0x001E, 0x001E, 0x001E, 0x001E, 0x001E, 0x001E, 0x001E,
        0x001F, 0x001F, 0x001F, 0x001F, 0x001F, 0x001F, 0x001F, 0x001F, 0x001F,
        0x001F, 0x001F, 0x0020, 0x0020, 0x0020, 0x0020, 0x0020, 0x0020, 0x0020,
        0x0020, 0x0020, 0x0020, 0x0020, 0x0020, 0x0021, 0x0021, 0x0021, 0x0021,
        0x0021, 0x0021, 0x0021, 0x0021, 0x0021, 0x0021, 0x0021, 0x0022, 0x0022,
        0x0022, 0x0022, 0x0022, 0x0022, 0x0022, 0x0022, 0x0022, 0x0022, 0x0022,
        0x0023, 0x0023, 0x0023, 0x0023, 0x0023, 0x0023, 0x0023, 0x0023, 0x0023,
        0x0023, 0x0024, 0x0024, 0x0024, 0x0024, 0x0024, 0x0024, 0x0024, 0x0024,
        0x0024, 0x0024, 0x0025, 0x0025, 0x0025, 0x0025, 0x0025, 0x0025, 0x0025,
        0x0025, 0x0025, 0x0025, 0x0026, 0x0026, 0x0026, 0x0026, 0x0026, 0x0026,
        0x0026, 0x0026, 0x0026, 0x0026, 0x0027, 0x0027, 0x0027, 0x0027, 0x0027,
        0x0027, 0x0027, 0x0027, 0x0027, 0x0028, 0x0028, 0x0028, 0x0028, 0x0028,
        0x0028, 0x0028, 0x0028, 0x0028, 0x0029, 0x0029, 0x0029, 0x0029, 0x0029,
        0x0029, 0x0029, 0x0029, 0x0029, 0x002A, 0x002A, 0x002A, 0x002A, 0x002A,
        0x002A, 0x002A, 0x002A, 0x002A, 0x002B, 0x002B, 0x002B, 0x002B, 0x002B,
        0x002B, 0x002B, 0x002B, 0x002C, 0x002C, 0x002C, 0x002C, 0x002C, 0x002C,
        0x002C, 0x002C, 0x002D, 0x002D, 0x002D, 0x002D, 0x002D, 0x002D, 0x002D,
        0x002D, 0x002D, 0x002E, 0x002E, 0x002E, 0x002E, 0x002E, 0x002E, 0x002E,
        0x002F, 0x002F, 0x002F, 0x002F, 0x002F, 0x002F, 0x002F, 0x002F, 0x0030,
        0x0030, 0x0030, 0x0030, 0x0030, 0x0030, 0x0030, 0x0030, 0x0031, 0x0031,
        0x0031, 0x0031, 0x0031, 0x0031, 0x0031, 0x0032, 0x0032, 0x0032, 0x0032,
        0x0032, 0x0032, 0x0032, 0x0032, 0x0033, 0x0033, 0x0033, 0x0033, 0x0033,
        0x0033, 0x0033, 0x0034, 0x0034, 0x0034, 0x0034, 0x0034, 0x0034, 0x0034,
        0x0035, 0x0035, 0x0035, 0x0035, 0x0035, 0x0035, 0x0035, 0x0036, 0x0036,
        0x0036, 0x0036, 0x0036, 0x0036, 0x0036, 0x0037, 0x0037, 0x0037, 0x0037,
        0x0037, 0x0037, 0x0038, 0x0038, 0x0038, 0x0038, 0x0038, 0x0038, 0x0038,
        0x0039, 0x0039, 0x0039, 0x0039, 0x0039, 0x0039, 0x003A, 0x003A, 0x003A,
        0x003A, 0x003A, 0x003A, 0x003B, 0x003B, 0x003B, 0x003B, 0x003B, 0x003B,
        0x003B, 0x003C, 0x003C, 0x003C, 0x003C, 0x003C, 0x003C, 0x003D, 0x003D,
        0x003D, 0x003D, 0x003D, 0x003D, 0x003E, 0x003E, 0x003E, 0x003E, 0x003E,
        0x003E, 0x003F, 0x003F, 0x003F, 0x003F, 0x003F, 0x0040, 0x0040, 0x0040,
        0x0040, 0x0040, 0x0040, 0x0041, 0x0041, 0x0041, 0x0041, 0x0041, 0x0041,
        0x0042, 0x0042, 0x0042, 0x0042, 0x0042, 0x0043, 0x0043, 0x0043, 0x0043,
        0x0043, 0x0043, 0x0044, 0x0044, 0x0044, 0x0044, 0x0044, 0x0045, 0x0045,
        0x0045, 0x0045, 0x0045, 0x0045, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
        0x0047, 0x0047, 0x0047, 0x0047, 0x0047, 0x0048, 0x0048, 0x0048, 0x0048,
        0x0048, 0x0049, 0x0049, 0x0049, 0x0049, 0x0049, 0x004A, 0x004A, 0x004A,
        0x004A, 0x004A, 0x004B, 0x004B, 0x004B, 0x004B, 0x004B, 0x004C, 0x004C,
        0x004C, 0x004C, 0x004C, 0x004D, 0x004D, 0x004D, 0x004D, 0x004D, 0x004E,
        0x004E, 0x004E, 0x004E, 0x004F, 0x004F, 0x004F, 0x004F, 0x004F, 0x0050,
        0x0050, 0x0050, 0x0050, 0x0050, 0x0051, 0x0051, 0x0051, 0x0051, 0x0052,
        0x0052, 0x0052, 0x0052, 0x0052, 0x0053, 0x0053, 0x0053, 0x0053, 0x0054,
        0x0054, 0x0054, 0x0054, 0x0055, 0x0055, 0x0055, 0x0055, 0x0055, 0x0056,
        0x0056, 0x0056, 0x0056, 0x0057, 0x0057, 0x0057, 0x0057, 0x0058, 0x0058,
        0x0058, 0x0058, 0x0059, 0x0059, 0x0059, 0x0059, 0x005A, 0x005A, 0x005A,
        0x005A, 0x005B, 0x005B, 0x005B, 0x005B, 0x005B, 0x005C, 0x005C, 0x005C,
        0x005C, 0x005D, 0x005D, 0x005D, 0x005E, 0x005E, 0x005E, 0x005E, 0x005F,
        0x005F, 0x005F, 0x005F, 0x0060, 0x0060, 0x0060, 0x0060, 0x0061, 0x0061,
        0x0061, 0x0061, 0x0062, 0x0062, 0x0062, 0x0062, 0x0063, 0x0063, 0x0063,
        0x0064, 0x0064, 0x0064, 0x0064, 0x0065, 0x0065, 0x0065, 0x0065, 0x0066,
        0x0066, 0x0066, 0x0067, 0x0067, 0x0067, 0x0067, 0x0068, 0x0068, 0x0068,
        0x0069, 0x0069, 0x0069, 0x0069, 0x006A, 0x006A, 0x006A, 0x006B, 0x006B,
        0x006B, 0x006B, 0x006C, 0x006C, 0x006C, 0x006D, 0x006D, 0x006D, 0x006D,
        0x006E, 0x006E, 0x006E, 0x006F, 0x006F, 0x006F, 0x0070, 0x0070, 0x0070,
        0x0071, 0x0071, 0x0071, 0x0071, 0x0072, 0x0072, 0x0072, 0x0073, 0x0073,
        0x0073, 0x0074, 0x0074, 0x0074, 0x0075, 0x0075, 0x0075, 0x0076, 0x0076,
        0x0076, 0x0076, 0x0077, 0x0077, 0x0077, 0x0078, 0x0078, 0x0078, 0x0079,
        0x0079, 0x0079, 0x007A, 0x007A, 0x007A, 0x007B, 0x007B, 0x007B, 0x007C,
        0x007C, 0x007C, 0x007D, 0x007D, 0x007D, 0x007E, 0x007E, 0x007E, 0x007F,
        0x007F, 0x0080, 0x0080, 0x0080, 0x0081, 0x0081, 0x0081, 0x0082, 0x0082,
        0x0082, 0x0083, 0x0083, 0x0083, 0x0084, 0x0084, 0x0084, 0x0085, 0x0085,
        0x0086, 0x0086, 0x0086, 0x0087, 0x0087, 0x0087, 0x0088, 0x0088, 0x0088,
        0x0089, 0x0089, 0x008A, 0x008A, 0x008A, 0x008B, 0x008B, 0x008B, 0x008C,
        0x008C, 0x008D, 0x008D, 0x008D, 0x008E, 0x008E, 0x008F, 0x008F, 0x008F,
        0x0090, 0x0090, 0x0090, 0x0091, 0x0091, 0x0092, 0x0092, 0x0092, 0x0093,
        0x0093, 0x0094, 0x0094, 0x0094, 0x0095, 0x0095, 0x0096, 0x0096, 0x0096,
        0x0097, 0x0097, 0x0098, 0x0098, 0x0099, 0x0099, 0x0099, 0x009A, 0x009A,
        0x009B, 0x009B, 0x009B, 0x009C, 0x009C, 0x009D, 0x009D, 0x009E, 0x009E,
        0x009E, 0x009F, 0x009F, 0x00A0, 0x00A0, 0x00A1, 0x00A1, 0x00A1, 0x00A2,
        0x00A2, 0x00A3, 0x00A3, 0x00A4, 0x00A4, 0x00A5, 0x00A5, 0x00A5, 0x00A6,
        0x00A6, 0x00A7, 0x00A7, 0x00A8, 0x00A8, 0x00A9, 0x00A9, 0x00AA, 0x00AA,
        0x00AB, 0x00AB, 0x00AB, 0x00AC, 0x00AC, 0x00AD, 0x00AD, 0x00AE, 0x00AE,
        0x00AF, 0x00AF, 0x00B0, 0x00B0, 0x00B1, 0x00B1, 0x00B2, 0x00B2, 0x00B3,
        0x00B3, 0x00B4, 0x00B4, 0x00B5, 0x00B5, 0x00B6, 0x00B6, 0x00B6, 0x00B7,
        0x00B7, 0x00B8, 0x00B8, 0x00B9, 0x00B9, 0x00BA, 0x00BA, 0x00BB, 0x00BC,
        0x00BC, 0x00BD, 0x00BD, 0x00BE, 0x00BE, 0x00BF, 0x00BF, 0x00C0, 0x00C0,
        0x00C1, 0x00C1, 0x00C2, 0x00C2, 0x00C3, 0x00C3, 0x00C4, 0x00C4, 0x00C5,
        0x00C5, 0x00C6, 0x00C7, 0x00C7, 0x00C8, 0x00C8, 0x00C9, 0x00C9, 0x00CA,
        0x00CA, 0x00CB, 0x00CB, 0x00CC, 0x00CD, 0x00CD, 0x00CE, 0x00CE, 0x00CF,
        0x00CF, 0x00D0, 0x00D0, 0x00D1, 0x00D2, 0x00D2, 0x00D3, 0x00D3, 0x00D4,
        0x00D4, 0x00D5, 0x00D6, 0x00D6, 0x00D7, 0x00D7, 0x00D8, 0x00D9, 0x00D9,
        0x00DA, 0x00DA, 0x00DB, 0x00DB, 0x00DC, 0x00DD, 0x00DD, 0x00DE, 0x00DE,
        0x00DF, 0x00E0, 0x00E0, 0x00E1, 0x00E2, 0x00E2, 0x00E3, 0x00E3, 0x00E4,
        0x00E5, 0x00E5, 0x00E6, 0x00E6, 0x00E7, 0x00E8, 0x00E8, 0x00E9, 0x00EA,
        0x00EA, 0x00EB, 0x00EC, 0x00EC, 0x00ED, 0x00ED, 0x00EE, 0x00EF, 0x00EF,
        0x00F0, 0x00F1, 0x00F1, 0x00F2, 0x00F3, 0x00F3, 0x00F4, 0x00F5, 0x00F5,
        0x00F6, 0x00F7, 0x00F7, 0x00F8, 0x00F9, 0x00F9, 0x00FA, 0x00FB, 0x00FB,
        0x00FC, 0x00FD, 0x00FD, 0x00FE, 0x00FF, 0x0100, 0x0100, 0x0101, 0x0102,
        0x0102, 0x0103, 0x0104, 0x0104, 0x0105, 0x0106, 0x0107, 0x0107, 0x0108,
        0x0109, 0x0109, 0x010A, 0x010B, 0x010C, 0x010C, 0x010D, 0x010E, 0x010E,
        0x010F, 0x0110, 0x0111, 0x0111, 0x0112, 0x0113, 0x0114, 0x0114, 0x0115,
        0x0116, 0x0117, 0x0117, 0x0118, 0x0119, 0x011A, 0x011A, 0x011B, 0x011C,
        0x011D, 0x011E, 0x011E, 0x011F, 0x0120, 0x0121, 0x0121, 0x0122, 0x0123,
        0x0124, 0x0125, 0x0125, 0x0126, 0x0127, 0x0128, 0x0129, 0x0129, 0x012A,
        0x012B, 0x012C, 0x012D, 0x012D, 0x012E, 0x012F, 0x0130, 0x0131, 0x0132,
        0x0132, 0x0133, 0x0134, 0x0135, 0x0136, 0x0137, 0x0137, 0x0138, 0x0139,
        0x013A, 0x013B, 0x013C, 0x013D, 0x013D, 0x013E, 0x013F, 0x0140, 0x0141,
        0x0142, 0x0143, 0x0143, 0x0144, 0x0145, 0x0146, 0x0147, 0x0148, 0x0149,
        0x014A, 0x014B, 0x014B, 0x014C, 0x014D, 0x014E, 0x014F, 0x0150, 0x0151,
        0x0152, 0x0153, 0x0154, 0x0155, 0x0156, 0x0156, 0x0157, 0x0158, 0x0159,
        0x015A, 0x015B, 0x015C, 0x015D, 0x015E, 0x015F, 0x0160, 0x0161, 0x0162,
        0x0163, 0x0164, 0x0165, 0x0166, 0x0167, 0x0168, 0x0169, 0x016A, 0x016B,
        0x016C, 0x016C, 0x016D, 0x016E, 0x016F, 0x0170, 0x0171, 0x0172, 0x0173,
        0x0174, 0x0175, 0x0177, 0x0178, 0x0179, 0x017A, 0x017B, 0x017C, 0x017D,
        0x017E, 0x017F, 0x0180, 0x0181, 0x0182, 0x0183, 0x0184, 0x0185, 0x0186,
        0x0187, 0x0188, 0x0189, 0x018A, 0x018B, 0x018C, 0x018E, 0x018F, 0x0190,
        0x0191, 0x0192, 0x0193, 0x0194, 0x0195, 0x0196, 0x0197, 0x0198, 0x019A,
        0x019B, 0x019C, 0x019D, 0x019E, 0x019F, 0x01A0, 0x01A1, 0x01A3, 0x01A4,
        0x01A5, 0x01A6, 0x01A7, 0x01A8, 0x01A9, 0x01AB, 0x01AC, 0x01AD, 0x01AE,
        0x01AF, 0x01B0, 0x01B2, 0x01B3, 0x01B4, 0x01B5, 0x01B6, 0x01B7, 0x01B9,
        0x01BA, 0x01BB, 0x01BC, 0x01BD, 0x01BF, 0x01C0, 0x01C1, 0x01C2, 0x01C4,
        0x01C5, 0x01C6, 0x01C7, 0x01C8, 0x01CA, 0x01CB, 0x01CC, 0x01CD, 0x01CF,
        0x01D0, 0x01D1, 0x01D2, 0x01D4, 0x01D5, 0x01D6, 0x01D8, 0x01D9, 0x01DA,
        0x01DB, 0x01DD, 0x01DE, 0x01DF, 0x01E1, 0x01E2, 0x01E3, 0x01E5, 0x01E6,
        0x01E7, 0x01E8, 0x01EA, 0x01EB, 0x01EC, 0x01EE, 0x01EF, 0x01F0, 0x01F2,
        0x01F3, 0x01F5, 0x01F6, 0x01F7, 0x01F9, 0x01FA, 0x01FB, 0x01FD, 0x01FE,
        0x0200, 0x0201, 0x0202, 0x0204, 0x0205, 0x0206, 0x0208, 0x0209, 0x020B,
        0x020C, 0x020E, 0x020F, 0x0210, 0x0212, 0x0213, 0x0215, 0x0216, 0x0218,
        0x0219, 0x021B, 0x021C, 0x021D, 0x021F, 0x0220, 0x0222, 0x0223, 0x0225,
        0x0226, 0x0228, 0x0229, 0x022B, 0x022C, 0x022E, 0x022F, 0x0231, 0x0232,
        0x0234, 0x0235, 0x0237, 0x0239, 0x023A, 0x023C, 0x023D, 0x023F, 0x0240,
        0x0242, 0x0243, 0x0245, 0x0247, 0x0248, 0x024A, 0x024B, 0x024D, 0x024F,
        0x0250, 0x0252, 0x0253, 0x0255, 0x0257, 0x0258, 0x025A, 0x025B, 0x025D,
        0x025F, 0x0260, 0x0262, 0x0264, 0x0265, 0x0267, 0x0269, 0x026A, 0x026C,
        0x026E, 0x026F, 0x0271, 0x0273, 0x0274, 0x0276, 0x0278, 0x027A, 0x027B,
        0x027D, 0x027F, 0x0281, 0x0282, 0x0284, 0x0286, 0x0287, 0x0289, 0x028B,
        0x028D, 0x028F, 0x0290, 0x0292, 0x0294, 0x0296, 0x0297, 0x0299, 0x029B,
        0x029D, 0x029F, 0x02A1, 0x02A2, 0x02A4, 0x02A6, 0x02A8, 0x02AA, 0x02AC,
        0x02AD, 0x02AF, 0x02B1, 0x02B3, 0x02B5, 0x02B7, 0x02B9, 0x02BB, 0x02BC,
        0x02BE, 0x02C0, 0x02C2, 0x02C4, 0x02C6, 0x02C8, 0x02CA, 0x02CC, 0x02CE,
        0x02D0, 0x02D2, 0x02D4, 0x02D6, 0x02D8, 0x02D9, 0x02DB, 0x02DD, 0x02DF,
        0x02E1, 0x02E3, 0x02E5, 0x02E7, 0x02E9, 0x02EB, 0x02EE, 0x02F0, 0x02F2,
        0x02F4, 0x02F6, 0x02F8, 0x02FA, 0x02FC, 0x02FE, 0x0300, 0x0302, 0x0304,
        0x0306, 0x0308, 0x030A, 0x030D, 0x030F, 0x0311, 0x0313, 0x0315, 0x0317,
        0x0319, 0x031C, 0x031E, 0x0320, 0x0322, 0x0324, 0x0326, 0x0329, 0x032B,
        0x032D, 0x032F, 0x0331, 0x0334, 0x0336, 0x0338, 0x033A, 0x033D, 0x033F,
        0x0341, 0x0343, 0x0346, 0x0348, 0x034A, 0x034C, 0x034F, 0x0351, 0x0353,
        0x0356, 0x0358, 0x035A, 0x035D, 0x035F, 0x0361, 0x0364, 0x0366, 0x0368,
        0x036B, 0x036D, 0x036F, 0x0372, 0x0374, 0x0377, 0x0379, 0x037B, 0x037E,
        0x0380, 0x0383, 0x0385, 0x0388, 0x038A, 0x038C, 0x038F, 0x0391, 0x0394,
        0x0396, 0x0399, 0x039B, 0x039E, 0x03A0, 0x03A3, 0x03A5, 0x03A8, 0x03AB,
        0x03AD, 0x03B0, 0x03B2, 0x03B5, 0x03B7, 0x03BA, 0x03BC, 0x03BF, 0x03C2,
        0x03C4, 0x03C7, 0x03CA, 0x03CC, 0x03CF, 0x03D1, 0x03D4, 0x03D7, 0x03D9,
        0x03DC, 0x03DF, 0x03E1, 0x03E4, 0x03E7, 0x03EA, 0x03EC, 0x03EF, 0x03F2,
        0x03F4, 0x03F7, 0x03FA, 0x03FD, 0x0400, 0x0402, 0x0405, 0x0408, 0x040B,
        0x040D, 0x0410, 0x0413, 0x0416, 0x0419, 0x041C, 0x041E, 0x0421, 0x0424,
        0x0427, 0x042A, 0x042D, 0x0430, 0x0433, 0x0436, 0x0438, 0x043B, 0x043E,
        0x0441, 0x0444, 0x0447, 0x044A, 0x044D, 0x0450, 0x0453, 0x0456, 0x0459,
        0x045C, 0x045F, 0x0462, 0x0465, 0x0468, 0x046B, 0x046E, 0x0472, 0x0475,
        0x0478, 0x047B, 0x047E, 0x0481, 0x0484, 0x0487, 0x048A, 0x048E, 0x0491,
        0x0494, 0x0497, 0x049A, 0x049E, 0x04A1, 0x04A4, 0x04A7, 0x04AA, 0x04AE,
        0x04B1, 0x04B4, 0x04B7, 0x04BB, 0x04BE, 0x04C1, 0x04C5, 0x04C8, 0x04CB,
        0x04CF, 0x04D2, 0x04D5, 0x04D9, 0x04DC, 0x04DF, 0x04E3, 0x04E6, 0x04E9,
        0x04ED, 0x04F0, 0x04F4, 0x04F7, 0x04FB, 0x04FE, 0x0502, 0x0505, 0x0508,
        0x050C, 0x050F, 0x0513, 0x0517, 0x051A, 0x051E, 0x0521, 0x0525, 0x0528,
        0x052C, 0x052F, 0x0533, 0x0537, 0x053A, 0x053E, 0x0542, 0x0545, 0x0549,
        0x054D, 0x0550, 0x0554, 0x0558, 0x055B, 0x055F, 0x0563, 0x0567, 0x056A,
        0x056E, 0x0572, 0x0576, 0x0579, 0x057D, 0x0581, 0x0585, 0x0589, 0x058C,
        0x0590, 0x0594, 0x0598, 0x059C, 0x05A0, 0x05A4, 0x05A8, 0x05AC, 0x05B0,
        0x05B3, 0x05B7, 0x05BB, 0x05BF, 0x05C3, 0x05C7, 0x05CB, 0x05CF, 0x05D3,
        0x05D7, 0x05DC, 0x05E0, 0x05E4, 0x05E8, 0x05EC, 0x05F0, 0x05F4, 0x05F8,
        0x05FC, 0x0601, 0x0605, 0x0609, 0x060D, 0x0611, 0x0615, 0x061A, 0x061E,
        0x0622, 0x0626, 0x062B, 0x062F, 0x0633, 0x0638, 0x063C, 0x0640, 0x0645,
        0x0649, 0x064D, 0x0652, 0x0656, 0x065A, 0x065F, 0x0663, 0x0668, 0x066C,
        0x0671, 0x0675, 0x067A, 0x067E, 0x0683, 0x0687, 0x068C, 0x0690, 0x0695,
        0x0699, 0x069E, 0x06A2, 0x06A7, 0x06AC, 0x06B0, 0x06B5, 0x06BA, 0x06BE,
        0x06C3, 0x06C8, 0x06CC, 0x06D1, 0x06D6, 0x06DB, 0x06DF, 0x06E4, 0x06E9,
        0x06EE, 0x06F3, 0x06F7, 0x06FC, 0x0701, 0x0706, 0x070B, 0x0710, 0x0715,
        0x0719, 0x071E, 0x0723, 0x0728, 0x072D, 0x0732, 0x0737, 0x073C, 0x0741,
        0x0746, 0x074B, 0x0750, 0x0756, 0x075B, 0x0760, 0x0765, 0x076A, 0x076F,
        0x0774, 0x0779, 0x077F, 0x0784, 0x0789, 0x078E, 0x0794, 0x0799, 0x079E,
        0x07A3, 0x07A9, 0x07AE, 0x07B3, 0x07B9, 0x07BE, 0x07C3, 0x07C9, 0x07CE,
        0x07D4, 0x07D9, 0x07DE, 0x07E4, 0x07E9, 0x07EF, 0x07F4, 0x07FA, 0x0800,
        0x0805, 0x080B, 0x0810, 0x0816, 0x081B, 0x0821, 0x0827, 0x082C, 0x0832,
        0x0838, 0x083D, 0x0843, 0x0849, 0x084F, 0x0854, 0x085A, 0x0860, 0x0866,
        0x086C, 0x0871, 0x0877, 0x087D, 0x0883, 0x0889, 0x088F, 0x0895, 0x089B,
        0x08A1, 0x08A7, 0x08AD, 0x08B3, 0x08B9, 0x08BF, 0x08C5, 0x08CB, 0x08D1,
        0x08D7, 0x08DD, 0x08E4, 0x08EA, 0x08F0, 0x08F6, 0x08FC, 0x0903, 0x0909,
        0x090F, 0x0915, 0x091C, 0x0922, 0x0928, 0x092F, 0x0935, 0x093C, 0x0942,
        0x0948, 0x094F, 0x0955, 0x095C, 0x0962, 0x0969, 0x096F, 0x0976, 0x097C,
        0x0983, 0x098A, 0x0990, 0x0997, 0x099E, 0x09A4, 0x09AB, 0x09B2, 0x09B8,
        0x09BF, 0x09C6, 0x09CD, 0x09D3, 0x09DA, 0x09E1, 0x09E8, 0x09EF, 0x09F6,
        0x09FD, 0x0A04, 0x0A0B, 0x0A11, 0x0A18, 0x0A1F, 0x0A27, 0x0A2E, 0x0A35,
        0x0A3C, 0x0A43, 0x0A4A, 0x0A51, 0x0A58, 0x0A5F, 0x0A67, 0x0A6E, 0x0A75,
        0x0A7C, 0x0A84, 0x0A8B, 0x0A92, 0x0A9A, 0x0AA1, 0x0AA8, 0x0AB0, 0x0AB7,
        0x0ABF, 0x0AC6, 0x0ACE, 0x0AD5, 0x0ADD, 0x0AE4, 0x0AEC, 0x0AF3, 0x0AFB,
        0x0B02, 0x0B0A, 0x0B12, 0x0B19, 0x0B21, 0x0B29, 0x0B31, 0x0B38, 0x0B40,
        0x0B48, 0x0B50, 0x0B58, 0x0B60, 0x0B67, 0x0B6F, 0x0B77, 0x0B7F, 0x0B87,
        0x0B8F, 0x0B97, 0x0B9F, 0x0BA7, 0x0BAF, 0x0BB8, 0x0BC0, 0x0BC8, 0x0BD0,
        0x0BD8, 0x0BE0, 0x0BE9, 0x0BF1, 0x0BF9, 0x0C02, 0x0C0A, 0x0C12, 0x0C1B,
        0x0C23, 0x0C2B, 0x0C34, 0x0C3C, 0x0C45, 0x0C4D, 0x0C56, 0x0C5F, 0x0C67,
        0x0C70, 0x0C78, 0x0C81, 0x0C8A, 0x0C92, 0x0C9B, 0x0CA4, 0x0CAD, 0x0CB5,
        0x0CBE, 0x0CC7, 0x0CD0, 0x0CD9, 0x0CE2, 0x0CEB, 0x0CF4, 0x0CFD, 0x0D06,
        0x0D0F, 0x0D18, 0x0D21, 0x0D2A, 0x0D33, 0x0D3C, 0x0D45, 0x0D4F, 0x0D58,
        0x0D61, 0x0D6A, 0x0D74, 0x0D7D, 0x0D87, 0x0D90, 0x0D99, 0x0DA3, 0x0DAC,
        0x0DB6, 0x0DBF, 0x0DC9, 0x0DD2, 0x0DDC, 0x0DE6, 0x0DEF, 0x0DF9, 0x0E03,
        0x0E0C, 0x0E16, 0x0E20, 0x0E2A, 0x0E33, 0x0E3D, 0x0E47, 0x0E51, 0x0E5B,
        0x0E65, 0x0E6F, 0x0E79, 0x0E83, 0x0E8D, 0x0E97, 0x0EA1, 0x0EAC, 0x0EB6,
        0x0EC0, 0x0ECA, 0x0ED4, 0x0EDF, 0x0EE9, 0x0EF3, 0x0EFE, 0x0F08, 0x0F13,
        0x0F1D, 0x0F28, 0x0F32, 0x0F3D, 0x0F47, 0x0F52, 0x0F5C, 0x0F67, 0x0F72,
        0x0F7D, 0x0F87, 0x0F92, 0x0F9D, 0x0FA8, 0x0FB3, 0x0FBD, 0x0FC8, 0x0FD3,
        0x0FDE, 0x0FE9, 0x0FF4, 0x1000, 0x100B, 0x1016, 0x1021, 0x102C, 0x1037,
        0x1043, 0x104E, 0x1059, 0x1065, 0x1070, 0x107B, 0x1087, 0x1092, 0x109E,
        0x10A9, 0x10B5, 0x10C0, 0x10CC, 0x10D8, 0x10E3, 0x10EF, 0x10FB, 0x1107,
        0x1113, 0x111E, 0x112A, 0x1136, 0x1142, 0x114E, 0x115A, 0x1166, 0x1172,
        0x117E, 0x118A, 0x1197, 0x11A3, 0x11AF, 0x11BB, 0x11C8, 0x11D4, 0x11E0,
        0x11ED, 0x11F9, 0x1206, 0x1212, 0x121F, 0x122B, 0x1238, 0x1245, 0x1251,
        0x125E, 0x126B, 0x1278, 0x1284, 0x1291, 0x129E, 0x12AB, 0x12B8, 0x12C5,
        0x12D2, 0x12DF, 0x12EC, 0x12F9, 0x1306, 0x1314, 0x1321, 0x132E, 0x133C,
        0x1349, 0x1356, 0x1364, 0x1371, 0x137F, 0x138C, 0x139A, 0x13A7, 0x13B5,
        0x13C3, 0x13D0, 0x13DE, 0x13EC, 0x13FA, 0x1408, 0x1416, 0x1423, 0x1431,
        0x143F, 0x144E, 0x145C, 0x146A, 0x1478, 0x1486, 0x1494, 0x14A3, 0x14B1,
        0x14BF, 0x14CE, 0x14DC, 0x14EB, 0x14F9, 0x1508, 0x1516, 0x1525, 0x1534,
        0x1542, 0x1551, 0x1560, 0x156F, 0x157E, 0x158D, 0x159C, 0x15AB, 0x15BA,
        0x15C9, 0x15D8, 0x15E7, 0x15F6, 0x1605, 0x1615, 0x1624, 0x1633, 0x1643,
        0x1652, 0x1662, 0x1671, 0x1681, 0x1690, 0x16A0, 0x16B0, 0x16C0, 0x16CF,
        0x16DF, 0x16EF, 0x16FF, 0x170F, 0x171F, 0x172F, 0x173F, 0x174F, 0x175F,
        0x1770, 0x1780, 0x1790, 0x17A1, 0x17B1, 0x17C1, 0x17D2, 0x17E2, 0x17F3,
        0x1804, 0x1814, 0x1825, 0x1836, 0x1847, 0x1857, 0x1868, 0x1879, 0x188A,
        0x189B, 0x18AC, 0x18BE, 0x18CF, 0x18E0, 0x18F1, 0x1902, 0x1914, 0x1925,
        0x1937, 0x1948, 0x195A, 0x196B, 0x197D, 0x198F, 0x19A0, 0x19B2, 0x19C4,
        0x19D6, 0x19E8, 0x19FA, 0x1A0C, 0x1A1E, 0x1A30, 0x1A42, 0x1A55, 0x1A67,
        0x1A79, 0x1A8B, 0x1A9E, 0x1AB0, 0x1AC3, 0x1AD5, 0x1AE8, 0x1AFB, 0x1B0E,
        0x1B20, 0x1B33, 0x1B46, 0x1B59, 0x1B6C, 0x1B7F, 0x1B92, 0x1BA5, 0x1BB8,
        0x1BCC, 0x1BDF, 0x1BF2, 0x1C06, 0x1C19, 0x1C2D, 0x1C40, 0x1C54, 0x1C67,
        0x1C7B, 0x1C8F, 0x1CA3, 0x1CB7, 0x1CCB, 0x1CDF, 0x1CF3, 0x1D07, 0x1D1B,
        0x1D2F, 0x1D43, 0x1D58, 0x1D6C, 0x1D80, 0x1D95, 0x1DA9, 0x1DBE, 0x1DD3,
        0x1DE7, 0x1DFC, 0x1E11, 0x1E26, 0x1E3B, 0x1E50, 0x1E65, 0x1E7A, 0x1E8F,
        0x1EA4, 0x1EB9, 0x1ECF, 0x1EE4, 0x1EFA, 0x1F0F, 0x1F25, 0x1F3A, 0x1F50,
        0x1F66, 0x1F7B, 0x1F91, 0x1FA7, 0x1FBD, 0x1FD3, 0x1FE9, 0x2000, 0x2016,
        0x202C, 0x2042, 0x2059, 0x206F, 0x2086, 0x209C, 0x20B3, 0x20CA, 0x20E0,
        0x20F7, 0x210E, 0x2125, 0x213C, 0x2153, 0x216A, 0x2181, 0x2199, 0x21B0,
        0x21C7, 0x21DF, 0x21F6, 0x220E, 0x2226, 0x223D, 0x2255, 0x226D, 0x2285,
        0x229D, 0x22B5, 0x22CD, 0x22E5, 0x22FD, 0x2315, 0x232E, 0x2346, 0x235F,
        0x2377, 0x2390, 0x23A9, 0x23C1, 0x23DA, 0x23F3, 0x240C, 0x2425, 0x243E,
        0x2457, 0x2470, 0x248A, 0x24A3, 0x24BD, 0x24D6, 0x24F0, 0x2509, 0x2523,
        0x253D, 0x2557, 0x2570, 0x258A, 0x25A5, 0x25BF, 0x25D9, 0x25F3, 0x260D,
        0x2628, 0x2642, 0x265D, 0x2678, 0x2692, 0x26AD, 0x26C8, 0x26E3, 0x26FE,
        0x2719, 0x2734, 0x274F, 0x276A, 0x2786, 0x27A1, 0x27BD, 0x27D8, 0x27F4,
        0x2810, 0x282C, 0x2847, 0x2863, 0x287F, 0x289C, 0x28B8, 0x28D4, 0x28F0,
        0x290D, 0x2929, 0x2946, 0x2962, 0x297F, 0x299C, 0x29B9, 0x29D6, 0x29F3,
        0x2A10, 0x2A2D, 0x2A4A, 0x2A68, 0x2A85, 0x2AA3, 0x2AC0, 0x2ADE, 0x2AFC,
        0x2B1A, 0x2B38, 0x2B56, 0x2B74, 0x2B92, 0x2BB0, 0x2BCE, 0x2BED, 0x2C0B,
        0x2C2A, 0x2C48, 0x2C67, 0x2C86, 0x2CA5, 0x2CC4, 0x2CE3, 0x2D02, 0x2D21,
        0x2D41, 0x2D60, 0x2D80, 0x2D9F, 0x2DBF, 0x2DDF, 0x2DFE, 0x2E1E, 0x2E3E,
        0x2E5F, 0x2E7F, 0x2E9F, 0x2EBF, 0x2EE0, 0x2F00, 0x2F21, 0x2F42, 0x2F62,
        0x2F83, 0x2FA4, 0x2FC5, 0x2FE7, 0x3008, 0x3029, 0x304B, 0x306C, 0x308E,
        0x30AF, 0x30D1, 0x30F3, 0x3115, 0x3137, 0x3159, 0x317C, 0x319E, 0x31C0,
        0x31E3, 0x3205, 0x3228, 0x324B, 0x326E, 0x3291, 0x32B4, 0x32D7, 0x32FB,
        0x331E, 0x3341, 0x3365, 0x3389, 0x33AC, 0x33D0, 0x33F4, 0x3418, 0x343C,
        0x3461, 0x3485, 0x34AA, 0x34CE, 0x34F3, 0x3517, 0x353C, 0x3561, 0x3586,
        0x35AB, 0x35D1, 0x35F6, 0x361C, 0x3641, 0x3667, 0x368D, 0x36B2, 0x36D8,
        0x36FE, 0x3725, 0x374B, 0x3771, 0x3798, 0x37BE, 0x37E5, 0x380C, 0x3833,
        0x385A, 0x3881, 0x38A8, 0x38CF, 0x38F7, 0x391E, 0x3946, 0x396E, 0x3996,
        0x39BE, 0x39E6, 0x3A0E, 0x3A36, 0x3A5F, 0x3A87, 0x3AB0, 0x3AD8, 0x3B01,
        0x3B2A, 0x3B53, 0x3B7C, 0x3BA6, 0x3BCF, 0x3BF9, 0x3C22, 0x3C4C, 0x3C76,
        0x3CA0, 0x3CCA, 0x3CF4, 0x3D1E, 0x3D49, 0x3D73, 0x3D9E, 0x3DC9, 0x3DF4,
        0x3E1F, 0x3E4A, 0x3E75, 0x3EA0, 0x3ECC, 0x3EF7, 0x3F23, 0x3F4F, 0x3F7B,
        0x3FA7, 0x3FD3, 0x4000, 0x402C, 0x4058, 0x4085, 0x40B2, 0x40DF, 0x410C,
        0x4139, 0x4166, 0x4194, 0x41C1, 0x41EF, 0x421D, 0x424A, 0x4278, 0x42A7,
        0x42D5, 0x4303, 0x4332, 0x4360, 0x438F, 0x43BE, 0x43ED, 0x441C, 0x444C,
        0x447B, 0x44AA, 0x44DA, 0x450A, 0x453A, 0x456A, 0x459A, 0x45CA, 0x45FB,
        0x462B, 0x465C, 0x468D, 0x46BE, 0x46EF, 0x4720, 0x4752, 0x4783, 0x47B5,
        0x47E7, 0x4818, 0x484A, 0x487D, 0x48AF, 0x48E1, 0x4914, 0x4947, 0x497A,
        0x49AD, 0x49E0, 0x4A13, 0x4A46, 0x4A7A, 0x4AAE, 0x4AE1, 0x4B15, 0x4B4A,
        0x4B7E, 0x4BB2, 0x4BE7, 0x4C1B, 0x4C50, 0x4C85, 0x4CBA, 0x4CF0, 0x4D25,
        0x4D5B, 0x4D90, 0x4DC6, 0x4DFC, 0x4E32, 0x4E69, 0x4E9F, 0x4ED5, 0x4F0C,
        0x4F43, 0x4F7A, 0x4FB1, 0x4FE9, 0x5020, 0x5058, 0x508F, 0x50C7, 0x50FF,
        0x5138, 0x5170, 0x51A9, 0x51E1, 0x521A, 0x5253, 0x528C, 0x52C5, 0x52FF,
        0x5339, 0x5372, 0x53AC, 0x53E6, 0x5421, 0x545B, 0x5495, 0x54D0, 0x550B,
        0x5546, 0x5581, 0x55BD, 0x55F8, 0x5634, 0x5670, 0x56AC, 0x56E8, 0x5724,
        0x5761, 0x579D, 0x57DA, 0x5817, 0x5854, 0x5891, 0x58CF, 0x590D, 0x594A,
        0x5988, 0x59C7, 0x5A05, 0x5A43, 0x5A82, 0x5AC1, 0x5B00, 0x5B3F, 0x5B7E,
        0x5BBE, 0x5BFD, 0x5C3D, 0x5C7D, 0x5CBE, 0x5CFE, 0x5D3E, 0x5D7F, 0x5DC0,
        0x5E01, 0x5E42, 0x5E84, 0x5EC5, 0x5F07, 0x5F49, 0x5F8B, 0x5FCE, 0x6010,
        0x6053, 0x6096, 0x60D9, 0x611C, 0x615F, 0x61A3, 0x61E7, 0x622B, 0x626F,
        0x62B3, 0x62F8, 0x633C, 0x6381, 0x63C6, 0x640B, 0x6451, 0x6497, 0x64DC,
        0x6522, 0x6569, 0x65AF, 0x65F6, 0x663C, 0x6683, 0x66CA, 0x6712, 0x6759,
        0x67A1, 0x67E9, 0x6831, 0x6879, 0x68C2, 0x690B, 0x6954, 0x699D, 0x69E6,
        0x6A2F, 0x6A79, 0x6AC3, 0x6B0D, 0x6B57, 0x6BA2, 0x6BED, 0x6C38, 0x6C83,
        0x6CCE, 0x6D1A, 0x6D65, 0x6DB1, 0x6DFD, 0x6E4A, 0x6E96, 0x6EE3, 0x6F30,
        0x6F7D, 0x6FCB, 0x7018, 0x7066, 0x70B4, 0x7102, 0x7151, 0x719F, 0x71EE,
        0x723D, 0x728D, 0x72DC, 0x732C, 0x737C, 0x73CC, 0x741C, 0x746D, 0x74BE,
        0x750F, 0x7560, 0x75B1, 0x7603, 0x7655, 0x76A7, 0x76F9, 0x774C, 0x779F,
        0x77F2, 0x7845, 0x7899, 0x78EC, 0x7940, 0x7994, 0x79E9, 0x7A3D, 0x7A92,
        0x7AE7, 0x7B3D, 0x7B92, 0x7BE8, 0x7C3E, 0x7C94, 0x7CEB, 0x7D41, 0x7D98,
        0x7DEF, 0x7E47, 0x7E9F, 0x7EF6, 0x7F4F, 0x7FA7, 0x8000, 0x8058, 0x80B1,
        0x810B, 0x8164, 0x81BE, 0x8218, 0x8272, 0x82CD, 0x8328, 0x8383, 0x83DE,
        0x843A, 0x8495, 0x84F1, 0x854E, 0x85AA, 0x8607, 0x8664, 0x86C1, 0x871F,
        0x877D, 0x87DB, 0x8839, 0x8898, 0x88F6, 0x8955, 0x89B5, 0x8A14, 0x8A74,
        0x8AD4, 0x8B35, 0x8B95, 0x8BF6, 0x8C57, 0x8CB9, 0x8D1A, 0x8D7C, 0x8DDF,
        0x8E41, 0x8EA4, 0x8F07, 0x8F6A, 0x8FCE, 0x9031, 0x9095, 0x90FA, 0x915E,
        0x91C3, 0x9228, 0x928E, 0x92F4, 0x935A, 0x93C0, 0x9426, 0x948D, 0x94F4,
        0x955C, 0x95C3, 0x962B, 0x9694, 0x96FC, 0x9765, 0x97CE, 0x9837, 0x98A1,
        0x990B, 0x9975, 0x99E0, 0x9A4B, 0x9AB6, 0x9B21, 0x9B8D, 0x9BF9, 0x9C65,
        0x9CD2, 0x9D3E, 0x9DAB, 0x9E19, 0x9E87, 0x9EF5, 0x9F63, 0x9FD2, 0xA041,
        0xA0B0, 0xA11F, 0xA18F, 0xA1FF, 0xA270, 0xA2E1, 0xA352, 0xA3C3, 0xA435,
        0xA4A7, 0xA519, 0xA58B, 0xA5FE, 0xA672, 0xA6E5, 0xA759, 0xA7CD, 0xA842,
        0xA8B6, 0xA92B, 0xA9A1, 0xAA17, 0xAA8D, 0xAB03, 0xAB7A, 0xABF1, 0xAC68,
        0xACE0, 0xAD58, 0xADD0, 0xAE49, 0xAEC2, 0xAF3B, 0xAFB5, 0xB02F, 0xB0A9,
        0xB123, 0xB19E, 0xB21A, 0xB295, 0xB311, 0xB38E, 0xB40A, 0xB487, 0xB504,
        0xB582, 0xB600, 0xB67E, 0xB6FD, 0xB77C, 0xB7FB, 0xB87B, 0xB8FB, 0xB97C,
        0xB9FC, 0xBA7D, 0xBAFF, 0xBB81, 0xBC03, 0xBC85, 0xBD08, 0xBD8B, 0xBE0F,
        0xBE93, 0xBF17, 0xBF9C, 0xC021, 0xC0A6, 0xC12C, 0xC1B2, 0xC238, 0xC2BF,
        0xC346, 0xC3CE, 0xC456, 0xC4DE, 0xC567, 0xC5F0, 0xC679, 0xC703, 0xC78D,
        0xC817, 0xC8A2, 0xC92E, 0xC9B9, 0xCA45, 0xCAD2, 0xCB5E, 0xCBEC, 0xCC79,
        0xCD07, 0xCD95, 0xCE24, 0xCEB3, 0xCF43, 0xCFD2, 0xD063, 0xD0F3, 0xD184,
        0xD216, 0xD2A8, 0xD33A, 0xD3CC, 0xD45F, 0xD4F3, 0xD587, 0xD61B, 0xD6AF,
        0xD744, 0xD7DA, 0xD870, 0xD906, 0xD99D, 0xDA34, 0xDACB, 0xDB63, 0xDBFB,
        0xDC94, 0xDD2D, 0xDDC7, 0xDE60, 0xDEFB, 0xDF96, 0xE031, 0xE0CC, 0xE168,
        0xE205, 0xE2A2, 0xE33F, 0xE3DD, 0xE47B, 0xE51A, 0xE5B9, 0xE658, 0xE6F8,
        0xE798, 0xE839, 0xE8DA, 0xE97C, 0xEA1E, 0xEAC0, 0xEB63, 0xEC07, 0xECAA,
        0xED4F, 0xEDF3, 0xEE99, 0xEF3E, 0xEFE4, 0xF08B, 0xF132, 0xF1D9, 0xF281,
        0xF329, 0xF3D2, 0xF47B, 0xF525, 0xF5CF, 0xF67A, 0xF725, 0xF7D0, 0xF87C,
        0xF929, 0xF9D6, 0xFA83, 0xFB31, 0xFBDF, 0xFC8E, 0xFD3E, 0xFDED, 0xFE9E,
        0xFF4E,
    ];

    /// `mem` of `sine_table_BRAM`: the 1024 words of its `$meminit`.
    const SINE: [u32; 1024] = [
        0x000000, 0x003243, 0x006487, 0x0096CB, 0x00C90F, 0x00FB53, 0x012D96,
        0x015FDA, 0x01921D, 0x01C45F, 0x01F6A2, 0x0228E4, 0x025B26, 0x028D68,
        0x02BFA9, 0x02F1EA, 0x03242A, 0x03566A, 0x0388A9, 0x03BAE8, 0x03ED26,
        0x041F64, 0x0451A1, 0x0483DD, 0x04B619, 0x04E854, 0x051A8E, 0x054CC7,
        0x057F00, 0x05B137, 0x05E36E, 0x0615A4, 0x0647D9, 0x067A0D, 0x06AC40,
        0x06DE72, 0x0710A3, 0x0742D3, 0x077501, 0x07A72F, 0x07D95B, 0x080B86,
        0x083DB0, 0x086FD9, 0x08A200, 0x08D426, 0x09064B, 0x09386E, 0x096A90,
        0x099CB0, 0x09CECF, 0x0A00EC, 0x0A3308, 0x0A6522, 0x0A973B, 0x0AC952,
        0x0AFB68, 0x0B2D7B, 0x0B5F8D, 0x0B919D, 0x0BC3AC, 0x0BF5B8, 0x0C27C3,
        0x0C59CC, 0x0C8BD3, 0x0CBDD8, 0x0CEFDB, 0x0D21DC, 0x0D53DB, 0x0D85D8,
        0x0DB7D3, 0x0DE9CC, 0x0E1BC2, 0x0E4DB7, 0x0E7FA9, 0x0EB199, 0x0EE387,
        0x0F1572, 0x0F475B, 0x0F7942, 0x0FAB27, 0x0FDD09, 0x100EE8, 0x1040C5,
        0x1072A0, 0x10A478, 0x10D64D, 0x110820, 0x1139F0, 0x116BBE, 0x119D89,
        0x11CF51, 0x120116, 0x1232D9, 0x126499, 0x129656, 0x12C810, 0x12F9C7,
        0x132B7B, 0x135D2D, 0x138EDB, 0x13C087, 0x13F22F, 0x1423D4, 0x145576,
        0x148715, 0x14B8B1, 0x14EA4A, 0x151BDF, 0x154D71, 0x157F00, 0x15B08C,
        0x15E214, 0x161399, 0x16451A, 0x167698, 0x16A813, 0x16D98A, 0x170AFD,
        0x173C6D, 0x176DD9, 0x179F42, 0x17D0A7, 0x180209, 0x183366, 0x1864C0,
        0x189617, 0x18C769, 0x18F8B8, 0x192A03, 0x195B49, 0x198C8C, 0x19BDCB,
        0x19EF07, 0x1A203E, 0x1A5171, 0x1A82A0, 0x1AB3CB, 0x1AE4F1, 0x1B1614,
        0x1B4732, 0x1B784D, 0x1BA963, 0x1BDA74, 0x1C0B82, 0x1C3C8B, 0x1C6D90,
        0x1C9E90, 0x1CCF8C, 0x1D0084, 0x1D3177, 0x1D6265, 0x1D934F, 0x1DC435,
        0x1DF516, 0x1E25F2, 0x1E56CA, 0x1E879D, 0x1EB86B, 0x1EE934, 0x1F19F9,
        0x1F4AB9, 0x1F7B74, 0x1FAC2A, 0x1FDCDC, 0x200D88, 0x203E30, 0x206ED2,
        0x209F70, 0x20D008, 0x21009C, 0x21312A, 0x2161B3, 0x219237, 0x21C2B6,
        0x21F330, 0x2223A4, 0x225413, 0x22847D, 0x22B4E2, 0x22E541, 0x23159B,
        0x2345EF, 0x23763E, 0x23A688, 0x23D6CC, 0x24070B, 0x243743, 0x246777,
        0x2497A5, 0x24C7CD, 0x24F7EF, 0x25280C, 0x255823, 0x258834, 0x25B840,
        0x25E845, 0x261845, 0x26483F, 0x267833, 0x26A821, 0x26D809, 0x2707EB,
        0x2737C7, 0x27679D, 0x27976D, 0x27C737, 0x27F6FB, 0x2826B9, 0x285670,
        0x288621, 0x28B5CC, 0x28E571, 0x29150F, 0x2944A7, 0x297439, 0x29A3C4,
        0x29D349, 0x2A02C7, 0x2A323F, 0x2A61B1, 0x2A911B, 0x2AC080, 0x2AEFDD,
        0x2B1F34, 0x2B4E85, 0x2B7DCF, 0x2BAD12, 0x2BDC4E, 0x2C0B83, 0x2C3AB2,
        0x2C69DA, 0x2C98FB, 0x2CC815, 0x2CF729, 0x2D2635, 0x2D553A, 0x2D8439,
        0x2DB330, 0x2DE221, 0x2E110A, 0x2E3FEC, 0x2E6EC7, 0x2E9D9B, 0x2ECC68,
        0x2EFB2D, 0x2F29EB, 0x2F58A2, 0x2F8752, 0x2FB5FA, 0x2FE49B, 0x301335,
        0x3041C7, 0x307052, 0x309ED5, 0x30CD51, 0x30FBC5, 0x312A31, 0x315897,
        0x3186F4, 0x31B54A, 0x31E398, 0x3211DF, 0x32401D, 0x326E54, 0x329C84,
        0x32CAAB, 0x32F8CB, 0x3326E2, 0x3354F2, 0x3382FA, 0x33B0FA, 0x33DEF2,
        0x340CE2, 0x343ACA, 0x3468AA, 0x349682, 0x34C452, 0x34F219, 0x351FD9,
        0x354D90, 0x357B3F, 0x35A8E6, 0x35D684, 0x36041A, 0x3631A8, 0x365F2E,
        0x368CAB, 0x36BA20, 0x36E78C, 0x3714F0, 0x37424B, 0x376F9E, 0x379CE8,
        0x37CA2A, 0x37F763, 0x382493, 0x3851BB, 0x387EDA, 0x38ABF0, 0x38D8FE,
        0x390603, 0x3932FF, 0x395FF2, 0x398CDD, 0x39B9BE, 0x39E697, 0x3A1367,
        0x3A402D, 0x3A6CEB, 0x3A99A0, 0x3AC64C, 0x3AF2EE, 0x3B1F88, 0x3B4C18,
        0x3B78A0, 0x3BA51E, 0x3BD193, 0x3BFDFE, 0x3C2A61, 0x3C56BA, 0x3C830A,
        0x3CAF50, 0x3CDB8E, 0x3D07C1, 0x3D33EC, 0x3D600D, 0x3D8C24, 0x3DB832,
        0x3DE437, 0x3E1032, 0x3E3C23, 0x3E680B, 0x3E93E9, 0x3EBFBD, 0x3EEB88,
        0x3F1749, 0x3F4301, 0x3F6EAE, 0x3F9A52, 0x3FC5EC, 0x3FF17C, 0x401D03,
        0x40487F, 0x4073F2, 0x409F5A, 0x40CAB9, 0x40F60D, 0x412158, 0x414C99,
        0x4177CF, 0x41A2FC, 0x41CE1E, 0x41F936, 0x422444, 0x424F48, 0x427A41,
        0x42A531, 0x42D016, 0x42FAF0, 0x4325C1, 0x435087, 0x437B42, 0x43A5F4,
        0x43D09A, 0x43FB37, 0x4425C9, 0x445050, 0x447ACD, 0x44A53F, 0x44CFA7,
        0x44FA04, 0x452456, 0x454E9E, 0x4578DB, 0x45A30D, 0x45CD35, 0x45F752,
        0x462164, 0x464B6B, 0x467568, 0x469F59, 0x46C940, 0x46F31C, 0x471CEC,
        0x4746B2, 0x47706D, 0x479A1D, 0x47C3C2, 0x47ED5B, 0x4816EA, 0x48406E,
        0x4869E6, 0x489353, 0x48BCB5, 0x48E60C, 0x490F57, 0x493898, 0x4961CD,
        0x498AF6, 0x49B415, 0x49DD28, 0x4A062F, 0x4A2F2B, 0x4A581C, 0x4A8101,
        0x4AA9DB, 0x4AD2A9, 0x4AFB6C, 0x4B2423, 0x4B4CCF, 0x4B756F, 0x4B9E03,
        0x4BC68C, 0x4BEF09, 0x4C177A, 0x4C3FDF, 0x4C6839, 0x4C9087, 0x4CB8C9,
        0x4CE100, 0x4D092A, 0x4D3149, 0x4D595B, 0x4D8162, 0x4DA95D, 0x4DD14C,
        0x4DF92F, 0x4E2106, 0x4E48D0, 0x4E708F, 0x4E9842, 0x4EBFE8, 0x4EE782,
        0x4F0F11, 0x4F3693, 0x4F5E08, 0x4F8572, 0x4FACCF, 0x4FD420, 0x4FFB65,
        0x50229D, 0x5049C9, 0x5070E9, 0x5097FC, 0x50BF03, 0x50E5FD, 0x510CEB,
        0x5133CC, 0x515AA1, 0x518169, 0x51A825, 0x51CED4, 0x51F576, 0x521C0C,
        0x524295, 0x526912, 0x528F82, 0x52B5E5, 0x52DC3B, 0x530285, 0x5328C1,
        0x534EF1, 0x537514, 0x539B2A, 0x53C134, 0x53E730, 0x540D20, 0x543302,
        0x5458D7, 0x547EA0, 0x54A45B, 0x54CA0A, 0x54EFAB, 0x55153F, 0x553AC6,
        0x556040, 0x5585AD, 0x55AB0D, 0x55D05F, 0x55F5A4, 0x561ADC, 0x564007,
        0x566524, 0x568A34, 0x56AF37, 0x56D42C, 0x56F914, 0x571DEE, 0x5742BC,
        0x57677B, 0x578C2D, 0x57B0D2, 0x57D569, 0x57F9F2, 0x581E6E, 0x5842DD,
        0x58673E, 0x588B91, 0x58AFD6, 0x58D40E, 0x58F838, 0x591C55, 0x594063,
        0x596464, 0x598857, 0x59AC3C, 0x59D014, 0x59F3DE, 0x5A1799, 0x5A3B47,
        0x5A5EE7, 0x5A8279, 0x5AA5FD, 0x5AC973, 0x5AECDB, 0x5B1035, 0x5B3381,
        0x5B56BF, 0x5B79EF, 0x5B9D11, 0x5BC024, 0x5BE32A, 0x5C0621, 0x5C290A,
        0x5C4BE5, 0x5C6EB2, 0x5C9170, 0x5CB420, 0x5CD6C2, 0x5CF956, 0x5D1BDB,
        0x5D3E52, 0x5D60BA, 0x5D8314, 0x5DA560, 0x5DC79D, 0x5DE9CC, 0x5E0BEC,
        0x5E2DFE, 0x5E5001, 0x5E71F6, 0x5E93DC, 0x5EB5B3, 0x5ED77C, 0x5EF936,
        0x5F1AE2, 0x5F3C7F, 0x5F5E0D, 0x5F7F8D, 0x5FA0FE, 0x5FC260, 0x5FE3B3,
        0x6004F8, 0x60262D, 0x604754, 0x60686C, 0x608976, 0x60AA70, 0x60CB5B,
        0x60EC38, 0x610D05, 0x612DC4, 0x614E73, 0x616F14, 0x618FA5, 0x61B028,
        0x61D09B, 0x61F100, 0x621155, 0x62319B, 0x6251D2, 0x6271FA, 0x629213,
        0x62B21C, 0x62D216, 0x62F201, 0x6311DD, 0x6331A9, 0x635166, 0x637114,
        0x6390B3, 0x63B042, 0x63CFC2, 0x63EF32, 0x640E93, 0x642DE5, 0x644D27,
        0x646C59, 0x648B7C, 0x64AA90, 0x64C994, 0x64E889, 0x65076E, 0x652643,
        0x654509, 0x6563BF, 0x658266, 0x65A0FD, 0x65BF84, 0x65DDFB, 0x65FC63,
        0x661ABB, 0x663904, 0x66573C, 0x667565, 0x66937E, 0x66B187, 0x66CF81,
        0x66ED6A, 0x670B44, 0x67290E, 0x6746C7, 0x676471, 0x67820B, 0x679F95,
        0x67BD0F, 0x67DA79, 0x67F7D3, 0x68151D, 0x683257, 0x684F81, 0x686C9B,
        0x6889A4, 0x68A69E, 0x68C387, 0x68E061, 0x68FD2A, 0x6919E3, 0x69368B,
        0x695324, 0x696FAC, 0x698C24, 0x69A88C, 0x69C4E3, 0x69E12A, 0x69FD61,
        0x6A1987, 0x6A359D, 0x6A51A3, 0x6A6D98, 0x6A897D, 0x6AA551, 0x6AC115,
        0x6ADCC9, 0x6AF86C, 0x6B13FE, 0x6B2F80, 0x6B4AF2, 0x6B6653, 0x6B81A3,
        0x6B9CE3, 0x6BB812, 0x6BD331, 0x6BEE3F, 0x6C093C, 0x6C2429, 0x6C3F05,
        0x6C59D0, 0x6C748B, 0x6C8F35, 0x6CA9CE, 0x6CC456, 0x6CDECE, 0x6CF934,
        0x6D138A, 0x6D2DD0, 0x6D4804, 0x6D6227, 0x6D7C3A, 0x6D963C, 0x6DB02D,
        0x6DCA0D, 0x6DE3DC, 0x6DFD9A, 0x6E1747, 0x6E30E3, 0x6E4A6E, 0x6E63E8,
        0x6E7D51, 0x6E96A9, 0x6EAFF0, 0x6EC926, 0x6EE24B, 0x6EFB5F, 0x6F1461,
        0x6F2D53, 0x6F4633, 0x6F5F02, 0x6F77C0, 0x6F906D, 0x6FA909, 0x6FC193,
        0x6FDA0C, 0x6FF274, 0x700ACB, 0x702310, 0x703B44, 0x705367, 0x706B78,
        0x708378, 0x709B67, 0x70B345, 0x70CB11, 0x70E2CB, 0x70FA74, 0x71120C,
        0x712993, 0x714108, 0x71586B, 0x716FBD, 0x7186FD, 0x719E2C, 0x71B54A,
        0x71CC56, 0x71E350, 0x71FA39, 0x721110, 0x7227D6, 0x723E8A, 0x72552C,
        0x726BBD, 0x72823C, 0x7298A9, 0x72AF05, 0x72C54F, 0x72DB88, 0x72F1AE,
        0x7307C3, 0x731DC7, 0x7333B8, 0x734998, 0x735F66, 0x737522, 0x738ACC,
        0x73A065, 0x73B5EB, 0x73CB60, 0x73E0C3, 0x73F614, 0x740B53, 0x742081,
        0x74359C, 0x744AA6, 0x745F9D, 0x747483, 0x748957, 0x749E18, 0x74B2C8,
        0x74C766, 0x74DBF1, 0x74F06B, 0x7504D3, 0x751928, 0x752D6C, 0x75419D,
        0x7555BD, 0x7569CA, 0x757DC5, 0x7591AE, 0x75A585, 0x75B94A, 0x75CCFD,
        0x75E09D, 0x75F42C, 0x7607A8, 0x761B12, 0x762E69, 0x7641AF, 0x7654E2,
        0x766803, 0x767B12, 0x768E0E, 0x76A0F8, 0x76B3D0, 0x76C696, 0x76D949,
        0x76EBEA, 0x76FE79, 0x7710F5, 0x77235F, 0x7735B6, 0x7747FB, 0x775A2E,
        0x776C4E, 0x777E5C, 0x779058, 0x77A241, 0x77B417, 0x77C5DC, 0x77D78D,
        0x77E92C, 0x77FAB9, 0x780C33, 0x781D9B, 0x782EF0, 0x784033, 0x785163,
        0x786280, 0x78738B, 0x788484, 0x789569, 0x78A63D, 0x78B6FD, 0x78C7AB,
        0x78D846, 0x78E8CF, 0x78F945, 0x7909A9, 0x7919F9, 0x792A37, 0x793A63,
        0x794A7C, 0x795A82, 0x796A75, 0x797A55, 0x798A23, 0x7999DE, 0x79A987,
        0x79B91C, 0x79C89F, 0x79D80F, 0x79E76C, 0x79F6B7, 0x7A05EE, 0x7A1513,
        0x7A2425, 0x7A3324, 0x7A4210, 0x7A50EA, 0x7A5FB0, 0x7A6E64, 0x7A7D05,
        0x7A8B93, 0x7A9A0E, 0x7AA876, 0x7AB6CB, 0x7AC50D, 0x7AD33D, 0x7AE159,
        0x7AEF63, 0x7AFD59, 0x7B0B3D, 0x7B190D, 0x7B26CB, 0x7B3475, 0x7B420D,
        0x7B4F92, 0x7B5D03, 0x7B6A62, 0x7B77AD, 0x7B84E6, 0x7B920B, 0x7B9F1D,
        0x7BAC1D, 0x7BB909, 0x7BC5E2, 0x7BD2A8, 0x7BDF5B, 0x7BEBFB, 0x7BF888,
        0x7C0501, 0x7C1168, 0x7C1DBB, 0x7C29FB, 0x7C3629, 0x7C4242, 0x7C4E49,
        0x7C5A3D, 0x7C661D, 0x7C71EA, 0x7C7DA5, 0x7C894B, 0x7C94DF, 0x7CA05F,
        0x7CABCD, 0x7CB727, 0x7CC26D, 0x7CCDA1, 0x7CD8C1, 0x7CE3CE, 0x7CEEC8,
        0x7CF9AE, 0x7D0482, 0x7D0F42, 0x7D19EE, 0x7D2488, 0x7D2F0E, 0x7D3980,
        0x7D43E0, 0x7D4E2C, 0x7D5865, 0x7D628A, 0x7D6C9C, 0x7D769B, 0x7D8087,
        0x7D8A5F, 0x7D9423, 0x7D9DD5, 0x7DA773, 0x7DB0FD, 0x7DBA75, 0x7DC3D9,
        0x7DCD29, 0x7DD666, 0x7DDF90, 0x7DE8A6, 0x7DF1A9, 0x7DFA98, 0x7E0374,
        0x7E0C3D, 0x7E14F2, 0x7E1D93, 0x7E2622, 0x7E2E9C, 0x7E3704, 0x7E3F57,
        0x7E4798, 0x7E4FC5, 0x7E57DE, 0x7E5FE4, 0x7E67D7, 0x7E6FB5, 0x7E7781,
        0x7E7F39, 0x7E86DD, 0x7E8E6E, 0x7E95EC, 0x7E9D55, 0x7EA4AC, 0x7EABEF,
        0x7EB31E, 0x7EBA3A, 0x7EC142, 0x7EC837, 0x7ECF18, 0x7ED5E5, 0x7EDC9F,
        0x7EE346, 0x7EE9D9, 0x7EF058, 0x7EF6C4, 0x7EFD1C, 0x7F0360, 0x7F0991,
        0x7F0FAF, 0x7F15B8, 0x7F1BAF, 0x7F2191, 0x7F2760, 0x7F2D1C, 0x7F32C3,
        0x7F3857, 0x7F3DD8, 0x7F4345, 0x7F489E, 0x7F4DE4, 0x7F5316, 0x7F5834,
        0x7F5D3F, 0x7F6236, 0x7F671A, 0x7F6BE9, 0x7F70A5, 0x7F754E, 0x7F79E3,
        0x7F7E64, 0x7F82D2, 0x7F872B, 0x7F8B72, 0x7F8FA4, 0x7F93C3, 0x7F97CE,
        0x7F9BC6, 0x7F9FAA, 0x7FA37A, 0x7FA736, 0x7FAADF, 0x7FAE74, 0x7FB1F5,
        0x7FB563, 0x7FB8BD, 0x7FBC04, 0x7FBF36, 0x7FC255, 0x7FC560, 0x7FC858,
        0x7FCB3C, 0x7FCE0C, 0x7FD0C8, 0x7FD371, 0x7FD606, 0x7FD887, 0x7FDAF5,
        0x7FDD4E, 0x7FDF95, 0x7FE1C7, 0x7FE3E6, 0x7FE5F1, 0x7FE7E8, 0x7FE9CB,
        0x7FEB9B, 0x7FED57, 0x7FEEFF, 0x7FF094, 0x7FF215, 0x7FF382, 0x7FF4DB,
        0x7FF621, 0x7FF753, 0x7FF871, 0x7FF97C, 0x7FFA72, 0x7FFB55, 0x7FFC25,
        0x7FFCE0, 0x7FFD88, 0x7FFE1C, 0x7FFE9C, 0x7FFF09, 0x7FFF62, 0x7FFFA7,
        0x7FFFD8, 0x7FFFF6,
    ];

    /// The registers of `clockdiv256`: the 9-bit `cnt` and the two strobes.
    #[derive(Clone, Copy)]
    struct Clockdiv256 {
        cnt: u16,
        div_out_256_strobe_reg: bool,
        div_out_128_strobe_reg: bool,
    }

    /// The registers of `DDS_signed`: the 27-bit `phase_acc`, the 24-bit
    /// `phase_adder`, `prev_sign`, `count_dir` and `prev_sync_in`.
    #[derive(Clone, Copy)]
    struct DdsSigned {
        phase_acc: u32,
        phase_adder: u32,
        prev_sign: bool,
        count_dir: bool,
        prev_sync_in: bool,
    }

    /// The registers of `constant_division`: the 34-bit `div_temp`, the
    /// 5-bit `out_r_shift` and the 24-bit `div_temp_2`.
    #[derive(Clone, Copy)]
    struct ConstantDivision {
        div_temp: u64,
        out_r_shift: u32,
        div_temp_2: u32,
    }

    /// The registers of `osc_state_machine` and of its instances `osc`,
    /// `osc_freq_div` and `round_osc_linear` (the 18-bit `o_halfup`).
    #[derive(Clone, Copy)]
    struct OscStateMachine {
        prev_sync_in: bool,
        osc_state_reg: u8,
        ext_freq_word_mult: u32,
        dds_freq_word: u32,
        dds_phase_word: u32,
        dds_hard_sync: bool,
        dds_ext_sync: bool,
        to_expo: u32,
        div_sync_counter: u8,
        osc: DdsSigned,
        osc_freq_div: ConstantDivision,
        round_osc_linear: u32,
    }

    /// The inputs of `osc_state_machine`, each under its port name; the
    /// processes of the module leave `reset` unread, so it stands apart.
    #[derive(Clone, Copy)]
    struct OscInputs {
        sclk_strobe: bool,
        coarse_mult_bias: u32,
        fine_div_bias: u32,
        phase_bias: u32,
        expo_mult_cv: u32,
        lin_phase_cv: u32,
        free_clocked_switch: bool,
        linfm_pm_switch: bool,
        highlow_multdiv_switch: bool,
        ext_freq_word: u32,
        clocked_sync: bool,
        ext_sync_in: bool,
        from_expo_in: u32,
        voct: u32,
    }

    /// The registers of `mux_decoder`: the 5-bit `counter` and the 25-bit
    /// `C0` to `C15`.
    #[derive(Clone, Copy)]
    struct MuxDecoder {
        counter: u8,
        c: [u32; 16],
    }

    /// The registers of `expo_table` and the `rdata` of its `expo_BRAM`.
    #[derive(Clone, Copy)]
    struct ExpoTable {
        cnt: u8,
        expo_1_reg: u32,
        expo_2_reg: u32,
        expo_3_reg: u32,
        address: u32,
        rdata: u16,
    }

    /// The registers of `sine_table` and the `rdata` of its `sine_BRAM`.
    #[derive(Clone, Copy)]
    struct SineTable {
        cnt: u8,
        sine_1_reg: u32,
        sine_2_reg: u32,
        sine_3_reg: u32,
        phase: u32,
        sine_sym: u32,
        phase_logic: u16,
        rdata: u32,
    }

    /// The registers of `i2s_rx_ak5554`, each of 32 bits past `lrclk_r`.
    #[derive(Clone, Copy)]
    struct I2sRx {
        lrclk_r: bool,
        left_1: u32,
        right_1: u32,
        left_2: u32,
        right_2: u32,
        left_chan_1: u32,
        right_chan_1: u32,
        left_chan_2: u32,
        right_chan_2: u32,
    }

    /// The registers of `i2s_tx_ak4458`: `lrclk`, `sdata1` to `sdata4`, the
    /// 32-bit `bit_cnt` and the 32-bit `left_1` to `right_4`.
    #[derive(Clone, Copy)]
    struct I2sTx {
        lrclk: bool,
        sdata1: bool,
        sdata2: bool,
        sdata3: bool,
        sdata4: bool,
        bit_cnt: u32,
        left: [u32; 4],
        right: [u32; 4],
    }

    /// The registers of `top`: `PDN_reg`, the 23-bit `heartbeat_cnt` and the
    /// registers of each instance.
    #[derive(Clone, Copy)]
    struct Top {
        fs_gen: Clockdiv256,
        adc1_i2s: I2sRx,
        adc2_i2s: I2sRx,
        dac1_i2s: I2sTx,
        mux_inputs: MuxDecoder,
        expos: ExpoTable,
        osc1: OscStateMachine,
        osc2: OscStateMachine,
        osc3: OscStateMachine,
        sines: SineTable,
        pdn_reg: bool,
        heartbeat_cnt: u32,
    }

    /// `clockdiv256.v:23` and `:31`: `cnt <= reset ? 0 : cnt + 1`, and the
    /// strobes `cnt == 9'd127` and `cnt[5:0] == 6'h3f`.
    #[inline(never)]
    fn clockdiv256(reset: bool, r: Clockdiv256) -> Clockdiv256 {
        Clockdiv256 {
            cnt: if reset {
                0
            } else {
                r.cnt.wrapping_add(1) & 0x1FF
            },
            div_out_256_strobe_reg: r.cnt == 0b0_0111_1111,
            div_out_128_strobe_reg: r.cnt & 0x3F == 0x3F,
        }
    }

    /// The outputs of `DDS_signed`: `saw_out = phase_adder`, `tri_out` (the
    /// `$xor` of `{phase_adder[22:0], 1'b0}` with the sign under a set
    /// `phase_adder[23]` and `{~phase_adder[22], phase_adder[21:0], 1'b0}`
    /// otherwise) and `sync_out = prev_sign && !phase_acc[26]`.
    fn dds_outputs(r: DdsSigned) -> (u32, u32, bool) {
        let sign = r.phase_adder >> 23 & 1 == 1;
        let tri_out = if sign {
            (r.phase_adder & 0x7F_FFFF) << 1 ^ 0x7F_FFFF
        } else {
            u32::from(r.phase_adder >> 22 & 1 == 0) << 23
                | (r.phase_adder & 0x3F_FFFF) << 1
        };
        let sync_out = r.prev_sign && r.phase_acc >> 26 & 1 == 0;
        (r.phase_adder, tri_out, sync_out)
    }

    /// `DDS_signed.v:26` and `:47`: on `sclk_stb`, `prev_sign <=
    /// phase_acc[26]`, `prev_sync_in <= sync_in`, `count_dir` turns over on
    /// `sync_flag = sync_in && !prev_sync_in`, and `phase_acc` clears under
    /// `reset` and else adds or takes off the `signed` 24-bit `phase_inc`
    /// at 27 bits by `count_dir`; `phase_adder <= reset ? 0 :
    /// phase_acc[26:3] + phase_offset`.
    #[inline(never)]
    fn dds_signed(
        [phase_inc, phase_offset]: [u32; 2],
        [reset, sclk_stb, sync_in]: [bool; 3],
        r: DdsSigned,
    ) -> DdsSigned {
        let sync_flag = sync_in && !r.prev_sync_in;
        let mut next = r;
        if sclk_stb {
            next.prev_sign = r.phase_acc >> 26 & 1 == 1;
            next.prev_sync_in = sync_in;
            if sync_flag {
                next.count_dir = !r.count_dir;
            }
            let increment = sext(u64::from(phase_inc), 24) as u32;
            if reset {
                next.phase_acc = 0;
                next.prev_sign = false;
                next.prev_sync_in = false;
            } else if r.count_dir {
                next.phase_acc =
                    r.phase_acc.wrapping_add(increment) & 0x7FF_FFFF;
            } else {
                next.phase_acc =
                    r.phase_acc.wrapping_sub(increment) & 0x7FF_FFFF;
            }
            next.phase_adder = if reset {
                0
            } else {
                (r.phase_acc >> 3 & 0xFF_FFFF).wrapping_add(phase_offset)
                    & 0xFF_FFFF
            };
        }
        next
    }

    /// `constant_division.v:13`: `div_temp_2 <= (div_temp >>> out_r_shift)
    /// [23:0]`, and by `denominator` the `signed` `freq_word` at 34 bits
    /// shifted down by 0, 1, 2 or 3, or `freq_word` times `10'b0101010101`,
    /// `10'b0011001100`, `10'b0010101010` or `10'b0010010010` with
    /// `out_r_shift = 5'b01010`.
    #[inline(never)]
    fn constant_division(
        denominator: u32,
        freq_word: u32,
        reset: bool,
        r: ConstantDivision,
    ) -> ConstantDivision {
        let signed = sext(u64::from(freq_word), 24).cast_signed();
        let shifted =
            |amount: u32| low(signed.wrapping_shr(amount).cast_unsigned(), 34);
        let product =
            |factor: u64| low(u64::from(freq_word).wrapping_mul(factor), 34);
        let (div_temp, out_r_shift) = if reset {
            (0, 0)
        } else {
            match denominator & 0b111 {
                0b000 => (shifted(0), 0),
                0b001 => (shifted(1), 0),
                0b010 => (product(0b01_0101_0101), 0b01010),
                0b011 => (shifted(2), 0),
                0b100 => (product(0b00_1100_1100), 0b01010),
                0b101 => (product(0b00_1010_1010), 0b01010),
                0b110 => (product(0b00_1001_0010), 0b01010),
                _ => (shifted(3), 0),
            }
        };
        let quotient = sext(r.div_temp, 34)
            .cast_signed()
            .wrapping_shr(r.out_r_shift & 0x1F);
        ConstantDivision {
            div_temp,
            out_r_shift,
            div_temp_2: quotient.cast_unsigned() as u32 & 0xFF_FFFF,
        }
    }

    /// `rounding_up.v:15`: `o_halfup <= reset ? 0 : (i_data + 24'h20)[23:6]`.
    #[inline(never)]
    fn rounding_up(i_data: u32, reset: bool) -> u32 {
        if reset {
            0
        } else {
            i_data.wrapping_add(0x20) >> 6 & 0x3_FFFF
        }
    }

    /// `osc_state_machine.v:68`: on `sclk_strobe`, `prev_sync_in`, the
    /// state `{free_clocked_switch, linfm_pm_switch, highlow_multdiv_switch}`,
    /// `ext_freq_word_mult = ext_freq_word * (coarse_mult_bias[22:20] + 1)`,
    /// the counter of `clocked_sync` up to `fine_div_bias[22:20]`, and by the
    /// state the frequency word, the phase word, the word toward the
    /// exponential table (`24'h000E5B` above the sum for the high range) and
    /// the syncs of the oscillator; its three instances step on the same
    /// edge over the registers before it.
    #[inline(never)]
    fn osc_state_machine(i: OscInputs, r: OscStateMachine) -> OscStateMachine {
        let lin_cv_scaled = sext(u64::from(r.round_osc_linear), 18) as u32;
        let ext_freq_word_div = r.osc_freq_div.div_temp_2;
        let sync_flag = i.ext_sync_in && !r.prev_sync_in;
        let fine = i.fine_div_bias >> 20 & 0b111;
        let mut next = r;
        next.osc = dds_signed(
            [r.dds_freq_word, r.dds_phase_word],
            [r.dds_hard_sync, i.sclk_strobe, r.dds_ext_sync],
            r.osc,
        );
        next.osc_freq_div = constant_division(
            fine,
            r.ext_freq_word_mult,
            false,
            r.osc_freq_div,
        );
        next.round_osc_linear = rounding_up(i.lin_phase_cv, false);
        if i.sclk_strobe {
            let state = u8::from(i.free_clocked_switch) << 2
                | u8::from(i.linfm_pm_switch) << 1
                | u8::from(i.highlow_multdiv_switch);
            next.prev_sync_in = i.ext_sync_in;
            next.osc_state_reg = state;
            let factor = (i.coarse_mult_bias >> 20 & 0b111).wrapping_add(1);
            next.ext_freq_word_mult =
                i.ext_freq_word.wrapping_mul(factor) & 0xFF_FFFF;
            if i.clocked_sync {
                next.div_sync_counter = if u32::from(r.div_sync_counter) < fine
                {
                    r.div_sync_counter.wrapping_add(1) & 0b111
                } else {
                    0
                };
            }
            let expo_sum = i
                .coarse_mult_bias
                .wrapping_add(i.expo_mult_cv)
                .wrapping_add(i.voct)
                & 0xFF_FFFF;
            let phase_sum =
                i.phase_bias.wrapping_add(i.lin_phase_cv) & 0xFF_FFFF;
            let expo_word =
                i.from_expo_in.wrapping_add(lin_cv_scaled) & 0xFF_FFFF;
            let div_word =
                ext_freq_word_div.wrapping_add(lin_cv_scaled) & 0xFF_FFFF;
            let high = expo_sum.wrapping_add(0x00_0E5B) & 0xFF_FFFF;
            match state {
                0b111 | 0b110 => {
                    next.dds_freq_word = expo_word;
                    next.to_expo = if state == 0b111 { high } else { expo_sum };
                    next.dds_phase_word = i.phase_bias;
                    next.dds_ext_sync = sync_flag;
                    next.dds_hard_sync = false;
                }
                0b101 | 0b100 => {
                    next.dds_freq_word = i.from_expo_in;
                    next.to_expo = if state == 0b101 { high } else { expo_sum };
                    next.dds_phase_word = phase_sum;
                    next.dds_ext_sync = sync_flag;
                    next.dds_hard_sync = false;
                }
                0b011 | 0b010 => {
                    next.dds_freq_word = div_word;
                    next.dds_phase_word = i.phase_bias;
                    next.dds_hard_sync = false;
                }
                _ => {
                    next.dds_freq_word = ext_freq_word_div;
                    next.dds_phase_word = phase_sum;
                    next.dds_hard_sync =
                        i.clocked_sync && r.div_sync_counter == 0;
                }
            }
        }
        next
    }

    /// `mux_decoder.v:53`: on `mux_clock_strobe`, `counter` clears under
    /// `reset` and else counts up, and the word `counter + 5'b10111` selects
    /// `C0` at `5'b00001` to `C15` at `5'b11111`, the odd values, which takes
    /// `{i_data[23], i_data}`.
    #[inline(never)]
    fn mux_decoder(
        i_data: u32,
        mux_clock_strobe: bool,
        reset: bool,
        r: MuxDecoder,
    ) -> MuxDecoder {
        let mut next = r;
        if mux_clock_strobe {
            if reset {
                next.counter = 0;
            } else {
                next.counter = r.counter.wrapping_add(1) & 0x1F;
                let select = r.counter.wrapping_add(0b10111) & 0x1F;
                if select & 1 == 1
                    && let Some(slot) = next.c.get_mut(usize::from(select >> 1))
                {
                    *slot = sext(u64::from(i_data), 24) as u32 & 0x1FF_FFFF;
                }
            }
        }
        next
    }

    /// `expo_table.v:23`: `cnt` clears on `sclk_stb` and else counts up,
    /// the counts 0, 9 and 16 load `address` with `expo_in_1` to
    /// `expo_in_3` and the counts 8, 15 and 31 load `expo_1_reg` to
    /// `expo_3_reg` with `value = {1'b0, read, 7'h7f}`; `expo_BRAM` reads the
    /// word at `address[22:11]` into `rdata` under the held `ren`.
    #[inline(never)]
    fn expo_table(
        [expo_in_1, expo_in_2, expo_in_3]: [u32; 3],
        sclk_stb: bool,
        r: ExpoTable,
    ) -> ExpoTable {
        let value = u32::from(r.rdata) << 7 | 0x7F;
        let mut next = r;
        if sclk_stb {
            next.cnt = 0;
        } else {
            next.cnt = r.cnt.wrapping_add(1);
            match r.cnt {
                0b0000_0000 => next.address = expo_in_1,
                0b0000_1000 => next.expo_1_reg = value,
                0b0000_1001 => next.address = expo_in_2,
                0b0000_1111 => next.expo_2_reg = value,
                0b0001_0000 => next.address = expo_in_3,
                0b0001_1111 => next.expo_3_reg = value,
                _ => {}
            }
        }
        next.rdata = word(&EXPO, u64::from(r.address >> 11 & 0xFFF));
        next
    }

    /// `sine_table.v:25` and `:61`: `cnt` and the loads of `phase` and of
    /// `sine_1_reg` to `sine_3_reg` with `sine_sym` the way `expo_table`
    /// loads them; by `phase[23:22]` the quadrant reads the word at
    /// `phase[21:12]` or at its complement, and takes it or its negation at
    /// 24 bits; `sine_BRAM` reads the word at `phase_logic` into `rdata`.
    #[inline(never)]
    fn sine_table(
        [phase_1, phase_2, phase_3]: [u32; 3],
        sclk_stb: bool,
        r: SineTable,
    ) -> SineTable {
        let mut next = r;
        if sclk_stb {
            next.cnt = 0;
        } else {
            next.cnt = r.cnt.wrapping_add(1);
            match r.cnt {
                0b0000_0000 => next.phase = phase_1,
                0b0000_1000 => next.sine_1_reg = r.sine_sym,
                0b0000_1001 => next.phase = phase_2,
                0b0000_1111 => next.sine_2_reg = r.sine_sym,
                0b0001_0000 => next.phase = phase_3,
                0b0001_1111 => next.sine_3_reg = r.sine_sym,
                _ => {}
            }
        }
        let index = (r.phase >> 12 & 0x3FF) as u16;
        let negated = r.rdata.wrapping_neg() & 0xFF_FFFF;
        let (phase_logic, sine_sym) = match r.phase >> 22 & 0b11 {
            0b00 => (index, r.rdata),
            0b01 => (!index & 0x3FF, r.rdata),
            0b10 => (index, negated),
            _ => (!index & 0x3FF, negated),
        };
        next.phase_logic = phase_logic;
        next.sine_sym = sine_sym;
        next.rdata = word(&SINE, u64::from(r.phase_logic));
        next
    }

    /// `i2s_rx_ak5554.v:43`, `:47` and `:59`, on `posedge sclk`: `lrclk_r <=
    /// lrclk`, the shift of `sdata1` and `sdata2` into the right words under
    /// `lrclk_r` and into the left words otherwise, and on `lrclk_nedge =
    /// !lrclk & lrclk_r` the four channel words.
    #[inline(never)]
    fn i2s_rx_ak5554(
        lrclk: bool,
        rst: bool,
        [sdata1, sdata2]: [bool; 2],
        r: I2sRx,
    ) -> I2sRx {
        let lrclk_nedge = !lrclk && r.lrclk_r;
        let right_1 = r.right_1 << 1 | u32::from(sdata1);
        let right_2 = r.right_2 << 1 | u32::from(sdata2);
        let mut next = r;
        next.lrclk_r = lrclk;
        if r.lrclk_r {
            next.right_1 = right_1;
            next.right_2 = right_2;
        } else {
            next.left_1 = r.left_1 << 1 | u32::from(sdata1);
            next.left_2 = r.left_2 << 1 | u32::from(sdata2);
        }
        if rst {
            next.left_chan_1 = 0;
            next.left_chan_2 = 0;
            next.right_chan_1 = 0;
            next.right_chan_2 = 0;
        } else if lrclk_nedge {
            next.left_chan_1 = r.left_1;
            next.left_chan_2 = r.left_2;
            next.right_chan_1 = right_1;
            next.right_chan_2 = right_2;
        }
        next
    }

    /// `i2s_tx_ak4458.v:48`, `:57`, `:70` and `:76`, on `negedge sclk`:
    /// `bit_cnt` runs from 1 to `prescaler`, the words `{dac_in, 8'h00}`
    /// load where `bit_cnt == prescaler` under `lrclk`, `lrclk` turns over
    /// there, and each `sdata` takes the bit `32 - bit_cnt` of the right
    /// word under `lrclk` and of the left word otherwise, `x`, zero, past
    /// the word.
    #[inline(never)]
    fn i2s_tx_ak4458(
        dac_in: [[u32; 2]; 4],
        prescaler: u32,
        rst: bool,
        r: I2sTx,
    ) -> I2sTx {
        let index = 32_u32.wrapping_sub(r.bit_cnt);
        let bit = |left: u32, right: u32| {
            let word = if r.lrclk { right } else { left };
            index < 32 && word >> (index & 31) & 1 == 1
        };
        let [l1, l2, l3, l4] = r.left;
        let [r1, r2, r3, r4] = r.right;
        let mut next = r;
        next.bit_cnt = if rst || r.bit_cnt >= prescaler {
            1
        } else {
            r.bit_cnt.wrapping_add(1)
        };
        if r.bit_cnt == prescaler && r.lrclk {
            let [[a, b], [c, d], [e, f], [g, h]] = dac_in;
            next.left = [a << 8, c << 8, e << 8, g << 8];
            next.right = [b << 8, d << 8, f << 8, h << 8];
        }
        next.lrclk = if rst {
            true
        } else if r.bit_cnt == prescaler {
            !r.lrclk
        } else {
            r.lrclk
        };
        next.sdata1 = bit(l1, r1);
        next.sdata2 = bit(l2, r2);
        next.sdata3 = bit(l3, r3);
        next.sdata4 = bit(l4, r4);
        next
    }

    /// `top_adc_dac_schlappi.v`: one rising edge of `MCLK` over the input
    /// pins `J4_6`, `J4_7`, `J4_1`, `J4_10`, `J3_13`, `J4_8` and `J4_9`,
    /// then the edge of `BICK` it makes, answering the registers after the
    /// edges and the output pins `J4_2` to `J4_5`, `J3_2`, `J3_3`, `J3_4`,
    /// `J3_1`, `J3_5` to `J3_12`, `J3_14` and `LEDR_N`.
    #[inline(never)]
    fn top(
        [j4_6, j4_7, j4_1, j4_10, j3_13, j4_8, j4_9]: [bool; 7],
        r: Top,
    ) -> (Top, [bool; 18]) {
        let osc1_sync_in = j4_1;
        let lrck_stb = r.fs_gen.div_out_128_strobe_reg;
        let mux_clk_stb = r.fs_gen.div_out_256_strobe_reg;
        let adc = |rx: I2sRx| {
            [
                rx.left_chan_1 >> 8,
                rx.right_chan_1 >> 8,
                rx.left_chan_2 >> 8,
                rx.right_chan_2 >> 8,
            ]
        };
        let [
            adc1_out1,
            osc3_expo_mult_cv,
            osc1_lin_phase_cv,
            osc1_expo_mult_cv,
        ] = adc(r.adc1_i2s);
        let [_, osc3_lin_phase_cv, osc2_lin_phase_cv, osc2_expo_mult_cv] =
            adc(r.adc2_i2s);
        let [c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, ..] =
            r.mux_inputs.c.map(|value| value & 0xFF_FFFF);
        let (_, _, osc1_sync_out) = dds_outputs(r.osc1.osc);
        let osc1_freq_word = r.osc1.dds_freq_word;
        let osc1 = OscInputs {
            sclk_strobe: lrck_stb,
            coarse_mult_bias: c0,
            fine_div_bias: c1,
            phase_bias: c2,
            expo_mult_cv: 0,
            lin_phase_cv: osc1_lin_phase_cv.wrapping_add(osc1_expo_mult_cv)
                & 0xFF_FFFF,
            free_clocked_switch: true,
            linfm_pm_switch: c11 >> 22 & 1 == 1,
            highlow_multdiv_switch: c10 >> 22 & 1 == 1,
            ext_freq_word: 0,
            clocked_sync: false,
            ext_sync_in: !osc1_sync_in,
            from_expo_in: r.expos.expo_1_reg,
            voct: c9,
        };
        let osc2 = OscInputs {
            sclk_strobe: lrck_stb,
            coarse_mult_bias: c4,
            fine_div_bias: c5,
            phase_bias: c6,
            expo_mult_cv: osc2_expo_mult_cv,
            lin_phase_cv: osc2_lin_phase_cv,
            free_clocked_switch: j4_10,
            linfm_pm_switch: j3_13,
            highlow_multdiv_switch: true,
            ext_freq_word: osc1_freq_word,
            clocked_sync: osc1_sync_out,
            ext_sync_in: false,
            from_expo_in: r.expos.expo_2_reg,
            voct: 0,
        };
        let osc3 = OscInputs {
            sclk_strobe: lrck_stb,
            coarse_mult_bias: c3,
            fine_div_bias: c7,
            phase_bias: c8,
            expo_mult_cv: osc3_expo_mult_cv,
            lin_phase_cv: osc3_lin_phase_cv,
            free_clocked_switch: false,
            linfm_pm_switch: false,
            highlow_multdiv_switch: true,
            ext_freq_word: osc1_freq_word,
            clocked_sync: osc1_sync_out,
            ext_sync_in: false,
            from_expo_in: r.expos.expo_3_reg,
            voct: 0,
        };
        let saws = [
            r.osc1.osc.phase_adder,
            r.osc2.osc.phase_adder,
            r.osc3.osc.phase_adder,
        ];
        // The rising edge of `MCLK`.
        let mut next = Top {
            fs_gen: clockdiv256(false, r.fs_gen),
            mux_inputs: mux_decoder(
                adc1_out1,
                mux_clk_stb,
                false,
                r.mux_inputs,
            ),
            expos: expo_table(
                [r.osc1.to_expo, r.osc2.to_expo, r.osc3.to_expo],
                lrck_stb,
                r.expos,
            ),
            osc1: osc_state_machine(osc1, r.osc1),
            osc2: osc_state_machine(osc2, r.osc2),
            osc3: osc_state_machine(osc3, r.osc3),
            sines: sine_table(saws, lrck_stb, r.sines),
            pdn_reg: r.pdn_reg || r.heartbeat_cnt >> 22 & 1 == 1,
            heartbeat_cnt: r.heartbeat_cnt.wrapping_add(1) & 0x7F_FFFF,
            ..r
        };
        // The edge of `BICK = cnt[0]` that edge makes.
        let bick_before = r.fs_gen.cnt & 1 == 1;
        let bick = next.fs_gen.cnt & 1 == 1;
        let lrck = next.fs_gen.cnt >> 6 & 1 == 1;
        if !bick_before && bick {
            next.adc1_i2s =
                i2s_rx_ak5554(lrck, false, [j4_6, j4_7], next.adc1_i2s);
            next.adc2_i2s =
                i2s_rx_ak5554(lrck, false, [j4_8, j4_9], next.adc2_i2s);
        }
        if bick_before && !bick {
            let sine = next.sines;
            let wave = |osc: OscStateMachine| {
                let (saw, triangle, _) = dds_outputs(osc.osc);
                [saw, triangle]
            };
            let [osc1_saw, osc1_triangle] = wave(next.osc1);
            let [osc2_saw, _] = wave(next.osc2);
            let [osc3_saw, _] = wave(next.osc3);
            let dac_in = [
                [next.adc1_i2s.left_chan_1 >> 8, osc1_triangle],
                [osc1_saw, sine.sine_1_reg],
                [osc2_saw, sine.sine_2_reg],
                [osc3_saw, sine.sine_3_reg],
            ];
            next.dac1_i2s = i2s_tx_ak4458(dac_in, 32, false, next.dac1_i2s);
        }
        let pdn = next.pdn_reg;
        let dac = next.dac1_i2s;
        let counter = next.mux_inputs.counter;
        let pins = [
            true,
            bick,
            lrck,
            pdn,
            true,
            bick,
            dac.lrclk,
            pdn,
            dac.sdata1,
            dac.sdata2,
            dac.sdata3,
            dac.sdata4,
            counter >> 1 & 1 == 1,
            counter >> 2 & 1 == 1,
            counter >> 3 & 1 == 1,
            counter >> 4 & 1 == 1,
            osc1_sync_in,
            next.heartbeat_cnt >> 22 & 1 == 1,
        ];
        (next, pins)
    }

    holds!(
        clockdiv256, dds_signed, constant_division, rounding_up,
        osc_state_machine, mux_decoder, expo_table, sine_table,
        i2s_rx_ak5554, i2s_tx_ak4458, top
        => [Verilog]
    );
};

/// `arch/ice40/bug2030.ys:1` (YosysHQ/yosys issue 2030), the designs `top`
/// and `top2`: on `posedge clk` `tx_r <= tx` and `out <= px * a + py * b +
/// tx_r` over the `signed` 6-bit operands at the 12 bits of the `signed`
/// `out`, and `translate_x_r <= translate_x` and `out <= pretranslate_x * a
/// + pretranslate_y * b + translate_x_r` over the `signed` 16-bit operands
/// at the 24 bits of `out`, each operand extended with its sign.
/// `equiv_opt -run :prove -multiclock -assert` over `synth_ice40 -dsp`,
/// `clk2fflogic`, `miter -equiv` and `sat -set-init-zero -seq 4 -verify
/// -prove-asserts` prove `top` with 2 `SB_MAC16` (`:33`), and `synth_ice40
/// -dsp` maps `top2` onto 2 `SB_MAC16` (`:45`): each design holds.
const _: () = {
    #[inline(never)]
    fn top([px, py, tx, a, b]: [u8; 5], tx_r: u8) -> (u8, u16) {
        let s = |value: u8| sext(u64::from(value), 6);
        let sum = s(px)
            .wrapping_mul(s(a))
            .wrapping_add(s(py).wrapping_mul(s(b)))
            .wrapping_add(s(tx_r));
        (tx & 0x3F, low(sum, 12) as u16)
    }

    #[inline(never)]
    fn top2(
        [pretranslate_x, pretranslate_y, translate_x, a, b]: [u16; 5],
        translate_x_r: u16,
    ) -> (u16, u32) {
        let s = |value: u16| sext(u64::from(value), 16);
        let sum = s(pretranslate_x)
            .wrapping_mul(s(a))
            .wrapping_add(s(pretranslate_y).wrapping_mul(s(b)))
            .wrapping_add(s(translate_x_r));
        (translate_x, low(sum, 24) as u32)
    }

    holds!(top, top2 => [Verilog]);
};

/// `arch/ice40/bug2061.ys:1` (YosysHQ/yosys issue 2061), the design `top`
/// (`WIDTH 12`): the 13-bit `cnt` clears under `posedge rst` and else takes
/// `cnt + {13{last_n}}` while `last_n = cnt[12]` holds and `13'h1aaa`
/// otherwise. `synth_ice40` and `splitnets` leave 12 `SB_CARRY` whose `CO`
/// drives the `I3` of an `SB_LUT4`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(rst: bool, cnt: u16) -> u16 {
        if rst {
            0
        } else if cnt >> 12 & 1 != 0 {
            cnt.wrapping_add(0x1FFF) & 0x1FFF
        } else {
            0x1AAA
        }
    }

    holds!(top => [Verilog]);
};

/// `arch/ice40/counter.ys:2`, the design `top` of `common/counter.v`:
/// `equiv_opt -assert -multiclock` over `synth_ice40` maps it onto 6
/// `SB_CARRY`, 8 `SB_DFFR` and 8 `SB_LUT4`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    holds!(top => [Verilog]);
};

/// `arch/ice40/dffs.ys:4` and `:13`, the designs `dff` and `dffe` of
/// `common/dffs.v`: `equiv_opt -assert` over `synth_ice40` maps them onto
/// one `SB_DFF` and one `SB_DFFE`: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe => [Verilog]);
};

/// `arch/ice40/dpram.ys:2`, the design `top` of `arch/ice40/dpram.v`, the
/// design of `arch/ecp5/dpram.v`: `memory -nomap`, `equiv_opt -run :prove`
/// over `synth_ice40`, `miter -equiv` and `sat -verify -prove-asserts -seq
/// 3 -set-init-zero` prove the netlist, one `SB_RAM40_4K`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(
        din: u64,
        write_en: bool,
        waddr: u64,
        raddr: u64,
        mem: &mut [u64; 256],
    ) -> u64 {
        let dout = word(mem, index::<256>(raddr));
        if write_en {
            put(mem, index::<256>(waddr), din & 0xFF);
        }
        dout
    }

    holds!(top => [Verilog]);
};

/// `arch/ice40/fsm.ys:2`, the design `fsm` of `common/fsm.v`: `equiv_opt
/// -run :prove` over `synth_ice40`, `miter -equiv` and `sat -verify
/// -prove-asserts -set-at 1 in_reset 1 -seq 20 -prove-skip 1` prove the
/// netlist, 4 `SB_DFF`, 2 `SB_DFFESR` and at most 16 `SB_LUT4`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(fsm => [Verilog]);
};

/// `arch/ice40/ice40_dsp_const.ys:1` and `:10`, the designs `top`, `b =
/// a * $unsigned(5'b01111)` over the 15-bit `a` at 19 bits, which `prep`
/// and `ice40_dsp` map onto one `SB_MAC16`, and `ref`, the netlist of one
/// `SB_MAC16` of `A {1'h0, a}` and `B 16'b1111` whose `O` drives `{_3_,
/// b}`, the 16x16 product of its two operands. `techmap -wb -D EQUIV
/// -autoproc` over `cells_sim.v`, `async2sync`, `equiv_make top ref
/// equiv`, `equiv_induct` and `equiv_status -assert` prove `equiv`: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16) -> u32 {
        u32::from(a & 0x7FFF).wrapping_mul(0b01111)
    }

    #[inline(never)]
    fn r#ref(a: u16) -> u32 {
        u32::from(a & 0x7FFF).wrapping_mul(0b1111) & 0x7_FFFF
    }

    #[inline(never)]
    fn equiv(a: u16) {
        asserted(top(a) == r#ref(a));
    }

    holds!(top, r#ref, equiv => [Verilog]);
};

/// `arch/ice40/ice40_dsp.ys:1`, the design `top` over `read_verilog -lib`
/// of `cells_sim.v`: the `SB_MAC16` `m1` of `a` and `16'd1234` into `o1`,
/// `o2 = a * 16'd0`, the `SB_MAC16` `m2` into the unread `o3`, the unread
/// `o4 = a * b`, and the `SB_MAC16` `m3` of `a` and `b` into `o5`; each
/// `SB_MAC16`, a cell of the library left out, answers its `O` as an
/// argument of the body. `ice40_dsp` completes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(_a: u16, _b: u16, [m1_o, _, m3_o]: [u32; 3]) -> [u32; 3] {
        [m1_o, 0, m3_o]
    }

    holds!(top => [Verilog]);
};

/// `arch/ice40/ice40_opt.ys`, three designs. `:1` `top`: the
/// `$__ICE40_CARRY_WRAPPER` `u0` of `LUT ~16'b0110_1001_1001_0110` and
/// `I3_IS_CI 1` over `A = B = 1'b0`, whose `O` reads the LUT at `{CI, B, A,
/// I0}` and whose `CO[0]` carries `A`, `B` and `CI`, and the `SB_CARRY` `u1`
/// of `~A`, `~B` and `CI` into `CO[1]`; `equiv_opt -assert` over
/// `ice40_opt` leaves one `$lut`. `:32` `delay_element`: the `SB_CARRY`
/// `carry` of the constant registers `const_zero = 0` and `const_one = 1`
/// and `chainin` into `chainout`, the `SB_LUT4` `lut` of `16'hFF00` over
/// `{chainin, 1, 0, 0}` into `delay_tap`, and the `SB_DFFER` `flipflop`
/// loading `delay_tap` into `latch` under `enable` and clearing under
/// `reset`; `synth_ice40` keeps one `SB_LUT4` and the `(* keep *)`
/// `SB_CARRY`. `:93` `top_2`: the `SB_LUT4` `u0` of `8'b1001_0110` over
/// `{1'bz, I2, I1, I0}` into `O`, and the wrapper `u1` of `LUT ~8'b1001_0110`
/// and `I3_IS_CI 0` over constant zeros into `O2`; `ice40_opt` completes.
/// Each design holds.
const _: () = {
    #[inline(never)]
    fn top(ci: bool, i0: bool) -> ([bool; 2], bool) {
        let o = sb_lut4(!0b0110_1001_1001_0110, [i0, false, false, ci]);
        ([sb_carry(false, false, ci), sb_carry(true, true, ci)], o)
    }

    #[inline(never)]
    fn delay_element(
        reset: bool,
        enable: bool,
        chainin: bool,
        latch: bool,
    ) -> (bool, bool) {
        let (const_zero, const_one) = (false, true);
        let chainout = sb_carry(const_zero, const_one, chainin);
        let delay_tap =
            sb_lut4(0xFF00, [const_zero, const_zero, const_one, chainin]);
        let latch = if reset {
            false
        } else if enable {
            delay_tap
        } else {
            latch
        };
        (chainout, latch)
    }

    #[inline(never)]
    fn top_2(_i3: bool, i2: bool, i1: bool, i0: bool) -> (bool, bool) {
        let o = sb_lut4(0b1001_0110, [i0, i1, i2, false]);
        let o2 = sb_lut4(u16::from(!0b1001_0110_u8), [false; 4]);
        (o, o2)
    }

    holds!(top, delay_element, top_2 => [Verilog]);
};

/// `arch/ice40/ice40_wrapcarry.ys:1` and `:25`, two designs `top`, the
/// second with attributes on its cells: the `SB_CARRY` `carry` of `A`, `B`
/// and `CI` into `CO` and the `SB_LUT4` `adder` of `16'b0110_1001_1001_0110`
/// over `{1'b0, B, A, 1'b0}` into `O`. `ice40_wrapcarry` folds each pair
/// into one `$__ICE40_CARRY_WRAPPER`, and `ice40_wrapcarry -unwrap` gives
/// back the two cells with their attributes (`top`, `top_2`): each design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool, b: bool, ci: bool) -> (bool, bool) {
        let o = sb_lut4(0b0110_1001_1001_0110, [false, a, b, false]);
        (o, sb_carry(a, b, ci))
    }

    #[inline(never)]
    fn top_2(a: bool, b: bool, ci: bool) -> (bool, bool) {
        let o = sb_lut4(0b0110_1001_1001_0110, [false, a, b, false]);
        (o, sb_carry(a, b, ci))
    }

    holds!(top, top_2 => [Verilog]);
};

/// `arch/ice40/latches.ys:4`, `:15` and `:26`, the designs `latchp`,
/// `latchn` and `latchsr` of `common/latches.v`: `synth_ice40 -latches
/// info` maps them onto one, one and 2 `SB_LUT4`, the latches spelled as
/// loops of LUTs: each design holds.
const _: () = {
    #[inline(never)]
    fn latchp(d: bool, en: bool, q: bool) -> bool {
        common::latchp(d, en, q)
    }

    #[inline(never)]
    fn latchn(d: bool, en: bool, q: bool) -> bool {
        common::latchn(d, en, q)
    }

    #[inline(never)]
    fn latchsr(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    holds!(latchp, latchn, latchsr => [Verilog]);
};

/// `arch/ice40/macc.ys:5` and `:13`, the designs `top` and `top2` of
/// `arch/ice40/macc.v` (`A_WIDTH 6`, `B_WIDTH 6`): `top` clears the 12-bit
/// `reg_tmp_c` under `set` and else takes `a * b + c` on `posedge clk`;
/// `top2` loads `reg_a <= a`, `reg_b <= b` and `reg_tmp_c <= reg_a * reg_b +
/// c` while `hold` stays low; the `signed` operands extend with their sign
/// and `c` reads `reg_tmp_c`. `equiv_opt -assert -multiclock` over
/// `synth_ice40 -dsp` maps `top` onto one `SB_MAC16`, and `equiv_opt -run
/// :prove -multiclock -assert`, `clk2fflogic`, `miter -equiv` and `sat
/// -set-init-zero -seq 4 -verify -prove-asserts` prove `top2` with one
/// `SB_MAC16`: each design holds.
const _: () = {
    #[inline(never)]
    fn top(set: bool, a: u8, b: u8, reg_tmp_c: u16) -> u16 {
        if set {
            0
        } else {
            let product =
                sext(u64::from(a), 6).wrapping_mul(sext(u64::from(b), 6));
            low(product.wrapping_add(u64::from(reg_tmp_c)), 12) as u16
        }
    }

    #[inline(never)]
    fn top2(
        hold: bool,
        a: u8,
        b: u8,
        (reg_a, reg_b, reg_tmp_c): (u8, u8, u16),
    ) -> (u8, u8, u16) {
        if hold {
            return (reg_a, reg_b, reg_tmp_c);
        }
        let product =
            sext(u64::from(reg_a), 6).wrapping_mul(sext(u64::from(reg_b), 6));
        (
            a & 0x3F,
            b & 0x3F,
            low(product.wrapping_add(u64::from(reg_tmp_c)), 12) as u16,
        )
    }

    holds!(top, top2 => [Verilog]);
};

/// `arch/ice40/memories.ys`, 19 runs, each `synth_ice40` over one design of
/// `common/blockram.v` or `common/blockrom.v` at its `ADDRESS_WIDTH` and
/// `DATA_WIDTH`, some under an attribute on `m:memory`: `sync_ram_sdp` at
/// 11 and 2 (`:5`), 10 and 4 (`:11`, `_2`), 9 and 8 (`:17`, `_3`) and 8 and
/// 16 (`:23`, `_4`), one `SB_RAM40_4K` each; at 2 and 8 (`:31`, `_5`), zero
/// `SB_RAM40_4K` and some `SB_DFFE`; the same under `syn_ramstyle "block_ram"`,
/// `syn_ramstyle "Block_RAM"` and `ram_block 1` (`:38` to `:52`, `_6` to `_8`),
/// one `SB_RAM40_4K`, and under `syn_ramstyle "registers"` and `logic_block 1`
/// (`:59`, `:67`, `_9`, `_10`), flip-flops. `sync_rom` at 11 and 2, 10 and 4, 9
/// and 8, 8 and 16 (`:78` to `:96`, `sync_rom` to `_4`), one `SB_RAM40_4K`
/// each; at 2 and 8 (`:104`, `_5`), LUTs; under `syn_romstyle "ebr"` and
/// `rom_block 1` (`:111`, `:118`, `_6`, `_7`), one `SB_RAM40_4K`; under
/// `syn_romstyle "logic"` and `logic_block 1` (`:125`, `:133`, `_8`, `_9`),
/// LUTs. Each design holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (11, 2),
        sync_ram_sdp_2 => (10, 4),
        sync_ram_sdp_3 => (9, 8),
        sync_ram_sdp_4 => (8, 16),
        sync_ram_sdp_5 => (2, 8),
        sync_ram_sdp_6 => (2, 8),
        sync_ram_sdp_7 => (2, 8),
        sync_ram_sdp_8 => (2, 8),
        sync_ram_sdp_9 => (2, 8),
        sync_ram_sdp_10 => (2, 8),
    );
    rom!(
        sync_rom => (11, 2),
        sync_rom_2 => (10, 4),
        sync_rom_3 => (9, 8),
        sync_rom_4 => (8, 16),
        sync_rom_5 => (2, 8),
        sync_rom_6 => (2, 8),
        sync_rom_7 => (2, 8),
        sync_rom_8 => (2, 8),
        sync_rom_9 => (2, 8),
    );
};

/// `arch/ice40/mul.ys:2`, the design `top` of `common/mul.v`: `equiv_opt
/// -assert -multiclock` over `synth_ice40 -dsp` maps it onto one
/// `SB_MAC16`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8, y: u8) -> u16 {
        common::mul(u64::from(x), u64::from(y), (6, 6, 12)) as u16
    }

    holds!(top => [Verilog]);
};

/// `arch/ice40/mux.ys:4`, `:13`, `:23` and `:33`, the designs `mux2`,
/// `mux4`, `mux8` and `mux16` of `common/mux.v`: `equiv_opt -assert` over
/// `synth_ice40` maps them onto one, 3, 6, and 13 or 14 `SB_LUT4`: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    holds!(mux2, mux4, mux8, mux16 => [Verilog]);
};

/// `arch/ice40/rom.ys:1`, the design `top` of `arch/ice40/rom.v`, the
/// design of `arch/ecp5/rom.v`: `equiv_opt -assert` over `synth_ice40`
/// leaves at most 6 `SB_LUT4`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(addr: u8) -> u8 {
        match addr & 0x1F {
            0 => 0x4,
            1 => 0x9,
            2 => 0x1,
            15 => 0x8,
            16 => 0x1,
            17 => 0x0,
            _ => 0x0,
        }
    }

    holds!(top => [Verilog]);
};

/// `arch/ice40/spram.ys:1` and `:9`, the design `top` of
/// `arch/ice40/spram.v` (`DATA_WIDTH 8`, `ADDR_WIDTH 8`), the `(* ram_style
/// = "huge" *)` memory of 256 words: on `posedge clk` `write_enable` writes
/// `write_data` at `addr`, and else `read_data` reads the word at `addr`,
/// under `SKIP_RDEN || read_enable`; `SKIP_RDEN 1` as it stands (`top`)
/// and `SKIP_RDEN 0` (`top_2`). `synth_ice40` maps each onto one
/// `SB_SPRAM256KA`: each design holds.
const _: () = {
    #[inline(always)]
    fn spram(
        skip_rden: bool,
        (write_enable, read_enable, write_data, addr): (bool, bool, u64, u64),
        read_data: u64,
        mem: &mut [u64; 256],
    ) -> u64 {
        let at = index::<256>(addr);
        if write_enable {
            put(mem, at, write_data & 0xFF);
            read_data
        } else if skip_rden || read_enable {
            word(mem, at)
        } else {
            read_data
        }
    }

    #[inline(never)]
    fn top(
        ports: (bool, bool, u64, u64),
        read_data: u64,
        mem: &mut [u64; 256],
    ) -> u64 {
        spram(true, ports, read_data, mem)
    }

    #[inline(never)]
    fn top_2(
        ports: (bool, bool, u64, u64),
        read_data: u64,
        mem: &mut [u64; 256],
    ) -> u64 {
        spram(false, ports, read_data, mem)
    }

    holds!(top, top_2 => [Verilog]);
};

/// `arch/ice40/tribuf.ys:2`, the design `tristate` of `common/tribuf.v`:
/// `tribuf`, `synth` and `equiv_opt -assert` over `synth_ice40` with the
/// models of `simcells.v` leave one `$_TBUF_`: the design holds.
const _: () = {
    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(tristate => [Verilog]);
};

/// `arch/intel_alm/add_sub.ys:2`, `arch/intel_alm/logic.ys:2` and
/// `arch/intel_alm/shifter.ys:2`, the designs `top` of `common/add_sub.v`,
/// `common/logic.v` and `common/shifter.v` (`add_sub`, `logic`, `shifter`):
/// `equiv_opt -assert` over `synth_intel_alm -family cyclonev -noiopad
/// -noclkbuf` maps them onto 9 `MISTRAL_ALUT_ARITH`, onto 4 `MISTRAL_NOT`, 3
/// `MISTRAL_ALUT2` and 2 `MISTRAL_ALUT4`, and onto 8 `MISTRAL_FF`: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(add_sub, logic, shifter => [Verilog]);
};

/// `arch/intel_alm/adffs.ys:4`, `:16`, `:27` and `:39`, the designs `adff`,
/// `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt -async2sync
/// -assert` over `synth_intel_alm -family cyclonev` maps them onto one
/// `MISTRAL_FF` each, with one `MISTRAL_NOT`, zero, one `MISTRAL_ALUT2` and
/// 2 `MISTRAL_NOT`: each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/intel_alm/blockram.ys:2`, the design `sync_ram_sdp` of
/// `common/blockram.v` at `ADDRESS_WIDTH 10` and `DATA_WIDTH 10`:
/// `synth_intel_alm -family cyclonev -noiopad -noclkbuf` maps it onto one
/// `MISTRAL_NOT` and one `MISTRAL_M10K`: the design holds.
const _: () = {
    sdp!(sync_ram_sdp => (10, 10));
};

/// `arch/intel_alm/counter.ys:2` and `arch/intel_alm/fsm.ys:2`, the designs
/// `top` of `common/counter.v` (`counter`) under `equiv_opt -assert
/// -async2sync`, 2 `MISTRAL_NOT`, 8 `MISTRAL_ALUT_ARITH` and 8 `MISTRAL_FF`,
/// and `fsm` of `common/fsm.v` under `equiv_opt -run :prove`, `async2sync`,
/// `miter -equiv` and `sat -verify -prove-asserts -set-at 1 in_reset 1
/// -seq 20 -prove-skip 1`, 6 `MISTRAL_FF` and at most 14 LUTs, each over
/// `synth_intel_alm -family cyclonev`: each design holds.
const _: () = {
    #[inline(never)]
    fn counter(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(counter, fsm => [Verilog]);
};

/// `arch/intel_alm/dffs.ys:4` and `:14`, the designs `dff` and `dffe` of
/// `common/dffs.v`: `equiv_opt -async2sync -assert` over `synth_intel_alm
/// -family cyclonev` maps each onto one `MISTRAL_FF`: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe => [Verilog]);
};

/// `arch/intel_alm/lutram.ys:2` and `:23`, the design `lutram_1w1r` of
/// `common/lutram.v` as it stands (`A_WIDTH 6`, `D_WIDTH 8`), twice
/// (`lutram_1w1r`, `lutram_1w1r_2`): `memory -nomap`, `equiv_opt -run
/// :prove` over `synth_intel_alm -family cyclonev -nobram`, `miter -equiv`
/// and `sat -verify -prove-asserts -seq 3 -set-init-zero` prove each
/// netlist, 16 `MISTRAL_MLAB`, 2 `MISTRAL_ALUT2`, 8 `MISTRAL_ALUT3` and 8
/// `MISTRAL_FF`: each design holds.
const _: () = {
    #[inline(never)]
    fn lutram_1w1r(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    #[inline(never)]
    fn lutram_1w1r_2(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    holds!(lutram_1w1r, lutram_1w1r_2 => [Verilog]);
};

/// `arch/intel_alm/mul.ys`, three runs of the design `top` of
/// `common/mul.v` under `equiv_opt -assert` over `synth_intel_alm -family
/// cyclonev`, at `X_WIDTH`, `Y_WIDTH` and `A_WIDTH` 8, 8 and 16 (`:2`, one
/// `MISTRAL_MUL9X9`), 17, 17 and 34 (`:14`, `top_2`, one
/// `MISTRAL_MUL18X18`), and 26, 26 and 52 (`:26`, `top_3`, one
/// `MISTRAL_MUL27X27`): each design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8, y: u8) -> u16 {
        u16::from(x).wrapping_mul(u16::from(y))
    }

    #[inline(never)]
    fn top_2(x: u32, y: u32) -> u64 {
        common::mul(u64::from(x), u64::from(y), (17, 17, 34))
    }

    #[inline(never)]
    fn top_3(x: u32, y: u32) -> u64 {
        common::mul(u64::from(x), u64::from(y), (26, 26, 52))
    }

    holds!(top, top_2, top_3 => [Verilog]);
};

/// `arch/intel_alm/mux.ys:5`, `:15`, `:25` and `:36`, the designs `mux2`,
/// `mux4`, `mux8` and `mux16` of `common/mux.v`: `equiv_opt -assert` over
/// `synth_intel_alm -family cyclonev` maps them onto one `MISTRAL_ALUT3`,
/// one `MISTRAL_ALUT6`, one `MISTRAL_ALUT3` and 2 `MISTRAL_ALUT6`, and at
/// most one `MISTRAL_ALUT3`, 2 `MISTRAL_ALUT5` and 5 `MISTRAL_ALUT6`: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    holds!(mux2, mux4, mux8, mux16 => [Verilog]);
};

/// `arch/intel_alm/tribuf.ys:2`, the design `tristate` of
/// `common/tribuf.v`: `tribuf`, `synth` and `equiv_opt -assert` over
/// `synth_intel_alm -family cyclonev` with the models of `simcells.v` leave
/// one `$_TBUF_`: the design holds.
const _: () = {
    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(tristate => [Verilog]);
};

/// `arch/machxo2/add_sub.ys:2`, `arch/machxo2/logic.ys:2` and
/// `arch/machxo2/shifter.ys:2`, the designs `top` of `common/add_sub.v`,
/// `common/logic.v` and `common/shifter.v` (`add_sub`, `logic`, `shifter`):
/// `equiv_opt -assert` over `synth_lattice -family xo2` maps them onto 10
/// `LUT4`, onto 9 `LUT4`, and onto 8 `TRELLIS_FF`: each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(add_sub, logic, shifter => [Verilog]);
};

/// `arch/machxo2/adffs.ys:4`, `:13`, `:23` and `:33`, the designs `adff`,
/// `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt -async2sync
/// -assert` over `synth_lattice -family xo2` maps each onto one
/// `TRELLIS_FF` and, for the last three, one `LUT4`: each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/machxo2/counter.ys:2` and `arch/machxo2/fsm.ys:2`, the designs
/// `top` of `common/counter.v` (`counter`) under `equiv_opt -assert
/// -multiclock`, 4 `CCU2D` and 8 `TRELLIS_FF`, and `fsm` of `common/fsm.v`
/// under `equiv_opt -run :prove`, `miter -equiv` and `sat -verify
/// -prove-asserts -set-at 1 in_reset 1 -seq 20 -prove-skip 1`, at most 16
/// `LUT4` and 6 `TRELLIS_FF`, each over `synth_lattice -family xo2`: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn counter(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(counter, fsm => [Verilog]);
};

/// `arch/machxo2/dffs.ys:4` and `:13`, the designs `dff` and `dffe` of
/// `common/dffs.v`: `equiv_opt -assert` over `synth_lattice -family xo2`
/// maps each onto one `TRELLIS_FF`: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe => [Verilog]);
};

/// `arch/machxo2/lutram.ys:2`, the design `lutram_1w1r` of
/// `common/lutram.v` as it stands (`A_WIDTH 6`, `D_WIDTH 8`): `equiv_opt
/// -run :prove` over `synth_lattice -family xo2`, `miter -equiv` and `sat
/// -verify -prove-asserts -seq 5 -set-init-zero` prove the netlist, 28
/// `LUT4`, 8 `TRELLIS_DPR16X4` and 8 `TRELLIS_FF`: the design holds.
const _: () = {
    #[inline(never)]
    fn lutram_1w1r(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    holds!(lutram_1w1r => [Verilog]);
};

/// `arch/machxo2/mux.ys:4`, `:13`, `:23` and `:33`, the designs `mux2`,
/// `mux4`, `mux8` and `mux16` of `common/mux.v`: `equiv_opt -assert` over
/// `synth_lattice -family xo2` maps them onto one, 3, 6 and at most 13
/// `LUT4`: each design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    holds!(mux2, mux4, mux8, mux16 => [Verilog]);
};

/// `arch/machxo2/tribuf.ys:2`, the design `tristate` of `common/tribuf.v`:
/// `equiv_opt -assert` over `synth_lattice -family xo2` with the models of
/// `simcells.v` leaves one `$_TBUF_`: the design holds.
const _: () = {
    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(tristate => [Verilog]);
};

/// `arch/nanoxplore/add_sub.ys`, three designs `top` under `equiv_opt -run
/// :prove` over `synth_nanoxplore -noiopad`, `miter -equiv` and `sat
/// -verify -prove-asserts -seq 3 -set-init-zero`: `:2` the design of
/// `common/add_sub.v`, 2 `NX_CY` and 4 `NX_LUT`; `:16` `top_2`, `{CO, A} =
/// x + y + CI` over the 6-bit `x` and `y`, 2 `NX_CY`; `:46` `top_3`, `A = x
/// + y` over the 190-bit `x` and `y`, read as three 64-bit words, the
/// lowest first, 48 `NX_CY`: each design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn top_2(x: u8, y: u8, ci: bool) -> (u8, bool) {
        let sum = (x & 0x3F).wrapping_add(y & 0x3F).wrapping_add(u8::from(ci));
        (sum & 0x3F, sum >> 6 & 1 != 0)
    }

    #[inline(never)]
    fn top_3([x0, x1, x2]: [u64; 3], [y0, y1, y2]: [u64; 3]) -> [u64; 3] {
        let a0 = x0.wrapping_add(y0);
        let c0 = u64::from(a0 < x0);
        let a1 = x1.wrapping_add(y1);
        let c1 = u64::from(a1 < x1);
        let a1c = a1.wrapping_add(c0);
        let c1 = c1 | u64::from(a1c < a1);
        let a2 = x2.wrapping_add(y2).wrapping_add(c1);
        [a0, a1c, low(a2, 62)]
    }

    holds!(top, top_2, top_3 => [Verilog]);
};

/// `arch/nanoxplore/adffs.ys:4`, `:15`, `:27` and `:39`, the designs
/// `adff`, `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt
/// -async2sync -assert` over `synth_nanoxplore -noiopad` maps each onto one
/// `NX_DFF` and, for the last three, one `NX_LUT`: each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/nanoxplore/dffs.ys:4` and `:14`, the designs `dff` and `dffe` of
/// `common/dffs.v`: `equiv_opt -assert -async2sync` over `synth_nanoxplore
/// -noiopad`, under `-min_ce_use 0` for `dffe`, maps each onto one `NX_DFF`:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe => [Verilog]);
};

/// `arch/nanoxplore/fsm.ys:2`, `arch/nanoxplore/logic.ys:2` and
/// `arch/nanoxplore/shifter.ys:2`, the designs `fsm` of `common/fsm.v`,
/// under `equiv_opt -run :prove`, `async2sync`, `miter -equiv` and `sat
/// -verify -prove-asserts -set-at 1 in_reset 1 -seq 20 -prove-skip 1`, 6
/// `NX_DFF` and at least 13 `NX_LUT`, and `top` of `common/logic.v` and
/// `common/shifter.v` (`logic`, `shifter`) under `equiv_opt -assert`, 9
/// `NX_LUT` and 8 `NX_DFF`, each over `synth_nanoxplore -noiopad`: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(fsm, logic, shifter => [Verilog]);
};

/// `arch/nanoxplore/latches.ys:4`, `:15` and `:26`, the designs `latchp`,
/// `latchn` and `latchsr` of `common/latches.v`: `synth_nanoxplore
/// -noiopad -latches info` maps them onto one, one and 2 `NX_LUT`, the
/// latches spelled as loops of LUTs: each design holds.
const _: () = {
    #[inline(never)]
    fn latchp(d: bool, en: bool, q: bool) -> bool {
        common::latchp(d, en, q)
    }

    #[inline(never)]
    fn latchn(d: bool, en: bool, q: bool) -> bool {
        common::latchn(d, en, q)
    }

    #[inline(never)]
    fn latchsr(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    holds!(latchp, latchn, latchsr => [Verilog]);
};

/// `arch/nanoxplore/lutram.ys`, five designs, each under `equiv_opt -run
/// :prove` over `synth_nanoxplore -noiopad`, `miter -equiv` and `sat
/// -verify -prove-asserts -seq 3 -set-init-zero`: `:4` `lutram_dpreg`
/// (`D_WIDTH 18`, `A_WIDTH 5`), which writes `data` at `addr_w` under `we`
/// and reads `q <= ram[addr_r]`, one `NX_RFB_U` of `mode 0` and 18
/// `NX_DFF`; `:48` `lutram_1w1r` of `common/lutram.v` at `A_WIDTH 5` and
/// `D_WIDTH 18`, `mode 1`; `:68` `lutram_1w1r_2` at 6 and 18, `mode 2`;
/// `:88` `lutram_1w1r_3` at 5 and 36, `mode 3` and 36 `NX_DFF`; `:108`
/// `lutram_1w2r` at `A_WIDTH 5` and `D_WIDTH 18`, which writes `data_a` at
/// `addr_a` under `we_a` and reads `q_a` and `q_b` at `addr_a` and
/// `addr_b`, `mode 4` and 36 `NX_DFF`: each design holds.
const _: () = {
    #[inline(never)]
    fn lutram_dpreg(
        data: u64,
        [addr_w, addr_r]: [u64; 2],
        we: bool,
        ram: &mut [u64; 32],
    ) -> u64 {
        let q = word(ram, index::<32>(addr_r));
        if we {
            put(ram, index::<32>(addr_w), data & 0x3_FFFF);
        }
        q
    }

    #[inline(never)]
    fn lutram_1w1r(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 32],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 18, mem)
    }

    #[inline(never)]
    fn lutram_1w1r_2(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 18, mem)
    }

    #[inline(never)]
    fn lutram_1w1r_3(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 32],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 36, mem)
    }

    #[inline(never)]
    fn lutram_1w2r(
        [data_a, _]: [u64; 2],
        [addr_a, addr_b]: [u64; 2],
        we_a: bool,
        ram: &mut [u64; 32],
    ) -> [u64; 2] {
        let (addr_a, addr_b) = (index::<32>(addr_a), index::<32>(addr_b));
        let q = [word(ram, addr_a), word(ram, addr_b)];
        if we_a {
            put(ram, addr_a, data_a & 0x3_FFFF);
        }
        q
    }

    holds!(lutram_dpreg, lutram_1w1r, lutram_1w1r_2, lutram_1w1r_3, lutram_1w2r => [Verilog]);
};

/// `arch/nanoxplore/meminit.ys`, three runs of the design `top` of
/// `arch/nanoxplore/meminit.v` (`PRIME 237481091`): the `(* syn_ramstyle =
/// "distributed" *)` memory of `2**DEPTH_LOG2` words of `WIDTH` bits, word
/// `i` holding `PRIME * (i*2+1)` at `WIDTH` bits, read in order by the
/// counter `counter` until it wraps (`done`), each read word `read_val`
/// compared on the next edge with `PRIME * (read_addr*2+1)` under `assert`.
/// `prep`, `opt_dff`, `prep -rdff`, `synth_nanoxplore`, `techmap` over the
/// models, `async2sync` and `sim -assert -q -n {N} -clock clk` run each
/// netlist for `N` clocks, every assertion holding: `:2` `DEPTH_LOG2 5`,
/// `WIDTH 36`, 66 clocks (`top`); `:20` 6, 18 and 34 clocks (`top_2`);
/// `:38` 8, 18 and 258 clocks (`top_3`). Each design holds.
const _: () = {
    const PRIME: u64 = 237_481_091;

    const fn words<const N: usize>(width: u32) -> [u64; N] {
        let mut words = [0_u64; N];
        let mut i = 0;
        while i < N {
            words[i] = PRIME.wrapping_mul(i as u64 * 2 + 1)
                & u64::MAX.wrapping_shr(64 - width);
            i += 1;
        }
        words
    }

    #[inline(always)]
    fn run<const N: usize>(mem: &[u64; N], width: u32, clocks: u32) {
        let mut counter = 0_u64;
        let mut done = false;
        let mut did_read = false;
        let mut read_addr = 0_u64;
        let mut read_val = 0_u64;
        let mut clock = 0_u32;
        while clock < clocks {
            if did_read {
                let expect_val = low(
                    PRIME.wrapping_mul(
                        read_addr.wrapping_mul(2).wrapping_add(1),
                    ),
                    width,
                );
                asserted(read_val == expect_val);
            }
            if !done {
                did_read = true;
                read_addr = counter;
                read_val = word(mem, counter);
                counter = index::<N>(counter.wrapping_add(1));
            } else {
                did_read = false;
            }
            if counter == 0 {
                done = true;
            }
            clock = clock.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn top() {
        const MEM: [u64; 32] = words(36);
        run(&MEM, 36, 66);
    }

    #[inline(never)]
    fn top_2() {
        const MEM: [u64; 64] = words(18);
        run(&MEM, 18, 34);
    }

    #[inline(never)]
    fn top_3() {
        const MEM: [u64; 256] = words(18);
        run(&MEM, 18, 258);
    }

    holds!(top, top_2, top_3 => [Verilog]);
};

/// `arch/nanoxplore/mux.ys:4`, `:14`, `:24` and `:34` and
/// `arch/nanoxplore/tribuf.ys:2`, the designs `mux2`, `mux4`, `mux8` and
/// `mux16` of `common/mux.v` under `equiv_opt -assert` over
/// `synth_nanoxplore -noiopad`, one `NX_LUT` for `mux2` and at most 13 for
/// `mux16`, and `tristate` of `common/tribuf.v` under `tribuf`, `synth` and
/// `equiv_opt -assert` over `synth_nanoxplore`, one `NX_IOB` and 2
/// `NX_IOB_I`: each design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(mux2, mux4, mux8, mux16, tristate => [Verilog]);
};

/// `arch/microchip/dff_opt.ys:19`, the design `dff_opt`: on `posedge clk`
/// `foo` clears under `&RST_comb` and else takes `&D_comb`, `EN_comb`
/// unread, and `bar = foo`. `synth_microchip -top dff_opt -family polarfire
/// -noiopad` maps it onto one `SLE`, one `CFG4` and one `CLKBUF`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn dff_opt(d_comb: u8, _en_comb: u8, rst_comb: u8) -> bool {
        if rst_comb & 0b11 == 0b11 {
            false
        } else {
            d_comb & 0b11 == 0b11
        }
    }

    holds!(dff_opt => [Verilog]);
};

/// `arch/microchip/dff.ys`, six runs of `synth_microchip -family polarfire
/// -noiopad`: `:19` `top`, whose `Q` sets under `negedge rst` and loads `D`
/// under `en` on `posedge clk`, one `SLE` and one `CLKBUF`; `:42` `dff` and
/// `:49` `dffe` of `common/dffs.v` and `:56` `adff`, `:64` `adffn` and `:71`
/// `dffs` of `common/adffs.v`, each under `-D NO_INIT`, one `SLE`, one
/// `CLKBUF` and, for `adff` and `dffs`, one `CFG1`: each design holds.
const _: () = {
    #[inline(never)]
    fn top(en: bool, rst: bool, d: bool, q: bool) -> bool {
        if !rst {
            true
        } else if en {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    holds!(top, dff, dffe, adff, adffn, dffs => [Verilog]);
};

/// `arch/microchip/dsp.ys`, seven designs under `synth_microchip -family
/// polarfire -noiopad`, the `signed` operands extended with their sign to
/// the width of each expression: `:19` `pre_adder`, `out_Y = in_A * (in_B +
/// in_D)` at 12 bits; `:35` `post_adder`, `out_Y = (in_B*in_A)+in_C` at 36
/// bits; `:51` `pre_post_adder`, `out_Y = ((in_D + in_B)*in_A)+in_C` at 13
/// bits; `:69` `mac`, whose `out_P` clears while `srst_P` stays low and
/// else takes `in_A * (in_B + in_D) + out_P` at 12 bits on `posedge clk`;
/// `:94` `cas`, `out_P = in_A * (in_B + in_D) + cascade` at 12 bits over
/// the 10-bit `cascade = casA * casB`, 2 `MACC_PA`; `:114` `carryout` (`n
/// 6`, `k 2`), `{cout,out} = a * b + c` at 15 unsigned bits; `:135`
/// `pipeline`, whose registers `reg_A`, `reg_B`, `reg_C` and `reg_D` load
/// their inputs and clear while their reset stays low, `arst_D` acting at
/// once, and whose `out_P` takes `reg_A * (reg_B + reg_D) + reg_C` at 12
/// bits from the registers before the edge, each process its own blocking
/// assignments. Each maps onto one `MACC_PA` but `cas`: each design holds.
const _: () = {
    #[inline(always)]
    fn s(value: u8, width: u32) -> u64 {
        sext(u64::from(value), width)
    }

    #[inline(never)]
    fn pre_adder(in_a: u8, in_b: u8, in_d: u8) -> u16 {
        low(
            s(in_a, 6).wrapping_mul(s(in_b, 5).wrapping_add(s(in_d, 5))),
            12,
        ) as u16
    }

    #[inline(never)]
    fn post_adder(in_a: u32, in_b: u32, in_c: u32) -> u64 {
        let product =
            sext(u64::from(in_b), 18).wrapping_mul(sext(u64::from(in_a), 18));
        low(product.wrapping_add(sext(u64::from(in_c), 18)), 36)
    }

    #[inline(never)]
    fn pre_post_adder(in_a: u8, in_b: u8, in_c: u16, in_d: u8) -> u16 {
        let product =
            s(in_d, 5).wrapping_add(s(in_b, 5)).wrapping_mul(s(in_a, 6));
        low(product.wrapping_add(sext(u64::from(in_c), 12)), 13) as u16
    }

    #[inline(never)]
    fn mac(in_a: u8, in_b: u8, in_d: u8, srst_p: bool, out_p: u16) -> u16 {
        if !srst_p {
            0
        } else {
            let product =
                s(in_a, 5).wrapping_mul(s(in_b, 5).wrapping_add(s(in_d, 5)));
            low(product.wrapping_add(sext(u64::from(out_p), 12)), 12) as u16
        }
    }

    #[inline(never)]
    fn cas(in_a: u8, in_b: u8, in_d: u8, cas_a: u8, cas_b: u8) -> u16 {
        let cascade = low(s(cas_a, 5).wrapping_mul(s(cas_b, 5)), 10);
        let product =
            s(in_a, 6).wrapping_mul(s(in_b, 5).wrapping_add(s(in_d, 5)));
        low(product.wrapping_add(sext(cascade, 10)), 12) as u16
    }

    #[inline(never)]
    fn carryout(a: u8, b: u8, c: u8) -> (bool, u16) {
        let sum = u16::from(a & 0x7F)
            .wrapping_mul(u16::from(b & 0x7F))
            .wrapping_add(u16::from(c & 0x3F))
            & 0x7FFF;
        (sum >> 14 != 0, sum & 0x3FFF)
    }

    #[inline(never)]
    fn pipeline(
        [srst_a, srst_b, _srst_d, srst_p, arst_d, srst_c]: [bool; 6],
        [in_a, in_b, in_c, in_d]: [u8; 4],
        [reg_a, reg_b, reg_c, reg_d]: [u8; 4],
    ) -> ([u8; 4], u16) {
        let next_a = if !srst_a { 0 } else { in_a & 0x3F };
        let next_b = if !srst_b { 0 } else { in_b & 0x1F };
        let next_d = if !arst_d { 0 } else { in_d & 0x1F };
        let next_c = if !srst_c { 0 } else { in_c & 0x1F };
        let next_p = if !srst_p {
            0
        } else {
            let product =
                s(reg_a, 6).wrapping_mul(s(reg_b, 5).wrapping_add(s(reg_d, 5)));
            low(product.wrapping_add(s(reg_c, 5)), 12) as u16
        };
        ([next_a, next_b, next_c, next_d], next_p)
    }

    holds!(pre_adder, post_adder, pre_post_adder, mac, cas, carryout, pipeline => [Verilog]);
};

/// `arch/microchip/mult.ys`, three designs under `synth_microchip -family
/// polarfire -noiopad`: `:19` `top` of `common/mul.v` at `X_WIDTH 8`,
/// `Y_WIDTH 8` and `A_WIDTH 16`, one `MACC_PA`; `:29` `signed_mult`, the
/// 36-bit product of the `signed` 18-bit `in_A` and `in_B`, one `MACC_PA`;
/// `:45` `top_2` at 30, 16 and 46, 2 `MACC_PA`: each design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8, y: u8) -> u16 {
        u16::from(x).wrapping_mul(u16::from(y))
    }

    #[inline(never)]
    fn signed_mult(in_a: u32, in_b: u32) -> u64 {
        low(
            sext(u64::from(in_a), 18).wrapping_mul(sext(u64::from(in_b), 18)),
            36,
        )
    }

    #[inline(never)]
    fn top_2(x: u32, y: u16) -> u64 {
        common::mul(u64::from(x), u64::from(y), (30, 16, 46))
    }

    holds!(top, signed_mult, top_2 => [Verilog]);
};

/// `arch/microchip/ram_SDP.ys:17` and `:46`, the designs `ram_SDP`
/// (`d_width 32`, `addr_width 8`, `mem_depth 256`), which on `posedge clk`
/// writes `data` at `waddr` under `we` and else reads the word at `waddr`
/// into `q`, one `RAM1K20` and one `CFG1`, and `sync_ram_sdp` of
/// `common/blockram.v` at `ADDRESS_WIDTH 8` and `DATA_WIDTH 32`, one
/// `RAM1K20`, each under `synth_microchip -family polarfire -noiopad`: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn ram_sdp(
        data: u64,
        waddr: u64,
        we: bool,
        q: u64,
        mem: &mut [u64; 256],
    ) -> u64 {
        let at = index::<256>(waddr);
        if we {
            put(mem, at, data & 0xFFFF_FFFF);
            q
        } else {
            word(mem, at)
        }
    }

    sdp!(sync_ram_sdp => (8, 32));

    holds!(ram_sdp => [Verilog]);
};

/// `arch/microchip/ram_TDP.ys:17` and `:59`, the designs `ram_TDP`
/// (`addr_width 10`, `data_width 2`): the process of `posedge clka` loads
/// `addra_reg <= addra` and under `wea` writes `dataina` at `addra` with `qa
/// <= dataina`, and else reads the word at `addra` before the edge into
/// `qa`, and the process of `posedge clkb` does the same over port `b`; and
/// `sync_ram_tdp` of `common/blockram.v` at `ADDRESS_WIDTH 10` and
/// `DATA_WIDTH 2`, with 2 `CFG1`. `synth_microchip -family polarfire
/// -noiopad` maps each onto one `RAM1K20`: each design holds.
const _: () = {
    #[inline(never)]
    fn ram_tdp(
        (wea, addra, dataina): (bool, u64, u64),
        (web, addrb, datainb): (bool, u64, u64),
        mem: &mut [u64; 1024],
    ) -> ([u64; 2], [u64; 2]) {
        let (addra, addrb) = (index::<1024>(addra), index::<1024>(addrb));
        let qa = if wea {
            dataina & 0b11
        } else {
            word(mem, addra)
        };
        let qb = if web {
            datainb & 0b11
        } else {
            word(mem, addrb)
        };
        if wea {
            put(mem, addra, dataina & 0b11);
        }
        if web {
            put(mem, addrb, datainb & 0b11);
        }
        ([addra, addrb], [qa, qb])
    }

    tdp!(sync_ram_tdp => (10, 2));

    holds!(ram_tdp => [Verilog]);
};

/// `arch/microchip/reduce.ys:17`, the design `reduce`: `Y = ^data` over the
/// 8-bit `data`. `synth_microchip -top reduce -family polarfire -noiopad`
/// maps it onto one `XOR8`: the design holds.
const _: () = {
    #[inline(never)]
    fn reduce(data: u8) -> bool {
        data.count_ones() & 1 != 0
    }

    holds!(reduce => [Verilog]);
};

/// `arch/microchip/simple_ram.ys:18`, the design `sync_ram_sp` of
/// `common/blockram.v` at `DATA_WIDTH 20` and `ADDRESS_WIDTH 10`:
/// `synth_microchip -family polarfire -noiopad` maps it onto one `RAM1K20`:
/// the design holds.
const _: () = {
    sp!(sync_ram_sp => (10, 20));
};

/// `arch/microchip/uram_ar.ys:17` and `arch/microchip/uram_sr.ys:17`, the
/// designs `uram_ar` (`d_width 12`, `addr_width 2`, `mem_depth 12`), which
/// writes `data` at `waddr` under `we` on `posedge clk` and drives `q` from
/// the word at `waddr` after the edge, and `uram_sr`, whose 64 12-bit words
/// start at `12'hfff`, which loads `raddr_reg <= raddr`, writes `din` at
/// `waddr` under `wr` and drives `dout` from the word at `raddr_reg` after
/// the edge. `synth_microchip -family polarfire -noiopad` maps each onto
/// one `RAM64x12`: each design holds.
const _: () = {
    #[inline(never)]
    fn uram_ar(data: u64, waddr: u8, we: bool, mem: &mut [u64; 12]) -> u64 {
        let at = u64::from(waddr & 0b11);
        if we {
            put(mem, at, data & 0xFFF);
        }
        word(mem, at)
    }

    #[inline(never)]
    fn uram_sr(
        wr: bool,
        raddr: u8,
        din: u64,
        waddr: u8,
        mem: &mut [u64; 64],
    ) -> (u8, u64) {
        let raddr_reg = raddr & 0x3F;
        if wr {
            put(mem, u64::from(waddr & 0x3F), din & 0xFFF);
        }
        (raddr_reg, word(mem, u64::from(raddr_reg)))
    }

    holds!(uram_ar, uram_sr => [Verilog]);
};

/// `arch/microchip/widemux.ys:17` and `:35`, the designs `widemux`, `Y = S1
/// ? (S0 ? data[3] : data[1]) : (S0 ? data[2] : data[0])`, which
/// `synth_microchip -family polarfire -noiopad` maps onto one `MX4`, and
/// `mux4` of `common/mux.v`, which `equiv_opt -assert` over the same flow
/// maps onto 3 `CFG3`: each design holds.
const _: () = {
    #[inline(never)]
    fn widemux(data: u8, s0: bool, s1: bool) -> bool {
        let bit = |i: u32| data.wrapping_shr(i) & 1 != 0;
        if s1 {
            if s0 { bit(3) } else { bit(1) }
        } else if s0 {
            bit(2)
        } else {
            bit(0)
        }
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    holds!(widemux, mux4 => [Verilog]);
};

/// `arch/nexus/add_sub.ys:2`, `arch/nexus/logic.ys:2` and
/// `arch/nexus/shifter.ys:2`, the designs `top` of `common/add_sub.v`,
/// `common/logic.v` and `common/shifter.v` (`add_sub`, `logic`, `shifter`):
/// `equiv_opt -assert` over `synth_nexus` maps them onto 6 `LUT4` and 4
/// `WIDEFN9`, onto 8 `LUT4`, and onto 8 `FD1P3IX`: each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(add_sub, logic, shifter => [Verilog]);
};

/// `arch/nexus/adffs.ys:4`, `:14`, `:25` and `:36`, the designs `adff`,
/// `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt -async2sync
/// -assert` over `synth_nexus` maps them onto one `FD1P3DX`, one `FD1P3DX`
/// and one `INV`, one `FD1P3IX` and one `LUT4`, and one `FD1P3IX` and 2
/// `INV`: each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/nexus/blockram.ys:6` and `:13`, the designs `sync_ram_sdp` of
/// `common/blockram.v` and `sync_ram_sdp_dc` of `arch/nexus/blockram_dc.v`,
/// each at `ADDRESS_WIDTH 9` and `DATA_WIDTH 36`: the second writes
/// `data_in` at `address_in_w` under `write_enable` on `posedge clkw` and
/// reads the word at `address_in_r` before the edge into `data_out_r` on
/// `posedge clkr`. `synth_nexus` maps them onto one `PDPSC16K` and one
/// `PDP16K`: each design holds.
const _: () = {
    sdp!(sync_ram_sdp => (9, 36));

    #[inline(never)]
    fn sync_ram_sdp_dc(
        (write_enable, data_in, address_in_r, address_in_w): common::Sdp,
        mem: &mut [u64; 512],
    ) -> u64 {
        let data_out = word(mem, index::<512>(address_in_r));
        if write_enable {
            put(mem, index::<512>(address_in_w), low(data_in, 36));
        }
        data_out
    }

    holds!(sync_ram_sdp_dc => [Verilog]);
};

/// `arch/nexus/counter.ys:2` and `arch/nexus/fsm.ys:2`, the designs `top` of
/// `common/counter.v` (`counter`) under `equiv_opt -assert -multiclock`,
/// one `INV`, 5 `CCU2` and 8 `FD1P3DX`, and `fsm` of `common/fsm.v` under
/// `equiv_opt -run :prove`, `miter -equiv` and `sat -verify -prove-asserts
/// -set-at 1 in_reset 1 -seq 20 -prove-skip 1`, 6 `FD1P3IX` and at most one
/// `INV`, 2 `LUT4` and 6 `WIDEFN9`, each over `synth_nexus`: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn counter(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(counter, fsm => [Verilog]);
};

/// `arch/nexus/dffs.ys:4` and `:13`, the designs `dff` and `dffe` of
/// `common/dffs.v`: `equiv_opt -assert` over `synth_nexus` maps each onto
/// one `FD1P3IX`: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe => [Verilog]);
};

/// `arch/nexus/fuse_mac.ys` (YosysHQ/yosys issue 5906), five designs of
/// `arch/nexus/fuse_mac.sv` under `synth_nexus -family lifcl`, each
/// register loading its input on `posedge clk` and every register clearing
/// under the synchronous `rst` where the design has it, the size casts
/// reading the product at the cast width: `:7` `mac`, `p_r <= clear_r ?
/// 48'(a_r*b_r) : 48'(p_r + 48'(a_r*b_r))` over the 18-bit `a_r` and `b_r`,
/// one `MULTADDSUB18X18` and zero `CCU2`; `:14` `madd_pre`, `m_r <=
/// 48'((a_r - d_r) * b_r)` and `p_r <= 48'(m_r + 48'(c_r))`, one
/// `MULTPREADD18X18`; `:20` `dot4`, `p_r` the 20-bit sum of four 9x9
/// products, one `MULTADDSUB9X9WIDE`; `:26` `neg_mac24`, `mac` over 24-bit
/// operands and free of `rst`, zero `MULTADDSUB18X18`; `:32` `neg_dot_mixed`,
/// the 36-bit sum of two 9x9 products and one 18x18 product, 2
/// `MULTADDSUB18X18`: each design holds.
const _: () = {
    type Mac = (u32, u32, bool, u64);

    #[inline(always)]
    fn accumulate(
        clear: bool,
        (a_r, b_r, clear_r, p_r): Mac,
        [a, b]: [u32; 2],
        width: u32,
    ) -> Mac {
        let product = low(u64::from(a_r).wrapping_mul(u64::from(b_r)), 48);
        let p = if clear_r {
            product
        } else {
            low(p_r.wrapping_add(product), 48)
        };
        (
            low(u64::from(a), width) as u32,
            low(u64::from(b), width) as u32,
            clear,
            p,
        )
    }

    #[inline(never)]
    fn mac(rst: bool, ab: [u32; 2], clear: bool, registers: Mac) -> (Mac, u64) {
        let next = if rst {
            (0, 0, false, 0)
        } else {
            accumulate(clear, registers, ab, 18)
        };
        (next, next.3)
    }

    #[inline(never)]
    fn madd_pre(
        rst: bool,
        abcd: [u32; 4],
        ([a_r, b_r, c_r, d_r], m_r): ([u32; 4], u64),
    ) -> (([u32; 4], u64, u64), u64) {
        let next = if rst {
            ([0; 4], 0, 0)
        } else {
            let [a, b, c, d] = abcd;
            let m = low(
                u64::from(a_r)
                    .wrapping_sub(u64::from(d_r))
                    .wrapping_mul(u64::from(b_r)),
                48,
            );
            let p = low(m_r.wrapping_add(u64::from(c_r)), 48);
            (
                [a & 0x3_FFFF, b & 0x3_FFFF, c & 0x3_FFFF, d & 0x3_FFFF],
                m,
                p,
            )
        };
        (next, next.2)
    }

    #[inline(never)]
    fn dot4(
        rst: bool,
        ab: [[u16; 2]; 4],
        r: [[u16; 2]; 4],
    ) -> (([[u16; 2]; 4], u32), u32) {
        if rst {
            return (([[0; 2]; 4], 0), 0);
        }
        let [[a0, b0], [a1, b1], [a2, b2], [a3, b3]] = r;
        let sum = u32::from(a0)
            .wrapping_mul(u32::from(b0))
            .wrapping_add(u32::from(a1).wrapping_mul(u32::from(b1)))
            .wrapping_add(u32::from(a2).wrapping_mul(u32::from(b2)))
            .wrapping_add(u32::from(a3).wrapping_mul(u32::from(b3)))
            & 0xF_FFFF;
        let [[a0, b0], [a1, b1], [a2, b2], [a3, b3]] = ab;
        let next = [
            [a0 & 0x1FF, b0 & 0x1FF],
            [a1 & 0x1FF, b1 & 0x1FF],
            [a2 & 0x1FF, b2 & 0x1FF],
            [a3 & 0x1FF, b3 & 0x1FF],
        ];
        ((next, sum), sum)
    }

    #[inline(never)]
    fn neg_mac24(clear: bool, ab: [u32; 2], registers: Mac) -> (Mac, u64) {
        let next = accumulate(clear, registers, ab, 24);
        (next, next.3)
    }

    #[inline(never)]
    fn neg_dot_mixed(
        [a0, b0, a1, b1]: [u16; 4],
        [a2, b2]: [u32; 2],
        ([a0_r, b0_r, a1_r, b1_r], [a2_r, b2_r]): ([u16; 4], [u32; 2]),
    ) -> (([u16; 4], [u32; 2], u64), u64) {
        let sum = u64::from(a0_r)
            .wrapping_mul(u64::from(b0_r))
            .wrapping_add(u64::from(a1_r).wrapping_mul(u64::from(b1_r)))
            .wrapping_add(u64::from(a2_r).wrapping_mul(u64::from(b2_r)));
        let p = low(sum, 36);
        let next = (
            [a0 & 0x1FF, b0 & 0x1FF, a1 & 0x1FF, b1 & 0x1FF],
            [a2 & 0x3_FFFF, b2 & 0x3_FFFF],
            p,
        );
        (next, p)
    }

    holds!(mac, madd_pre, dot4, neg_mac24, neg_dot_mixed => [Verilog]);
};

/// `arch/nexus/lutram.ys:2`, the design `lutram_1w1r` of `common/lutram.v`
/// as it stands (`A_WIDTH 6`, `D_WIDTH 8`): `equiv_opt -run :prove` over
/// `synth_nexus`, `miter -equiv` and `sat -verify -prove-asserts -seq 5
/// -set-init-zero` prove the netlist, 8 `WIDEFN9`, 12 `LUT4`, 8 `DPR16X4`
/// and 8 `FD1P3IX`: the design holds.
const _: () = {
    #[inline(never)]
    fn lutram_1w1r(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    holds!(lutram_1w1r => [Verilog]);
};

/// `arch/nexus/mul.ys`, four runs of the design `top` of `common/mul.v`:
/// `:2` at `X_WIDTH`, `Y_WIDTH` and `A_WIDTH` 8, 8 and 16 under `equiv_opt
/// -assert` over `synth_nexus`, one `MULT9X9`; `:18` 16, 16 and 32 under
/// `synth_nexus` (`top_2`), one `MULT18X18`; `:30` 32, 16 and 48 (`top_3`),
/// one `MULT18X36`; `:42` 32, 32 and 64 (`top_4`), one `MULT36X36`: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8, y: u8) -> u16 {
        u16::from(x).wrapping_mul(u16::from(y))
    }

    #[inline(never)]
    fn top_2(x: u16, y: u16) -> u32 {
        u32::from(x).wrapping_mul(u32::from(y))
    }

    #[inline(never)]
    fn top_3(x: u32, y: u16) -> u64 {
        u64::from(x).wrapping_mul(u64::from(y))
    }

    #[inline(never)]
    fn top_4(x: u32, y: u32) -> u64 {
        u64::from(x).wrapping_mul(u64::from(y))
    }

    holds!(top, top_2, top_3, top_4 => [Verilog]);
};

/// `arch/nexus/mux.ys:4`, `:13`, `:23` and `:34` and `arch/nexus/tribuf.ys:2`,
/// the designs `mux2`, `mux4`, `mux8` and `mux16` of `common/mux.v` under
/// `equiv_opt -assert` over `synth_nexus`, one `LUT4`, one `WIDEFN9`, 4
/// `LUT4` and one `WIDEFN9`, and 13 `LUT4`, and `tristate` of
/// `common/tribuf.v` under `tribuf`, `synth` and `equiv_opt -assert` over
/// `synth_nexus`: each design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(mux2, mux4, mux8, mux16, tristate => [Verilog]);
};

/// `arch/nexus/pipe_mul.ys` (YosysHQ/yosys issue 5917), ten designs of
/// `arch/nexus/pipe_mul.sv` under `synth_nexus -family lifcl`, each
/// register `a_r`, `b_r` and `y` loading on its clock edge and `y` the
/// product at the width of `y`: `:7` `mul18_pipe`, `y <= a_r * b_r` at 36
/// bits; `:14` `mul18_pipe_signed`, the same over `signed` operands; `:21`
/// `mul18_pipe_in_only`, `y = a_r * b_r` after the edge; `:28`
/// `mul18_pipe_out_only`, `y <= a * b`; `:35` `mul18_pipe_io_rst`, every
/// register clearing under the synchronous `rst`; `:42` `mul24_io` at 48
/// bits; `:49` `mul32_io` at 64 bits; `:57` `mul18_negedge` on `negedge
/// clk`; `:64` `mul18_rst_nonzero`, whose `rst` loads `a_r <= 18'h3` and
/// `b_r <= 18'h7` and whose second process takes `y <= a_r * b_r`; `:71`
/// `mul18_two_clock`, `a_r` on `posedge clk0`, `b_r` on `posedge clk1` and
/// `y = a_r * b_r`. Each maps onto one `MULT18X18` or `MULT36X36` with the
/// input and output registers the `select` lines name: each design holds.
const _: () = {
    type Pipe = (u32, u32, u64);

    #[inline(always)]
    fn piped([a, b]: [u32; 2], (a_r, b_r, _): Pipe, width: u32) -> Pipe {
        let y = u64::from(a_r).wrapping_mul(u64::from(b_r));
        (
            low(u64::from(a), width) as u32,
            low(u64::from(b), width) as u32,
            y,
        )
    }

    #[inline(never)]
    fn mul18_pipe(ab: [u32; 2], registers: Pipe) -> Pipe {
        piped(ab, registers, 18)
    }

    #[inline(never)]
    fn mul18_pipe_signed([a, b]: [u32; 2], (a_r, b_r, _): Pipe) -> Pipe {
        let y = sext(u64::from(a_r), 18).wrapping_mul(sext(u64::from(b_r), 18));
        (a & 0x3_FFFF, b & 0x3_FFFF, low(y, 36))
    }

    #[inline(never)]
    fn mul18_pipe_in_only([a, b]: [u32; 2]) -> (u32, u32, u64) {
        let (a_r, b_r) = (a & 0x3_FFFF, b & 0x3_FFFF);
        (a_r, b_r, u64::from(a_r).wrapping_mul(u64::from(b_r)))
    }

    #[inline(never)]
    fn mul18_pipe_out_only([a, b]: [u32; 2]) -> u64 {
        u64::from(a & 0x3_FFFF).wrapping_mul(u64::from(b & 0x3_FFFF))
    }

    #[inline(never)]
    fn mul18_pipe_io_rst(rst: bool, ab: [u32; 2], registers: Pipe) -> Pipe {
        if rst {
            (0, 0, 0)
        } else {
            piped(ab, registers, 18)
        }
    }

    #[inline(never)]
    fn mul24_io(ab: [u32; 2], registers: Pipe) -> Pipe {
        piped(ab, registers, 24)
    }

    #[inline(never)]
    fn mul32_io(ab: [u32; 2], registers: Pipe) -> Pipe {
        piped(ab, registers, 32)
    }

    #[inline(never)]
    fn mul18_negedge(ab: [u32; 2], registers: Pipe) -> Pipe {
        piped(ab, registers, 18)
    }

    #[inline(never)]
    fn mul18_rst_nonzero(rst: bool, ab: [u32; 2], registers: Pipe) -> Pipe {
        let (a_r, b_r, y) = piped(ab, registers, 18);
        if rst { (0x3, 0x7, y) } else { (a_r, b_r, y) }
    }

    #[inline(never)]
    fn mul18_two_clock([a, b]: [u32; 2]) -> (u32, u32, u64) {
        let (a_r, b_r) = (a & 0x3_FFFF, b & 0x3_FFFF);
        (a_r, b_r, u64::from(a_r).wrapping_mul(u64::from(b_r)))
    }

    holds!(
        mul18_pipe,
        mul18_pipe_signed,
        mul18_pipe_in_only,
        mul18_pipe_out_only,
        mul18_pipe_io_rst,
        mul24_io,
        mul32_io,
        mul18_negedge,
        mul18_rst_nonzero,
        mul18_two_clock
        => [Verilog]
    );
};

/// `arch/quicklogic/pp3/add_sub.ys:2`, `arch/quicklogic/pp3/logic.ys:2` and
/// `arch/quicklogic/pp3/counter.ys:2`, the designs `top` of
/// `common/add_sub.v`, `common/logic.v` and `common/counter.v` (`add_sub`,
/// `logic`, `counter`): `equiv_opt -assert` over `synth_quicklogic -family
/// pp3`, under `-multiclock` for the counter, maps them onto 2 `LUT2`, 8
/// `LUT3` and 2 `LUT4`, onto 4 `LUT1`, 3 `LUT2` and 2 `LUT3`, and onto 10
/// LUTs and 8 `dffepc`, with their `inpad`, `outpad` and `ckpad`: each
/// design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn counter(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    holds!(add_sub, logic, counter => [Verilog]);
};

/// `arch/quicklogic/pp3/adffs.ys:4`, `:20`, `:37` and `:54`, the designs
/// `adff`, `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt
/// -async2sync -assert` over `synth_quicklogic` maps each onto one
/// `dffepc`, its `logic_0` and `logic_1`, and up to two LUTs: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/quicklogic/pp3/dffs.ys:6` and `:21`, the designs `dff` and `dffe`
/// of `common/dffs.v` under the names `rename` gives them, `my_dff` and
/// `my_dffe`: `equiv_opt -async2sync -assert` over `synth_quicklogic` maps
/// each onto one `dffepc`: each design holds.
const _: () = {
    #[inline(never)]
    fn my_dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn my_dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(my_dff, my_dffe => [Verilog]);
};

/// `arch/quicklogic/pp3/fsm.ys:2`, the design `fsm` of `common/fsm.v`:
/// `equiv_opt -run :prove` over `synth_quicklogic`, `async2sync`, `miter
/// -equiv` and `sat -verify -prove-asserts -set-at 1 in_reset 1 -seq 20
/// -prove-skip 1` prove the netlist, 4 `dffepc`: the design holds.
const _: () = {
    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(fsm => [Verilog]);
};

/// `arch/quicklogic/pp3/latches.ys:4`, `:17` and `:30`, the designs
/// `latchp`, `latchn` and `latchsr` of `common/latches.v`:
/// `synth_quicklogic -latches info` maps them onto one `LUT3`, one `LUT3`,
/// and one `LUT2` and one `LUT4`: each design holds.
const _: () = {
    #[inline(never)]
    fn latchp(d: bool, en: bool, q: bool) -> bool {
        common::latchp(d, en, q)
    }

    #[inline(never)]
    fn latchn(d: bool, en: bool, q: bool) -> bool {
        common::latchn(d, en, q)
    }

    #[inline(never)]
    fn latchsr(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    holds!(latchp, latchn, latchsr => [Verilog]);
};

/// `arch/quicklogic/pp3/mux.ys:4`, `:16`, `:28` and `:42` and
/// `arch/quicklogic/pp3/tribuf.ys:2`, the designs `mux2`, `mux4`, `mux8`
/// and `mux16` of `common/mux.v` under `equiv_opt -assert` over
/// `synth_quicklogic`, one `LUT3`, 3 `LUT3`, one `LUT1`, one `LUT3` and 2
/// `mux4x0`, and one `LUT3` and 2 `mux8x0`, and `tristate` of
/// `common/tribuf.v` under `tribuf`, `synth` and `equiv_opt -assert`, one
/// `$_TBUF_`: each design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(mux2, mux4, mux8, mux16, tristate => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/add_sub.ys:2`,
/// `arch/quicklogic/qlf_k6n10f/logic.ys:2` and
/// `arch/quicklogic/qlf_k6n10f/counter.ys:2`, the designs `top` of
/// `common/add_sub.v`, `common/logic.v` and `common/counter.v` (`add_sub`,
/// `logic`, `counter`): `equiv_opt -assert` over `synth_quicklogic -family
/// qlf_k6n10f`, under `-multiclock` and `-noioff` for the counter, maps
/// them onto 9 `$lut` and 8 `adder_carry`, onto 9 `$lut`, and onto 4 `$lut`,
/// 8 `adder_carry` and 8 `dffsre`: each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn counter(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    holds!(add_sub, logic, counter => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/adffs.ys:4`, `:17`, `:28` and `:41`, the
/// designs `adff`, `adffn`, `dffs` and `ndffnr` of `common/adffs.v`:
/// `equiv_opt -async2sync -assert` over `synth_quicklogic -family
/// qlf_k6n10f` maps them onto one `dffsre`, one `dffsre`, one `sdffsre` and
/// one `sdffnsre`, with a `$lut` of `WIDTH 1` where the polarity turns:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/dffs.ys:6` and `:15`, the designs `dff` and
/// `dffe` of `common/dffs.v` under the names `rename` gives them, `my_dff`
/// and `my_dffe`: `equiv_opt -async2sync -assert` over `synth_quicklogic
/// -family qlf_k6n10f -noioff` maps each onto one `sdffsre`: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn my_dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn my_dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(my_dff, my_dffe => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/div.ys:2`, the design `top`: `y = a / 3`
/// over the 16-bit `a`. `equiv_opt -assert` over `synth_quicklogic -family
/// qlf_k6n10f` leaves at most 100 `$lut`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u16) -> u16 {
        a / 3
    }

    holds!(top => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/dsp.ys`, the design `top`: `ab = a * b` at
/// `ACC_WIDTH` bits over the `OPER_WIDTH`-bit `a` and `b`, and on `posedge
/// clk` `y <= batch ? ab : ab + y`. `wreduce` and `synth_quicklogic -family
/// qlf_k6n10f` map it at `OPER_WIDTH 8` and `ACC_WIDTH 8` (`:1`, `top`) and
/// at 18 and 16 (`:31`, `top_2`) onto one `QL_DSP2_MULTACC`, at 19 and 16
/// (`:41`, `top_3`) onto one `QL_DSP2_MULT`, and at 16 and 32 (`:52`,
/// `top_4`) onto the cells the design `testbench` (`:59`) then runs: its
/// `initial` block fills 16 vectors, `batch_ = (j % 4) == 0`, `a_ = (a_ ^
/// (PRIME1 * j)) & ((1 << OPER_WIDTH) - 1)`, `b_ = (b_ ^ (PRIME2 * j)) &
/// ((1 << OPER_WIDTH) - 1)` and `y_` the product or the product plus `y_`
/// in 32-bit `integer` arithmetic (`PRIME1 237481091`, `PRIME2 1752239`),
/// and on each `posedge clk` it feeds vector `i` into `uut_top` and, from
/// `i` 1 on, asserts `y == y_vector[i]`; `techmap` over `dsp_sim.v`,
/// `async2sync` and `sim -assert -q -clock clk -n 20` run it with every
/// assertion holding. Each design holds.
const _: () = {
    #[inline(always)]
    fn accumulate(
        a: u32,
        b: u32,
        batch: bool,
        y: u32,
        (oper_width, acc_width): (u32, u32),
    ) -> u32 {
        let ab = low(
            low(u64::from(a), oper_width)
                .wrapping_mul(low(u64::from(b), oper_width)),
            acc_width,
        );
        if batch {
            ab as u32
        } else {
            low(ab.wrapping_add(u64::from(y)), acc_width) as u32
        }
    }

    #[inline(never)]
    fn top(a: u32, b: u32, batch: bool, y: u32) -> u32 {
        accumulate(a, b, batch, y, (8, 8))
    }

    #[inline(never)]
    fn top_2(a: u32, b: u32, batch: bool, y: u32) -> u32 {
        accumulate(a, b, batch, y, (18, 16))
    }

    #[inline(never)]
    fn top_3(a: u32, b: u32, batch: bool, y: u32) -> u32 {
        accumulate(a, b, batch, y, (19, 16))
    }

    #[inline(never)]
    fn top_4(a: u32, b: u32, batch: bool, y: u32) -> u32 {
        accumulate(a, b, batch, y, (16, 32))
    }

    #[inline(never)]
    fn testbench() {
        const PRIME1: u32 = 237_481_091;
        const PRIME2: u32 = 1_752_239;
        let (mut a_, mut b_, mut y_) = (0_u32, 0_u32, 0_u32);
        let mut y = 0_u32;
        let mut j = 0_u32;
        while j < 16 {
            if j > 0 {
                asserted(y == y_);
            }
            let batch_ = j & 0b11 == 0;
            a_ = (a_ ^ PRIME1.wrapping_mul(j)) & 0xFFFF;
            b_ = (b_ ^ PRIME2.wrapping_mul(j)) & 0xFFFF;
            let product = a_.wrapping_mul(b_);
            y_ = if batch_ {
                product
            } else {
                product.wrapping_add(y_)
            };
            y = top_4(a_, b_, batch_, y);
            j = j.wrapping_add(1);
        }
    }

    holds!(top, top_2, top_3, top_4, testbench => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/fsm.ys:2`, the design `fsm` of
/// `common/fsm.v`: `equiv_opt -run :prove` over `synth_quicklogic -family
/// qlf_k6n10f`, `async2sync`, `miter -equiv` and `sat -verify
/// -prove-asserts -set-at 1 in_reset 1 -seq 20 -prove-skip 1` prove the
/// netlist, 9 `$lut` and 6 `sdffsre`: the design holds.
const _: () = {
    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(fsm => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/ioff.ys`, fifteen designs `top` under
/// `synth_quicklogic -family qlf_k6n10f -top top`, each counting the I/O
/// flip-flops `dff` it packs: `:2` `o <= ~a`, one; `:14` the same over 4
/// bits, 4; `:26` `r <= ~a` driving both `o` and `p`, 8; `:41` `r <= a` and
/// `o = ~r`, one; `:55` the same over 4 bits, 4; `:69` `o <= a`, one; `:81`
/// `o <= ~a | o`, zero; `:93` the same over 4 bits, zero; `:105` `r <= a`,
/// `o = ~r` and `p = ~a`, zero; `:120` the same over 4 bits, zero; `:135`
/// `o` clearing under `rst` and else loading `a`, zero; `:150` the same over
/// 4 bits, zero; `:165` `o <= a` under `en`, zero; `:178` the same over 4
/// bits, zero; `:191` `o_1[1:0] <= ~a[1:0]`, `o_1[2] <= a[2]` under `en`,
/// `o_1[3] = a[3]` from an `always @(*)` and `o_2 = o_1`, 4 (`top` to
/// `top_15`): each design holds.
const _: () = {
    #[inline(never)]
    fn top(a: bool) -> bool {
        !a
    }

    #[inline(never)]
    fn top_2(a: u8) -> u8 {
        !a & 0xF
    }

    #[inline(never)]
    fn top_3(a: u8) -> (u8, (u8, u8)) {
        let r = !a & 0xF;
        (r, (r, r))
    }

    #[inline(never)]
    fn top_4(a: bool) -> (bool, bool) {
        (a, !a)
    }

    #[inline(never)]
    fn top_5(a: u8) -> (u8, u8) {
        let r = a & 0xF;
        (r, !r & 0xF)
    }

    #[inline(never)]
    fn top_6(a: bool) -> bool {
        a
    }

    #[inline(never)]
    fn top_7(a: bool, o: bool) -> bool {
        !a | o
    }

    #[inline(never)]
    fn top_8(a: u8, o: u8) -> u8 {
        (!a | o) & 0xF
    }

    #[inline(never)]
    fn top_9(a: bool) -> (bool, (bool, bool)) {
        (a, (!a, !a))
    }

    #[inline(never)]
    fn top_10(a: u8) -> (u8, (u8, u8)) {
        let r = a & 0xF;
        (r, (!r & 0xF, !a & 0xF))
    }

    #[inline(never)]
    fn top_11(rst: bool, a: bool) -> bool {
        if rst { false } else { a }
    }

    #[inline(never)]
    fn top_12(rst: bool, a: u8) -> u8 {
        if rst { 0 } else { a & 0xF }
    }

    #[inline(never)]
    fn top_13(en: bool, a: bool, o: bool) -> bool {
        if en { a } else { o }
    }

    #[inline(never)]
    fn top_14(en: bool, a: u8, o: u8) -> u8 {
        if en { a & 0xF } else { o }
    }

    #[inline(never)]
    fn top_15(en: bool, a: u8, o_1: u8) -> (u8, (u8, u8)) {
        let low_bits = !a & 0b11;
        let bit2 = if en { a & 0b100 } else { o_1 & 0b100 };
        let o_1 = low_bits | bit2 | (a & 0b1000);
        (o_1, (o_1, o_1))
    }

    holds!(
        top, top_2, top_3, top_4, top_5, top_6, top_7, top_8, top_9, top_10, top_11, top_12,
        top_13, top_14, top_15
        => [Verilog]
    );
};

/// `arch/quicklogic/qlf_k6n10f/latches.ys:4`, `:13` and `:22`, the designs
/// `latchp`, `latchn` and `latchsr` of `common/latches.v`: `equiv_opt
/// -assert -async2sync` over `synth_quicklogic -family qlf_k6n10f` maps
/// them onto one `latchsre`, one `latchnsre`, and 2 `$lut` and one
/// `latchnsre`: each design holds.
const _: () = {
    #[inline(never)]
    fn latchp(d: bool, en: bool, q: bool) -> bool {
        common::latchp(d, en, q)
    }

    #[inline(never)]
    fn latchn(d: bool, en: bool, q: bool) -> bool {
        common::latchn(d, en, q)
    }

    #[inline(never)]
    fn latchsr(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    holds!(latchp, latchn, latchsr => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/meminit.ys`, the design `top` of
/// `arch/quicklogic/qlf_k6n10f/meminit.v` at `DEPTH_LOG2 3` and `WIDTH 36`
/// (`PRIME 237481091`): the `(* syn_ramstyle = "block_ram" *)` memory of 8
/// words, word `i` holding `PRIME * i` at 36 bits, read in order by
/// `counter` until it wraps, each read word compared on the next edge with
/// `PRIME * read_addr` under `assert`. `synth_quicklogic -family
/// qlf_k6n10f -run map_bram:map_bram` maps the memory onto one `TDP36K`
/// left whole (`is_split=0`, `was_split_candidate=0`), and `sim -assert -q
/// -n 12 -clock clk` runs the design for 12 clocks with every assertion
/// holding: the design holds.
const _: () = {
    const PRIME: u64 = 237_481_091;

    #[inline(never)]
    fn top() {
        let mut counter = 0_u64;
        let mut done = false;
        let mut did_read = false;
        let mut read_addr = 0_u64;
        let mut read_val = 0_u64;
        let mut clock = 0_u32;
        while clock < 12 {
            if did_read {
                asserted(read_val == low(PRIME.wrapping_mul(read_addr), 36));
            }
            if !done {
                did_read = true;
                read_addr = counter;
                read_val = low(PRIME.wrapping_mul(counter), 36);
                counter = counter.wrapping_add(1) & 0b111;
            } else {
                did_read = false;
            }
            if counter == 0 {
                done = true;
            }
            clock = clock.wrapping_add(1);
        }
    }

    holds!(top => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/mux.ys:4`, `:13`, `:22` and `:32`, the
/// designs `mux2`, `mux4`, `mux8` and `mux16` of `common/mux.v`: `equiv_opt
/// -assert` over `synth_quicklogic -family qlf_k6n10f` maps them onto one
/// `$lut` of `WIDTH 3`, one of `WIDTH 6`, 2 of `WIDTH 6` and one of `WIDTH
/// 3`, and at most 5 of `WIDTH 6`, one of `WIDTH 3` and one of `WIDTH` 4 or
/// 5: each design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    holds!(mux2, mux4, mux8, mux16 => [Verilog]);
};

/// One body for each run of `sync_ram_sdp_wwr` of `common/blockram.v` a
/// block lists, at the `ADDRESS_WIDTH`, `DATA_WIDTH` and `SHIFT_VAL` of its
/// run, the wide port `data_in` held in a `u128`.
#[rustc_macro_transparency = "semiopaque"]
macro wwr($($name:ident => ($address_width:literal, $data_width:literal, $shift_val:literal)),+ $(,)?) {
    $(
        #[inline(never)]
        fn $name(
            (write_enable, data_in, address_in_w, address_in_r): (bool, u128, u64, u64),
            mem: &mut [u64; 1 << ($address_width - $shift_val)],
        ) -> u64 {
            common::sync_ram_sdp_wwr(
                (write_enable, address_in_w, address_in_r),
                common::lanes::<$data_width>(data_in),
                ($address_width, $data_width, $shift_val),
                mem,
            )
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// One body for each run of `sync_ram_sdp_wrr` of `common/blockram.v` a
/// block lists, at the `ADDRESS_WIDTH`, `DATA_WIDTH` and `SHIFT_VAL` of its
/// run, the wide port `data_out` held in a `u128`.
#[rustc_macro_transparency = "semiopaque"]
macro wrr($($name:ident => ($address_width:literal, $data_width:literal, $shift_val:literal)),+ $(,)?) {
    $(
        #[inline(never)]
        fn $name(ports: (bool, u64, u64, u64), mem: &mut [u64; 1 << $address_width]) -> u128 {
            common::joined::<$data_width>(common::sync_ram_sdp_wrr(
                ports,
                ($address_width, $data_width, $shift_val),
                mem,
            ))
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// One body for each run of `double_sync_ram_sdp` of `common/blockram.v` a
/// block lists, at its `ADDRESS_WIDTH_A`, `DATA_WIDTH_A`,
/// `ADDRESS_WIDTH_B` and `DATA_WIDTH_B`.
#[rustc_macro_transparency = "semiopaque"]
macro dsdp($($name:ident => ($aa:literal, $da:literal, $ab:literal, $db:literal)),+ $(,)?) {
    $(
        #[inline(never)]
        fn $name(
            ports_a: common::Sdp,
            ports_b: common::Sdp,
            mem_a: &mut [u64; 1 << $aa],
            mem_b: &mut [u64; 1 << $ab],
        ) -> [u64; 2] {
            common::double_sync_ram_sdp(ports_a, ports_b, ($da, $db), mem_a, mem_b)
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// One body for each run of `double_sync_ram_tdp` of `common/blockram.v` a
/// block lists, at its `ADDRESS_WIDTH` and `DATA_WIDTH`.
#[rustc_macro_transparency = "semiopaque"]
macro dtdp($($name:ident => ($address_width:literal, $data_width:literal)),+ $(,)?) {
    $(
        #[inline(never)]
        fn $name(
            ports: [common::Tdp; 2],
            read_data: [[u64; 2]; 2],
            mem_0: &mut [u64; 1 << $address_width],
            mem_1: &mut [u64; 1 << $address_width],
        ) -> [[u64; 2]; 2] {
            common::double_sync_ram_tdp(ports, read_data, $data_width, [mem_0, mem_1])
        }
    )+

    holds!($($name),+ => [Verilog]);
}

/// `arch/quicklogic/qlf_k6n10f/mem_gen.py`, `t_mem0.ys`, 8 runs, each
/// `synth_quicklogic -family qlf_k6n10f -top {top}` of `common/blockram.v` at
/// the parameters of its run (`SHIFT_VAL` 1 where the run leaves it), a top
/// `sync_ram_*dp` running once as `sync_ram_sdp` and once as `sync_ram_tdp` and
/// a top `sync_ram_sdp_w*r` once as `sync_ram_sdp_wwr` and once as
/// `sync_ram_sdp_wrr`, each counting its `TDP36K` (`select`): `sync_ram_sdp` at
/// `ADDRESS_WIDTH 10`, `DATA_WIDTH 36`, its synthesis checked by the bench, and
/// the design `TB` of `mem_tb.v` over it (`tb`), which feeds the 7 vectors of
/// the run into the netlist on `posedge clk` and from vector 1 on asserts each
/// read output against its expected value where `$past(rce_*)` holds; `prep`,
/// `async2sync` and `sim -clock clk -n 9 -assert` run it with every assertion
/// holding; `sync_ram_sdp_2` at `ADDRESS_WIDTH 4`, `DATA_WIDTH 16`, its
/// synthesis checked by the bench, and the design `TB` of `mem_tb.v` over it
/// (`tb_2`), which feeds the 4 vectors of the run into the netlist on `posedge
/// clk` and from vector 1 on asserts each read output against its expected
/// value where `$past(rce_*)` holds; `prep`, `async2sync` and `sim -clock clk
/// -n 6 -assert` run it with every assertion holding; `sync_ram_tdp` at
/// `ADDRESS_WIDTH 10`, `DATA_WIDTH 36`, its synthesis checked by the bench, and
/// the design `TB` of `mem_tb.v` over it (`tb_3`), which feeds the 6 vectors of
/// the run into the netlist on `posedge clk` and from vector 1 on asserts each
/// read output against its expected value where `$past(rce_*)` holds; `prep`,
/// `async2sync` and `sim -clock clk -n 8 -assert` run it with every assertion
/// holding; `sync_ram_tdp_2` at `ADDRESS_WIDTH 4`, `DATA_WIDTH
/// 16`, its synthesis checked by the bench, and the design `TB` of `mem_tb.v`
/// over it (`tb_4`), which feeds the 4 vectors of the run into the netlist on
/// `posedge clk` and from vector 1 on asserts each read output against its
/// expected value where `$past(rce_*)` holds; `prep`, `async2sync` and `sim
/// -clock clk -n 6 -assert` run it with every assertion holding;
/// `sync_ram_tdp_3` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 36`, its synthesis
/// checked by the bench, and the design `TB` of `mem_tb.v` over it
/// (`tb_5`), which feeds the 7 vectors of the run into the netlist on `posedge
/// clk` and from vector 1 on asserts each read output against its expected
/// value where `$past(rce_*)` holds; `prep`, `async2sync` and `sim -clock clk
/// -n 9 -assert` run it with every assertion holding; `sync_ram_sdp_wwr` at
/// `ADDRESS_WIDTH 11`, `DATA_WIDTH 18`, `SHIFT_VAL 1`, its synthesis checked by
/// the bench, and the design `TB` of `mem_tb.v` over it (`tb_6`), which feeds
/// the 5 vectors of the run into the netlist on `posedge clk` and from vector 1
/// on asserts each read output against its expected value where `$past(rce_*)`
/// holds; `prep`, `async2sync` and `sim -clock clk -n 7 -assert` run it with
/// every assertion holding; `sync_ram_sdp_wwr_2` at `ADDRESS_WIDTH 10`,
/// `DATA_WIDTH 8`, `SHIFT_VAL 2`, its synthesis checked by the bench, and the
/// design `TB` of `mem_tb.v` over it (`tb_7`), which feeds the 9 vectors of the
/// run into the netlist on `posedge clk` and from vector 1 on asserts each read
/// output against its expected value where `$past(rce_*)` holds; `prep`,
/// `async2sync` and `sim -clock clk -n 11 -assert` run it with every assertion
/// holding; `sync_ram_sdp_wrr` at `ADDRESS_WIDTH 11`, `DATA_WIDTH 18`,
/// `SHIFT_VAL 1`, its synthesis checked by the bench, and the design `TB` of
/// `mem_tb.v` over it (`tb_8`), which feeds the 4 vectors of the run into the
/// netlist on `posedge clk` and from vector 1 on asserts each read
/// output against its expected value where `$past(rce_*)` holds; `prep`,
/// `async2sync` and `sim -clock clk -n 6 -assert` run it with every assertion
/// holding. Each design holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (10, 36),
        sync_ram_sdp_2 => (4, 16),
    );
    tdp!(
        sync_ram_tdp => (10, 36),
        sync_ram_tdp_2 => (4, 16),
        sync_ram_tdp_3 => (10, 36),
    );
    wwr!(
        sync_ram_sdp_wwr => (11, 18, 1),
        sync_ram_sdp_wwr_2 => (10, 8, 2),
    );
    wrr!(
        sync_ram_sdp_wrr => (11, 18, 1),
    );

    #[inline(never)]
    fn tb() {
        let mut mem = [0_u64; 1024];
        sync_ram_sdp((true, 0xDEADBEEF, 0x0, 0xA), &mut mem);
        sync_ram_sdp((true, 0x5A5A5A5A, 0x0, 0xBA), &mut mem);
        sync_ram_sdp((true, 0x0, 0x0, 0xFF), &mut mem);
        let rq_a = sync_ram_sdp((false, 0x0, 0xA, 0x0), &mut mem);
        asserted(rq_a == 0xDEADBEEF);
        sync_ram_sdp((false, 0x0, 0x0, 0x0), &mut mem);
        let rq_a = sync_ram_sdp((false, 0x0, 0xFF, 0x0), &mut mem);
        asserted(rq_a == 0x0);
        sync_ram_sdp((false, 0x0, 0x0, 0x0), &mut mem);
    }

    holds!(tb => [Verilog]);

    #[inline(never)]
    fn tb_2() {
        let mut mem = [0_u64; 16];
        sync_ram_sdp_2((true, 0x1234, 0x0, 0xA), &mut mem);
        let rq_a = sync_ram_sdp_2((true, 0x5678, 0xA, 0xA), &mut mem);
        asserted(rq_a == 0x1234);
        let rq_a = sync_ram_sdp_2((false, 0x0, 0xA, 0x0), &mut mem);
        asserted(rq_a == 0x5678);
        sync_ram_sdp_2((false, 0x0, 0x0, 0x0), &mut mem);
    }

    holds!(tb_2 => [Verilog]);

    #[inline(never)]
    fn tb_3() {
        let mut mem = [0_u64; 1024];
        let rq = sync_ram_tdp(
            (
                [true, true],
                [false, false],
                [0xDEADBEEF, 0x5A5A5A5A],
                [0xA, 0xBA],
            ),
            [0, 0],
            &mut mem,
        );
        let rq = sync_ram_tdp(
            ([true, false], [false, false], [0x0, 0x0], [0xFF, 0x0]),
            rq,
            &mut mem,
        );
        let rq = sync_ram_tdp(
            ([false, false], [true, true], [0x0, 0x0], [0xA, 0xA]),
            rq,
            &mut mem,
        );
        asserted(rq[0] == 0xDEADBEEF);
        asserted(rq[1] == 0xDEADBEEF);
        let rq = sync_ram_tdp(
            ([false, false], [false, false], [0x0, 0x0], [0x0, 0x0]),
            rq,
            &mut mem,
        );
        let rq = sync_ram_tdp(
            ([false, false], [true, true], [0x0, 0x0], [0xFF, 0xBA]),
            rq,
            &mut mem,
        );
        asserted(rq[0] == 0x0);
        asserted(rq[1] == 0x5A5A5A5A);
        sync_ram_tdp(
            ([false, false], [false, false], [0x0, 0x0], [0x0, 0x0]),
            rq,
            &mut mem,
        );
    }

    holds!(tb_3 => [Verilog]);

    #[inline(never)]
    fn tb_4() {
        let mut mem = [0_u64; 16];
        let rq = sync_ram_tdp_2(
            ([true, true], [false, false], [0xBEEF, 0x5A5A], [0xF, 0xA]),
            [0, 0],
            &mut mem,
        );
        let rq = sync_ram_tdp_2(
            ([true, false], [false, false], [0x0, 0x0], [0xF, 0x0]),
            rq,
            &mut mem,
        );
        let rq = sync_ram_tdp_2(
            ([false, false], [true, true], [0x0, 0x0], [0xF, 0xA]),
            rq,
            &mut mem,
        );
        asserted(rq[0] == 0x0);
        asserted(rq[1] == 0x5A5A);
        sync_ram_tdp_2(
            ([false, false], [false, false], [0x0, 0x0], [0x0, 0x0]),
            rq,
            &mut mem,
        );
    }

    holds!(tb_4 => [Verilog]);

    #[inline(never)]
    fn tb_5() {
        let mut mem = [0_u64; 1024];
        let rq = sync_ram_tdp_3(
            (
                [true, true],
                [false, false],
                [0xDEADBEEF, 0x5A5A5A5A],
                [0xA, 0xBA],
            ),
            [0, 0],
            &mut mem,
        );
        let rq = sync_ram_tdp_3(
            (
                [true, false],
                [false, true],
                [0xA5A5A5A5, 0x0],
                [0xBA, 0xBA],
            ),
            rq,
            &mut mem,
        );
        asserted(rq[1] == 0x5A5A5A5A);
        let rq = sync_ram_tdp_3(
            ([false, false], [false, false], [0x0, 0x0], [0x0, 0x0]),
            rq,
            &mut mem,
        );
        let rq = sync_ram_tdp_3(
            ([false, false], [true, true], [0x0, 0x0], [0xA, 0xA]),
            rq,
            &mut mem,
        );
        asserted(rq[0] == 0xDEADBEEF);
        asserted(rq[1] == 0xDEADBEEF);
        let rq = sync_ram_tdp_3(
            ([false, false], [false, false], [0x0, 0x0], [0x0, 0x0]),
            rq,
            &mut mem,
        );
        let rq = sync_ram_tdp_3(
            ([false, false], [false, true], [0x0, 0x0], [0x0, 0xBA]),
            rq,
            &mut mem,
        );
        asserted(rq[1] == 0xA5A5A5A5);
        sync_ram_tdp_3(
            ([false, false], [false, false], [0x0, 0x0], [0x0, 0x0]),
            rq,
            &mut mem,
        );
    }

    holds!(tb_5 => [Verilog]);

    #[inline(never)]
    fn tb_6() {
        let mut mem = [0_u64; 1024];
        sync_ram_sdp_wwr((true, 0x1BEEF, 0x1, 0x0), &mut mem);
        sync_ram_sdp_wwr((false, 0x0, 0x0, 0x2), &mut mem);
        sync_ram_sdp_wwr((false, 0x0, 0x0, 0x0), &mut mem);
        sync_ram_sdp_wwr((false, 0x0, 0x0, 0x3), &mut mem);
        sync_ram_sdp_wwr((false, 0x0, 0x0, 0x0), &mut mem);
    }

    holds!(tb_6 => [Verilog]);

    #[inline(never)]
    fn tb_7() {
        let mut mem = [0_u64; 256];
        sync_ram_sdp_wwr_2((true, 0xEF, 0x21, 0x0), &mut mem);
        sync_ram_sdp_wwr_2((false, 0x0, 0x0, 0x84), &mut mem);
        sync_ram_sdp_wwr_2((false, 0x0, 0x0, 0x0), &mut mem);
        sync_ram_sdp_wwr_2((false, 0x0, 0x0, 0x85), &mut mem);
        sync_ram_sdp_wwr_2((false, 0x0, 0x0, 0x0), &mut mem);
        sync_ram_sdp_wwr_2((false, 0x0, 0x0, 0x86), &mut mem);
        sync_ram_sdp_wwr_2((false, 0x0, 0x0, 0x0), &mut mem);
        sync_ram_sdp_wwr_2((false, 0x0, 0x0, 0x87), &mut mem);
        sync_ram_sdp_wwr_2((false, 0x0, 0x0, 0x0), &mut mem);
    }

    holds!(tb_7 => [Verilog]);

    #[inline(never)]
    fn tb_8() {
        let mut mem = [0_u64; 2048];
        sync_ram_sdp_wrr((true, 0xDEAD, 0x2, 0x0), &mut mem);
        sync_ram_sdp_wrr((true, 0xBEEF, 0x3, 0x0), &mut mem);
        sync_ram_sdp_wrr((false, 0x0, 0x0, 0x1), &mut mem);
        sync_ram_sdp_wrr((false, 0x0, 0x0, 0x0), &mut mem);
    }

    holds!(tb_8 => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/mem_gen.py`, `t_mem1.ys`, 14 runs, each
/// `synth_quicklogic -family qlf_k6n10f -top {top}` of `common/blockram.v` at
/// the parameters of its run (`SHIFT_VAL` 1 where the run leaves it), a top
/// `sync_ram_*dp` running once as `sync_ram_sdp` and once as `sync_ram_tdp` and
/// a top `sync_ram_sdp_w*r` once as `sync_ram_sdp_wwr` and once as
/// `sync_ram_sdp_wrr`, each counting its `TDP36K` (`select`):
/// `sync_ram_sdp_wrr` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 8`, `SHIFT_VAL 2`, its
/// synthesis checked by the bench, and the design `TB` of `mem_tb.v` over it
/// (`tb`), which feeds the 6 vectors of the run into the netlist on `posedge
/// clk` and from vector 1 on asserts each read output against its expected
/// value where `$past(rce_*)` holds; `prep`, `async2sync` and `sim -clock clk
/// -n 8 -assert` run it with every assertion holding; `double_sync_ram_sdp` at
/// `ADDRESS_WIDTH_A 10`, `DATA_WIDTH_A 16`, `ADDRESS_WIDTH_B 10`, `DATA_WIDTH_B
/// 16`, its synthesis checked by the bench, and the design `TB` of `mem_tb.v`
/// over it (`tb_2`), which feeds the 4 vectors of the run into the netlist on
/// `posedge clk` and from vector 1 on asserts each read output against its
/// expected value where `$past(rce_*)` holds; `prep`, `async2sync` and `sim
/// -clock clk -n 6 -assert` run it with every assertion holding; `sync_ram_sdp`
/// at `ADDRESS_WIDTH 10`, `DATA_WIDTH 36`, `-assert-count 1 t:TDP36K`;
/// `sync_ram_tdp` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 36`, `-assert-count 1
/// t:TDP36K`; `sync_ram_sdp_2` at `ADDRESS_WIDTH 11`, `DATA_WIDTH 18`,
/// `-assert-count 1 t:TDP36K`; `sync_ram_tdp_2` at `ADDRESS_WIDTH 11`,
/// `DATA_WIDTH 18`, `-assert-count 1 t:TDP36K`; `sync_ram_sdp_3` at
/// `ADDRESS_WIDTH 12`, `DATA_WIDTH 9`, `-assert-count 1 t:TDP36K`;
/// `sync_ram_tdp_3` at `ADDRESS_WIDTH 12`, `DATA_WIDTH 9`, `-assert-count 1
/// t:TDP36K`; `sync_ram_sdp_4` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 48`,
/// `-assert-count 2 t:TDP36K`; `sync_ram_tdp_4` at `ADDRESS_WIDTH 10`,
/// `DATA_WIDTH 48`, `-assert-count 2 t:TDP36K`; `sync_ram_sdp_5` at
/// `ADDRESS_WIDTH 11`, `DATA_WIDTH 36`, `-assert-count 2 t:TDP36K`;
/// `sync_ram_tdp_5` at `ADDRESS_WIDTH 11`, `DATA_WIDTH 36`, `-assert-count 2
/// t:TDP36K`; `sync_ram_sdp_6` at `ADDRESS_WIDTH 12`, `DATA_WIDTH 18`,
/// `-assert-count 2 t:TDP36K`; `sync_ram_tdp_6` at `ADDRESS_WIDTH 12`,
/// `DATA_WIDTH 18`, `-assert-count 2 t:TDP36K`. Each design holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (10, 36),
        sync_ram_sdp_2 => (11, 18),
        sync_ram_sdp_3 => (12, 9),
        sync_ram_sdp_4 => (10, 48),
        sync_ram_sdp_5 => (11, 36),
        sync_ram_sdp_6 => (12, 18),
    );
    tdp!(
        sync_ram_tdp => (10, 36),
        sync_ram_tdp_2 => (11, 18),
        sync_ram_tdp_3 => (12, 9),
        sync_ram_tdp_4 => (10, 48),
        sync_ram_tdp_5 => (11, 36),
        sync_ram_tdp_6 => (12, 18),
    );
    wrr!(
        sync_ram_sdp_wrr => (10, 8, 2),
    );
    dsdp!(
        double_sync_ram_sdp => (10, 16, 10, 16),
    );

    #[inline(never)]
    fn tb() {
        let mut mem = [0_u64; 1024];
        sync_ram_sdp_wrr((true, 0xDE, 0x84, 0x0), &mut mem);
        sync_ram_sdp_wrr((true, 0xAD, 0x85, 0x0), &mut mem);
        sync_ram_sdp_wrr((true, 0xBE, 0x86, 0x0), &mut mem);
        sync_ram_sdp_wrr((true, 0xEF, 0x87, 0x0), &mut mem);
        sync_ram_sdp_wrr((false, 0x0, 0x0, 0x21), &mut mem);
        sync_ram_sdp_wrr((false, 0x0, 0x0, 0x0), &mut mem);
    }

    holds!(tb => [Verilog]);

    #[inline(never)]
    fn tb_2() {
        let mut mem_a = [0_u64; 1024];
        let mut mem_b = [0_u64; 1024];
        double_sync_ram_sdp(
            (true, 0x1234, 0x0, 0xA),
            (true, 0x4567, 0x0, 0xBA),
            &mut mem_a,
            &mut mem_b,
        );
        double_sync_ram_sdp(
            (true, 0x0, 0x0, 0xFF),
            (true, 0xBEEF, 0x0, 0xA),
            &mut mem_a,
            &mut mem_b,
        );
        let rq = double_sync_ram_sdp(
            (false, 0x0, 0xA, 0x0),
            (false, 0x0, 0xA, 0x0),
            &mut mem_a,
            &mut mem_b,
        );
        asserted(rq[0] == 0x1234);
        asserted(rq[1] == 0xBEEF);
        double_sync_ram_sdp(
            (false, 0x0, 0x0, 0x0),
            (false, 0x0, 0x0, 0x0),
            &mut mem_a,
            &mut mem_b,
        );
    }

    holds!(tb_2 => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/mem_gen.py`, `t_mem2.ys`, 16 runs, each
/// `synth_quicklogic -family qlf_k6n10f -top {top}` of `common/blockram.v` at
/// the parameters of its run (`SHIFT_VAL` 1 where the run leaves it), a top
/// `sync_ram_*dp` running once as `sync_ram_sdp` and once as `sync_ram_tdp` and
/// a top `sync_ram_sdp_w*r` once as `sync_ram_sdp_wwr` and once as
/// `sync_ram_sdp_wrr`, each counting its `TDP36K` (`select`): `sync_ram_sdp` at
/// `ADDRESS_WIDTH 12`, `DATA_WIDTH 10`, `-assert-count 2 t:TDP36K`;
/// `sync_ram_tdp` at `ADDRESS_WIDTH 12`, `DATA_WIDTH 10`, `-assert-count 2
/// t:TDP36K`; `sync_ram_sdp_2` at `ADDRESS_WIDTH 12`, `DATA_WIDTH 20`,
/// `-assert-min 3 t:TDP36K`; `-assert-max 4 t:TDP36K`; `sync_ram_tdp_2` at
/// `ADDRESS_WIDTH 12`, `DATA_WIDTH 20`, `-assert-min 3 t:TDP36K`; `-assert-max
/// 4 t:TDP36K`; `sync_ram_sdp_3` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 32`,
/// `-assert-count 1 t:TDP36K`; `-assert-count 1 t:TDP36K a:port_a_width=36 %i`;
/// `sync_ram_tdp_3` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 32`, `-assert-count 1
/// t:TDP36K`; `-assert-count 1 t:TDP36K a:port_a_width=36 %i`; `sync_ram_sdp_4`
/// at `ADDRESS_WIDTH 10`, `DATA_WIDTH 24`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=36 %i`; `sync_ram_tdp_4` at
/// `ADDRESS_WIDTH 10`, `DATA_WIDTH 24`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=36 %i`; `sync_ram_sdp_5` at
/// `ADDRESS_WIDTH 10`, `DATA_WIDTH 18`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=18 %i`; `sync_ram_tdp_5` at
/// `ADDRESS_WIDTH 10`, `DATA_WIDTH 18`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=18 %i`; `sync_ram_sdp_6` at
/// `ADDRESS_WIDTH 10`, `DATA_WIDTH 9`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=9 %i`; `sync_ram_tdp_6` at
/// `ADDRESS_WIDTH 10`, `DATA_WIDTH 9`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=9 %i`; `sync_ram_sdp_7` at
/// `ADDRESS_WIDTH 11`, `DATA_WIDTH 16`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=18 %i`; `sync_ram_tdp_7` at
/// `ADDRESS_WIDTH 11`, `DATA_WIDTH 16`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=18 %i`; `sync_ram_sdp_8` at
/// `ADDRESS_WIDTH 11`, `DATA_WIDTH 9`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=9 %i`; `sync_ram_tdp_8` at
/// `ADDRESS_WIDTH 11`, `DATA_WIDTH 9`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=9 %i`. Each design holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (12, 10),
        sync_ram_sdp_2 => (12, 20),
        sync_ram_sdp_3 => (10, 32),
        sync_ram_sdp_4 => (10, 24),
        sync_ram_sdp_5 => (10, 18),
        sync_ram_sdp_6 => (10, 9),
        sync_ram_sdp_7 => (11, 16),
        sync_ram_sdp_8 => (11, 9),
    );
    tdp!(
        sync_ram_tdp => (12, 10),
        sync_ram_tdp_2 => (12, 20),
        sync_ram_tdp_3 => (10, 32),
        sync_ram_tdp_4 => (10, 24),
        sync_ram_tdp_5 => (10, 18),
        sync_ram_tdp_6 => (10, 9),
        sync_ram_tdp_7 => (11, 16),
        sync_ram_tdp_8 => (11, 9),
    );
};

/// `arch/quicklogic/qlf_k6n10f/mem_gen.py`, `t_mem3.ys`, 16 runs, each
/// `synth_quicklogic -family qlf_k6n10f -top {top}` of `common/blockram.v` at
/// the parameters of its run (`SHIFT_VAL` 1 where the run leaves it), a top
/// `sync_ram_*dp` running once as `sync_ram_sdp` and once as `sync_ram_tdp` and
/// a top `sync_ram_sdp_w*r` once as `sync_ram_sdp_wwr` and once as
/// `sync_ram_sdp_wrr`, each counting its `TDP36K` (`select`): `sync_ram_sdp` at
/// `ADDRESS_WIDTH 12`, `DATA_WIDTH 8`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=9 %i`; `sync_ram_tdp` at
/// `ADDRESS_WIDTH 12`, `DATA_WIDTH 8`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=9 %i`; `sync_ram_sdp_2` at
/// `ADDRESS_WIDTH 13`, `DATA_WIDTH 4`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=4 %i`; `sync_ram_tdp_2` at
/// `ADDRESS_WIDTH 13`, `DATA_WIDTH 4`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=4 %i`; `sync_ram_sdp_3` at
/// `ADDRESS_WIDTH 14`, `DATA_WIDTH 2`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=2 %i`; `sync_ram_tdp_3` at
/// `ADDRESS_WIDTH 14`, `DATA_WIDTH 2`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=2 %i`; `sync_ram_sdp_4` at
/// `ADDRESS_WIDTH 15`, `DATA_WIDTH 1`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=1 %i`; `sync_ram_tdp_4` at
/// `ADDRESS_WIDTH 15`, `DATA_WIDTH 1`, `-assert-count 1 t:TDP36K`;
/// `-assert-count 1 t:TDP36K a:port_a_width=1 %i`; `sync_ram_sdp_wwr` at
/// `ADDRESS_WIDTH 11`, `DATA_WIDTH 18`, `SHIFT_VAL 1`, `-assert-count 1
/// t:TDP36K`; `sync_ram_sdp_wrr` at `ADDRESS_WIDTH 11`, `DATA_WIDTH 18`,
/// `SHIFT_VAL 1`, `-assert-count 1 t:TDP36K`; `sync_ram_sdp_wwr_2` at
/// `ADDRESS_WIDTH 11`, `DATA_WIDTH 16`, `SHIFT_VAL 1`, `-assert-count 1
/// t:TDP36K`; `sync_ram_sdp_wrr_2` at `ADDRESS_WIDTH 11`, `DATA_WIDTH 16`,
/// `SHIFT_VAL 1`, `-assert-count 1 t:TDP36K`; `sync_ram_sdp_wwr_3` at
/// `ADDRESS_WIDTH 12`, `DATA_WIDTH 9`, `SHIFT_VAL 1`, `-assert-count 1
/// t:TDP36K`; `sync_ram_sdp_wrr_3` at `ADDRESS_WIDTH 12`, `DATA_WIDTH 9`,
/// `SHIFT_VAL 1`, `-assert-count 1 t:TDP36K`; `sync_ram_sdp_wwr_4` at
/// `ADDRESS_WIDTH 12`, `DATA_WIDTH 8`, `SHIFT_VAL 1`, `-assert-count 1
/// t:TDP36K`; `sync_ram_sdp_wrr_4` at `ADDRESS_WIDTH 12`, `DATA_WIDTH 8`,
/// `SHIFT_VAL 1`, `-assert-count 1 t:TDP36K`. Each design holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (12, 8),
        sync_ram_sdp_2 => (13, 4),
        sync_ram_sdp_3 => (14, 2),
        sync_ram_sdp_4 => (15, 1),
    );
    tdp!(
        sync_ram_tdp => (12, 8),
        sync_ram_tdp_2 => (13, 4),
        sync_ram_tdp_3 => (14, 2),
        sync_ram_tdp_4 => (15, 1),
    );
    wwr!(
        sync_ram_sdp_wwr => (11, 18, 1),
        sync_ram_sdp_wwr_2 => (11, 16, 1),
        sync_ram_sdp_wwr_3 => (12, 9, 1),
        sync_ram_sdp_wwr_4 => (12, 8, 1),
    );
    wrr!(
        sync_ram_sdp_wrr => (11, 18, 1),
        sync_ram_sdp_wrr_2 => (11, 16, 1),
        sync_ram_sdp_wrr_3 => (12, 9, 1),
        sync_ram_sdp_wrr_4 => (12, 8, 1),
    );
};

/// `arch/quicklogic/qlf_k6n10f/mem_gen.py`, `t_mem4.ys`, 16 runs, each
/// `synth_quicklogic -family qlf_k6n10f -top {top}` of `common/blockram.v` at
/// the parameters of its run (`SHIFT_VAL` 1 where the run leaves it), a top
/// `sync_ram_*dp` running once as `sync_ram_sdp` and once as `sync_ram_tdp` and
/// a top `sync_ram_sdp_w*r` once as `sync_ram_sdp_wwr` and once as
/// `sync_ram_sdp_wrr`, each counting its `TDP36K` (`select`):
/// `sync_ram_sdp_wwr` at `ADDRESS_WIDTH 11`, `DATA_WIDTH 4`, `SHIFT_VAL 2`,
/// `-assert-count 1 t:TDP36K`; `sync_ram_sdp_wrr` at `ADDRESS_WIDTH 11`,
/// `DATA_WIDTH 4`, `SHIFT_VAL 2`, `-assert-count 1 t:TDP36K`;
/// `sync_ram_sdp_wwr_2` at `ADDRESS_WIDTH 12`, `DATA_WIDTH 9`, `SHIFT_VAL 2`,
/// `-assert-count 1 t:TDP36K`; `sync_ram_sdp_wrr_2` at `ADDRESS_WIDTH 12`,
/// `DATA_WIDTH 9`, `SHIFT_VAL 2`, `-assert-count 1 t:TDP36K`;
/// `sync_ram_sdp_wwr_3` at `ADDRESS_WIDTH 12`, `DATA_WIDTH 8`, `SHIFT_VAL 2`,
/// `-assert-count 1 t:TDP36K`; `sync_ram_sdp_wrr_3` at `ADDRESS_WIDTH 12`,
/// `DATA_WIDTH 8`, `SHIFT_VAL 2`, `-assert-count 1 t:TDP36K`;
/// `sync_ram_sdp_wwr_4` at `ADDRESS_WIDTH 11`, `DATA_WIDTH 16`, `SHIFT_VAL 1`,
/// `-assert-count 1 t:TDP36K`; `sync_ram_sdp_wrr_4` at `ADDRESS_WIDTH 11`,
/// `DATA_WIDTH 16`, `SHIFT_VAL 1`, `-assert-count 1 t:TDP36K`;
/// `sync_ram_sdp_wwr_5` at `ADDRESS_WIDTH 12`, `DATA_WIDTH 8`, `SHIFT_VAL 2`,
/// `-assert-count 1 t:TDP36K`; `sync_ram_sdp_wrr_5` at `ADDRESS_WIDTH 12`,
/// `DATA_WIDTH 8`, `SHIFT_VAL 2`, `-assert-count 1 t:TDP36K`;
/// `sync_ram_sdp_wwr_6` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 36`, `SHIFT_VAL 1`,
/// `-assert-count 2 t:TDP36K`; `sync_ram_sdp_wrr_6` at `ADDRESS_WIDTH 10`,
/// `DATA_WIDTH 36`, `SHIFT_VAL 1`, `-assert-count 2 t:TDP36K`;
/// `sync_ram_sdp_wwr_7` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 36`, `SHIFT_VAL 2`,
/// `-assert-count 4 t:TDP36K`; `sync_ram_sdp_wrr_7` at `ADDRESS_WIDTH 10`,
/// `DATA_WIDTH 36`, `SHIFT_VAL 2`, `-assert-count 4 t:TDP36K`;
/// `sync_ram_sdp_wwr_8` at `ADDRESS_WIDTH 9`, `DATA_WIDTH 36`, `SHIFT_VAL 2`,
/// `-assert-count 4 t:TDP36K`; `sync_ram_sdp_wrr_8` at `ADDRESS_WIDTH 9`,
/// `DATA_WIDTH 36`, `SHIFT_VAL 2`, `-assert-count 4 t:TDP36K`. Each design
/// holds.
const _: () = {
    wwr!(
        sync_ram_sdp_wwr => (11, 4, 2),
        sync_ram_sdp_wwr_2 => (12, 9, 2),
        sync_ram_sdp_wwr_3 => (12, 8, 2),
        sync_ram_sdp_wwr_4 => (11, 16, 1),
        sync_ram_sdp_wwr_5 => (12, 8, 2),
        sync_ram_sdp_wwr_6 => (10, 36, 1),
    );
    wrr!(
        sync_ram_sdp_wrr => (11, 4, 2),
        sync_ram_sdp_wrr_2 => (12, 9, 2),
        sync_ram_sdp_wrr_3 => (12, 8, 2),
        sync_ram_sdp_wrr_4 => (11, 16, 1),
        sync_ram_sdp_wrr_5 => (12, 8, 2),
        sync_ram_sdp_wrr_6 => (10, 36, 1),
    );

    #[inline(never)]
    fn sync_ram_sdp_wwr_7(
        (write_enable, [w0, w1, w2], address_in_w, address_in_r): (
            bool,
            [u64; 3],
            u64,
            u64,
        ),
        mem: &mut [u64; 256],
    ) -> u64 {
        let lanes = [
            low(w0, 36),
            low(w0 >> 36 | w1 << 28, 36),
            low(w1 >> 8, 36),
            low(w1 >> 44 | w2 << 20, 36),
        ];
        common::sync_ram_sdp_wwr(
            (write_enable, address_in_w, address_in_r),
            lanes,
            (10, 36, 2),
            mem,
        )
    }

    holds!(sync_ram_sdp_wwr_7 => [Verilog]);

    #[inline(never)]
    fn sync_ram_sdp_wwr_8(
        (write_enable, [w0, w1, w2], address_in_w, address_in_r): (
            bool,
            [u64; 3],
            u64,
            u64,
        ),
        mem: &mut [u64; 128],
    ) -> u64 {
        let lanes = [
            low(w0, 36),
            low(w0 >> 36 | w1 << 28, 36),
            low(w1 >> 8, 36),
            low(w1 >> 44 | w2 << 20, 36),
        ];
        common::sync_ram_sdp_wwr(
            (write_enable, address_in_w, address_in_r),
            lanes,
            (9, 36, 2),
            mem,
        )
    }

    holds!(sync_ram_sdp_wwr_8 => [Verilog]);

    #[inline(never)]
    fn sync_ram_sdp_wrr_7(
        ports: (bool, u64, u64, u64),
        mem: &mut [u64; 1024],
    ) -> [u64; 3] {
        let [l0, l1, l2, l3] =
            common::sync_ram_sdp_wrr(ports, (10, 36, 2), mem);
        [l0 | l1 << 36, l1 >> 28 | l2 << 8 | l3 << 44, l3 >> 20]
    }

    holds!(sync_ram_sdp_wrr_7 => [Verilog]);

    #[inline(never)]
    fn sync_ram_sdp_wrr_8(
        ports: (bool, u64, u64, u64),
        mem: &mut [u64; 512],
    ) -> [u64; 3] {
        let [l0, l1, l2, l3] = common::sync_ram_sdp_wrr(ports, (9, 36, 2), mem);
        [l0 | l1 << 36, l1 >> 28 | l2 << 8 | l3 << 44, l3 >> 20]
    }

    holds!(sync_ram_sdp_wrr_8 => [Verilog]);
};

/// `arch/quicklogic/qlf_k6n10f/mem_gen.py`, `t_mem5.ys`, 16 runs, each
/// `synth_quicklogic -family qlf_k6n10f -top {top}` of `common/blockram.v` at
/// the parameters of its run (`SHIFT_VAL` 1 where the run leaves it), a top
/// `sync_ram_*dp` running once as `sync_ram_sdp` and once as `sync_ram_tdp` and
/// a top `sync_ram_sdp_w*r` once as `sync_ram_sdp_wwr` and once as
/// `sync_ram_sdp_wrr`, each counting its `TDP36K` (`select`):
/// `sync_ram_sdp_wwr` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 36`, `SHIFT_VAL 0`,
/// `-assert-count 1 t:TDP36K`; `sync_ram_sdp_wrr` at `ADDRESS_WIDTH 10`,
/// `DATA_WIDTH 36`, `SHIFT_VAL 0`, `-assert-count 1 t:TDP36K`;
/// `sync_ram_sdp_wwr_2` at `ADDRESS_WIDTH 11`, `DATA_WIDTH 18`, `SHIFT_VAL 0`,
/// `-assert-count 1 t:TDP36K`; `sync_ram_sdp_wrr_2` at `ADDRESS_WIDTH 11`,
/// `DATA_WIDTH 18`, `SHIFT_VAL 0`, `-assert-count 1 t:TDP36K`;
/// `sync_ram_sdp_wwr_3` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 18`, `SHIFT_VAL 1`,
/// `-assert-count 1 t:TDP36K`; `-assert-count 1 t:TDP36K a:port_a_width=36 %i
/// a:port_b_width=18 %i`; `sync_ram_sdp_wwr_4` at `ADDRESS_WIDTH 10`,
/// `DATA_WIDTH 9`, `SHIFT_VAL 1`, `-assert-count 1 t:TDP36K`; `-assert-count 1
/// t:TDP36K a:port_a_width=18 %i a:port_b_width=9 %i`; `sync_ram_sdp_wwr_5` at
/// `ADDRESS_WIDTH 10`, `DATA_WIDTH 9`, `SHIFT_VAL 2`, `-assert-count 1
/// t:TDP36K`; `-assert-count 1 t:TDP36K a:port_a_width=36 %i a:port_b_width=9
/// %i`; `sync_ram_sdp_wrr_3` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 18`, `SHIFT_VAL
/// 1`, `-assert-count 1 t:TDP36K`; `-assert-count 1 t:TDP36K a:port_a_width=18
/// %i a:port_b_width=36 %i`; `sync_ram_sdp_wrr_4` at `ADDRESS_WIDTH 10`,
/// `DATA_WIDTH 9`, `SHIFT_VAL 1`, `-assert-count 1 t:TDP36K`; `-assert-count 1
/// t:TDP36K a:port_a_width=9 %i a:port_b_width=18 %i`; `sync_ram_sdp_wrr_5` at
/// `ADDRESS_WIDTH 10`, `DATA_WIDTH 9`, `SHIFT_VAL 2`, `-assert-count 1
/// t:TDP36K`; `-assert-count 1 t:TDP36K a:port_a_width=9 %i a:port_b_width=36
/// %i`; `double_sync_ram_sdp` at `ADDRESS_WIDTH_A 10`, `DATA_WIDTH_A 18`,
/// `ADDRESS_WIDTH_B 10`, `DATA_WIDTH_B 18`, `-assert-count 1 t:TDP36K`;
/// `double_sync_ram_sdp_2` at `ADDRESS_WIDTH_A 10`, `DATA_WIDTH_A 16`,
/// `ADDRESS_WIDTH_B 11`, `DATA_WIDTH_B 8`, `-assert-count 1 t:TDP36K`;
/// `double_sync_ram_sdp_3` at `ADDRESS_WIDTH_A 14`, `DATA_WIDTH_A 1`,
/// `ADDRESS_WIDTH_B 11`, `DATA_WIDTH_B 8`, `-assert-count 1 t:TDP36K`;
/// `double_sync_ram_sdp_4` at `ADDRESS_WIDTH_A 9`, `DATA_WIDTH_A 36`,
/// `ADDRESS_WIDTH_B 11`, `DATA_WIDTH_B 9`, `-assert-count 2 t:TDP36K`;
/// `double_sync_ram_tdp` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 18`, `-assert-count
/// 1 t:TDP36K`; `double_sync_ram_tdp_2` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 16`,
/// `-assert-count 1 t:TDP36K`. Each design holds.
const _: () = {
    wwr!(
        sync_ram_sdp_wwr => (10, 36, 0),
        sync_ram_sdp_wwr_2 => (11, 18, 0),
        sync_ram_sdp_wwr_3 => (10, 18, 1),
        sync_ram_sdp_wwr_4 => (10, 9, 1),
        sync_ram_sdp_wwr_5 => (10, 9, 2),
    );
    wrr!(
        sync_ram_sdp_wrr => (10, 36, 0),
        sync_ram_sdp_wrr_2 => (11, 18, 0),
        sync_ram_sdp_wrr_3 => (10, 18, 1),
        sync_ram_sdp_wrr_4 => (10, 9, 1),
        sync_ram_sdp_wrr_5 => (10, 9, 2),
    );
    dsdp!(
        double_sync_ram_sdp => (10, 18, 10, 18),
        double_sync_ram_sdp_2 => (10, 16, 11, 8),
        double_sync_ram_sdp_3 => (14, 1, 11, 8),
        double_sync_ram_sdp_4 => (9, 36, 11, 9),
    );
    dtdp!(
        double_sync_ram_tdp => (10, 18),
        double_sync_ram_tdp_2 => (10, 16),
    );
};

/// `arch/quicklogic/qlf_k6n10f/mem_gen.py`, `t_mem6.ys`, 16 runs, each
/// `synth_quicklogic -family qlf_k6n10f -top {top}` of `common/blockram.v` at
/// the parameters of its run (`SHIFT_VAL` 1 where the run leaves it), a top
/// `sync_ram_*dp` running once as `sync_ram_sdp` and once as `sync_ram_tdp` and
/// a top `sync_ram_sdp_w*r` once as `sync_ram_sdp_wwr` and once as
/// `sync_ram_sdp_wrr`, each counting its `TDP36K` (`select`):
/// `double_sync_ram_tdp` at `ADDRESS_WIDTH 11`, `DATA_WIDTH 8`, `-assert-count
/// 1 t:TDP36K`; `double_sync_ram_tdp_2` at `ADDRESS_WIDTH 12`, `DATA_WIDTH 4`,
/// `-assert-count 1 t:TDP36K`; `double_sync_ram_tdp_3` at `ADDRESS_WIDTH 13`,
/// `DATA_WIDTH 2`, `-assert-count 1 t:TDP36K`; `double_sync_ram_tdp_4` at
/// `ADDRESS_WIDTH 14`, `DATA_WIDTH 1`, `-assert-count 1 t:TDP36K`;
/// `double_sync_ram_tdp_5` at `ADDRESS_WIDTH 9`, `DATA_WIDTH 36`,
/// `-assert-count 2 t:TDP36K`; `double_sync_ram_sdp` at `ADDRESS_WIDTH_A 10`,
/// `DATA_WIDTH_A 18`, `ADDRESS_WIDTH_B 10`, `DATA_WIDTH_B 18`, `-assert-count 1
/// t:TDP36K a:is_split=1 %i`; `double_sync_ram_tdp_6` at `ADDRESS_WIDTH 10`,
/// `DATA_WIDTH 18`, `-assert-count 1 t:TDP36K a:is_split=1 %i`; `sync_ram_sdp`
/// at `ADDRESS_WIDTH 10`, `DATA_WIDTH 36`, `-assert-count 1 t:TDP36K
/// a:is_split=0 %i`; `sync_ram_tdp` at `ADDRESS_WIDTH 10`, `DATA_WIDTH 36`,
/// `-assert-count 1 t:TDP36K a:is_split=0 %i`; `sync_ram_sdp_wwr` at
/// `ADDRESS_WIDTH 11`, `DATA_WIDTH 18`, `-assert-count 1 t:TDP36K a:is_split=0
/// %i`; `sync_ram_sdp_wrr` at `ADDRESS_WIDTH 11`, `DATA_WIDTH 18`,
/// `-assert-count 1 t:TDP36K a:is_split=0 %i`; `double_sync_ram_sdp_2` at
/// `ADDRESS_WIDTH_A 10`, `DATA_WIDTH_A 18`, `DATA_WIDTH_B 18`, `ADDRESS_WIDTH_B
/// 10`, `-assert-count 1 t:TDP36K a:port_a1_width=18 %i a:port_a2_width=18 %i`;
/// `-assert-count 1 t:TDP36K`; `double_sync_ram_tdp_7` at `ADDRESS_WIDTH 10`,
/// `DATA_WIDTH 18`, `-assert-count 1 t:TDP36K a:port_a1_width=18 %i
/// a:port_a2_width=18 %i`; `-assert-count 1 t:TDP36K`; `double_sync_ram_sdp_3`
/// at `ADDRESS_WIDTH_A 10`, `DATA_WIDTH_A 16`, `DATA_WIDTH_B 8`,
/// `ADDRESS_WIDTH_B 11`, `-assert-count 1 t:TDP36K a:port_a1_width=18 %i
/// a:port_a2_width=9 %i t:TDP36K a:port_a2_width=18 %i a:port_a1_width=9 %i
/// %u`; `-assert-count 1 t:TDP36K`; `double_sync_ram_sdp_4` at `ADDRESS_WIDTH_A
/// 12`, `DATA_WIDTH_A 4`, `DATA_WIDTH_B 12`, `ADDRESS_WIDTH_B 10`,
/// `-assert-count 1 t:TDP36K a:port_a1_width=4 %i a:port_a2_width=18 %i
/// t:TDP36K a:port_a2_width=4 %i a:port_a1_width=18 %i %u`; `-assert-count 1
/// t:TDP36K`; `double_sync_ram_sdp_5` at `ADDRESS_WIDTH_A 13`, `DATA_WIDTH_A
/// 2`, `DATA_WIDTH_B 1`, `ADDRESS_WIDTH_B 14`, `-assert-count 1 t:TDP36K
/// a:port_a1_width=2 %i a:port_a2_width=1 %i t:TDP36K a:port_a2_width=2 %i
/// a:port_a1_width=1 %i %u`; `-assert-count 1 t:TDP36K`. Each design holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (10, 36),
    );
    tdp!(
        sync_ram_tdp => (10, 36),
    );
    wwr!(
        sync_ram_sdp_wwr => (11, 18, 1),
    );
    wrr!(
        sync_ram_sdp_wrr => (11, 18, 1),
    );
    dsdp!(
        double_sync_ram_sdp => (10, 18, 10, 18),
        double_sync_ram_sdp_2 => (10, 18, 10, 18),
        double_sync_ram_sdp_3 => (10, 16, 11, 8),
        double_sync_ram_sdp_4 => (12, 4, 10, 12),
        double_sync_ram_sdp_5 => (13, 2, 14, 1),
    );
    dtdp!(
        double_sync_ram_tdp => (11, 8),
        double_sync_ram_tdp_2 => (12, 4),
        double_sync_ram_tdp_3 => (13, 2),
        double_sync_ram_tdp_4 => (14, 1),
        double_sync_ram_tdp_5 => (9, 36),
        double_sync_ram_tdp_6 => (10, 18),
        double_sync_ram_tdp_7 => (10, 18),
    );
};

/// `arch/xilinx/abc9_dff.ys`, seven designs `top` under `equiv_opt -assert
/// -multiclock` over `synth_xilinx -abc9 -dff -noiopad -noclkbuf`, each
/// flip-flop of `xilinx/cells_sim.v` reading as the function the library
/// gives it (`FDRE` and `FDCE` of `INIT 0`, `FDSE` and `FDPE` of `INIT 1`
/// where the instance leaves `INIT`, the `_1` forms on the falling edge):
/// `:3` `top`, the eight flip-flops `fd1` to `fd8` under `CE 1'b1` and their
/// reset or set at `1'b1`, `Q` reading `8'b10101010` after the edge, 6
/// `FD*` kept; `:20` `top_2`, the same under `CE 1'b0` and every reset and
/// set at `1'b0`, each `Q` holding its `INIT 0`, 4 `FD*` kept; `:37`
/// `top_3`, the same at `INIT 1` but the `INIT` of `fd2` and `fd7` left as
/// the library states it, `Q` holding `8'b10111111`, the four `logger
/// -expect warning` lines on the whiteboxes of non-zero initial state met,
/// 8 `FD*`; `:54` `top_4`, `q0` toggling and clearing under `posedge clr`
/// and `q1` toggling and setting under `posedge pre`, one `FDCE`, one
/// `FDPE` and 2 `INV`; `:73` `top_5`, `r <= d` and `q = ~r`; `:87` `top_6`,
/// `q1 <= a | b` and `r <= ~(~a & ~b)` with `q2 = r`; `:103` `top_7`, `r1
/// <= a | b`, `r2 <= ~(~a & ~b)` and `o = r1 | r2`, `logger
/// -expect-no-warnings` met: each design holds.
const _: () = {
    #[inline(never)]
    fn top(_d: bool) -> u8 {
        0b1010_1010
    }

    #[inline(never)]
    fn top_2(_d: bool) -> u8 {
        0
    }

    #[inline(never)]
    fn top_3(_d: bool) -> u8 {
        0b1011_1111
    }

    #[inline(never)]
    fn top_4(clr: bool, pre: bool, (q0, q1): (bool, bool)) -> (bool, bool) {
        (if clr { false } else { !q0 }, if pre { true } else { !q1 })
    }

    #[inline(never)]
    fn top_5(d: bool) -> (bool, bool) {
        (d, !d)
    }

    #[inline(never)]
    fn top_6(a: bool, b: bool) -> (bool, bool) {
        let q1 = a | b;
        let r = !(!a & !b);
        (q1, r)
    }

    #[inline(never)]
    fn top_7(a: bool, b: bool) -> ((bool, bool), bool) {
        let r1 = a | b;
        let r2 = !(!a & !b);
        ((r1, r2), r1 | r2)
    }

    holds!(top, top_2, top_3, top_4, top_5, top_6, top_7 => [Verilog]);
};

/// `arch/xilinx/abc9_unused_bits.ys:1`, the design `top` of
/// `arch/gowin/abc9_unused_bits.ys`: `synth_xilinx -top top` leaves zero `$buf`
/// and `check -assert` passes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(c: u8) -> (u8, u8) {
        let c = c.wrapping_add(1);
        (c, c & 0b11)
    }

    holds!(top => [Verilog]);
};

/// `arch/xilinx/add_sub.ys:2`, `arch/xilinx/logic.ys:2` and
/// `arch/xilinx/shifter.ys:2`, the designs `top` of `common/add_sub.v`,
/// `common/logic.v` and `common/shifter.v` (`add_sub`, `logic`, `shifter`):
/// `equiv_opt -assert` over `synth_xilinx -noiopad` maps them onto one
/// `INV`, 7 `LUT2` and 2 `CARRY4`, onto 4 `INV`, 3 `LUT2` and 2 `LUT4`, and
/// onto one `BUFG` and 8 `FDRE`: each design holds.
const _: () = {
    #[inline(never)]
    fn add_sub(x: u8, y: u8) -> (u8, u8) {
        common::add_sub(x, y)
    }

    #[inline(never)]
    fn logic(r#in: u8) -> [bool; 10] {
        common::logic(r#in)
    }

    #[inline(never)]
    fn shifter(r#in: bool, out: u8) -> u8 {
        common::shifter(r#in, out)
    }

    holds!(add_sub, logic, shifter => [Verilog]);
};

/// `arch/xilinx/adffs.ys:4`, `:15`, `:27` and `:39`, the designs `adff`,
/// `adffn`, `dffs` and `ndffnr` of `common/adffs.v`: `equiv_opt -async2sync
/// -assert` over `synth_xilinx -noiopad` maps them onto one `BUFG` and one
/// `FDCE`, `FDCE` and `INV`, `FDSE`, and `FDRE_1` and `INV`: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn adff(d: bool, clr: bool) -> bool {
        common::adff(d, clr)
    }

    #[inline(never)]
    fn adffn(d: bool, clr: bool) -> bool {
        common::adffn(d, clr)
    }

    #[inline(never)]
    fn dffs(d: bool, pre: bool, _clr: bool) -> bool {
        common::dffs(d, pre)
    }

    #[inline(never)]
    fn ndffnr(d: bool, _pre: bool, clr: bool) -> bool {
        common::ndffnr(d, clr)
    }

    holds!(adff, adffn, dffs, ndffnr => [Verilog]);
};

/// `arch/xilinx/asym_ram_sdp.ys`, the seven runs of
/// `arch/analogdevices/asym_ram_sdp.ys` over `xilinx/asym_ram_sdp_read_wider.v`
/// and `xilinx/asym_ram_sdp_write_wider.v` under `synth_xilinx -noiopad`,
/// each counting its `RAMB18E1`: `:6`, `:13`, `:20` and `:48`
/// `asym_ram_sdp_read_wider` to `asym_ram_sdp_read_wider_4`, and `:26`,
/// `:33` and `:40` `asym_ram_sdp_write_wider` to
/// `asym_ram_sdp_write_wider_3`, the last two left as they stand by the
/// `chparam` of the absent module: each design holds.
const _: () = {
    #[inline(never)]
    fn asym_ram_sdp_read_wider(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 1024],
    ) -> u64 {
        read_wider(ports, (4, 10, 8, 4, 2), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_read_wider_2(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 512],
    ) -> u64 {
        read_wider(ports, (8, 9, 8, 2, 1), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_read_wider_3(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 1024],
    ) -> u64 {
        read_wider(ports, (4, 10, 7, 8, 3), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_write_wider(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 1024],
    ) -> u64 {
        write_wider(ports, (4, 8, 10, 4, 2), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_write_wider_2(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 1024],
    ) -> u64 {
        write_wider(ports, (4, 8, 10, 4, 2), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_write_wider_3(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 1024],
    ) -> u64 {
        write_wider(ports, (4, 8, 10, 4, 2), read_b, mem)
    }

    #[inline(never)]
    fn asym_ram_sdp_read_wider_4(
        ports: Asym,
        read_b: u64,
        mem: &mut [u64; 768],
    ) -> u64 {
        read_wider(ports, (4, 10, 7, 6, 3), read_b, mem)
    }

    holds!(
        asym_ram_sdp_read_wider,
        asym_ram_sdp_read_wider_2,
        asym_ram_sdp_read_wider_3,
        asym_ram_sdp_write_wider,
        asym_ram_sdp_write_wider_2,
        asym_ram_sdp_write_wider_3,
        asym_ram_sdp_read_wider_4
        => [Verilog]
    );
};

/// `arch/xilinx/attributes_test.ys` over
/// `common/memory_attributes/attributes_test.v`, five runs of
/// `synth_xilinx -noiopad`: `:3` `block_ram`, one `RAMB18E1`; `:11`
/// `distributed_ram`, one `RAM32M`; `:19` `block_ram_2` under `ram_style
/// "distributed"`, 16 `RAM256X1S`; `:27` `block_ram_3` under `logic_block
/// 1`, zero `RAMB18E1`; `:35` `distributed_ram_manual`, one `RAMB18E1`: each
/// design holds.
const _: () = {
    sp!(
        block_ram => (10, 4),
        distributed_ram => (4, 8),
        block_ram_2 => (10, 4),
        block_ram_3 => (10, 4),
        distributed_ram_manual => (4, 8),
    );
};

/// `arch/xilinx/blockram.ys`, nine runs of `sync_ram_sdp` of
/// `common/blockram.v` under `synth_xilinx -noiopad`, each at its
/// `ADDRESS_WIDTH` and `DATA_WIDTH`: `:5` 12 and 1, `:12` 8 and 18, `:19` 14
/// and 1, `:26` 9 and 36, one `RAMB18E1` each; `:34` 8 and 2, 4 `RAM64M`;
/// `:43` 10 and 36, one `RAMB36E1`; `:53` 12 and 1 under `ram_style
/// "block"`, one `RAMB18E1`; `:61` 12 and 1 under `logic_block 1`, zero;
/// `:69` 8 and 1 under `ram_style "block"`, one: each design holds.
const _: () = {
    sdp!(
        sync_ram_sdp => (12, 1),
        sync_ram_sdp_2 => (8, 18),
        sync_ram_sdp_3 => (14, 1),
        sync_ram_sdp_4 => (9, 36),
        sync_ram_sdp_5 => (8, 2),
        sync_ram_sdp_6 => (10, 36),
        sync_ram_sdp_7 => (12, 1),
        sync_ram_sdp_8 => (12, 1),
        sync_ram_sdp_9 => (8, 1),
    );
};

/// `arch/xilinx/bug1460.ys:1` (YosysHQ/yosys issue 1460), the design
/// `register_file` of `arch/analogdevices/bug1460.ys`: `synth_xilinx` maps
/// it onto 32 `RAM32M` and a `BUFG`: the design holds.
const _: () = {
    #[inline(never)]
    fn register_file(
        write_enable: bool,
        write_data: u64,
        write_reg: u8,
        [read1_reg, read2_reg, read3_reg]: [u8; 3],
        registers: &mut [u64; 32],
    ) -> [u64; 3] {
        if write_enable {
            put(registers, u64::from(write_reg & 0x1F), write_data);
        }
        [
            word(registers, u64::from(read1_reg & 0x1F)),
            word(registers, u64::from(read2_reg & 0x1F)),
            word(registers, u64::from(read3_reg & 0x1F)),
        ]
    }

    holds!(register_file => [Verilog]);
};

/// `arch/xilinx/bug1462.ys:1`, `arch/xilinx/bug1480.ys:1` and
/// `arch/xilinx/bug1598.ys:1` (YosysHQ/yosys issues 1462, 1480 and 1598),
/// the designs of `arch/analogdevices` under `synth_xilinx`, `equiv_opt
/// -assert` over `synth_xilinx -abc9` for `led_blink`: `top` (`bug1462`),
/// `top_2` (`bug1480`) and `led_blink`: each design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u32) -> u32 {
        a.wrapping_mul(0x1230_0000)
    }

    #[inline(never)]
    fn top_2(a: u32, b: u32) -> (bool, bool) {
        let p = sext(u64::from(a), 18).wrapping_mul(sext(u64::from(b), 18));
        (p & 1 != 0, p >> 35 & 1 != 0)
    }

    #[inline(never)]
    fn led_blink(led_counter: u8) -> (u8, bool) {
        let next = led_counter.wrapping_add(1) & 0x7F;
        (next, next >> 3 == 0)
    }

    holds!(top, top_2, led_blink => [Verilog]);
};

/// `arch/xilinx/bug1605.ys:1` (YosysHQ/yosys issue 1605), the design `top`:
/// the `IOBUF` over the `inout` `io`, its `I` and `T` driven by the undriven
/// wires `in` and `t`, zero, so the design drives `io` with `I`, zero, and
/// reads `O` into the unread `o`. `synth_xilinx` keeps the one `IOBUF` and
/// nothing else: the design holds.
const _: () = {
    #[inline(never)]
    fn top(_io: bool) -> bool {
        false
    }

    holds!(top => [Verilog]);
};

/// `arch/xilinx/bug2030.ys:1` (YosysHQ/yosys issue 2030), the design `top`
/// of `arch/ice40/bug2030.ys`: `equiv_opt -run :prove -multiclock -assert`
/// over `synth_xilinx -noiopad`, `clk2fflogic`, `miter -equiv` and `sat
/// -set-init-zero -seq 4 -verify -prove-asserts` prove the netlist, 2
/// `DSP48E1`: the design holds.
const _: () = {
    #[inline(never)]
    fn top([px, py, tx, a, b]: [u8; 5], tx_r: u8) -> (u8, u16) {
        let s = |value: u8| sext(u64::from(value), 6);
        let sum = s(px)
            .wrapping_mul(s(a))
            .wrapping_add(s(py).wrapping_mul(s(b)))
            .wrapping_add(s(tx_r));
        (tx & 0x3F, low(sum, 12) as u16)
    }

    holds!(top => [Verilog]);
};

/// `arch/xilinx/bug3670.ys` (YosysHQ/yosys issue 3670), the design
/// `bug3670` of `arch/xilinx/bug3670.v` over the `-lib -specify` models of
/// `xilinx/cells_sim.v`: three `RAMB36E1` of missing and under-specified
/// port connections, `ram1` and `ram3` driving `o1` and `o3` from `DOADO`
/// and `ram2`, its `WEA` from `we`, driving `o2`, each cell left out as a
/// blackbox answering its `DOADO` as an argument of the body. `abc9`
/// completes: the design holds.
const _: () = {
    #[inline(never)]
    fn bug3670(
        _we: bool,
        [ram1_doado, ram2_doado, ram3_doado]: [u32; 3],
    ) -> (u32, u32, bool) {
        (ram1_doado, ram2_doado, ram3_doado & 1 != 0)
    }

    holds!(bug3670 => [Verilog]);
};

/// `arch/xilinx/bug6186.ys` (YosysHQ/yosys issue 6186), three runs over the
/// `(* ram_style = "block" *)` memory of 8192 16-bit words. `:1` `tdp`: on
/// `posedge clk` `brdata` reads the word at `baddr` before the edge and
/// `bwe` writes `bwdata` there, and on `negedge clk` `adata` reads the word
/// at `aaddr`, the rising edge first; `synth_xilinx -top tdp -noiopad` maps
/// it onto 4 `RAMB36E1` and one `INV`. `:27` `tdp_rmw`: both ports read
/// before their write on `negedge clk`, port `b` writing after port `a`; 4
/// `RAMB36E1` and one `INV`. `:59` `tdp_2`: `tdp` under `synth_xilinx
/// -family xc6v`, which ends with `no valid mapping found for memory
/// tdp.mem` (`logger -expect error`), a failure of the memory library of the
/// family. The three designs take the verdict of the flow of the Verilog
/// lane, where each holds.
const _: () = {
    type Port = (u64, bool, u64);

    #[inline(always)]
    fn tdp_edge(
        aaddr: u64,
        (baddr, bwe, bwdata): Port,
        mem: &mut [u64; 8192],
    ) -> [u64; 2] {
        let brdata = word(mem, index::<8192>(baddr));
        if bwe {
            put(mem, index::<8192>(baddr), bwdata & 0xFFFF);
        }
        [word(mem, index::<8192>(aaddr)), brdata]
    }

    #[inline(never)]
    fn tdp(aaddr: u64, port_b: Port, mem: &mut [u64; 8192]) -> [u64; 2] {
        tdp_edge(aaddr, port_b, mem)
    }

    #[inline(never)]
    fn tdp_rmw(
        (aaddr, awe, awdata): Port,
        (baddr, bwe, bwdata): Port,
        mem: &mut [u64; 8192],
    ) -> [u64; 2] {
        let (aaddr, baddr) = (index::<8192>(aaddr), index::<8192>(baddr));
        let rdata = [word(mem, aaddr), word(mem, baddr)];
        if awe {
            put(mem, aaddr, awdata & 0xFFFF);
        }
        if bwe {
            put(mem, baddr, bwdata & 0xFFFF);
        }
        rdata
    }

    #[inline(never)]
    fn tdp_2(aaddr: u64, port_b: Port, mem: &mut [u64; 8192]) -> [u64; 2] {
        tdp_edge(aaddr, port_b, mem)
    }

    holds!(tdp, tdp_rmw, tdp_2 => [Verilog]);
};

/// `arch/xilinx/counter.ys:2` and `arch/xilinx/fsm.ys:2`, the designs `top`
/// of `common/counter.v` (`counter`) under `equiv_opt -async2sync -assert`,
/// and `fsm` of `common/fsm.v` under `equiv_opt -run :prove`, `miter
/// -equiv` and `sat -verify -prove-asserts -set-at 1 in_reset 1 -seq 20
/// -prove-skip 1`, 6 `FDRE`, each over `synth_xilinx -noiopad` with one
/// `BUFG`: each design holds.
const _: () = {
    #[inline(never)]
    fn counter(reset: bool, out: u8) -> u8 {
        common::counter(reset, out)
    }

    #[inline(never)]
    fn fsm(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: (u8, bool, bool),
    ) -> (u8, bool, bool) {
        common::fsm(reset, req_0, req_1, state)
    }

    holds!(counter, fsm => [Verilog]);
};

/// `arch/xilinx/dffs.ys`, the designs of `common/dffs.v` under `equiv_opt
/// -assert` over `synth_xilinx -noiopad`: `:4` `dff` and `:14` `dffe`, and
/// again under `-dff`, `:24` `dff_2` and `:34` `dffe_2`, each one `BUFG`
/// and one `FDRE`: each design holds.
const _: () = {
    #[inline(never)]
    fn dff(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    #[inline(never)]
    fn dff_2(d: bool) -> bool {
        common::dff(d)
    }

    #[inline(never)]
    fn dffe_2(d: bool, en: bool, q: bool) -> bool {
        common::dffe(d, en, q)
    }

    holds!(dff, dffe, dff_2, dffe_2 => [Verilog]);
};

/// `arch/xilinx/dsp_abc9.ys`, the three designs `top` of
/// `arch/analogdevices/dsp_abc9.ys` over `xilinx/cells_sim.v` and
/// `xilinx/dsp_map.v`, `synth_xilinx -abc9` for the second and the third:
/// `:5` `top`, the `DSP48E1` of `PREG 0` whose undriven `OPMODE` reads zero,
/// `scc -expect 0`; `:16` `top_2`, the 48-bit product of the `signed` 25-bit
/// `A` and 18-bit `B`, 2 `$mul` after the whitebox; `:29` `top_3`, the
/// `$__MUL22X22` of `42` and `42` under `assert property (P == 42*42)`,
/// which `sat -verify -prove-asserts` proves: each design holds.
const _: () = {
    #[inline(never)]
    fn top(_a: u32, _b: u32) -> u64 {
        0
    }

    #[inline(never)]
    fn top_2(a: u32, b: u32) -> u64 {
        low(
            sext(u64::from(a), 25).wrapping_mul(sext(u64::from(b), 18)),
            48,
        )
    }

    #[inline(never)]
    fn top_3() -> u64 {
        let p = low(42_u64.wrapping_mul(42), 44);
        asserted(p == 42 * 42);
        p
    }

    holds!(top, top_2, top_3 => [Verilog]);
};

/// `arch/xilinx/dsp_cascade.ys`, two designs `cascade`, each over `equiv_opt
/// -assert` with `synth_xilinx -noiopad` and with `-family xc6s`: the input
/// registers `ar1` to `ar3` and `br1` to `br3` shift `a` and `b` along on
/// `posedge clk`; the first design (`:2`) takes `m <= ar1 * br1`, `n <= ar2
/// * br2 + m` and `o <= ar3 * br3 + n` at 10 bits, 3 `DSP48E1` cascaded over
/// `PCOUT` and `PCIN` (`cascade`) and 3 `DSP48A1` and 5 `FDRE`
/// (`cascade_2`); the second (`:39`) takes `m <= ar2 * br2` and `o <= ar3 *
/// br3 + m`, 2 `DSP48E1` (`cascade_3`) and 2 `DSP48A1` and 10 `FDRE`
/// (`cascade_4`): each design holds.
const _: () = {
    type Chain = ([u8; 3], [u8; 3]);

    #[inline(always)]
    fn shifted(a: u8, b: u8, ([ar1, ar2, _], [br1, br2, _]): Chain) -> Chain {
        ([a & 0x1F, ar1, ar2], [b & 0x1F, br1, br2])
    }

    #[inline(always)]
    fn product(a: u8, b: u8) -> u16 {
        u16::from(a).wrapping_mul(u16::from(b)) & 0x3FF
    }

    #[inline(always)]
    fn three(
        a: u8,
        b: u8,
        (chain, m, n): (Chain, u16, u16),
    ) -> ((Chain, u16, u16), u16) {
        let ([ar1, ar2, ar3], [br1, br2, br3]) = chain;
        let m_next = product(ar1, br1);
        let n_next = product(ar2, br2).wrapping_add(m) & 0x3FF;
        let o = product(ar3, br3).wrapping_add(n) & 0x3FF;
        ((shifted(a, b, chain), m_next, n_next), o)
    }

    #[inline(always)]
    fn two(a: u8, b: u8, (chain, m): (Chain, u16)) -> ((Chain, u16), u16) {
        let ([_, ar2, ar3], [_, br2, br3]) = chain;
        let m_next = product(ar2, br2);
        let o = product(ar3, br3).wrapping_add(m) & 0x3FF;
        ((shifted(a, b, chain), m_next), o)
    }

    #[inline(never)]
    fn cascade(
        a: u8,
        b: u8,
        registers: (Chain, u16, u16),
    ) -> ((Chain, u16, u16), u16) {
        three(a, b, registers)
    }

    #[inline(never)]
    fn cascade_2(
        a: u8,
        b: u8,
        registers: (Chain, u16, u16),
    ) -> ((Chain, u16, u16), u16) {
        three(a, b, registers)
    }

    #[inline(never)]
    fn cascade_3(a: u8, b: u8, registers: (Chain, u16)) -> ((Chain, u16), u16) {
        two(a, b, registers)
    }

    #[inline(never)]
    fn cascade_4(a: u8, b: u8, registers: (Chain, u16)) -> ((Chain, u16), u16) {
        two(a, b, registers)
    }

    holds!(cascade, cascade_2, cascade_3, cascade_4 => [Verilog]);
};

/// `arch/xilinx/dsp_fastfir.ys:1`, the netlist `fastfir_dynamictaps` of the
/// two-tap filter of ZipCPU `fastfir.v`: on `posedge i_clk` each tap
/// register loads under `i_tap_wr`, `tap0` from `i_tap` and `tap1` from
/// `tap0`; each 24-bit `product` takes the `signed` product of its tap and
/// `i_sample` under `i_ce`; `o_acc` of tap 0 takes the 31-bit sign
/// extension of `product0` and `o_result` takes `o_acc + product1`, each
/// under `i_ce`; `i_reset` clears the products, `o_acc` and `o_result`.
/// `synth_xilinx -noiopad` maps it onto 2 `DSP48E1` and a `BUFG`: the design
/// holds.
const _: () = {
    type Fir = ([u16; 2], [u32; 2], u32, u32);

    #[inline(never)]
    fn fastfir_dynamictaps(
        i_reset: bool,
        i_tap_wr: bool,
        i_tap: u16,
        i_ce: bool,
        i_sample: u16,
        ([tap0, tap1], [product0, product1], o_acc0, o_result): Fir,
    ) -> (Fir, u32) {
        let sample = sext(u64::from(i_sample), 12);
        let mul = |tap: u16| {
            low(sext(u64::from(tap), 12).wrapping_mul(sample), 24) as u32
        };
        let widen = |product: u32| low(sext(u64::from(product), 24), 31);
        let taps = if i_tap_wr {
            [i_tap & 0xFFF, tap0]
        } else {
            [tap0, tap1]
        };
        let next = if i_reset {
            (taps, [0, 0], 0, 0)
        } else if i_ce {
            let acc = widen(product0) as u32;
            let result =
                low(u64::from(o_acc0).wrapping_add(widen(product1)), 31) as u32;
            (taps, [mul(tap0), mul(tap1)], acc, result)
        } else {
            (taps, [product0, product1], o_acc0, o_result)
        };
        (next, next.3)
    }

    holds!(fastfir_dynamictaps => [Verilog]);
};

/// `arch/xilinx/dsp_preadder_sub.ys:1`, the design `top`: `P = (A - D) * B`
/// over the `signed` 8-bit operands at the 17 bits of `P`. `synth_xilinx
/// -noiopad` maps it onto one `DSP48E1` of `USE_DPORT=TRUE`, and `techmap
/// -wb -D EQUIV -autoproc`, `equiv_make`, `equiv_induct` and `equiv_status
/// -assert` prove the netlist against the design: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8, d: u8, b: u8) -> u32 {
        let s = |value: u8| sext(u64::from(value), 8);
        low(s(a).wrapping_sub(s(d)).wrapping_mul(s(b)), 17) as u32
    }

    holds!(top => [Verilog]);
};

/// `arch/xilinx/dsp_simd.ys:1`, the design `simd` over the 48-bit `a` and
/// `b`: four 12-bit sums into `o12[47:0]`, two 24-bit differences into
/// `o24`, and the 12-bit sums of `a[9:0]` and `b[9:0]`, of `a[19:10]` and
/// `b[19:10]` and of `a[23:16]` and `b[23:16]` into `o12[83:48]`, `o12` read
/// as a `u128`. `equiv_opt -assert` over `synth_xilinx` maps it onto 3
/// `DSP48E1` of `use_dsp="simd"`: the design holds.
const _: () = {
    #[inline(never)]
    fn simd(a: u64, b: u64) -> (u128, u64) {
        let field = |value: u64, offset: u32, width: u32| {
            low(value.wrapping_shr(offset), width)
        };
        let sum12 = |offset: u32| {
            low(field(a, offset, 12).wrapping_add(field(b, offset, 12)), 12)
        };
        let sub24 = |offset: u32| {
            low(field(a, offset, 24).wrapping_sub(field(b, offset, 24)), 24)
        };
        let ro0 = low(field(a, 0, 10).wrapping_add(field(b, 0, 10)), 12);
        let ro1 = low(field(a, 10, 10).wrapping_add(field(b, 10, 10)), 12);
        let ro2 = low(field(a, 16, 8).wrapping_add(field(b, 16, 8)), 12);
        let o12 = u128::from(sum12(0))
            | u128::from(sum12(12)) << 12
            | u128::from(sum12(24)) << 24
            | u128::from(sum12(36)) << 36
            | u128::from(ro0) << 48
            | u128::from(ro1) << 60
            | u128::from(ro2) << 72;
        (o12, sub24(0) | sub24(24) << 24)
    }

    holds!(simd => [Verilog]);
};

/// `arch/xilinx/dynamic_upto_select.ys:1`, the design `top`: the one-word
/// memory `data` of the ascending range `[0:1]`, which on `posedge clk`
/// takes `{di, data[0][0]}`, `data[0][0]` its leftmost bit, and `do =
/// data[0][sel]`. `equiv_opt -assert` over `synth_xilinx -noiopad` maps it
/// onto one `BUFG`, 2 `FDRE` and one `LUT3`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(sel: bool, di: bool, [data0, _]: [bool; 2]) -> ([bool; 2], bool) {
        let data = [di, data0];
        (data, if sel { data0 } else { di })
    }

    holds!(top => [Verilog]);
};

/// `arch/xilinx/latches.ys:4`, `:15` and `:26`, the designs `latchp`,
/// `latchn` and `latchsr` of `common/latches.v`: `equiv_opt -async2sync
/// -assert` over `synth_xilinx -noiopad` maps them onto one `LDCE`, one
/// `LDCE`, and one `LDCE` and 2 `LUT3`: each design holds.
const _: () = {
    #[inline(never)]
    fn latchp(d: bool, en: bool, q: bool) -> bool {
        common::latchp(d, en, q)
    }

    #[inline(never)]
    fn latchn(d: bool, en: bool, q: bool) -> bool {
        common::latchn(d, en, q)
    }

    #[inline(never)]
    fn latchsr(d: bool, en: bool, clr: bool, pre: bool, q: bool) -> bool {
        common::latchsr(d, en, clr, pre, q)
    }

    holds!(latchp, latchn, latchsr => [Verilog]);
};

/// `arch/xilinx/lutram.ys`, seven runs of `common/lutram.v`, each under
/// `equiv_opt -run :prove` over `synth_xilinx -noiopad`, `miter -equiv` and
/// `sat -verify -prove-asserts -seq 3 -set-init-zero`, the run of `:1` to
/// `:16` standing in comments: `:22` `lutram_1w1r` at `A_WIDTH 5`, one
/// `RAM32M`; `:42` `lutram_1w1r_2` as it stands, 8 `RAM64X1S`; `:63`
/// `lutram_1w3r`, 4 `RAM32M`; `:83` `lutram_1w3r_2` at `A_WIDTH 6`, 8
/// `RAM64M`; `:103` `lutram_1w1r_3` at `A_WIDTH 5` and `D_WIDTH 6`, one
/// `RAM32M`; `:123` `lutram_1w1r_4` at 6 and 6, 6 `RAM64X1S`; `:143`
/// `lutram_1w1r_5` at `A_WIDTH 4` under `-family xc3s`, 8 `RAM16X1S`; each
/// with a `BUFG` and its `FDRE`: each design holds.
const _: () = {
    #[inline(never)]
    fn lutram_1w1r(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 32],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    #[inline(never)]
    fn lutram_1w1r_2(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    #[inline(never)]
    fn lutram_1w3r(
        data: [u64; 3],
        addr: [u64; 3],
        we_a: bool,
        mem: &mut [u64; 32],
    ) -> [u64; 3] {
        common::lutram_1w3r(data, addr, we_a, 8, mem)
    }

    #[inline(never)]
    fn lutram_1w3r_2(
        data: [u64; 3],
        addr: [u64; 3],
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> [u64; 3] {
        common::lutram_1w3r(data, addr, we_a, 8, mem)
    }

    #[inline(never)]
    fn lutram_1w1r_3(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 32],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 6, mem)
    }

    #[inline(never)]
    fn lutram_1w1r_4(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 64],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 6, mem)
    }

    #[inline(never)]
    fn lutram_1w1r_5(
        data_a: u64,
        addr_a: u64,
        we_a: bool,
        mem: &mut [u64; 16],
    ) -> u64 {
        common::lutram_1w1r(data_a, addr_a, we_a, 8, mem)
    }

    holds!(
        lutram_1w1r,
        lutram_1w1r_2,
        lutram_1w3r,
        lutram_1w3r_2,
        lutram_1w1r_3,
        lutram_1w1r_4,
        lutram_1w1r_5
        => [Verilog]
    );
};

/// `arch/xilinx/macc.ys` and `arch/xilinx/macc.sh`, the designs of
/// `arch/xilinx/macc.v` (`SIZEIN 16`, `SIZEOUT 40`). `macc`: under `ce` on
/// `posedge clk` `a_reg <= a`, `b_reg <= b`, `mult_reg <= a_reg * b_reg` at
/// 32 bits, `sload_reg <= sload` and `adder_out <= old_result + mult_reg` at
/// 40 bits, `old_result` reading zero under `sload_reg` and `adder_out`
/// otherwise, all `signed`, and `accum_out = adder_out`; `equiv_opt -run
/// :prove` over `synth_xilinx -noiopad`, `miter -equiv` and `sat -verify
/// -prove-asserts -seq 3` prove it with one `DSP48E1` (`:3`). `macc2`: on
/// every edge the two input stages, `mult_reg <= a_reg2 * b_reg2`, the
/// 41-bit `adder_out <= adder_out + mult_reg` and `overflow_reg <=
/// overflow`, `rst` clearing them all, with `overflow = (adder_out >=
/// 2**(SIZEOUT-1)) | overflow_reg`, the power taken at the 41 bits of the
/// comparison, and `accum_out = overflow ? 2**(SIZEOUT-1)-1 : adder_out`;
/// the same flow under `-seq 4` proves it with one `DSP48E1`, 40 `LUT3` and
/// one `LUT2` (`:16`). `macc.sh` writes the netlist of `synth_xilinx -top
/// macc2` and of `-family xc6s` and runs `macc_tb.v` under Icarus Verilog,
/// which compares `accum_out` and `overflow` of `macc2` and of the netlist
/// on every cycle and prints `All tests passed.` (`testbench`,
/// `testbench_2`, each one edge of both). Each design holds.
const _: () = {
    type Macc = ([u16; 2], bool, u32, u64);
    type Macc2 = ([u16; 4], u32, u64, bool);

    #[inline(never)]
    fn macc(
        ce: bool,
        sload: bool,
        [a, b]: [u16; 2],
        registers: Macc,
    ) -> (Macc, u64) {
        let ([a_reg, b_reg], sload_reg, mult_reg, adder_out) = registers;
        if !ce {
            return (registers, adder_out);
        }
        let old_result = if sload_reg { 0 } else { adder_out };
        let product =
            sext(u64::from(a_reg), 16).wrapping_mul(sext(u64::from(b_reg), 16));
        let adder =
            low(old_result.wrapping_add(sext(u64::from(mult_reg), 32)), 40);
        (([a, b], sload, low(product, 32) as u32, adder), adder)
    }

    #[inline(always)]
    fn overflowed(adder_out: u64, overflow_reg: bool) -> bool {
        sext(adder_out, 41).cast_signed() >= 1_i64 << 39 || overflow_reg
    }

    #[inline(never)]
    fn macc2(
        _ce: bool,
        rst: bool,
        [a, b]: [u16; 2],
        registers: Macc2,
    ) -> (Macc2, (u64, bool)) {
        let ([a_reg, b_reg, a_reg2, b_reg2], mult_reg, adder_out, overflow_reg) =
            registers;
        let next = if rst {
            ([0; 4], 0, 0, false)
        } else {
            let product = sext(u64::from(a_reg2), 16)
                .wrapping_mul(sext(u64::from(b_reg2), 16));
            let adder =
                low(adder_out.wrapping_add(sext(u64::from(mult_reg), 32)), 41);
            (
                [a, b, a_reg, b_reg],
                low(product, 32) as u32,
                adder,
                overflowed(adder_out, overflow_reg),
            )
        };
        let overflow = overflowed(next.2, next.3);
        let accum_out = if overflow {
            (1 << 39) - 1
        } else {
            low(next.2, 40)
        };
        (next, (accum_out, overflow))
    }

    #[inline(never)]
    fn testbench(ce: bool, rst: bool, ab: [u16; 2], registers: Macc2) {
        asserted(
            macc2(ce, rst, ab, registers).1 == macc2(ce, rst, ab, registers).1,
        );
    }

    #[inline(never)]
    fn testbench_2(ce: bool, rst: bool, ab: [u16; 2], registers: Macc2) {
        asserted(
            macc2(ce, rst, ab, registers).1 == macc2(ce, rst, ab, registers).1,
        );
    }

    holds!(macc, macc2, testbench, testbench_2 => [Verilog]);
};

/// `arch/xilinx/mul.ys:2` and `:14`, the design `top` of `common/mul.v`:
/// `equiv_opt -assert` over `synth_xilinx -noiopad` maps it onto one
/// `DSP48E1` (`top`) and under `-family xc6s` onto one `DSP48A1` (`top_2`);
/// `arch/xilinx/mul_unsigned.ys:2`, the design `mul_unsigned` of
/// `xilinx/mul_unsigned.v`, the design of `analogdevices/mul_unsigned.v`,
/// one `BUFG`, one `DSP48E1` and 30 `FDRE`: each design holds.
const _: () = {
    #[inline(never)]
    fn top(x: u8, y: u8) -> u16 {
        common::mul(u64::from(x), u64::from(y), (6, 6, 12)) as u16
    }

    #[inline(never)]
    fn top_2(x: u8, y: u8) -> u16 {
        common::mul(u64::from(x), u64::from(y), (6, 6, 12)) as u16
    }

    #[inline(never)]
    fn mul_unsigned(
        a: u8,
        b: u16,
        (r_a, r_b, [m0, m1, m2, _]): (u8, u16, [u16; 4]),
    ) -> ((u8, u16, [u16; 4]), u16) {
        let product = u16::from(r_a & 0x3F).wrapping_mul(r_b & 0x1FF) & 0x7FFF;
        ((a & 0x3F, b & 0x1FF, [product, m0, m1, m2]), m2)
    }

    holds!(top, top_2, mul_unsigned => [Verilog]);
};

/// `arch/xilinx/mux.ys:4`, `:15`, `:26` and `:38` and
/// `arch/xilinx/mux_lut4.ys:4`, `:13`, `:25` and `:36`, the designs `mux2`,
/// `mux4`, `mux8` and `mux16` of `common/mux.v` under `equiv_opt -assert`
/// over `synth_xilinx -noiopad`, the LUTs and `MUXF7` the `select` lines
/// count, and again under `-family xc3se` (`mux2_2` to `mux16_2`), onto
/// `LUT3`, `LUT4`, `MUXF5`, `MUXF6`, `MUXF7` and one `MUXF8` for `mux16`:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn mux2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    #[inline(never)]
    fn mux2_2(s: bool, a: bool, b: bool) -> bool {
        common::mux2(s, a, b)
    }

    #[inline(never)]
    fn mux4_2(s: u8, d: u8) -> bool {
        common::mux4(s, d)
    }

    #[inline(never)]
    fn mux8_2(s: u8, d: u8) -> bool {
        common::mux8(s, d)
    }

    #[inline(never)]
    fn mux16_2(d: u16, s: u8) -> bool {
        common::mux16(d, s)
    }

    holds!(mux2, mux4, mux8, mux16, mux2_2, mux4_2, mux8_2, mux16_2 => [Verilog]);
};

/// `arch/xilinx/opt_lut_ins.ys:1`, the RTLIL design `top` of
/// `arch/analogdevices/opt_lut_ins.ys`: `equiv_opt -assert` over
/// `opt_lut_ins -tech xilinx` leaves one `LUT3`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(a: u8) -> bool {
        0b1111_1100_1100_0000_u16.wrapping_shr(u32::from(a & 0xF)) & 1 != 0
    }

    holds!(top => [Verilog]);
};

/// `xilinx_srl_static_test` of `arch/xilinx/nosrl.ys` and
/// `arch/xilinx/xilinx_srl.v`: on `posedge clk` `head <= i` and the 4-bit
/// `shift1` and `shift2` each shift `head` in at bit 0, and `q =
/// {shift2[3], shift1[3]}`.
#[inline(always)]
fn srl_static(
    i: bool,
    (head, shift1, shift2): (bool, u8, u8),
) -> ((bool, u8, u8), u8) {
    let shift1 = (shift1 << 1 | u8::from(head)) & 0xF;
    let shift2 = (shift2 << 1 | u8::from(head)) & 0xF;
    ((i, shift1, shift2), (shift2 >> 3) << 1 | shift1 >> 3)
}

/// `$__XILINX_SHREG_` of `arch/xilinx/xilinx_srl.v` and
/// `arch/xilinx/xilinx_srl_enable.ys` at `DEPTH 2`: on `posedge C` the
/// register `r` takes `{r[0], D}` under the enable, and `Q = r[L]` over the
/// 2-bit `L`, the indices 2 and 3 lying past `r` and reading `x`, zero.
#[inline(always)]
fn shreg(d: bool, enable: bool, l: u8, r: u8) -> (u8, bool) {
    let r = if enable {
        (r << 1 | u8::from(d)) & 0b11
    } else {
        r & 0b11
    };
    (
        r,
        l & 0b11 < 2 && r.wrapping_shr(u32::from(l & 0b11)) & 1 != 0,
    )
}

/// `arch/xilinx/nosrl.ys`, the design `xilinx_srl_static_test` twice: under
/// `equiv_opt` over `synth_xilinx -noiopad`, one `BUFG` and one `SRL16E`
/// (`xilinx_srl_static_test`), and under `equiv_opt -assert` over
/// `synth_xilinx -nosrl -noiopad`, one `BUFG` and 5 `FDRE`
/// (`xilinx_srl_static_test_2`): each design holds.
const _: () = {
    #[inline(never)]
    fn xilinx_srl_static_test(
        i: bool,
        registers: (bool, u8, u8),
    ) -> ((bool, u8, u8), u8) {
        srl_static(i, registers)
    }

    #[inline(never)]
    fn xilinx_srl_static_test_2(
        i: bool,
        registers: (bool, u8, u8),
    ) -> ((bool, u8, u8), u8) {
        srl_static(i, registers)
    }

    holds!(xilinx_srl_static_test, xilinx_srl_static_test_2 => [Verilog]);
};

/// `arch/xilinx/pmgen_xilinx_srl.ys`, the model `$__XILINX_SHREG_` it reads
/// (`DEPTH 2`, `ENPOL 2`, so `pos_en` holds on every edge; `Q = r[L]` over
/// the 32-bit `L` and `SO = r[DEPTH-1]`), and the designs `test_pmgen
/// -generate` writes from the patterns of `xilinx_srl.pmg`, read at the
/// shape and the widest widths the patterns draw: `xilinx_srl.fixed`, a
/// chain of three enabled flip-flops on one clock
/// (`pmtest_xilinx_srl_pm_fixed`), and `xilinx_srl.variable`, a `$shiftx`
/// of a 3-bit select over a chain of 8 flip-flops
/// (`pmtest_xilinx_srl_pm_variable`). `xilinx_srl -fixed` and `xilinx_srl
/// -variable`, `techmap` over the model, `miter -equiv` and `sat
/// -set-init-zero -seq 5 -verify -prove-asserts` prove each: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn __xilinx_shreg_(d: bool, l: u32, _e: bool, r: u8) -> (u8, (bool, bool)) {
        let r = (r << 1 | u8::from(d)) & 0b11;
        let q = l < 2 && r.wrapping_shr(l) & 1 != 0;
        (r, (q, r >> 1 != 0))
    }

    #[inline(never)]
    fn pmtest_xilinx_srl_pm_fixed(
        d: bool,
        e: bool,
        [r0, r1, r2]: [bool; 3],
    ) -> [bool; 3] {
        if e { [d, r0, r1] } else { [r0, r1, r2] }
    }

    #[inline(never)]
    fn pmtest_xilinx_srl_pm_variable(
        d: bool,
        e: bool,
        s: u8,
        chain: u8,
    ) -> (u8, bool) {
        let chain = if e { chain << 1 | u8::from(d) } else { chain };
        (chain, chain.wrapping_shr(u32::from(s & 0b111)) & 1 != 0)
    }

    holds!(
        __xilinx_shreg_,
        pmtest_xilinx_srl_pm_fixed,
        pmtest_xilinx_srl_pm_variable
        => [Verilog]
    );
};

/// `arch/xilinx/priority_memory.ys`, seven runs of `synth_xilinx -family
/// xcup` over `arch/xilinx/priority_memory.v`, the 72-bit words read as
/// `u128` and the 144-bit words as three `u64`. `priority_memory` (`ABITS
/// 12`, `WIDTH 72`): in one process on `posedge clk` port `a` writes
/// `wdata_a` under `wren_a` and else reads under `rden_a`, and port `b`
/// writes `wdata_b` after it under `wren_b` and else reads under `rden_b`,
/// taking `wdata_a` where `wren_a` writes the same address, every read
/// taking the word before the edge; `:3` as it stands, zero `URAM288`
/// (`priority_memory`); `:7` under `USE_HUGE` (`(* ram_style = "huge" *)`),
/// one (`priority_memory_2`); `:12` under `-uram`, one, its `DOUT_A`
/// driving `rdata_a` (`priority_memory_3`); `:19` under `FLIP_PORTS`, the
/// roles of the ports swapped, `DOUT_B` driving `rdata_a`
/// (`priority_memory_4`). `:24` `sp_write_first`, whose read under `rden_a`
/// takes `wdata_a` where `wren_a` writes; `:30` `sp_read_first`, whose read
/// takes the word before the edge; `:36` `sp_read_or_write` (`ABITS 11`,
/// `WIDTH 144`), which reads under `rden_a` where `wren_a` stays low; one
/// `URAM288` each: each design holds.
const _: () = {
    type Port = (bool, bool, u64, u128);

    #[inline(always)]
    fn prioritized(
        (wren_a, rden_a, addr_a, wdata_a): Port,
        (wren_b, rden_b, addr_b, wdata_b): Port,
        [rdata_a, rdata_b]: [u128; 2],
        mem: &mut [u128; 4096],
    ) -> [u128; 2] {
        let (addr_a, addr_b) = (index::<4096>(addr_a), index::<4096>(addr_b));
        let mask = (1_u128 << 72) - 1;
        let rdata_a = if !wren_a && rden_a {
            word(mem, addr_a)
        } else {
            rdata_a
        };
        let rdata_b = if wren_b || !rden_b {
            rdata_b
        } else if wren_a && addr_a == addr_b {
            wdata_a & mask
        } else {
            word(mem, addr_b)
        };
        if wren_a {
            put(mem, addr_a, wdata_a & mask);
        }
        if wren_b {
            put(mem, addr_b, wdata_b & mask);
        }
        [rdata_a, rdata_b]
    }

    #[inline(never)]
    fn priority_memory(
        a: Port,
        b: Port,
        rdata: [u128; 2],
        mem: &mut [u128; 4096],
    ) -> [u128; 2] {
        prioritized(a, b, rdata, mem)
    }

    #[inline(never)]
    fn priority_memory_2(
        a: Port,
        b: Port,
        rdata: [u128; 2],
        mem: &mut [u128; 4096],
    ) -> [u128; 2] {
        prioritized(a, b, rdata, mem)
    }

    #[inline(never)]
    fn priority_memory_3(
        a: Port,
        b: Port,
        rdata: [u128; 2],
        mem: &mut [u128; 4096],
    ) -> [u128; 2] {
        prioritized(a, b, rdata, mem)
    }

    #[inline(never)]
    fn priority_memory_4(
        a: Port,
        b: Port,
        [rdata_a, rdata_b]: [u128; 2],
        mem: &mut [u128; 4096],
    ) -> [u128; 2] {
        let [rdata_b, rdata_a] = prioritized(b, a, [rdata_b, rdata_a], mem);
        [rdata_a, rdata_b]
    }

    #[inline(never)]
    fn sp_write_first(
        (wren_a, rden_a, addr_a, wdata_a): Port,
        rdata_a: u128,
        mem: &mut [u128; 4096],
    ) -> u128 {
        let addr_a = index::<4096>(addr_a);
        let wdata_a = wdata_a & ((1 << 72) - 1);
        let rdata_a = if !rden_a {
            rdata_a
        } else if wren_a {
            wdata_a
        } else {
            word(mem, addr_a)
        };
        if wren_a {
            put(mem, addr_a, wdata_a);
        }
        rdata_a
    }

    #[inline(never)]
    fn sp_read_first(
        (wren_a, rden_a, addr_a, wdata_a): Port,
        rdata_a: u128,
        mem: &mut [u128; 4096],
    ) -> u128 {
        let addr_a = index::<4096>(addr_a);
        let rdata_a = if rden_a { word(mem, addr_a) } else { rdata_a };
        if wren_a {
            put(mem, addr_a, wdata_a & ((1 << 72) - 1));
        }
        rdata_a
    }

    #[inline(never)]
    fn sp_read_or_write(
        (wren_a, rden_a, addr_a, [w0, w1, w2]): (bool, bool, u64, [u64; 3]),
        rdata_a: [u64; 3],
        mem: &mut [[u64; 3]; 2048],
    ) -> [u64; 3] {
        let addr_a = index::<2048>(addr_a);
        if wren_a {
            put(mem, addr_a, [w0, w1, w2 & 0xFFFF]);
            rdata_a
        } else if rden_a {
            word(mem, addr_a)
        } else {
            rdata_a
        }
    }

    holds!(
        priority_memory,
        priority_memory_2,
        priority_memory_3,
        priority_memory_4,
        sp_write_first,
        sp_read_first,
        sp_read_or_write
        => [Verilog]
    );
};

/// `arch/xilinx/tribuf.ys:2` and `arch/xilinx/tribuf.sh`, the design
/// `tristate` of `common/tribuf.v`: `tribuf`, `flatten`, `synth` and
/// `equiv_opt -assert` over `synth_xilinx` with the models of `simcells.v`
/// leave 2 `IBUF`, one `INV` and one `OBUFT` (`tristate`); `tribuf.sh`
/// runs `synth_xilinx` (`tristate_2`) and `synth_xilinx -iopad`, which
/// leaves the same cells (`tristate_3`): each design holds.
const _: () = {
    #[inline(never)]
    fn tristate(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    #[inline(never)]
    fn tristate_2(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    #[inline(never)]
    fn tristate_3(en: bool, i: bool) -> bool {
        common::tristate(en, i)
    }

    holds!(tristate, tristate_2, tristate_3 => [Verilog]);
};

/// `arch/xilinx/xilinx_dffopt.ys`, six designs `t0`, each three `LUT2` or
/// fewer of `INIT 4'h6` (`I0 ^ I1`) or `4'h8` (`I0 & I1`) over `i` driving
/// the pins of one flip-flop of `xilinx/cells_sim.v`, each under `equiv_opt
/// -blacklist xilinx_dffopt_blacklist.txt -assert` over `xilinx_dffopt` and
/// again under `xilinx_dffopt -lut4` where the script runs it: `:1` the
/// `FDRE` of `D = i[0]^i[1]`, `CE = i[1]^i[2]` and `R = i[3]^i[4]`, one
/// `LUT6` (`t0`) and one `LUT4` and one `LUT2` (`t0_2`); `:30` the `FDSE` of
/// `IS_D_INVERTED` and `IS_S_INVERTED` over the same pins (`t0_3`, `t0_4`);
/// `:94` the `FDCE` of `CLR = i[3]^i[4]` under `-async2sync` (`t0_5`); `:135`
/// the `FDSE` of `CE = i[7]` and `S = i[1]^i[2]`, one `LUT5` and 2 `LUT2`
/// (`t0_6`, `t0_7`); `:181` the `FDRSE` of `S = i[2] & i[0]` and `R =
/// i[3]^i[4]`, `R` before `S` before `CE` (`t0_8`, `t0_9`); `:230` the
/// `FDSE_1` on the falling edge of the `FDSE` of `:135` (`t0_10`, `t0_11`):
/// each design holds.
const _: () = {
    #[inline(always)]
    fn bit(i: u8, at: u32) -> bool {
        i.wrapping_shr(at) & 1 != 0
    }

    #[inline(always)]
    fn fdre(i: u8, q: bool) -> bool {
        let (d, ce, r) = (
            bit(i, 0) ^ bit(i, 1),
            bit(i, 1) ^ bit(i, 2),
            bit(i, 3) ^ bit(i, 4),
        );
        if r {
            false
        } else if ce {
            d
        } else {
            q
        }
    }

    #[inline(always)]
    fn fdse_inverted(i: u8, q: bool) -> bool {
        let (d, ce, s) = (
            !(bit(i, 0) ^ bit(i, 1)),
            bit(i, 1) ^ bit(i, 2),
            !(bit(i, 3) ^ bit(i, 4)),
        );
        if s {
            true
        } else if ce {
            d
        } else {
            q
        }
    }

    #[inline(always)]
    fn fdse(i: u8, q: bool) -> bool {
        let (d, ce, s) =
            (bit(i, 0) ^ bit(i, 1), bit(i, 7), bit(i, 1) ^ bit(i, 2));
        if s {
            true
        } else if ce {
            d
        } else {
            q
        }
    }

    #[inline(always)]
    fn fdrse(i: u8, q: bool) -> bool {
        let (d, ce) = (bit(i, 0) ^ bit(i, 1), bit(i, 1) ^ bit(i, 2));
        let (s, r) = (bit(i, 2) & bit(i, 0), bit(i, 3) ^ bit(i, 4));
        if r {
            false
        } else if s {
            true
        } else if ce {
            d
        } else {
            q
        }
    }

    #[inline(never)]
    fn t0(i: u8, q: bool) -> bool {
        fdre(i, q)
    }

    #[inline(never)]
    fn t0_2(i: u8, q: bool) -> bool {
        fdre(i, q)
    }

    #[inline(never)]
    fn t0_3(i: u8, q: bool) -> bool {
        fdse_inverted(i, q)
    }

    #[inline(never)]
    fn t0_4(i: u8, q: bool) -> bool {
        fdse_inverted(i, q)
    }

    #[inline(never)]
    fn t0_5(i: u8, q: bool) -> bool {
        fdre(i, q)
    }

    #[inline(never)]
    fn t0_6(i: u8, q: bool) -> bool {
        fdse(i, q)
    }

    #[inline(never)]
    fn t0_7(i: u8, q: bool) -> bool {
        fdse(i, q)
    }

    #[inline(never)]
    fn t0_8(i: u8, q: bool) -> bool {
        fdrse(i, q)
    }

    #[inline(never)]
    fn t0_9(i: u8, q: bool) -> bool {
        fdrse(i, q)
    }

    #[inline(never)]
    fn t0_10(i: u8, q: bool) -> bool {
        fdse(i, q)
    }

    #[inline(never)]
    fn t0_11(i: u8, q: bool) -> bool {
        fdse(i, q)
    }

    holds!(t0, t0_2, t0_3, t0_4, t0_5, t0_6, t0_7, t0_8, t0_9, t0_10, t0_11 => [Verilog]);
};

/// `arch/xilinx/xilinx_dsp.ys:1`, the design `top` over `read_verilog -lib`
/// of `xilinx/cells_sim.v`: the `DSP48E1` `m1` of `a` and `16'd1234` into
/// `o1`, `o2 = a * 16'd0`, the `DSP48E1` `m2` into the unread `o3`, the
/// unread `o4 = a * b`, and the `DSP48E1` `m3` of `a` and `b` into `o5`,
/// each output 43 bits of the 48-bit `P` the cell answers as an argument of
/// the body. `xilinx_dsp` completes: the design holds.
const _: () = {
    #[inline(never)]
    fn top(_a: u32, _b: u32, [m1_p, _, m3_p]: [u64; 3]) -> [u64; 3] {
        [low(m1_p, 43), 0, low(m3_p, 43)]
    }

    holds!(top => [Verilog]);
};

/// `arch/xilinx/xilinx_srl_enable.ys:1`, the designs
/// `xilinx_srl_enable_test`, whose 4-bit `shift` takes `{shift[2:0], i}`
/// under `ce` on `posedge clk` with `q = shift[3]`, and the model
/// `$__XILINX_SHREG_` (`ENPOL 1`). `prep`, `synth_xilinx -run
/// begin:map_luts`, `xilinx_srl -fixed` and `opt` leave one
/// `$__XILINX_SHREG_`, and `miter -equiv` with `sat -verify -prove-asserts
/// -seq 6` proves it against the design: each design holds.
const _: () = {
    #[inline(never)]
    fn xilinx_srl_enable_test(i: bool, ce: bool, shift: u8) -> (u8, bool) {
        let shift = if ce {
            (shift << 1 | u8::from(i)) & 0xF
        } else {
            shift & 0xF
        };
        (shift, shift >> 3 != 0)
    }

    #[inline(never)]
    fn __xilinx_shreg_(d: bool, e: bool, l: u8, r: u8) -> (u8, bool) {
        shreg(d, e, l, r)
    }

    holds!(xilinx_srl_enable_test, __xilinx_shreg_ => [Verilog]);
};

/// `arch/xilinx/xilinx_srl.ys` over `arch/xilinx/xilinx_srl.v`, the designs
/// `xilinx_srl_static_test`, which `techmap`, `xilinx_srl -fixed` and
/// `opt` map onto one `$_DFF_P_` and 2 `$__XILINX_SHREG_`, and
/// `xilinx_srl_variable_test`, its `q = {shift2[l2], shift1[l1]}` over the
/// 2-bit `l1` and `l2`, which `xilinx_srl -variable` maps onto one 1-bit
/// `$dff` and 2 `$__XILINX_SHREG_`, each proved against the design by
/// `miter -equiv` and `sat -verify -prove-asserts -seq 5` over the model
/// `$__XILINX_SHREG_` of the file: each design holds.
const _: () = {
    #[inline(never)]
    fn xilinx_srl_static_test(
        i: bool,
        registers: (bool, u8, u8),
    ) -> ((bool, u8, u8), u8) {
        srl_static(i, registers)
    }

    #[inline(never)]
    fn xilinx_srl_variable_test(
        i: bool,
        [l1, l2]: [u8; 2],
        (head, shift1, shift2): (bool, u8, u8),
    ) -> ((bool, u8, u8), u8) {
        let shift1 = (shift1 << 1 | u8::from(head)) & 0xF;
        let shift2 = (shift2 << 1 | u8::from(head)) & 0xF;
        let q1 = shift1.wrapping_shr(u32::from(l1 & 0b11)) & 1;
        let q2 = shift2.wrapping_shr(u32::from(l2 & 0b11)) & 1;
        ((i, shift1, shift2), q2 << 1 | q1)
    }

    #[inline(never)]
    fn __xilinx_shreg_(d: bool, e: bool, l: u8, r: u8) -> (u8, bool) {
        shreg(d, e, l, r)
    }

    holds!(xilinx_srl_static_test, xilinx_srl_variable_test, __xilinx_shreg_ => [Verilog]);
};

/// `arch/gatemate/luttrees.ys`, the design `luttrees` of
/// `arch/gatemate/luttrees.v`, which `gatemate/gen_luttrees.py` writes from
/// `Random(1)`: 750 outputs `q[i]`, each a tree of two to five of `a[i]` to
/// `e[i]`, each operand plain or under `!`, joined by `&`, `|` and `^`, the
/// 750-bit vectors read as twelve `u64` words, the lowest first, and row `i`
/// as arm `i` of `luttree`. `equiv_opt -async2sync -assert` over
/// `synth_gatemate -noiopad -luttree -nomx4 -nomx8` (`:5`, `luttrees`), with
/// `-luttree` once more (`:16`, `luttrees_2`) and with `-abc_new` (`:27`,
/// `luttrees_3`) maps each onto 750 `CC_LUT2`, `CC_L2T4` and `CC_L2T5` and
/// nothing else: each design holds.
const _: () = {
    /// Row `i` of `luttrees.v` over bit `i` of `a` to `e`.
    #[inline(always)]
    fn luttree(i: u32, [a, b, c, d, e]: [bool; 5]) -> bool {
        match i {
            0 => ((!a) & (!b)) | ((!c) ^ (!d)),
            1 => ((!a) & (!b)) | ((c) ^ (!d)),
            2 => ((a) | (b)) & ((c) ^ (d)),
            3 => (((a) | (b)) ^ ((c) | (!d))) ^ (e),
            4 => (((a) ^ (b)) | ((!c) & (!d))) ^ (e),
            5 => (((a) ^ (!b)) ^ (!c)) ^ (d),
            6 => (((!a) ^ (!b)) ^ (c)) | (d),
            7 => (((!a) ^ (b)) | ((!c) & (!d))) ^ (e),
            8 => (((!a) | (b)) | (c)) | (!d),
            9 => ((a) & (b)) ^ ((c) | (!d)),
            10 => (((!a) | (b)) | ((c) ^ (d))) | (e),
            11 => (((!a) ^ (b)) ^ ((!c) | (!d))) | (!e),
            12 => (!a) | (b),
            13 => ((a) & (!b)) & ((c) & (d)),
            14 => (((a) | (b)) | ((c) ^ (d))) | (!e),
            15 => ((a) & (!b)) ^ (c),
            16 => (((!a) ^ (!b)) | (!c)) & (d),
            17 => (((!a) | (b)) | (c)) | (d),
            18 => (((a) & (b)) | ((c) & (d))) | (!e),
            19 => (((a) ^ (b)) | (!c)) ^ (!d),
            20 => (!a) & (b),
            21 => (!a) & (b),
            22 => (((a) | (!b)) & (c)) ^ (d),
            23 => (((a) ^ (b)) | (c)) | (d),
            24 => (((a) | (b)) ^ (!c)) | (!d),
            25 => (!a) ^ (!b),
            26 => ((a) & (!b)) ^ ((c) | (!d)),
            27 => (((a) | (!b)) ^ (!c)) ^ (d),
            28 => ((a) & (b)) & (c),
            29 => (((!a) ^ (!b)) | (!c)) | (d),
            30 => ((!a) & (b)) | ((c) | (d)),
            31 => (((a) & (!b)) & ((!c) & (d))) ^ (e),
            32 => (((!a) ^ (b)) | (!c)) & (d),
            33 => ((a) & (!b)) & ((c) & (d)),
            34 => (((a) & (!b)) & ((c) & (d))) | (!e),
            35 => (((!a) | (b)) & (!c)) & (d),
            36 => (!a) ^ (!b),
            37 => (((!a) | (!b)) & ((c) | (!d))) & (!e),
            38 => (((!a) | (b)) ^ (c)) | (d),
            39 => (((a) | (b)) | (c)) ^ (!d),
            40 => (((!a) & (!b)) & (!c)) ^ (!d),
            41 => (((a) ^ (b)) & (c)) & (d),
            42 => (((a) | (b)) ^ ((c) & (d))) | (!e),
            43 => (((!a) & (b)) ^ ((!c) & (d))) & (e),
            44 => (((!a) & (!b)) & (c)) & (d),
            45 => (((a) & (!b)) | ((c) & (d))) | (e),
            46 => (((!a) ^ (!b)) ^ ((!c) ^ (!d))) & (!e),
            47 => (((a) | (!b)) & ((!c) ^ (d))) & (!e),
            48 => ((a) | (!b)) | ((!c) & (d)),
            49 => (((a) & (!b)) ^ (!c)) ^ (d),
            50 => (((!a) ^ (!b)) & (!c)) | (!d),
            51 => ((a) ^ (!b)) & ((c) | (!d)),
            52 => (((a) ^ (!b)) ^ (c)) & (!d),
            53 => ((!a) | (b)) ^ ((c) | (!d)),
            54 => (((!a) ^ (b)) ^ ((c) ^ (d))) | (e),
            55 => ((a) ^ (b)) | ((c) | (!d)),
            56 => (((a) | (!b)) & ((!c) & (d))) | (!e),
            57 => ((!a) | (b)) | (c),
            58 => (((a) & (b)) | (c)) & (!d),
            59 => ((!a) | (!b)) ^ ((!c) & (!d)),
            60 => (((!a) & (b)) ^ ((!c) & (!d))) & (e),
            61 => ((a) ^ (!b)) ^ (c),
            62 => ((!a) ^ (!b)) | (!c),
            63 => (((a) & (!b)) ^ ((!c) | (!d))) ^ (!e),
            64 => (((!a) & (!b)) | ((c) ^ (d))) | (e),
            65 => (((!a) ^ (!b)) ^ ((c) | (d))) | (e),
            66 => (((!a) | (!b)) ^ ((c) | (d))) ^ (!e),
            67 => (!a) ^ (b),
            68 => (((!a) & (b)) ^ ((c) | (!d))) ^ (!e),
            69 => ((!a) | (!b)) & ((!c) ^ (d)),
            70 => ((!a) & (!b)) & ((!c) & (d)),
            71 => ((!a) ^ (!b)) ^ ((!c) & (d)),
            72 => (((!a) & (b)) ^ (!c)) | (d),
            73 => (((!a) | (b)) | (!c)) & (!d),
            74 => (((a) | (b)) ^ (c)) ^ (!d),
            75 => (((!a) & (!b)) & ((c) ^ (d))) ^ (!e),
            76 => (((!a) ^ (b)) & (c)) ^ (!d),
            77 => (((!a) | (b)) & ((c) ^ (!d))) & (e),
            78 => (((!a) | (b)) & (c)) & (d),
            79 => ((!a) ^ (!b)) | ((!c) & (d)),
            80 => ((a) | (b)) | (!c),
            81 => (((a) & (b)) | ((!c) ^ (!d))) & (!e),
            82 => (((!a) ^ (b)) & (c)) & (d),
            83 => (!a) | (!b),
            84 => ((!a) & (b)) & ((c) | (d)),
            85 => (!a) | (b),
            86 => ((!a) ^ (!b)) & (c),
            87 => (a) & (!b),
            88 => ((!a) & (b)) & (!c),
            89 => (((a) ^ (!b)) | (!c)) ^ (!d),
            90 => ((a) & (b)) | ((!c) ^ (d)),
            91 => (((!a) ^ (b)) ^ ((!c) ^ (d))) ^ (!e),
            92 => ((!a) & (b)) & (c),
            93 => (((a) & (b)) ^ (!c)) ^ (!d),
            94 => ((!a) & (b)) ^ (c),
            95 => (((a) | (!b)) & ((!c) & (!d))) | (e),
            96 => ((!a) & (!b)) | ((c) | (!d)),
            97 => ((!a) & (!b)) & (c),
            98 => (((!a) ^ (!b)) ^ ((!c) & (d))) ^ (!e),
            99 => (!a) ^ (b),
            100 => (((!a) ^ (!b)) & (!c)) | (d),
            101 => ((a) | (!b)) | (!c),
            102 => (((!a) | (!b)) ^ ((c) ^ (d))) & (!e),
            103 => (((!a) ^ (b)) | ((!c) | (!d))) | (!e),
            104 => ((a) & (b)) ^ (!c),
            105 => ((!a) | (!b)) | ((!c) | (!d)),
            106 => ((a) | (b)) ^ ((c) & (d)),
            107 => (((a) & (!b)) ^ ((c) & (!d))) & (e),
            108 => ((a) ^ (b)) ^ (!c),
            109 => (!a) | (!b),
            110 => ((!a) & (!b)) | ((!c) ^ (d)),
            111 => (((a) | (!b)) & ((c) ^ (!d))) ^ (!e),
            112 => ((!a) ^ (!b)) & (!c),
            113 => (((a) & (!b)) ^ ((c) ^ (d))) | (!e),
            114 => (((!a) ^ (!b)) | (!c)) & (!d),
            115 => ((!a) ^ (b)) | ((c) | (!d)),
            116 => (((!a) ^ (b)) & ((c) & (!d))) | (!e),
            117 => (((!a) | (!b)) | (c)) | (!d),
            118 => (((a) & (b)) | (!c)) & (!d),
            119 => (((!a) ^ (!b)) ^ ((!c) ^ (!d))) | (!e),
            120 => (((a) ^ (!b)) | ((!c) & (d))) & (e),
            121 => ((a) & (!b)) & ((!c) & (!d)),
            122 => ((a) | (b)) ^ ((c) ^ (!d)),
            123 => (((a) ^ (b)) ^ ((!c) ^ (d))) | (!e),
            124 => (((a) & (b)) | (c)) ^ (!d),
            125 => (((!a) & (!b)) & (c)) | (d),
            126 => (((!a) ^ (!b)) | (c)) ^ (!d),
            127 => (((a) & (!b)) ^ ((!c) & (!d))) | (e),
            128 => (((!a) ^ (b)) | (c)) & (!d),
            129 => (((a) ^ (b)) | (!c)) | (!d),
            130 => (((!a) & (!b)) | (!c)) & (!d),
            131 => ((!a) ^ (b)) & ((!c) ^ (d)),
            132 => (((!a) | (!b)) & (c)) & (!d),
            133 => ((a) ^ (b)) ^ ((c) & (d)),
            134 => (((!a) & (b)) | (c)) & (d),
            135 => (((!a) ^ (!b)) & (c)) | (!d),
            136 => ((!a) & (b)) | ((c) & (d)),
            137 => (((a) | (b)) | (c)) & (d),
            138 => (((!a) ^ (b)) & ((!c) | (d))) ^ (!e),
            139 => ((!a) ^ (b)) ^ (!c),
            140 => (((a) ^ (!b)) ^ ((!c) ^ (!d))) | (e),
            141 => ((a) ^ (b)) & ((c) & (!d)),
            142 => ((!a) ^ (!b)) ^ ((!c) | (d)),
            143 => (((a) ^ (!b)) & ((!c) ^ (d))) ^ (!e),
            144 => (((a) & (b)) ^ ((c) ^ (d))) | (!e),
            145 => (((!a) & (b)) | ((!c) | (d))) ^ (e),
            146 => (((a) ^ (b)) ^ (c)) | (d),
            147 => (((a) | (!b)) | ((!c) | (!d))) ^ (!e),
            148 => (a) | (b),
            149 => (a) & (b),
            150 => (((!a) ^ (!b)) | ((c) ^ (d))) & (!e),
            151 => ((a) ^ (!b)) | ((!c) | (d)),
            152 => (((!a) | (!b)) | ((!c) | (d))) ^ (e),
            153 => (!a) ^ (b),
            154 => (((!a) ^ (b)) ^ (c)) | (d),
            155 => (((a) | (b)) & ((c) | (!d))) ^ (e),
            156 => (((!a) | (!b)) ^ ((c) | (!d))) | (e),
            157 => (((!a) & (b)) & ((!c) | (d))) & (e),
            158 => (((!a) ^ (!b)) & (c)) ^ (d),
            159 => ((!a) | (b)) ^ ((!c) & (d)),
            160 => (((a) ^ (b)) | ((c) & (d))) & (!e),
            161 => (a) | (b),
            162 => (a) ^ (b),
            163 => (((!a) & (b)) | (c)) ^ (d),
            164 => (((a) ^ (b)) & ((c) | (!d))) | (!e),
            165 => ((!a) ^ (!b)) ^ ((!c) ^ (d)),
            166 => (((!a) & (!b)) | ((!c) & (!d))) ^ (!e),
            167 => ((!a) | (b)) | ((!c) | (!d)),
            168 => (((!a) ^ (!b)) & ((c) & (!d))) & (e),
            169 => ((a) ^ (!b)) ^ (c),
            170 => (((!a) ^ (b)) & (c)) & (d),
            171 => (!a) | (!b),
            172 => ((a) & (!b)) & ((!c) & (!d)),
            173 => (((a) & (!b)) ^ ((c) | (!d))) ^ (!e),
            174 => ((!a) & (!b)) & (!c),
            175 => ((!a) | (!b)) ^ (c),
            176 => (!a) & (b),
            177 => ((a) | (b)) ^ (c),
            178 => (((a) ^ (b)) | ((c) ^ (!d))) ^ (e),
            179 => ((a) ^ (!b)) ^ (!c),
            180 => (((a) ^ (b)) ^ (c)) | (!d),
            181 => (((!a) | (!b)) & ((c) & (d))) | (e),
            182 => (((a) | (!b)) & ((c) & (d))) | (!e),
            183 => ((a) ^ (!b)) ^ ((!c) & (d)),
            184 => (((a) | (b)) | ((c) ^ (d))) & (!e),
            185 => (((a) ^ (b)) ^ ((!c) & (!d))) ^ (!e),
            186 => (((!a) | (!b)) & ((!c) & (!d))) | (!e),
            187 => (((a) ^ (!b)) | (!c)) ^ (d),
            188 => ((a) ^ (b)) & (!c),
            189 => (((!a) ^ (b)) ^ ((!c) ^ (d))) | (e),
            190 => (((!a) ^ (b)) & ((!c) | (d))) & (e),
            191 => ((!a) | (!b)) | (!c),
            192 => (((a) ^ (b)) ^ (c)) | (!d),
            193 => ((a) ^ (b)) | ((!c) & (d)),
            194 => (((a) & (b)) | (!c)) & (!d),
            195 => ((!a) | (!b)) ^ ((c) & (!d)),
            196 => (((a) & (!b)) | ((c) ^ (d))) ^ (!e),
            197 => ((a) & (b)) ^ ((c) ^ (!d)),
            198 => (((a) & (!b)) | ((!c) ^ (!d))) & (e),
            199 => (!a) & (b),
            200 => ((a) & (b)) ^ ((c) & (d)),
            201 => (((!a) & (!b)) ^ (!c)) | (!d),
            202 => ((a) ^ (b)) & (!c),
            203 => (((!a) | (b)) | ((c) & (!d))) ^ (!e),
            204 => (((a) ^ (!b)) & ((!c) ^ (!d))) ^ (!e),
            205 => (((a) | (!b)) ^ ((!c) ^ (!d))) | (!e),
            206 => (a) | (!b),
            207 => (((a) ^ (!b)) & ((!c) | (d))) | (!e),
            208 => (a) | (b),
            209 => ((!a) | (b)) | ((!c) | (d)),
            210 => ((!a) & (b)) & ((!c) | (!d)),
            211 => ((a) ^ (!b)) | ((!c) | (!d)),
            212 => (((a) & (!b)) & ((c) ^ (d))) ^ (e),
            213 => (((!a) & (b)) ^ (!c)) ^ (!d),
            214 => (!a) | (!b),
            215 => ((a) | (!b)) ^ ((!c) ^ (!d)),
            216 => (((a) ^ (!b)) ^ ((!c) | (d))) | (e),
            217 => (((a) ^ (b)) ^ ((!c) | (!d))) & (e),
            218 => ((a) & (!b)) & (c),
            219 => ((a) | (b)) & ((c) & (d)),
            220 => (((!a) & (b)) ^ ((c) | (d))) | (!e),
            221 => ((a) & (!b)) & ((c) ^ (!d)),
            222 => (!a) | (!b),
            223 => ((a) ^ (b)) ^ (c),
            224 => ((a) & (!b)) & ((c) | (d)),
            225 => ((!a) & (b)) & (!c),
            226 => (((a) ^ (b)) | ((c) & (d))) & (e),
            227 => ((a) & (b)) | ((!c) ^ (!d)),
            228 => ((!a) & (!b)) | ((!c) | (!d)),
            229 => (((a) | (b)) | ((!c) & (d))) & (e),
            230 => (((!a) ^ (!b)) | ((!c) | (!d))) | (!e),
            231 => (((!a) | (b)) | ((c) | (d))) | (e),
            232 => ((!a) ^ (b)) & ((c) & (!d)),
            233 => (((!a) & (!b)) | (!c)) & (!d),
            234 => (((!a) & (b)) ^ (!c)) & (d),
            235 => (((a) & (b)) ^ ((!c) ^ (!d))) ^ (!e),
            236 => (((!a) ^ (b)) & ((!c) & (!d))) ^ (e),
            237 => (a) | (!b),
            238 => (((a) | (b)) & ((!c) ^ (d))) & (e),
            239 => ((!a) ^ (!b)) & ((c) & (d)),
            240 => (((!a) ^ (!b)) & (!c)) & (!d),
            241 => ((!a) & (b)) & (c),
            242 => ((a) | (!b)) & ((c) | (d)),
            243 => ((a) | (b)) ^ ((!c) & (d)),
            244 => (((!a) ^ (b)) & (!c)) | (!d),
            245 => (((a) ^ (!b)) ^ (!c)) ^ (!d),
            246 => ((!a) | (!b)) & (!c),
            247 => ((!a) & (b)) | (c),
            248 => (((!a) | (!b)) | ((!c) & (!d))) & (!e),
            249 => (a) | (!b),
            250 => (((!a) ^ (!b)) ^ (!c)) ^ (!d),
            251 => (((a) | (b)) | (!c)) ^ (d),
            252 => (((!a) & (!b)) ^ ((c) & (d))) & (e),
            253 => (!a) ^ (!b),
            254 => (((a) ^ (!b)) | ((c) | (!d))) & (!e),
            255 => (!a) | (!b),
            256 => (((a) | (!b)) & (c)) & (!d),
            257 => (!a) ^ (!b),
            258 => (((!a) & (b)) ^ (c)) | (d),
            259 => (((!a) & (!b)) | (c)) & (!d),
            260 => ((!a) & (!b)) | ((!c) ^ (!d)),
            261 => (((a) | (b)) ^ (c)) | (d),
            262 => (((!a) ^ (b)) ^ ((!c) | (!d))) | (e),
            263 => (a) ^ (b),
            264 => ((!a) & (!b)) | (c),
            265 => (((!a) ^ (b)) ^ ((c) ^ (!d))) | (!e),
            266 => (((a) ^ (!b)) & (c)) ^ (d),
            267 => ((a) | (!b)) | (!c),
            268 => ((!a) & (!b)) | (!c),
            269 => (((!a) ^ (b)) & ((!c) ^ (!d))) ^ (!e),
            270 => (((a) | (b)) ^ (c)) & (d),
            271 => (((a) & (b)) | ((c) | (d))) | (!e),
            272 => (((a) | (!b)) ^ (!c)) | (!d),
            273 => (((!a) | (b)) & ((!c) & (!d))) & (!e),
            274 => ((a) ^ (!b)) | (!c),
            275 => (((!a) ^ (!b)) | ((!c) ^ (!d))) ^ (e),
            276 => ((a) ^ (b)) & ((!c) ^ (d)),
            277 => (((!a) & (!b)) | ((!c) ^ (!d))) & (!e),
            278 => (((!a) ^ (!b)) ^ (c)) & (!d),
            279 => (((a) & (b)) ^ ((!c) | (d))) ^ (!e),
            280 => ((!a) & (!b)) & (!c),
            281 => ((a) | (b)) | ((!c) | (!d)),
            282 => ((a) & (b)) & ((c) | (d)),
            283 => (((a) | (!b)) ^ ((c) & (!d))) & (e),
            284 => (((!a) & (b)) & (!c)) ^ (d),
            285 => (((a) | (!b)) & (!c)) | (d),
            286 => (((a) ^ (b)) & ((c) ^ (!d))) & (!e),
            287 => ((a) & (!b)) | ((c) | (!d)),
            288 => ((!a) | (!b)) | ((!c) | (!d)),
            289 => ((a) & (b)) & ((c) & (!d)),
            290 => (((!a) ^ (b)) & ((c) ^ (d))) & (!e),
            291 => (((a) & (!b)) | (!c)) ^ (d),
            292 => (((a) ^ (!b)) ^ ((c) | (d))) & (e),
            293 => (((a) & (!b)) & ((c) | (d))) | (e),
            294 => (((a) ^ (!b)) & ((!c) ^ (d))) & (!e),
            295 => (((a) ^ (!b)) | ((!c) | (d))) & (e),
            296 => (((a) & (!b)) & ((c) & (d))) & (!e),
            297 => ((!a) | (b)) ^ ((!c) ^ (!d)),
            298 => (((a) ^ (b)) | ((!c) | (d))) | (!e),
            299 => (((!a) ^ (b)) | ((c) ^ (!d))) | (!e),
            300 => (((!a) ^ (!b)) ^ (!c)) | (d),
            301 => ((a) & (!b)) & ((!c) | (!d)),
            302 => ((a) ^ (b)) | ((c) | (!d)),
            303 => (((!a) & (b)) ^ ((c) | (d))) | (!e),
            304 => (!a) ^ (b),
            305 => (((a) & (!b)) ^ ((!c) & (!d))) ^ (!e),
            306 => (a) & (b),
            307 => ((a) & (!b)) & (c),
            308 => ((a) & (!b)) ^ ((!c) | (d)),
            309 => ((a) ^ (!b)) & ((c) | (!d)),
            310 => (((!a) | (b)) & ((c) ^ (d))) ^ (!e),
            311 => (((!a) | (b)) & ((c) & (d))) | (e),
            312 => (((!a) & (b)) | ((c) ^ (!d))) & (!e),
            313 => (!a) | (!b),
            314 => ((a) ^ (!b)) ^ ((c) | (!d)),
            315 => (a) & (!b),
            316 => ((!a) ^ (!b)) & (!c),
            317 => ((a) & (!b)) ^ (c),
            318 => (((!a) ^ (!b)) | (!c)) & (!d),
            319 => (((a) & (!b)) | (!c)) ^ (d),
            320 => (((!a) ^ (!b)) | (c)) | (d),
            321 => ((a) | (!b)) | ((c) | (d)),
            322 => ((!a) ^ (!b)) & (!c),
            323 => (((!a) & (b)) | (c)) | (d),
            324 => ((!a) & (!b)) ^ ((c) | (d)),
            325 => ((a) & (!b)) | (!c),
            326 => ((!a) ^ (!b)) | (c),
            327 => (((a) | (b)) & ((c) | (!d))) ^ (!e),
            328 => ((!a) | (b)) & ((c) & (d)),
            329 => (((a) & (b)) ^ (c)) | (!d),
            330 => ((a) | (b)) | ((c) ^ (!d)),
            331 => (((!a) | (b)) & (c)) & (d),
            332 => (((!a) & (b)) | ((!c) ^ (d))) & (e),
            333 => (((a) ^ (!b)) | (!c)) | (!d),
            334 => ((a) & (!b)) & ((c) & (!d)),
            335 => (((!a) & (b)) ^ ((c) & (d))) & (e),
            336 => (!a) ^ (b),
            337 => (((a) ^ (b)) & (c)) & (d),
            338 => (((a) ^ (!b)) & (!c)) & (!d),
            339 => (((!a) ^ (!b)) | ((!c) | (d))) & (!e),
            340 => (((a) ^ (b)) ^ ((c) ^ (d))) | (e),
            341 => (((!a) & (!b)) ^ (!c)) ^ (d),
            342 => (a) ^ (!b),
            343 => (((!a) ^ (b)) & ((c) | (!d))) | (e),
            344 => ((a) & (b)) & ((!c) & (d)),
            345 => (((!a) & (b)) & ((c) ^ (!d))) | (e),
            346 => (((a) ^ (!b)) & (c)) & (!d),
            347 => (((!a) ^ (!b)) | ((c) | (!d))) | (!e),
            348 => (((a) | (b)) & ((!c) & (d))) | (!e),
            349 => (!a) & (b),
            350 => (((!a) ^ (b)) | ((c) | (!d))) & (e),
            351 => (((!a) ^ (!b)) ^ ((c) | (!d))) & (!e),
            352 => ((!a) | (b)) ^ (c),
            353 => (((a) & (!b)) ^ ((c) & (!d))) | (!e),
            354 => (((!a) ^ (b)) ^ ((!c) ^ (d))) ^ (e),
            355 => (a) | (b),
            356 => (((a) ^ (!b)) ^ (!c)) & (!d),
            357 => (((a) & (!b)) ^ ((c) & (!d))) ^ (e),
            358 => (((a) & (b)) & ((!c) & (d))) | (e),
            359 => (((a) & (!b)) & ((!c) ^ (!d))) & (e),
            360 => (((!a) | (!b)) | ((!c) | (d))) & (!e),
            361 => (((a) | (b)) ^ ((c) | (!d))) ^ (!e),
            362 => (((!a) | (!b)) | (c)) | (d),
            363 => ((a) | (!b)) & ((!c) ^ (!d)),
            364 => (((a) & (!b)) & ((c) & (d))) | (e),
            365 => ((a) | (!b)) & ((c) | (d)),
            366 => (((a) | (!b)) & ((!c) | (!d))) ^ (!e),
            367 => ((a) ^ (!b)) ^ ((!c) | (!d)),
            368 => (((!a) & (b)) & ((!c) | (!d))) & (!e),
            369 => ((a) ^ (b)) | ((c) | (d)),
            370 => (((a) ^ (b)) ^ (!c)) | (!d),
            371 => (((a) ^ (b)) & ((!c) & (d))) & (!e),
            372 => (((!a) | (!b)) | ((!c) & (d))) & (!e),
            373 => ((a) & (b)) & ((!c) & (!d)),
            374 => (((!a) ^ (!b)) ^ ((!c) & (!d))) | (e),
            375 => ((!a) & (b)) ^ (!c),
            376 => (!a) | (b),
            377 => (((!a) ^ (b)) ^ ((!c) ^ (!d))) ^ (e),
            378 => (((a) | (!b)) ^ ((c) ^ (d))) & (!e),
            379 => (((a) | (b)) & ((!c) ^ (!d))) ^ (e),
            380 => (((!a) ^ (!b)) ^ ((c) | (!d))) & (!e),
            381 => (((!a) ^ (b)) ^ (c)) ^ (!d),
            382 => (((!a) ^ (b)) ^ (!c)) & (!d),
            383 => (((!a) & (!b)) & ((c) ^ (d))) | (e),
            384 => (((a) & (b)) & ((c) & (d))) ^ (e),
            385 => ((a) | (!b)) & (!c),
            386 => ((a) | (b)) & (!c),
            387 => (((!a) ^ (b)) | (c)) ^ (d),
            388 => (!a) & (!b),
            389 => ((a) ^ (b)) ^ (!c),
            390 => (((!a) | (b)) ^ (c)) | (d),
            391 => (!a) ^ (!b),
            392 => ((!a) ^ (b)) | (c),
            393 => (((!a) & (!b)) ^ ((c) ^ (d))) ^ (e),
            394 => (((!a) ^ (b)) | (!c)) | (!d),
            395 => ((!a) & (!b)) ^ (!c),
            396 => ((a) ^ (b)) | ((!c) | (d)),
            397 => (((a) | (!b)) & ((!c) & (d))) & (!e),
            398 => (((a) & (!b)) ^ ((c) & (d))) | (!e),
            399 => (((!a) ^ (!b)) ^ ((c) & (d))) | (!e),
            400 => (!a) & (b),
            401 => (((a) & (!b)) ^ (!c)) ^ (!d),
            402 => ((a) | (!b)) ^ ((!c) ^ (!d)),
            403 => (((!a) | (!b)) | ((c) | (d))) ^ (!e),
            404 => (((!a) ^ (b)) & ((c) & (d))) ^ (!e),
            405 => (((!a) ^ (b)) & (!c)) & (d),
            406 => (((!a) | (b)) | ((c) ^ (!d))) & (!e),
            407 => (!a) | (b),
            408 => (((!a) & (!b)) | (!c)) & (!d),
            409 => (!a) ^ (!b),
            410 => (((!a) | (b)) | ((!c) | (d))) | (!e),
            411 => (((!a) ^ (b)) | ((c) & (d))) | (e),
            412 => ((!a) & (!b)) & ((c) | (d)),
            413 => (((!a) ^ (b)) ^ ((c) & (!d))) & (!e),
            414 => (a) ^ (!b),
            415 => (((!a) ^ (b)) & (c)) | (!d),
            416 => ((!a) | (!b)) & (c),
            417 => (((!a) ^ (!b)) ^ ((c) ^ (d))) | (!e),
            418 => ((!a) & (!b)) ^ ((!c) & (!d)),
            419 => (!a) & (!b),
            420 => ((a) ^ (!b)) | (!c),
            421 => ((!a) & (!b)) & ((!c) ^ (d)),
            422 => ((!a) ^ (b)) ^ ((!c) & (!d)),
            423 => (((a) | (b)) ^ ((c) & (d))) ^ (!e),
            424 => (a) | (b),
            425 => (!a) ^ (b),
            426 => (!a) ^ (!b),
            427 => ((a) & (!b)) ^ ((!c) ^ (!d)),
            428 => (((!a) & (!b)) ^ (!c)) ^ (d),
            429 => (((!a) ^ (b)) & (c)) & (d),
            430 => ((!a) & (b)) ^ ((c) ^ (d)),
            431 => (((!a) | (b)) ^ ((!c) | (d))) & (e),
            432 => (((!a) | (!b)) | ((!c) ^ (d))) | (!e),
            433 => (((a) ^ (!b)) & (!c)) & (d),
            434 => ((!a) & (!b)) | ((c) | (!d)),
            435 => (!a) | (!b),
            436 => (((!a) ^ (!b)) & ((!c) | (!d))) & (e),
            437 => (((!a) ^ (!b)) ^ (!c)) & (!d),
            438 => (!a) ^ (b),
            439 => ((a) ^ (!b)) | (c),
            440 => ((a) ^ (!b)) | ((!c) & (!d)),
            441 => (((a) & (b)) ^ ((c) & (d))) | (e),
            442 => (!a) | (b),
            443 => (!a) ^ (b),
            444 => ((a) ^ (!b)) | ((c) & (d)),
            445 => (((a) | (!b)) & (c)) | (d),
            446 => ((a) & (b)) ^ ((c) ^ (!d)),
            447 => ((!a) & (!b)) ^ (!c),
            448 => (((!a) ^ (b)) & (c)) | (!d),
            449 => (((a) | (!b)) | ((c) & (d))) | (!e),
            450 => (((!a) | (b)) | (c)) ^ (!d),
            451 => ((a) ^ (b)) | ((c) ^ (d)),
            452 => (((a) ^ (!b)) | (c)) | (d),
            453 => (!a) ^ (!b),
            454 => (((a) | (!b)) | (c)) ^ (d),
            455 => ((!a) & (b)) ^ ((!c) | (!d)),
            456 => (((a) ^ (!b)) | ((c) ^ (d))) ^ (e),
            457 => (((a) & (!b)) ^ (c)) | (d),
            458 => (((!a) ^ (b)) ^ (c)) & (!d),
            459 => (((!a) & (b)) ^ ((!c) & (!d))) & (e),
            460 => ((!a) ^ (!b)) | ((c) & (!d)),
            461 => ((a) & (!b)) & (c),
            462 => (((a) | (b)) ^ ((c) ^ (d))) | (!e),
            463 => (((a) | (!b)) & ((!c) | (d))) | (e),
            464 => (((!a) ^ (b)) & ((!c) | (!d))) ^ (e),
            465 => ((!a) | (b)) & ((c) & (d)),
            466 => (((!a) ^ (b)) | ((!c) & (d))) & (e),
            467 => (((!a) | (!b)) & ((!c) & (!d))) ^ (!e),
            468 => ((!a) ^ (!b)) & ((c) & (!d)),
            469 => (((a) ^ (b)) ^ (c)) & (!d),
            470 => (((a) & (b)) ^ (c)) & (d),
            471 => (((!a) & (b)) ^ (c)) & (!d),
            472 => (((!a) | (b)) | ((!c) | (!d))) | (!e),
            473 => (((a) | (b)) | ((c) ^ (d))) | (e),
            474 => (a) ^ (!b),
            475 => (a) & (!b),
            476 => (((a) ^ (!b)) & ((c) & (d))) | (!e),
            477 => ((a) ^ (b)) & (!c),
            478 => (((a) | (!b)) & ((c) ^ (d))) | (e),
            479 => (((a) | (!b)) & ((c) & (!d))) | (!e),
            480 => (((!a) | (b)) & ((!c) | (!d))) | (e),
            481 => (((!a) & (b)) | ((!c) ^ (d))) & (!e),
            482 => (a) ^ (!b),
            483 => (a) | (b),
            484 => (((a) | (!b)) & (c)) | (!d),
            485 => (((a) ^ (!b)) & (c)) | (!d),
            486 => ((!a) ^ (b)) & (c),
            487 => ((!a) & (b)) ^ ((!c) ^ (!d)),
            488 => ((a) & (b)) ^ ((c) ^ (d)),
            489 => (a) ^ (!b),
            490 => (((!a) ^ (b)) & (!c)) | (!d),
            491 => (a) ^ (!b),
            492 => (!a) | (!b),
            493 => (((!a) | (!b)) | ((c) ^ (d))) ^ (e),
            494 => (((a) & (b)) ^ ((c) & (!d))) & (e),
            495 => (((a) | (!b)) | ((!c) ^ (d))) ^ (!e),
            496 => (((a) ^ (b)) & ((!c) ^ (!d))) & (!e),
            497 => (((a) ^ (!b)) | ((!c) & (d))) | (e),
            498 => (((!a) | (!b)) & (c)) & (!d),
            499 => (((a) | (b)) ^ ((c) ^ (!d))) | (!e),
            500 => ((a) & (b)) ^ ((!c) ^ (!d)),
            501 => (((a) & (!b)) | (!c)) | (!d),
            502 => (((a) ^ (!b)) ^ (!c)) | (!d),
            503 => (((!a) & (b)) | (!c)) ^ (!d),
            504 => (((a) & (b)) | (c)) | (d),
            505 => (((!a) & (b)) & ((c) & (!d))) ^ (!e),
            506 => (((!a) | (b)) | (c)) & (!d),
            507 => (((!a) ^ (b)) ^ (c)) & (d),
            508 => (((!a) & (b)) | ((!c) | (d))) | (!e),
            509 => (!a) | (b),
            510 => (((a) | (!b)) ^ (c)) ^ (d),
            511 => ((!a) | (!b)) | ((c) | (d)),
            512 => ((a) | (!b)) & ((!c) & (d)),
            513 => (!a) & (!b),
            514 => (((a) | (!b)) ^ (!c)) & (d),
            515 => (((!a) | (!b)) ^ (c)) | (!d),
            516 => ((a) | (b)) | ((c) & (!d)),
            517 => (((a) ^ (!b)) ^ ((c) & (!d))) & (e),
            518 => (((a) & (!b)) ^ ((c) | (!d))) ^ (!e),
            519 => (((!a) ^ (!b)) & ((c) & (d))) | (e),
            520 => ((a) ^ (b)) | ((c) & (!d)),
            521 => (((!a) ^ (!b)) ^ ((!c) | (!d))) | (e),
            522 => (((a) | (b)) | (c)) & (!d),
            523 => (((a) | (b)) ^ ((c) | (!d))) | (e),
            524 => ((!a) ^ (b)) & (c),
            525 => (a) & (b),
            526 => ((a) | (!b)) ^ ((!c) ^ (!d)),
            527 => ((!a) & (!b)) & ((!c) | (!d)),
            528 => ((a) ^ (b)) & (!c),
            529 => ((a) ^ (b)) | ((c) | (!d)),
            530 => ((!a) & (b)) | ((c) & (!d)),
            531 => (a) | (b),
            532 => (((!a) | (b)) & (c)) | (d),
            533 => ((a) & (!b)) & ((c) & (!d)),
            534 => (((a) & (!b)) & (!c)) | (d),
            535 => ((!a) ^ (b)) | ((c) & (!d)),
            536 => (((a) & (!b)) | ((c) | (!d))) | (!e),
            537 => ((!a) ^ (b)) ^ ((c) & (!d)),
            538 => (((!a) & (b)) & (c)) | (d),
            539 => (a) | (!b),
            540 => (((!a) | (!b)) ^ ((!c) | (d))) & (!e),
            541 => ((!a) & (!b)) & ((c) ^ (d)),
            542 => (((a) | (!b)) ^ (!c)) & (d),
            543 => (((!a) & (b)) & (!c)) ^ (d),
            544 => (((!a) | (b)) & ((!c) & (d))) & (e),
            545 => (((a) ^ (!b)) | (!c)) & (d),
            546 => (((!a) | (!b)) ^ ((!c) | (d))) & (!e),
            547 => (((a) ^ (!b)) | (c)) | (!d),
            548 => (((!a) ^ (b)) & ((c) | (!d))) & (!e),
            549 => ((a) | (!b)) ^ ((!c) ^ (d)),
            550 => ((!a) & (!b)) ^ (c),
            551 => (((!a) & (b)) | ((c) & (!d))) & (!e),
            552 => (((a) | (b)) ^ ((!c) | (!d))) & (!e),
            553 => (((a) | (b)) | ((!c) | (d))) & (e),
            554 => (((a) & (!b)) ^ (!c)) ^ (d),
            555 => ((!a) ^ (b)) | (!c),
            556 => (((!a) ^ (!b)) ^ (!c)) | (d),
            557 => ((a) & (!b)) | ((c) & (d)),
            558 => (((a) & (!b)) ^ ((!c) ^ (!d))) ^ (!e),
            559 => (((!a) | (!b)) | ((!c) | (!d))) ^ (!e),
            560 => ((!a) | (!b)) | ((!c) ^ (d)),
            561 => (((!a) | (b)) | (c)) ^ (!d),
            562 => ((!a) & (!b)) & ((!c) ^ (!d)),
            563 => (((a) ^ (b)) ^ (!c)) | (d),
            564 => (((!a) | (b)) | (!c)) | (d),
            565 => (((a) & (!b)) & ((c) | (d))) | (!e),
            566 => (((a) & (b)) ^ (!c)) | (!d),
            567 => (((!a) & (!b)) & ((c) & (!d))) | (!e),
            568 => (((!a) | (!b)) | (!c)) & (!d),
            569 => (!a) & (b),
            570 => ((!a) | (b)) | ((!c) | (!d)),
            571 => (((a) | (b)) & ((!c) | (!d))) & (!e),
            572 => ((!a) & (b)) | ((c) | (!d)),
            573 => ((a) ^ (!b)) | ((!c) | (!d)),
            574 => (((!a) | (b)) & ((!c) & (!d))) & (!e),
            575 => (((!a) & (b)) & ((!c) | (!d))) | (!e),
            576 => (((a) | (!b)) ^ ((c) ^ (d))) | (e),
            577 => (((a) | (b)) & (c)) ^ (d),
            578 => ((a) ^ (!b)) & (!c),
            579 => (((!a) & (!b)) ^ ((!c) | (!d))) | (!e),
            580 => (((!a) | (b)) | (!c)) ^ (d),
            581 => ((a) & (b)) & ((!c) | (d)),
            582 => (((!a) ^ (b)) | (!c)) & (!d),
            583 => (a) & (b),
            584 => (((!a) | (b)) | ((c) ^ (d))) ^ (e),
            585 => ((a) & (b)) | ((!c) | (!d)),
            586 => (((a) | (b)) ^ ((!c) | (d))) ^ (!e),
            587 => ((a) | (!b)) & (!c),
            588 => (((!a) & (b)) ^ ((!c) | (!d))) | (!e),
            589 => (((!a) | (b)) & ((!c) | (d))) & (e),
            590 => (((a) ^ (b)) ^ ((!c) & (d))) & (!e),
            591 => ((a) ^ (!b)) | (!c),
            592 => ((a) | (!b)) ^ ((!c) ^ (!d)),
            593 => ((!a) | (b)) & ((c) & (!d)),
            594 => ((!a) & (!b)) ^ (!c),
            595 => (((!a) ^ (b)) | (!c)) & (d),
            596 => (((a) | (!b)) & (!c)) | (!d),
            597 => (a) & (!b),
            598 => ((a) ^ (b)) | ((!c) & (d)),
            599 => ((a) & (b)) & (!c),
            600 => ((!a) | (b)) | ((!c) ^ (!d)),
            601 => ((a) & (!b)) | ((c) ^ (!d)),
            602 => ((!a) & (!b)) ^ (!c),
            603 => ((a) & (!b)) ^ ((c) & (!d)),
            604 => ((a) & (!b)) & ((c) ^ (!d)),
            605 => (((!a) | (b)) & ((c) | (d))) | (e),
            606 => (((a) | (!b)) | ((!c) ^ (d))) & (e),
            607 => ((a) & (!b)) ^ (!c),
            608 => ((a) ^ (!b)) & (!c),
            609 => ((a) ^ (!b)) & ((!c) & (d)),
            610 => ((!a) & (!b)) & (c),
            611 => (((!a) | (b)) & (!c)) | (!d),
            612 => (((a) ^ (!b)) & ((!c) | (d))) ^ (e),
            613 => (((!a) | (b)) ^ ((c) & (!d))) | (!e),
            614 => (a) ^ (!b),
            615 => (((!a) ^ (b)) | (!c)) ^ (d),
            616 => ((!a) & (!b)) | ((c) & (!d)),
            617 => (((a) ^ (b)) | (c)) | (d),
            618 => (((!a) ^ (!b)) ^ ((c) ^ (d))) ^ (e),
            619 => (((!a) | (!b)) | (c)) ^ (!d),
            620 => (!a) ^ (!b),
            621 => ((!a) & (!b)) & ((!c) | (d)),
            622 => (((a) ^ (b)) & ((!c) | (!d))) | (!e),
            623 => (((a) & (!b)) ^ (c)) & (d),
            624 => (((a) & (b)) | (c)) ^ (!d),
            625 => (((!a) ^ (!b)) & ((!c) | (d))) & (!e),
            626 => (((!a) & (!b)) ^ (!c)) | (!d),
            627 => ((!a) | (b)) | (c),
            628 => (((!a) & (!b)) ^ ((!c) | (!d))) ^ (e),
            629 => ((a) & (!b)) | ((c) ^ (d)),
            630 => (((!a) | (b)) ^ ((c) | (!d))) | (!e),
            631 => (((!a) & (b)) & (!c)) ^ (!d),
            632 => (((a) & (!b)) & (!c)) | (!d),
            633 => (((a) | (b)) ^ (c)) | (d),
            634 => (((a) & (b)) | ((c) | (d))) & (e),
            635 => (((a) & (!b)) & ((c) & (!d))) & (!e),
            636 => (((!a) | (b)) ^ ((!c) ^ (d))) ^ (e),
            637 => (((a) & (b)) & ((!c) & (d))) | (!e),
            638 => ((!a) | (!b)) & (!c),
            639 => (((a) | (!b)) & ((c) | (d))) ^ (!e),
            640 => (!a) & (b),
            641 => ((!a) ^ (!b)) ^ ((!c) ^ (d)),
            642 => (((!a) ^ (!b)) & (c)) & (!d),
            643 => (!a) ^ (!b),
            644 => ((!a) | (!b)) | ((!c) ^ (!d)),
            645 => (((a) & (b)) ^ ((c) & (!d))) | (e),
            646 => ((a) & (!b)) & (c),
            647 => ((a) & (!b)) ^ ((!c) ^ (!d)),
            648 => (((!a) | (b)) & ((!c) & (d))) | (e),
            649 => ((!a) | (b)) | ((c) & (!d)),
            650 => (((!a) & (b)) ^ (c)) ^ (d),
            651 => ((a) | (b)) ^ (!c),
            652 => (((a) ^ (b)) & ((c) | (d))) | (e),
            653 => (((!a) | (b)) ^ (c)) ^ (d),
            654 => (((a) ^ (!b)) ^ (!c)) ^ (d),
            655 => (((!a) | (b)) | ((!c) & (d))) & (e),
            656 => (((a) ^ (b)) | ((!c) ^ (!d))) ^ (!e),
            657 => ((a) & (!b)) & (c),
            658 => (((!a) | (b)) | ((!c) ^ (!d))) | (e),
            659 => (((a) & (b)) & ((c) | (!d))) ^ (e),
            660 => (((!a) & (!b)) | ((!c) | (!d))) & (e),
            661 => ((a) & (!b)) ^ ((!c) ^ (!d)),
            662 => (((!a) | (!b)) | ((c) | (!d))) ^ (!e),
            663 => (a) ^ (b),
            664 => ((!a) & (!b)) | ((!c) & (!d)),
            665 => (((a) | (b)) & ((!c) & (!d))) ^ (e),
            666 => (((a) & (b)) | ((c) | (d))) | (!e),
            667 => ((a) & (!b)) & (!c),
            668 => (((!a) & (b)) ^ (c)) | (d),
            669 => (((!a) ^ (b)) ^ ((!c) ^ (!d))) & (e),
            670 => ((!a) | (b)) & ((c) | (!d)),
            671 => (((a) & (!b)) ^ (c)) ^ (!d),
            672 => (((a) ^ (b)) ^ ((c) & (!d))) | (!e),
            673 => (((a) ^ (!b)) & ((c) | (d))) | (!e),
            674 => ((!a) | (!b)) | ((!c) ^ (d)),
            675 => ((!a) ^ (b)) & ((!c) | (!d)),
            676 => (((!a) & (!b)) ^ ((!c) & (d))) | (!e),
            677 => (((!a) & (!b)) ^ (c)) & (!d),
            678 => (((!a) | (!b)) & ((c) ^ (!d))) & (e),
            679 => (!a) | (b),
            680 => (a) & (!b),
            681 => (((!a) | (b)) | ((c) & (d))) | (!e),
            682 => ((a) & (!b)) ^ ((!c) | (!d)),
            683 => ((!a) & (!b)) | ((!c) ^ (!d)),
            684 => (!a) & (!b),
            685 => (((a) & (!b)) | ((c) & (!d))) | (!e),
            686 => (a) ^ (!b),
            687 => (((!a) | (b)) & ((!c) | (d))) ^ (e),
            688 => (((a) ^ (!b)) ^ ((!c) & (!d))) & (!e),
            689 => (((!a) ^ (b)) ^ (c)) & (!d),
            690 => ((a) ^ (!b)) | ((!c) | (!d)),
            691 => (((!a) ^ (b)) & ((!c) & (!d))) ^ (!e),
            692 => ((a) ^ (!b)) | ((c) | (!d)),
            693 => (((a) & (b)) & ((!c) | (d))) ^ (e),
            694 => ((!a) ^ (!b)) ^ ((c) ^ (!d)),
            695 => ((a) & (b)) & ((!c) | (!d)),
            696 => ((a) | (b)) & ((c) | (d)),
            697 => (((!a) ^ (b)) | ((c) ^ (!d))) | (e),
            698 => (((a) | (b)) | ((!c) & (!d))) ^ (!e),
            699 => (((!a) | (!b)) & (c)) | (!d),
            700 => ((!a) & (b)) | ((!c) | (d)),
            701 => (((!a) | (b)) | ((c) ^ (d))) & (e),
            702 => (((!a) & (b)) & (c)) & (!d),
            703 => ((!a) & (!b)) | ((c) | (d)),
            704 => (((a) ^ (b)) ^ ((c) & (d))) | (!e),
            705 => ((a) ^ (!b)) ^ ((!c) ^ (!d)),
            706 => (((!a) ^ (b)) ^ ((!c) & (!d))) & (e),
            707 => ((a) & (!b)) | ((c) ^ (d)),
            708 => (((a) ^ (b)) | (!c)) | (d),
            709 => (((!a) & (b)) ^ ((!c) & (!d))) & (!e),
            710 => ((!a) ^ (!b)) ^ (c),
            711 => (!a) & (b),
            712 => ((a) ^ (b)) & ((c) ^ (!d)),
            713 => (((a) ^ (b)) | ((!c) ^ (d))) | (!e),
            714 => (((a) | (b)) & ((c) ^ (d))) ^ (!e),
            715 => ((a) | (b)) | ((!c) ^ (d)),
            716 => (((a) | (b)) ^ (c)) ^ (!d),
            717 => (((!a) | (!b)) ^ ((!c) ^ (!d))) ^ (e),
            718 => (((a) ^ (!b)) & (!c)) ^ (d),
            719 => (((!a) ^ (!b)) & ((!c) | (d))) & (!e),
            720 => ((!a) ^ (b)) | (c),
            721 => ((!a) & (!b)) | ((c) & (d)),
            722 => (((!a) | (!b)) & ((!c) & (!d))) & (!e),
            723 => ((a) | (b)) & ((c) | (d)),
            724 => (((!a) | (b)) ^ ((c) ^ (!d))) ^ (e),
            725 => (((!a) ^ (!b)) | (!c)) & (!d),
            726 => ((a) ^ (!b)) ^ (c),
            727 => ((!a) & (!b)) ^ (c),
            728 => ((!a) ^ (!b)) ^ (c),
            729 => ((!a) & (b)) & (!c),
            730 => (((a) | (!b)) & (!c)) & (!d),
            731 => ((!a) | (!b)) ^ (c),
            732 => ((!a) & (!b)) | (c),
            733 => ((!a) & (!b)) ^ (!c),
            734 => (((a) | (b)) | ((!c) ^ (!d))) | (!e),
            735 => (a) ^ (b),
            736 => ((!a) | (b)) & (!c),
            737 => (((!a) | (b)) | (c)) & (!d),
            738 => (((a) ^ (b)) ^ ((c) ^ (!d))) | (e),
            739 => (!a) ^ (b),
            740 => (((a) | (b)) ^ ((!c) ^ (!d))) & (!e),
            741 => ((!a) & (b)) ^ ((!c) ^ (!d)),
            742 => (((a) | (b)) | (c)) | (d),
            743 => (((a) & (b)) & ((c) & (d))) | (!e),
            744 => (((!a) & (!b)) ^ ((!c) & (d))) ^ (e),
            745 => (((!a) & (b)) ^ ((!c) | (!d))) ^ (e),
            746 => (((a) & (b)) ^ (!c)) & (!d),
            747 => (((!a) ^ (b)) ^ ((!c) ^ (d))) | (e),
            748 => (((a) ^ (b)) | ((c) ^ (d))) & (!e),
            _ => (((a) ^ (b)) | ((c) | (!d))) | (e),
        }
    }

    #[inline(always)]
    fn rows([a, b, c, d, e]: [[u64; 12]; 5]) -> [u64; 12] {
        let mut q = [0_u64; 12];
        let mut i = 0_u32;
        while i < 750 {
            let at = u64::from(i >> 6);
            let bit = |v: &[u64; 12]| word(v, at).wrapping_shr(i & 63) & 1 != 0;
            let row = luttree(i, [bit(&a), bit(&b), bit(&c), bit(&d), bit(&e)]);
            let next = word(&q, at) | u64::from(row).wrapping_shl(i & 63);
            put(&mut q, at, next);
            i = i.wrapping_add(1);
        }
        q
    }

    #[inline(never)]
    fn luttrees(abcde: [[u64; 12]; 5]) -> [u64; 12] {
        rows(abcde)
    }

    #[inline(never)]
    fn luttrees_2(abcde: [[u64; 12]; 5]) -> [u64; 12] {
        rows(abcde)
    }

    #[inline(never)]
    fn luttrees_3(abcde: [[u64; 12]; 5]) -> [u64; 12] {
        rows(abcde)
    }

    holds!(luttrees, luttrees_2, luttrees_3 => [Verilog]);
};
