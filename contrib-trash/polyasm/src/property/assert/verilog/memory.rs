//! Memories: the arrays of registers Yosys collects into `$mem_v2` cells or
//! breaks into registers (`mem2reg`), with their write ports, enables and
//! byte enables, their synchronous, asynchronous and transparent read ports,
//! their wide ports, their initial contents and the reads and writes past
//! either end of the address range, each design one step of an array the
//! machine reaches through its one memory port.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/memory.v`: `memtest00` to `memtest13`, `memtest06_sync`,
//!   `memtest06_async`.
//! - `simple/mem2reg.v`: `mem2reg_test1` to `mem2reg_test6`.
//! - `simple/mem2reg_bounds_tern.v`: `mem2reg_bounds_term_top`.
//! - `simple/mem_arst.v`: `MyMem`.
//! - `simple/arrays01.v`: `uut_arrays01`; `simple/arrays02.sv`: `uut_arrays02`.
//! - `simple/arraycells.v`: `array_test001`, `aoi12`.
//! - `simple/memwr_port_connection.sv`: `producer`, `top`.
//! - `memories/*.v`, which `autotest.sh` simulates and `validate.py` reads for
//!   the ports `memory -nomap` collects: `generic_sram_byte_en` of
//!   `amber23_sram_byte_en.v` and of `simple_sram_byte_en.v`, `top` of
//!   `firrtl_938.v`, `issue00710.v`, `read_arst.v`, `read_two_mux.v`,
//!   `trans_addr_enable.v`, `trans_sdp.v` and `trans_sp.v`, `test` of
//!   `implicit_en.v`, `no_implicit_en.v`, `shared_ports.v`, `wide_all.v`,
//!   `wide_read_async.v`, `wide_read_mixed.v`, `wide_read_sync.v`,
//!   `wide_read_trans.v`, `wide_thru_priority.v` and `wide_write.v`, and `ram2`
//!   of `issue00335.v`.
//! - `memfile/memory.v`: `memory`, under the `chparam -set MEMFILE` runs of
//!   `memfile/generate_mk.py`.
//! - `check_mem/init.sv`, `negative_idx.sv`, `non_zero.sv`, `power_of_two.sv`,
//!   `sub_addr.sv` under `hierarchy; proc; check_mem -assert`, and
//!   `check_mem/init_correct.ys`.
//! - `verilog/mem_bounds.ys` (`mem_bounds.sv`): `top`.
//! - `various/memory_word_as_index.ys` (`memory_word_as_index.v`): `gold`,
//!   `gate1`, `gate2`, `gate3`.
//! - `various/mem2reg.ys`: `top`.
//! - `memories/nordports.ys`: `top`.
//! - `check_mem/variable.ys`, `check_mem/bad_il.ys`: `top`.
//! - `verific/memory_semantics.ys`: `top`; `verific/rom_case.ys`: `rom`,
//!   `rom_example`; `verific/ext_ramnet_err.ys` (`verific/ext_ramnet_err.sv`):
//!   `top`, `sub_rom`.
//!
//! A memory reads as an array of its words the caller lends (`&mut [u8;
//! 16]`), holding the contents before the edge, which the body reads first
//! and then writes in the order of the source, so a write the process orders
//! later overrides an earlier one and every read sees the contents before
//! the edge. A word index subtracts the low bound of the declared range; an
//! index past either end reads `x` and its write lands nowhere, so the body
//! compares the index with the length before the access. A memory of one
//! bit per word reads as an array of `bool`.

use super::*;

/// `simple/memory.v`, the memories of one write port: `memtest00` (`:2`)
/// writes word 0 under `setA` and `setB`, the later write winning, and
/// reads it continuously; `memtest01` (`:19`), `memtest03` (`:81`),
/// `uut_arrays01` (`simple/arrays01.v:1`) and `uut_arrays02`
/// (`simple/arrays02.sv:1`, `memory [16]`) write one word under an enable
/// and clock one read of the contents before the edge; `memtest04` (`:99`)
/// clocks the address into the one-bit `rd_addr_buf` and reads through it;
/// `memtest11` (`:268`) writes the word back where `wen` clears; `memtest12`
/// (`:289`) swaps a word and `q` through one concatenation. Yosys
/// synthesizes the modules and the netlists simulate as the source does:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn memtest00(set_a: bool, set_b: bool, mem: &mut [bool; 2]) -> bool {
        let y = mem[0];
        if set_a {
            mem[0] = false;
        }
        if set_b {
            mem[0] = true;
        }
        y
    }

    #[inline(never)]
    fn memtest01(
        wr_en: bool,
        wr_addr: u8,
        wr_value: u8,
        rd_addr: u8,
        data: &mut [u8; 16],
    ) -> u8 {
        let rd_value = data[usize::from(rd_addr & 0xF)];
        if wr_en {
            data[usize::from(wr_addr & 0xF)] = wr_value;
        }
        rd_value
    }

    #[inline(always)]
    fn port(
        wr_addr: u8,
        wr_data: u8,
        wr_enable: bool,
        rd_addr: u8,
        memory: &mut [u8; 16],
    ) -> u8 {
        let rd_data = memory[usize::from(rd_addr & 0xF)];
        if wr_enable {
            memory[usize::from(wr_addr & 0xF)] = wr_data & 0xF;
        }
        rd_data
    }

    #[inline(never)]
    fn memtest03(
        wr_addr: u8,
        wr_data: u8,
        wr_enable: bool,
        rd_addr: u8,
        memory: &mut [u8; 16],
    ) -> u8 {
        port(wr_addr, wr_data, wr_enable, rd_addr, memory)
    }

    #[inline(never)]
    fn uut_arrays01(
        we: bool,
        addr: u8,
        wr_data: u8,
        memory: &mut [u8; 16],
    ) -> u8 {
        port(addr, wr_data, we, addr, memory)
    }

    #[inline(never)]
    fn uut_arrays02(
        we: bool,
        addr: u8,
        wr_data: u8,
        memory: &mut [u8; 16],
    ) -> u8 {
        port(addr, wr_data, we, addr, memory)
    }

    #[inline(never)]
    fn memtest04(
        wr_addr: u8,
        wr_data: u8,
        wr_enable: bool,
        rd_addr: u8,
        state: (bool, &mut [u8; 16]),
    ) -> (bool, u8) {
        let (rd_addr_buf, memory) = state;
        let rd_data = memory[usize::from(rd_addr_buf)];
        if wr_enable {
            memory[usize::from(wr_addr & 0xF)] = wr_data & 0xF;
        }
        (rd_addr & 1 != 0, rd_data)
    }

    #[inline(never)]
    fn memtest11(
        wen: bool,
        waddr: u8,
        raddr: u8,
        wdata: u8,
        mem: &mut [u8; 4],
    ) -> u8 {
        let rdata = mem[usize::from(raddr & 3)];
        let at = usize::from(waddr & 3);
        mem[at] = if wen { wdata } else { mem[at] };
        rdata
    }

    #[inline(never)]
    fn memtest12(adr: u8, din: u8, ram: &mut [u8; 4]) -> u8 {
        let at = usize::from(adr & 3);
        let q = ram[at];
        ram[at] = din & 3;
        q
    }

    holds!(
        memtest00,
        memtest01,
        memtest03,
        uut_arrays01,
        uut_arrays02,
        memtest04,
        memtest11,
        memtest12
        => [Verilog]
    );
};

/// `simple/memory.v`, the partial writes: `memtest02` (`:39`) writes
/// constants into `mem1` (`nomem2reg`) and `mem2` (`mem2reg`) under `setA`
/// and `setB` and reads one bit `mem[addr][bit]` clocked and continuously;
/// `memtest05` (`:120`, and `check_mem/sub_addr.sv`) writes the four 2-bit
/// slices `mem[addr][i*2 +: 2]` under `wen[i]`; `memtest07` (`:189`) writes
/// 4 bits at `woffset`; `memtest13` (`:304`) writes a whole word, the slice
/// `[14:11]` and 4 bits at `5 + off1` of words of the range `[31:5]`, reads
/// the slice `[12:9]`, 4 bits at `5 + off2` and a whole word, and clears
/// every word under `rst`. Yosys synthesizes the modules and the netlists
/// simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn memtest02(
        set_a: bool,
        set_b: bool,
        index: (u8, u8),
        mems: (&mut [u8; 4], &mut [u8; 4]),
    ) -> [bool; 4] {
        let (addr, bit) = index;
        let (mem1, mem2) = mems;
        let at = usize::from(addr & 3);
        let bit = u32::from(bit & 7);
        let y1 = mem1[at].wrapping_shr(bit) & 1 != 0;
        let y2 = mem2[at].wrapping_shr(bit) & 1 != 0;
        if set_a {
            mem1[0] = 10;
            mem1[1] = 20;
            mem1[2] = 30;
            mem2[0] = 17;
            mem2[1] = 27;
            mem2[2] = 37;
        }
        if set_b {
            mem1[0] = 1;
            mem1[1] = 2;
            mem1[2] = 3;
            mem2[0] = 71;
            mem2[1] = 72;
            mem2[2] = 73;
        }
        [y1, y2, y1, y2]
    }

    #[inline(always)]
    fn slices(addr: u8, wdata: u8, wen: u8, mem: &mut [u8; 4]) -> u8 {
        let at = usize::from(addr & 3);
        let rdata = mem[at];
        let mut i = 0_u32;
        while i < 4 {
            if wen.wrapping_shr(i) & 1 != 0 {
                let shift = i.wrapping_mul(2);
                let mask = 0b11_u8.wrapping_shl(shift);
                mem[at] = (mem[at] & !mask) | (wdata & mask);
            }
            i = i.wrapping_add(1);
        }
        rdata
    }

    #[inline(never)]
    fn memtest05(addr: u8, wdata: u8, wen: u8, mem: &mut [u8; 4]) -> u8 {
        slices(addr, wdata, wen, mem)
    }

    #[inline(never)]
    fn sub_addr(addr: u8, wdata: u8, wen: u8, mem: &mut [u8; 4]) -> u8 {
        slices(addr, wdata, wen, mem)
    }

    #[inline(never)]
    fn memtest07(addr: u8, woffset: u8, wdata: u8, mem: &mut [u8; 4]) -> u8 {
        let at = usize::from(addr & 3);
        let rdata = mem[at];
        let shift = u32::from(woffset & 3);
        let mask = 0xF_u8.wrapping_shl(shift);
        mem[at] =
            (mem[at] & !mask) | ((wdata & 0xF).wrapping_shl(shift) & mask);
        rdata
    }

    #[inline(never)]
    fn memtest13(
        rst: bool,
        addresses: [u8; 6],
        offsets: (u8, u8),
        data: (u32, u8, u8),
        state: (&mut [u32; 4], [u32; 3]),
    ) -> [u32; 3] {
        let [a1, a2, a3, a4, a5, a6] = addresses;
        let (a1, a2, a3) = (
            usize::from(a1 & 3),
            usize::from(a2 & 3),
            usize::from(a3 & 3),
        );
        let (a4, a5, a6) = (
            usize::from(a4 & 3),
            usize::from(a5 & 3),
            usize::from(a6 & 3),
        );
        let (off1, off2) =
            (u32::from(offsets.0 & 0xF), u32::from(offsets.1 & 0xF));
        let (din1, din2, din3) = data;
        let (mem, dout) = state;
        if rst {
            *mem = [0; 4];
            return dout;
        }
        let old = *mem;
        let dout1 = (old[a4] >> (9 - 5)) & 0xF;
        let dout2 = old[a5].wrapping_shr(off2) & 0xF;
        let dout3 = old[a6];
        mem[a1] = din1 & 0x7FF_FFFF;
        let mask = 0xF << (11 - 5);
        mem[a2] = (mem[a2] & !mask) | (u32::from(din2 & 0xF) << (11 - 5));
        let mask = 0xF_u32.wrapping_shl(off1);
        mem[a3] = (mem[a3] & !mask)
            | (u32::from(din3 & 0xF).wrapping_shl(off1) & mask);
        [dout1, dout2, dout3]
    }

    holds!(memtest05, sub_addr, memtest07 => [Verilog]);
    holds!(memtest02, memtest13 => [Verilog]);
};

/// `simple/memory.v`, the bit writes through two indices: `memtest06_sync`
/// (`:141`) and `memtest06_async` (`:164`) clear the eight words under the
/// synchronous and the asynchronous `rst` (the `gentb_constant=0` wire of
/// the bench), and otherwise write `test[0][2]`, `test[0][5]`,
/// `test[idx][3]`, `test[idx][6]` and `test[idx][idx]` from the bits before
/// the edge, the later write winning where two name one bit, while `dout`
/// reads `test[idx]`. Yosys synthesizes the modules and the netlists
/// simulate as the source does: each design holds.
const _: () = {
    #[inline(always)]
    fn put(word: u8, bit: u32, value: bool) -> u8 {
        (word & !1_u8.wrapping_shl(bit)) | u8::from(value).wrapping_shl(bit)
    }

    #[inline(always)]
    fn get(word: u8, bit: u32) -> bool {
        word.wrapping_shr(bit) & 1 != 0
    }

    #[inline(always)]
    fn step(rst: bool, idx: u8, din: u8, test: &mut [u8; 8]) -> u8 {
        let index = usize::from(idx & 7);
        let bit = u32::from(idx & 7);
        let dout = test[index];
        if rst {
            *test = [0; 8];
            return dout;
        }
        let old = *test;
        test[0] = put(test[0], 2, get(din, 1));
        test[0] = put(test[0], 5, get(old[0], 2));
        test[index] = put(test[index], 3, get(din, bit));
        test[index] = put(test[index], 6, get(old[index], 2));
        test[index] = put(test[index], bit, !get(old[index], bit));
        dout
    }

    #[inline(never)]
    fn memtest06_sync(rst: bool, idx: u8, din: u8, test: &mut [u8; 8]) -> u8 {
        step(rst, idx, din, test)
    }

    #[inline(never)]
    fn memtest06_async(rst: bool, idx: u8, din: u8, test: &mut [u8; 8]) -> u8 {
        step(rst, idx, din, test)
    }

    holds!(memtest06_sync, memtest06_async => [Verilog]);
};

/// `simple/memory.v`, the indexed memories: `memtest08` (`:204`) reads and
/// writes a two-dimensional memory `[0:15] [0:15]` through `mem[a][b]`;
/// `memtest09` (`:213`) addresses the range `[10:35]` through `10 + a_addr`
/// and `20 + b_addr` from two processes, the second writing where the
/// addresses differ or `a_wen` clears; `memtest10` (`:236`) shifts a queue of
/// four words through a loop. Yosys synthesizes the modules and the netlists
/// simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn memtest08(a: u8, b: u8, c: u8, mem: &mut [[u8; 16]; 16]) -> u8 {
        let (row, column) = (usize::from(a & 0xF), usize::from(b & 0xF));
        let y = mem[row][column];
        mem[row][column] = c & 0xF;
        y
    }

    #[inline(never)]
    fn memtest09(
        a: (u8, u8, bool),
        b: (u8, u8, bool),
        memory: &mut [u8; 26],
    ) -> (u8, u8) {
        let (a_addr, a_din, a_wen) = a;
        let (b_addr, b_din, b_wen) = b;
        let a_word = 10_u32.wrapping_add(u32::from(a_addr & 0xF));
        let b_word = 20_u32.wrapping_add(u32::from(b_addr & 0xF));
        let a_index = a_word.wrapping_sub(10) as usize;
        let b_index = b_word.wrapping_sub(10) as usize;
        let a_dout = if a_index < 26 { memory[a_index] } else { 0 };
        let b_dout = if b_index < 26 { memory[b_index] } else { 0 };
        if a_wen && a_index < 26 {
            memory[a_index] = a_din & 0xF;
        }
        if b_wen && (a_word != b_word || !a_wen) && b_index < 26 {
            memory[b_index] = b_din & 0xF;
        }
        (a_dout, b_dout)
    }

    #[inline(never)]
    fn memtest10(din: u8, queue: &mut [u8; 4]) -> u8 {
        let old = *queue;
        let dout = old[3];
        queue[0] = din & 0x3F;
        let mut i = 1_usize;
        while i < 4 {
            queue[i] = old[i.wrapping_sub(1)];
            i = i.wrapping_add(1);
        }
        dout
    }

    holds!(memtest08, memtest09, memtest10 => [Verilog]);
};

/// `simple/mem2reg.v`, the memories `mem2reg` breaks into registers:
/// `mem2reg_test1` (`:2`) writes three constants, truncated to 4 bits (`23`
/// to 7, `42` to 10), and one word at `in_addr` into the three-word `array`
/// of an `always @*` block and reads `array[out_addr]`, the index 3 past its
/// end; `mem2reg_test2` (`:22`) loads `i`, adds 1 to every word or clears
/// one word; `mem2reg_test3` (`:53`) writes `{dout_a[0], dint_c[3]}` from 9
/// bits; `mem2reg_test4` (`:64`) indexes wires through the function
/// `depth2Index`; `mem2reg_test5` (`:86`) indexes `bar` by `foo[0]`;
/// `mem2reg_test6` (`:97`) writes `{dout_array[0][1], dout_array[0][0]}`
/// from a sum. Yosys synthesizes the modules and the netlists simulate as
/// the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn mem2reg_test1(in_addr: u8, in_data: u8, out_addr: u8) -> u8 {
        let mut array = [0_u8; 3];
        array[0] = 0;
        array[1] = 23 & 0xF;
        array[2] = 42 & 0xF;
        let at = usize::from(in_addr & 3);
        if at < 3 {
            array[at] = in_data & 0xF;
        }
        let out = usize::from(out_addr & 3);
        if out < 3 { array[out] } else { 0 }
    }

    #[inline(never)]
    fn mem2reg_test2(
        reset: bool,
        mode: bool,
        addr: u8,
        mem: &mut [u8; 8],
    ) -> u8 {
        let at = usize::from(addr & 7);
        let data = mem[at];
        let old = *mem;
        let mut i = 0_usize;
        if reset {
            while i < 8 {
                mem[i] = i as u8;
                i = i.wrapping_add(1);
            }
        } else if mode {
            while i < 8 {
                mem[i] = old[i].wrapping_add(1) & 0xF;
                i = i.wrapping_add(1);
            }
        } else {
            mem[at] = 0;
        }
        data
    }

    #[inline(never)]
    fn mem2reg_test3(din_a: u16, dout_a: u8, dint_c: &mut [u8; 8]) -> (u8, u8) {
        let dout_b = dint_c[3];
        dint_c[3] = din_a as u8;
        let dout_a = (dout_a & !1) | ((din_a >> 8) & 1) as u8;
        (dout_a, dout_b)
    }

    #[inline(always)]
    fn depth2_index(depth: i32) -> i32 {
        depth
    }

    #[inline(never)]
    fn mem2reg_test4() -> (u16, u16, u16) {
        let mut intermediate = [0_u16; 4];
        intermediate[depth2_index(1) as usize] = 1;
        intermediate[depth2_index(2) as usize] = 2;
        intermediate[3] = 3;
        (
            intermediate[1],
            intermediate[depth2_index(2) as usize],
            intermediate[depth2_index(3) as usize],
        )
    }

    #[inline(never)]
    fn mem2reg_test5(ctrl: bool) -> bool {
        let foo = [ctrl];
        let bar = [false, true];
        bar[usize::from(foo[0])]
    }

    #[inline(never)]
    fn mem2reg_test6(din: u8) -> u8 {
        let din_array = [din & 3, (din >> 2) & 3];
        let mut dout_array = din_array;
        let sum = (dout_array[0] & 1).wrapping_add(dout_array[1] & 1);
        dout_array[0] = (sum & 2) | (sum & 1);
        dout_array[0] | dout_array[1] << 2
    }

    holds!(
        mem2reg_test1,
        mem2reg_test2,
        mem2reg_test3,
        mem2reg_test4,
        mem2reg_test5,
        mem2reg_test6
        => [Verilog]
    );
};

/// `simple/mem2reg_bounds_tern.v:1`, `mem2reg_bounds_term_top`: a `generate`
/// loop of four processes writes `mem[i] <= i == 0 ? base : mem[i - 1] + 1`
/// into the three words `[0:2]`, the fourth past the end, and a blocking
/// `line = mem[sel]` reads index 3 past the end where `sel` asks it. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn mem2reg_bounds_term_top(sel: u8, base: u8, mem: &mut [u8; 3]) -> u8 {
        let at = usize::from(sel & 3);
        let line = if at < 3 { mem[at] } else { 0 };
        let old = *mem;
        let mut i = 0_usize;
        while i < 4 {
            let value = if i == 0 {
                base
            } else {
                old[i.wrapping_sub(1)].wrapping_add(1)
            };
            if i < 3 {
                mem[i] = value;
            }
            i = i.wrapping_add(1);
        }
        line
    }

    holds!(mem2reg_bounds_term_top => [Verilog]);
};

/// `simple/mem_arst.v:2`, `MyMem` (`AddrWidth = 4`, `DataWidth = 4`): a
/// `mem2reg` memory of `Size = 2**AddrWidth` words whose process on `negedge
/// Reset_n_i` clears every word and drives `Data_o <= 'bx`, and otherwise
/// reads `Mem[Addr_i]` and writes it under `WR_i`. Yosys synthesizes the
/// module and the netlist simulates as the source does: the design holds.
const _: () = {
    const ADDR_WIDTH: u32 = 4;
    const DATA_WIDTH: u32 = 4;
    const SIZE: usize = 1 << ADDR_WIDTH;

    #[inline(never)]
    fn my_mem(
        reset_n_i: bool,
        addr_i: u8,
        data_i: u8,
        wr_i: bool,
        mem: &mut [u8; SIZE],
    ) -> u8 {
        if !reset_n_i {
            *mem = [0; SIZE];
            return 0;
        }
        let at = usize::from(addr_i) & (SIZE - 1);
        let data_o = mem[at];
        if wr_i {
            mem[at] = data_i & ((1 << DATA_WIDTH) - 1);
        }
        data_o
    }

    holds!(my_mem => [Verilog]);
};

/// `simple/arraycells.v:2`, `array_test001`: the instance array `aoi12 p
/// [31:0]` broadcasts the one-bit `a` and splits the 32 bits of `b`, `c`
/// and `y` over the instances, each `y = ~((a & b) | c)`;
/// `simple/memwr_port_connection.sv:7`, `top`: the instance `producer`
/// drives the word `v[0]` of a one-word array, which `top` answers. Yosys
/// synthesizes the modules and the netlists simulate as the source does:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn aoi12(a: bool, b: bool, c: bool) -> bool {
        !((a & b) | c)
    }

    #[inline(never)]
    fn array_test001(a: bool, b: u32, c: u32) -> u32 {
        let mut y = 0;
        let mut i = 0_u32;
        while i < 32 {
            let bit = aoi12(
                a,
                b.wrapping_shr(i) & 1 != 0,
                c.wrapping_shr(i) & 1 != 0,
            );
            y |= u32::from(bit).wrapping_shl(i);
            i = i.wrapping_add(1);
        }
        y
    }

    #[inline(never)]
    fn producer() -> u8 {
        0xA
    }

    #[inline(never)]
    fn top() -> u8 {
        let v = [producer(); 1];
        v[0]
    }

    holds!(aoi12, array_test001, producer, top => [Verilog]);
};

/// `memories/amber23_sram_byte_en.v` and `memories/simple_sram_byte_en.v`,
/// `generic_sram_byte_en` (`DATA_WIDTH = 32`, `ADDRESS_WIDTH = 4`): the
/// Amber SRAM writes each of the eight bits of a byte from the input or from
/// the word before the edge under `i_byte_enable[i]` and reads zero while it
/// writes; the plain form writes each byte `mem[i_address][i*8 +: 8]` under
/// `i_write_enable && i_byte_enable[i]`. `memory -nomap` collects one write
/// port and one read port (`expect-wr-ports 1`, `expect-rd-ports 1`), and the
/// netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(never)]
    fn amber23_sram_byte_en(
        i_write_data: u32,
        i_write_enable: bool,
        i_address: u8,
        i_byte_enable: u8,
        mem: &mut [u32; 16],
    ) -> u32 {
        let at = usize::from(i_address & 0xF);
        let word = mem[at];
        let o_read_data = if i_write_enable { 0 } else { word };
        if i_write_enable {
            let mut i = 0_u32;
            while i < 32 / 8 {
                let mut bit = 0_u32;
                while bit < 8 {
                    let at_bit = i.wrapping_mul(8).wrapping_add(bit);
                    let chosen = if i_byte_enable.wrapping_shr(i) & 1 != 0 {
                        i_write_data
                    } else {
                        word
                    };
                    let mask = 1_u32.wrapping_shl(at_bit);
                    mem[at] = (mem[at] & !mask) | (chosen & mask);
                    bit = bit.wrapping_add(1);
                }
                i = i.wrapping_add(1);
            }
        }
        o_read_data
    }

    #[inline(never)]
    fn simple_sram_byte_en(
        i_write_data: u32,
        i_write_enable: bool,
        i_address: u8,
        i_byte_enable: u8,
        mem: &mut [u32; 16],
    ) -> u32 {
        let at = usize::from(i_address & 0xF);
        let o_read_data = mem[at];
        let mut i = 0_u32;
        while i < 32 / 8 {
            if i_write_enable && i_byte_enable.wrapping_shr(i) & 1 != 0 {
                let mask = 0xFF_u32.wrapping_shl(i.wrapping_mul(8));
                mem[at] = (mem[at] & !mask) | (i_write_data & mask);
            }
            i = i.wrapping_add(1);
        }
        o_read_data
    }

    holds!(amber23_sram_byte_en, simple_sram_byte_en => [Verilog]);
};

/// `memories/implicit_en.v`, `memories/no_implicit_en.v` and
/// `memories/shared_ports.v`, the design `test`: the four bytes of
/// `mem[wr_addr]` take the input under `wr_en[k]` and otherwise the byte of
/// the same word before the edge (one write port with byte enables) or of
/// `mem[cp_addr]` (one write port and two read ports); and three exclusive
/// writes of 16 bits at bit 0, 8 and 16 of three addresses (one write
/// port). `memory -nomap` collects the ports each source names, and the
/// netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(always)]
    fn bytes(source: u32, wr_en: u8, wr_data: u32) -> u32 {
        let mut word = 0;
        let mut k = 0_u32;
        while k < 4 {
            let mask = 0xFF_u32.wrapping_shl(k.wrapping_mul(8));
            let chosen = if wr_en.wrapping_shr(k) & 1 != 0 {
                wr_data
            } else {
                source
            };
            word |= chosen & mask;
            k = k.wrapping_add(1);
        }
        word
    }

    #[inline(never)]
    fn implicit_en(rd_addr: u8, wr: (u8, u8, u32), mem: &mut [u32; 16]) -> u32 {
        let (wr_addr, wr_en, wr_data) = wr;
        let rd_data = mem[usize::from(rd_addr & 0xF)];
        let at = usize::from(wr_addr & 0xF);
        mem[at] = bytes(mem[at], wr_en, wr_data);
        rd_data
    }

    #[inline(never)]
    fn no_implicit_en(
        rd_addr: u8,
        cp_addr: u8,
        wr: (u8, u8, u32),
        mem: &mut [u32; 16],
    ) -> u32 {
        let (wr_addr, wr_en, wr_data) = wr;
        let rd_data = mem[usize::from(rd_addr & 0xF)];
        let copy = mem[usize::from(cp_addr & 0xF)];
        mem[usize::from(wr_addr & 0xF)] = bytes(copy, wr_en, wr_data);
        rd_data
    }

    #[inline(always)]
    fn half(word: u32, data: u32, shift: u32) -> u32 {
        let mask = 0xFFFF_u32.wrapping_shl(shift);
        (word & !mask) | data.wrapping_shl(shift)
    }

    #[inline(never)]
    fn shared_ports(
        wr_en: [bool; 3],
        wr_addr: [u8; 3],
        wr_data: u16,
        rd_addr: u8,
        mem: &mut [u32; 16],
    ) -> u32 {
        let rd_data = mem[usize::from(rd_addr & 0xF)];
        let data = u32::from(wr_data);
        if wr_en[0] {
            let at = usize::from(wr_addr[0] & 0xF);
            mem[at] = half(mem[at], data, 0);
        } else if wr_en[1] {
            let at = usize::from(wr_addr[1] & 0xF);
            mem[at] = half(mem[at], data, 8);
        } else if wr_en[2] {
            let at = usize::from(wr_addr[2] & 0xF);
            mem[at] = half(mem[at], data, 16);
        }
        rd_data
    }

    holds!(implicit_en, no_implicit_en, shared_ports => [Verilog]);
};

/// `memories/firrtl_938.v`, `memories/issue00710.v`,
/// `memories/issue00335.v`, `memories/read_arst.v` and
/// `memories/read_two_mux.v`, the read ports with enables and resets:
/// `top` of `firrtl_938.v` writes `ram[addr_a]` from the 6-bit address
/// `[6:1]` and overrides the transparent `q_a <= data_a` with `q_a <=
/// ram[addr_a]`; `top` of `issue00710.v` reads under `re` and writes under
/// `we` below a `reset` of the kept register `dummy`; `ram2` (`SIZE = 5`)
/// reads or writes under `sel` and `we` over a memory the `initial` loop
/// clears below `(1<<SIZE) - 1`; `top` of `read_arst.v` resets the read
/// register to `8'h5a` on `posedge reset` from the initial `8'h3c`; `top` of
/// `read_two_mux.v` reads `re ? (reset ? 8'b0 : bram[addr]) : rdata`.
/// `memory -nomap` collects one write and one read port with the clock,
/// enable and resets each source names (`expect-rd-arst-val 8'01011010`,
/// `expect-rd-init-val 8'00111100`, `expect-rd-srst-val 8'00000000`), and
/// the netlists simulate as the source does: each design holds.
const _: () = {
    const SIZE: u32 = 5;

    #[inline(never)]
    fn firrtl_938(
        data_a: u8,
        addr_a: u8,
        we_a: bool,
        ram: &mut [u8; 64],
    ) -> u8 {
        let at = usize::from(addr_a & 0x3F);
        let q_a = ram[at];
        if we_a {
            ram[at] = data_a;
        }
        q_a
    }

    #[inline(never)]
    fn issue00710(
        control: (bool, bool, bool),
        addr: u8,
        wdata: u8,
        state: (&mut [u8; 256], u8, bool),
    ) -> (u8, bool) {
        let (we, re, reset) = control;
        let (bram, rdata, dummy) = state;
        if reset {
            (rdata, false)
        } else if re {
            (bram[usize::from(addr)], dummy)
        } else {
            if we {
                bram[usize::from(addr)] = wdata;
            }
            (rdata, dummy)
        }
    }

    #[inline(never)]
    fn ram2(
        sel: bool,
        we: bool,
        adr: u8,
        dat_i: u64,
        state: (&mut [u64; 1 << SIZE], u64),
    ) -> u64 {
        let (mem, dat_o) = state;
        let at = usize::from(adr & ((1 << SIZE) - 1));
        if sel {
            if !we {
                return mem[at];
            }
            mem[at] = dat_i;
        }
        dat_o
    }

    #[inline(never)]
    fn read_arst(
        control: (bool, bool, bool),
        addr: u8,
        wdata: u8,
        state: (&mut [u8; 256], u8),
    ) -> u8 {
        let (we, re, reset) = control;
        let (bram, rdata) = state;
        let at = usize::from(addr);
        let read = bram[at];
        if we {
            bram[at] = wdata;
        }
        if reset {
            0x5a
        } else if re {
            read
        } else {
            rdata
        }
    }

    #[inline(never)]
    fn read_two_mux(
        control: (bool, bool, bool),
        addr: u8,
        wdata: u8,
        state: (&mut [u8; 256], u8),
    ) -> u8 {
        let (we, re, reset) = control;
        let (bram, rdata) = state;
        let at = usize::from(addr);
        let next = if re {
            if reset { 0b0 } else { bram[at] }
        } else {
            rdata
        };
        if we {
            bram[at] = wdata;
        }
        next
    }

    holds!(firrtl_938, issue00710, ram2, read_arst, read_two_mux => [Verilog]);
};

/// `memories/trans_addr_enable.v`, `memories/trans_sdp.v` and
/// `memories/trans_sp.v`, the transparent read ports: `rd = mem[rra]`
/// through the address register `rra` the enable `rae` loads; the read of
/// `mem[ra]` under `re` that answers `wd` where `we` writes the same
/// address; and the single-port form at one `addr`. `memory -nomap`
/// collects one write and one read port with the clock and enable each
/// source names, and the netlists simulate as the source does: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn trans_addr_enable(
        we: bool,
        rae: bool,
        addr: u8,
        wd: u8,
        state: (&mut [u8; 256], u8),
    ) -> (u8, u8) {
        let (mem, rra) = state;
        let rd = mem[usize::from(rra)];
        if we {
            mem[usize::from(addr)] = wd;
        }
        (if rae { addr } else { rra }, rd)
    }

    #[inline(never)]
    fn trans_sdp(
        enables: (bool, bool),
        addresses: (u8, u8),
        wd: u8,
        state: (&mut [u8; 256], u8),
    ) -> u8 {
        let (we, re) = enables;
        let (ra, wa) = addresses;
        let (mem, rd) = state;
        let mut next = rd;
        if re {
            next = mem[usize::from(ra)];
            if we && ra == wa {
                next = wd;
            }
        }
        if we {
            mem[usize::from(wa)] = wd;
        }
        next
    }

    #[inline(never)]
    fn trans_sp(
        we: bool,
        re: bool,
        addr: u8,
        wd: u8,
        state: (&mut [u8; 256], u8),
    ) -> u8 {
        let (mem, rd) = state;
        let mut next = rd;
        if re {
            next = mem[usize::from(addr)];
            if we {
                next = wd;
            }
        }
        if we {
            mem[usize::from(addr)] = wd;
        }
        next
    }

    holds!(trans_addr_enable, trans_sdp, trans_sp => [Verilog]);
};

/// `memories/wide_read_async.v`, `memories/wide_read_sync.v`,
/// `memories/wide_read_trans.v` and `memories/wide_read_mixed.v`, the wide
/// read ports of the design `test`: four byte reads `mem[{ra, 2'b00}]` to
/// `mem[{ra, 2'b11}]` of a 256-byte memory, continuous, clocked under `re`,
/// clocked with each byte transparent to a write of the same address, and
/// clocked with two bytes transparent below the synchronous reset `rr` to
/// `32'h87654321` from the initial `32'habcdefab`. `memory -nomap` merges the
/// four reads into one wide port (`expect-rd-wide-continuation 4'1110`),
/// and the netlists simulate as the source does: each design holds.
const _: () = {
    #[inline(always)]
    fn word(mem: &[u8; 256], ra: u8) -> [u8; 4] {
        let base = usize::from(ra & 0x3F) << 2;
        [mem[base], mem[base | 1], mem[base | 2], mem[base | 3]]
    }

    #[inline(always)]
    fn through(
        bytes: [u8; 4],
        ra: u8,
        write: (bool, u8, u8),
        lanes: usize,
    ) -> u32 {
        let (we, wa, wd) = write;
        let base = (ra & 0x3F) << 2;
        let mut bytes = bytes;
        let mut k = 0_usize;
        while k < lanes {
            if we && wa == base | k as u8 {
                bytes[k] = wd;
            }
            k = k.wrapping_add(1);
        }
        u32::from_le_bytes(bytes)
    }

    #[inline(never)]
    fn wide_read_async(
        we: bool,
        ra: u8,
        wa: u8,
        wd: u8,
        mem: &mut [u8; 256],
    ) -> u32 {
        let rd = u32::from_le_bytes(word(mem, ra));
        if we {
            mem[usize::from(wa)] = wd;
        }
        rd
    }

    #[inline(never)]
    fn wide_read_sync(
        re: bool,
        write: (bool, u8, u8),
        ra: u8,
        state: (&mut [u8; 256], u32),
    ) -> u32 {
        let (we, wa, wd) = write;
        let (mem, rd) = state;
        let next = if re {
            u32::from_le_bytes(word(mem, ra))
        } else {
            rd
        };
        if we {
            mem[usize::from(wa)] = wd;
        }
        next
    }

    #[inline(never)]
    fn wide_read_trans(
        re: bool,
        write: (bool, u8, u8),
        ra: u8,
        state: (&mut [u8; 256], u32),
    ) -> u32 {
        let (we, wa, wd) = write;
        let (mem, rd) = state;
        let next = if re {
            through(word(mem, ra), ra, write, 4)
        } else {
            rd
        };
        if we {
            mem[usize::from(wa)] = wd;
        }
        next
    }

    #[inline(never)]
    fn wide_read_mixed(
        reads: (bool, bool),
        write: (bool, u8, u8),
        ra: u8,
        state: (&mut [u8; 256], u32),
    ) -> u32 {
        let (re, rr) = reads;
        let (we, wa, wd) = write;
        let (mem, rd) = state;
        let next = if rr {
            0x87654321
        } else if re {
            through(word(mem, ra), ra, write, 2)
        } else {
            rd
        };
        if we {
            mem[usize::from(wa)] = wd;
        }
        next
    }

    holds!(wide_read_async => [Verilog]);
    holds!(wide_read_sync, wide_read_trans, wide_read_mixed => [Verilog]);
};

/// `memories/wide_write.v`, `memories/wide_all.v` and
/// `memories/wide_thru_priority.v`, the wide write ports of the design
/// `test`: four byte writes `mem[{wa, 2'b00}]` to `mem[{wa, 2'b11}]` under
/// `we[k]`, with a continuous read; the same writes into the range
/// `[3:254]`, initialized at words 5 to 7, with a 16-bit read of
/// `mem[{ra, 1'b0}]` and `mem[{ra, 1'b1}]`, the addresses past either end
/// reading `x` and landing nowhere; and two byte writes of `wd1` around a
/// byte write of `wd2`, the later winning. `memory -nomap` merges the byte
/// writes into wide ports (`expect-wr-wide-continuation 4'1110`, `2'10`,
/// `3'010`), and the netlists simulate as the source does: each design
/// holds.
const _: () = {
    #[inline(never)]
    fn wide_write(we: u8, ra: u8, wa: u8, wd: u32, mem: &mut [u8; 256]) -> u8 {
        let rd = mem[usize::from(ra)];
        let base = usize::from(wa & 0x3F) << 2;
        let bytes = wd.to_le_bytes();
        let mut k = 0_usize;
        while k < 4 {
            if we.wrapping_shr(k as u32) & 1 != 0 {
                mem[base | k] = bytes[k];
            }
            k = k.wrapping_add(1);
        }
        rd
    }

    #[inline(always)]
    fn read(mem: &[u8; 252], address: usize) -> u8 {
        if (3..255).contains(&address) {
            mem[address.wrapping_sub(3)]
        } else {
            0
        }
    }

    #[inline(never)]
    fn wide_all(we: u8, ra: u8, wa: u8, wd: u32, mem: &mut [u8; 252]) -> u16 {
        let base = usize::from(ra & 0x7F) << 1;
        let rd = u16::from_le_bytes([read(mem, base), read(mem, base | 1)]);
        let base = usize::from(wa & 0x3F) << 2;
        let bytes = wd.to_le_bytes();
        let mut k = 0_usize;
        while k < 4 {
            let address = base | k;
            if we.wrapping_shr(k as u32) & 1 != 0 && (3..255).contains(&address)
            {
                mem[address.wrapping_sub(3)] = bytes[k];
            }
            k = k.wrapping_add(1);
        }
        rd
    }

    #[inline(never)]
    fn wide_all_initial() -> [u8; 252] {
        let mut mem = [0; 252];
        mem[5 - 3] = 0x12;
        mem[6 - 3] = 0x34;
        mem[7 - 3] = 0x56;
        mem
    }

    #[inline(never)]
    fn wide_thru_priority(
        enables: (bool, bool),
        ra: u8,
        writes: (u8, u8, u16, u8),
        mem: &mut [u8; 64],
    ) -> u8 {
        let (we1, we2) = enables;
        let (wa1, wa2, wd1, wd2) = writes;
        let rd = mem[usize::from(ra & 0x3F)];
        let base = usize::from(wa1 & 0x1F) << 1;
        if we1 {
            mem[base] = wd1 as u8;
        }
        if we2 {
            mem[usize::from(wa2 & 0x3F)] = wd2;
        }
        if we1 {
            mem[base | 1] = (wd1 >> 8) as u8;
        }
        rd
    }

    holds!(wide_write, wide_all_initial, wide_thru_priority => [Verilog]);
    holds!(wide_all => [Verilog]);
};

/// `memfile/memory.v`, `memory`: a 64-word memory of 32 bits that `initial
/// $readmemb(MEMFILE,mem)` fills, written under `we_i` and read every clock.
/// The `chparam -set MEMFILE` runs of `memfile/generate_mk.py` that name
/// `content1.dat` and its copy from the directory, its parent and its child
/// read the file (`parent_content1`, `parent_content2_temp`,
/// `parent_content2_full`, `same_content1`, `same_content2`,
/// `child_content1`, `child_content2_temp`, `child_content2_direct`): the
/// design holds. The runs with the empty file name and with the missing
/// `content3.dat` end at `$readmemb` (`fail_empty_filename`,
/// `fail_missing_file`): the source preserves the requested file names
/// and the available memory-image data.
const _: () = {
    #[inline(always)]
    fn step(we_i: bool, addr_i: u8, data_i: u32, mem: &mut [u32; 64]) -> u32 {
        let at = usize::from(addr_i & 0x3F);
        let data_o = mem[at];
        if we_i {
            mem[at] = data_i;
        }
        data_o
    }

    #[inline(never)]
    fn memory(we_i: bool, addr_i: u8, data_i: u32, mem: &mut [u32; 64]) -> u32 {
        step(we_i, addr_i, data_i, mem)
    }

    #[inline(never)]
    fn content1() -> [u32; 64] {
        [0b00001111000000001111111100000000; 64]
    }

    #[inline(never)]
    fn fail_empty_filename(
        we_i: bool,
        addr_i: u8,
        data_i: u32,
        mem: &mut [u32; 64],
    ) -> u32 {
        ended();
        step(we_i, addr_i, data_i, mem)
    }

    #[inline(never)]
    fn fail_missing_file(
        we_i: bool,
        addr_i: u8,
        data_i: u32,
        mem: &mut [u32; 64],
    ) -> u32 {
        ended();
        step(we_i, addr_i, data_i, mem)
    }

    holds!(memory, content1 => [Verilog]);
    breaks!(fail_empty_filename, fail_missing_file => [Verilog]);
};

/// `check_mem/init.sv`, `check_mem/negative_idx.sv`,
/// `check_mem/non_zero.sv`, `check_mem/power_of_two.sv` and
/// `check_mem/init_correct.ys`: memories of unpacked ranges that start
/// above zero (`[3:2][2:0]`, `[3:1]`, `[6:5][2:4]`), below zero
/// (`[-2:-1][-1:1]`) and at zero (`[1:0][5:0]`), initialized by assignment
/// patterns whose first element takes the left index, read through `{1'b1,
/// idx}` and through loops, and asserted element by element. `check_mem
/// -assert` finds every access in range after `hierarchy` and `proc`, and
/// `sat -enable_undef -verify -prove-asserts` proves the assertions of
/// `init_correct.ys` after `memory` and `async2sync`: each design holds.
const _: () = {
    #[inline(never)]
    fn init(idx: bool) -> u8 {
        let my_array: [[bool; 3]; 2] =
            [[true, false, true], [true, true, false]];
        let row = &my_array[usize::from(idx)];
        let mut out_data = 0_u8;
        let mut i = 0_usize;
        while i < 3 {
            out_data |= u8::from(row[i]).wrapping_shl(i as u32);
            i = i.wrapping_add(1);
        }
        out_data
    }

    #[inline(never)]
    fn negative_idx() {
        let a3: [[u8; 3]; 2] = [[0, 1, 2], [1, 0, 3]];
        asserted(a3[0][0] == 0);
        asserted(a3[0][1] == 1);
        asserted(a3[0][2] == 2);
        asserted(a3[1][0] == 1);
        asserted(a3[1][1] == 0);
        asserted(a3[1][2] == 3);
    }

    #[inline(never)]
    fn non_zero(in_data: u16, my_array: &mut [u8; 3]) -> u16 {
        let mut out_data = 0_u16;
        let mut i = 1_usize;
        while i <= 3 {
            let at = i.wrapping_sub(1);
            out_data |= u16::from(my_array[at]).wrapping_shl(at as u32 * 3);
            i = i.wrapping_add(1);
        }
        let mut i = 1_usize;
        while i <= 3 {
            let at = i.wrapping_sub(1);
            my_array[at] = (in_data.wrapping_shr(at as u32 * 3) & 7) as u8;
            i = i.wrapping_add(1);
        }
        out_data
    }

    #[inline(never)]
    fn power_of_two(in_data: u16, my_array: &mut [[bool; 6]; 2]) -> u16 {
        let mut out_data = 0_u16;
        let mut i = 0_usize;
        while i < 2 {
            let mut j = 0_usize;
            while j <= 5 {
                let at = (i as u32).wrapping_mul(6).wrapping_add(j as u32);
                out_data |= u16::from(my_array[i][j]).wrapping_shl(at);
                my_array[i][j] = in_data.wrapping_shr(at) & 1 != 0;
                j = j.wrapping_add(1);
            }
            i = i.wrapping_add(1);
        }
        out_data
    }

    #[inline(never)]
    fn init_correct() {
        let a1: [[bool; 3]; 2] = [[false, true, true], [true, false, true]];
        asserted(!a1[0][0]);
        asserted(a1[0][1]);
        asserted(a1[0][2]);
        asserted(a1[1][0]);
        asserted(!a1[1][1]);
        asserted(a1[1][2]);
        let a2: [[u8; 3]; 2] = [[0, 1, 2], [1, 0, 3]];
        asserted(a2[0][0] == 0);
        asserted(a2[0][1] == 1);
        asserted(a2[0][2] == 2);
        asserted(a2[1][0] == 1);
        asserted(a2[1][1] == 0);
        asserted(a2[1][2] == 3);
        negative_idx();
    }

    holds!(init, negative_idx, non_zero, init_correct => [Verilog]);
    holds!(power_of_two => [Verilog]);
};

/// `verilog/mem_bounds.ys` (`mem_bounds.sv`), `top`: the memory `reg [0:7]
/// mem [0:2]` initializes word 1 to `'1`, and the 32-bit wires read
/// `mem[1]`, `mem[-1]`, `mem[-1][0]` and `mem[-1][0:1]`, the index `-1` past
/// the low end reading `x` bits. The assertions count the `'0`, `'1` and
/// `'x` bits of each, and `sat -verify -tempinduct -prove-asserts -show-all
/// -enable_undef` proves them after `read_verilog -sv -mem2reg`, `proc`,
/// `flatten`, `opt -full` and `async2sync`: the design holds.
const _: () = {
    type Four = (u32, u32);

    #[inline(always)]
    fn word(mem: &[u8; 3], index: i32) -> Four {
        if (0..3).contains(&index) {
            (u32::from(mem[index as usize]), 0)
        } else {
            (0, 0xFF)
        }
    }

    #[inline(always)]
    fn zeros((ones, unknown): Four) -> u32 {
        (!ones & !unknown).count_ones()
    }

    #[inline(never)]
    fn top() {
        let mut mem = [0_u8; 3];
        mem[1] = 0xFF;
        let a = word(&mem, 1);
        let b = word(&mem, -1);
        let c = (b.0 >> 7 & 1, b.1 >> 7 & 1);
        let d = (b.0 >> 6 & 3, b.1 >> 6 & 3);
        asserted(zeros(a) == 24);
        asserted(a.0.count_ones() == 8);
        asserted(a.1.count_ones() == 0);
        asserted(zeros(b) == 24);
        asserted(b.1.count_ones() == 8);
        asserted(zeros(c) == 31);
        asserted(c.1.count_ones() == 1);
        asserted(zeros(d) == 30);
        asserted(d.1.count_ones() == 2);
    }

    holds!(top => [Verilog]);
};

/// `various/memory_word_as_index.ys` (`memory_word_as_index.v`): `gold`
/// answers bit `sel * 4` of `64'h492e5c4d7747e032`, and `gate1`, `gate2`
/// and `gate3` answer `bits[ptrs[sel]]`, `bits[ptrs[sel][5:0]]` and
/// `bits[ptrs[sel]+:1]` through the memory `ptrs` that `$readmemh` fills
/// from `memory_word_as_index.data` (`00 04 08 0c` to `30 34 38 3c`). Three
/// rounds of `equiv_make gold gate`, `equiv_simple` and `equiv_status
/// -assert` prove each gate equal to `gold` after `hierarchy`, `proc`,
/// `memory`, `flatten` and `opt -full`: the design holds.
const _: () = {
    const DATA: u64 = 0x492e5c4d7747e032;
    const PTRS: [u8; 16] = [
        0x00, 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 0x2c,
        0x30, 0x34, 0x38, 0x3c,
    ];

    #[inline(never)]
    fn gold(sel: u8) -> bool {
        DATA.wrapping_shr(u32::from(sel & 0xF).wrapping_mul(4)) & 1 != 0
    }

    #[inline(never)]
    fn gate1(sel: u8) -> bool {
        let bits = DATA;
        let pointer = PTRS[usize::from(sel & 0xF)];
        bits.wrapping_shr(u32::from(pointer)) & 1 != 0
    }

    #[inline(never)]
    fn gate2(sel: u8) -> bool {
        let bits = DATA;
        let pointer = PTRS[usize::from(sel & 0xF)] & 0x3F;
        bits.wrapping_shr(u32::from(pointer)) & 1 != 0
    }

    #[inline(never)]
    fn gate3(sel: u8) -> bool {
        let bits = DATA;
        let pointer = PTRS[usize::from(sel & 0xF)];
        bits.checked_shr(u32::from(pointer)).unwrap_or(0) & 1 != 0
    }

    #[inline(never)]
    fn memory_word_as_index(sel: u8) {
        asserted(gold(sel) == gate1(sel));
        asserted(gold(sel) == gate2(sel));
        asserted(gold(sel) == gate3(sel));
    }

    holds!(memory_word_as_index => [Verilog]);
};

/// `various/mem2reg.ys`, `top`: the memories `data1` (`keep, nomem2reg`) and
/// `data2` (`keep, mem2reg`) of `DATADEPTH = 2` words of `DATAWIDTH = 1`
/// bit, which `proc` keeps as one memory and as two registers, each with the
/// source location of its declaration (`select -assert-count 1 m:data1`,
/// `select -assert-count 2 w:data2[*]`): the design holds.
const _: () = {
    const DATADEPTH: usize = 2;

    #[inline(never)]
    fn top(_data1: &mut [bool; DATADEPTH], _data2: &mut [bool; DATADEPTH]) {}

    holds!(top => [Verilog]);
};

/// `memories/nordports.ys`, `top`: the RTLIL memory `foo` of 3 words of 4
/// bits holds zero read ports and zero write ports, and `memory_collect`
/// collects it into a `$mem_v2` cell of zero ports, valid RTLIL for every
/// pass after it: the design holds.
const _: () = {
    #[inline(never)]
    fn nordports() {
        let _foo = [0_u8; 3];
    }

    holds!(nordports => [Verilog]);
};

/// `check_mem/variable.ys`, `top`: the RTLIL memory `my_array` of 3 words of
/// 1 bit (`size 3 offset 0`) and three asynchronous read ports of 2-bit
/// addresses that drive `o` together: `bad_rd` at `addr`, which reaches the
/// word 3 past the end, `partial_const_rd` at `{ 1'0 \addr [0] }` and
/// `limited_rd` at `{ \n_addr [0] \addr [0] }` (`n_addr = ~addr`), which
/// reach the words 0 to 2 alone. `check_mem -non-const` warns once,
/// `potentially dangerous non-const input \addr` (`logger -expect warning`,
/// `logger -check-expected`): the design holds. `check_mem/bad_il.ys`,
/// `top`: the memory of `size 2 offset 1`, its words at the
/// addresses 1 and 2, takes a `$meminit` at address 0, a `$memwr` at `2'00`
/// on `posedge clk` and a `$memrd` at `2'11` into `o`, each past either end,
/// and `check_mem` warns `initializes address 0`, `writes address 0` and
/// `reads address 3` (`logger -expect warning`, `logger -check-expected`):
/// the design holds.
const _: () = {
    /// The asynchronous read port of a memory of `N` words from `offset`:
    /// the word of `address`, and `x`, zero, past either end.
    #[inline(always)]
    fn read<const N: usize>(
        memory: &[bool; N],
        offset: u8,
        address: u8,
    ) -> bool {
        let at = usize::from(address.wrapping_sub(offset));
        if address >= offset && at < N {
            memory[at]
        } else {
            false
        }
    }

    #[inline(never)]
    fn variable(addr: u8, my_array: &[bool; 3]) -> bool {
        let addr = addr & 0b11;
        let n_addr = !addr & 0b11;
        let bad_rd = read(my_array, 0, addr);
        let partial_const_rd = read(my_array, 0, addr & 1);
        let limited_rd = read(my_array, 0, (n_addr & 1) << 1 | (addr & 1));
        if bad_rd == partial_const_rd && partial_const_rd == limited_rd {
            bad_rd
        } else {
            false
        }
    }

    #[inline(never)]
    fn bad_il(my_array: &mut [bool; 2]) -> bool {
        const OFFSET: u8 = 1;
        let o = read(my_array, OFFSET, 0b11);
        let address = 0b00_u8;
        let at = usize::from(address.wrapping_sub(OFFSET));
        if address >= OFFSET && at < 2 {
            my_array[at] = false;
        }
        o
    }

    holds!(variable, bad_il => [Verilog]);
};

/// `verific/memory_semantics.ys`, the design `top`: the `(* ram_style =
/// "block" *)` memory `mem` of `DEPTH = 2**DEPTH_LOG2` words of `WIDTH =
/// BYTEWIDTH*4` bits (`DEPTH_LOG2 = 4`, `BYTEWIDTH = 8`) starts at `mem[i] =
/// PRIME1 * i` (`PRIME1 = 237481091`); the 4-bit `counter` counts up from 0
/// through a blocking assignment until it wraps and sets `done`; while
/// `!done` each edge reads `expect_old_data <= mem[counter]`, writes
/// `new_data = PRIME2 * counter` (`PRIME2 = 296851369`) byte by byte, the
/// bits `[23:16]` through a blocking assignment and the others through
/// nonblocking ones, and reads `expect_mixed_data <= mem[counter]` after the
/// blocking write; the processes of `done_delay1` and `done_delay2` assert
/// the old word, the mixed word and the word two edges later. `hierarchy`,
/// `proc`, `opt_clean` and `memory -nomap -nordff` leave one `$mem_v2`, and
/// `sim -assert -clock clk -n 20` runs 20 edges with every assertion
/// holding: the design holds. The body takes the registers without an
/// initial value, `expect_old_data`, `expect_mixed_data`, `counter_delay1`
/// and `counter_delay2`.
const _: () = {
    const DEPTH_LOG2: u32 = 4;
    const DEPTH: usize = 1 << DEPTH_LOG2;
    const PRIME1: u32 = 237481091;
    const PRIME2: u32 = 296851369;

    #[inline(never)]
    fn memory_semantics(
        (expect_old_data, expect_mixed_data): (u32, u32),
        (counter_delay1, counter_delay2): (u8, u8),
    ) {
        let mut mem = [0_u32; DEPTH];
        let mut i = 0_u32;
        while i < DEPTH as u32 {
            mem[i as usize] = PRIME1.wrapping_mul(i);
            i = i.wrapping_add(1);
        }
        let (mut counter, mut done) = (0_u8, false);
        let (mut expect_old_data, mut expect_mixed_data) =
            (expect_old_data, expect_mixed_data);
        let (mut done_delay1, mut new_data_delay1, mut old_data_delay1) =
            (true, 1_u32, 1_u32);
        let (mut counter_delay1, mut counter_delay2) =
            (counter_delay1 & 0xF, counter_delay2 & 0xF);
        let (mut done_delay2, mut new_data_delay2) = (true, 1_u32);
        let mut step = 0_u32;
        while step < 20 {
            if !done_delay1 {
                asserted(expect_old_data == old_data_delay1);
                asserted(expect_mixed_data >> 24 == old_data_delay1 >> 24);
                asserted(
                    (expect_mixed_data >> 16) & 0xFF
                        == (new_data_delay1 >> 16) & 0xFF,
                );
                asserted(
                    expect_mixed_data & 0xFFFF == old_data_delay1 & 0xFFFF,
                );
            }
            if !done_delay2 {
                asserted(
                    mem[usize::from(counter_delay2 & 0xF)] == new_data_delay2,
                );
            }
            let old_data = PRIME1.wrapping_mul(u32::from(counter));
            let new_data = PRIME2.wrapping_mul(u32::from(counter));
            let mut next_counter = counter;
            if !done {
                next_counter = next_counter.wrapping_add(1) & 0xF;
            }
            let next_done = if next_counter == 0 { true } else { done };
            if !done {
                let index = usize::from(counter & 0xF);
                expect_old_data = mem[index];
                mem[index] =
                    (mem[index] & !0x00FF_0000) | (new_data & 0x00FF_0000);
                expect_mixed_data = mem[index];
                mem[index] = new_data;
            }
            (counter_delay2, done_delay2, new_data_delay2) =
                (counter_delay1, done_delay1, new_data_delay1);
            (
                counter_delay1,
                done_delay1,
                new_data_delay1,
                old_data_delay1,
            ) = (counter, done, new_data, old_data);
            (counter, done) = (next_counter, next_done);
            step = step.wrapping_add(1);
        }
    }

    holds!(memory_semantics => [Verilog]);
};

/// `verific/rom_case.ys`, the designs `rom` (SystemVerilog) and
/// `rom_example` (VHDL, `rom_style` of `"block"`): on the rising edge of
/// `clk`, `data` takes `8'h12`, `8'hAB`, `8'h42`, `8'h23`, `8'h66`, `8'hC0`,
/// `8'h3F` and `8'h95` for the 3-bit `addr` from `3'b000` to `3'b111`
/// (`when others` for the last in VHDL). `proc`, `opt`, `opt -full`, `memory
/// -nomap`, `memory_libmap -lib ../memlib/memlib_block_sdp.txt` and
/// `memory_map` map each table onto one `RAM_BLOCK_SDP` (`select
/// -assert-count 1 t:RAM_BLOCK_SDP`): each design holds.
const _: () = {
    #[inline(never)]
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
    fn rom_example(addr: u8) -> u8 {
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

    holds!(rom, rom_example => [Verilog]);
};

/// `verific/ext_ramnet_err.ys`, the design `top` of
/// `verific/ext_ramnet_err.sv`: the instance `u_sub_rom` of `sub_rom` reads
/// `data <= mem[addr]` from its 16-word memory on `posedge clk`, and `top`
/// assumes `u_sub_rom.mem[f_addr] == f_data`, a reference into the memory of
/// the instance. `verific -import top` ends with `Memory net '...' missing,
/// possibly no driver, use verific -flatten.` (`logger -expect error`), a
/// failure of the option of the script: the design takes the verdict of the
/// flow of the Verilog lane, where it holds.
const _: () = {
    #[inline(always)]
    fn sub_rom(addr: u8, mem: &[u8; 16]) -> u8 {
        mem[usize::from(addr & 0xF)]
    }

    #[inline(never)]
    fn ext_ramnet_err(addr: u8, f_addr: u8, f_data: u8, mem: &[u8; 16]) -> u8 {
        let data = sub_rom(addr, mem);
        let _ = (f_addr, f_data);
        data
    }

    holds!(ext_ramnet_err => [Verilog]);
};
