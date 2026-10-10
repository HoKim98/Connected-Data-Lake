//! Row moves between a slot-addressed table and contiguous rows on the lead
//! PE's tensor DMA engine.
//!
//! `gather_table_rows(table, slots, rows, count, row_bytes)` copies table row
//! `slots[i]` into row `i` of `rows` and writes a zero row for a negative
//! slot. `scatter_table_rows(rows, slots, table, count, row_bytes)` copies row
//! `i` of `rows` into table row `slots[i]` and skips a negative slot. Runs of
//! ascending slots move as one transfer; other slots (descending runs,
//! scattered rows) move up to 32 rows on one indirect transfer whose table
//! side reads row byte deltas from the descriptor tail; a negative run of a
//! gather copies a 256-byte zero block with a zero row stride. A gather spreads
//! its transfers over the four DMA engines of the fused group, one DMA_W per
//! four transfers; a scatter posts on the lead PE's engine, which retires
//! them in posting order, so a repeated slot keeps the last write as the
//! source order does. Every DMA_W of a batch has its own tag and WAIT. Tables
//! in the PE-local window, rows or tables off 32-byte boundaries and rows wider
//! than 64 KiB fragments take the core loop.
//!
//! `fill_rows(row, rows, row_bytes, count)` copies one row into `count`
//! consecutive rows: the fused group's four engines each write a run of the
//! rows from the one source row, read with a zero row stride. Rows and
//! sources in the PE-local window pass through the cache maintenance of the
//! gather's rows and the scatter's sources. `copy_rows(source,
//! source_stride, rows, row_stride, row_bytes, count)` moves `count` rows
//! between two row strides the same way, a run of rows per engine.

use crate::compiler::{
    descriptor::{LeafBody, LeafContext, LeafLowered, LeafLowering},
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, Width},
};
use crate::consts::compiler::native_rows::{
    COMMANDS, DC_CIVAC, DC_CVAC, DC_IVAC, DESCRIPTORS, EMPTY_CELL,
    INDIRECT_ROWS, LOCAL_WINDOW, POLL_LIMIT, TIMEOUT_STATUS, TUC, ZERO,
};
/// Transfers of one batch on `pes` engines: `pes` per DMA_W, at most 60
/// operand cells.
const fn transfers(pes: u64) -> u64 {
    if pes == 1 { COMMANDS } else { 60 }
}
const fn frame(pes: u64) -> u32 {
    DESCRIPTORS + 256 + 256 * transfers(pes) as u32
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Direction {
    Gather,
    Scatter,
    Fill,
    Copy,
}

/// Register-file slots of the source signature `(a, slots, b, count,
/// row_bytes)`: `a` is the table of a gather and the rows of a scatter. A
/// fill reads `(row, rows, row_bytes, count)`: `a` the row, `b` the rows. A
/// copy reads `(source, source_stride, rows, row_stride, row_bytes, count)`:
/// `slots` names the source stride and `stride` the row stride.
#[derive(Copy, Clone)]
struct RowArguments {
    first: u32,
    slots: u32,
    second: u32,
    count: u32,
    row_bytes: u32,
    stride: u32,
}

fn ldrsw_index(a: &mut RngdAssembler, t: u8, n: u8, m: u8) {
    // ldrsw xT, [xN, xM, lsl #2]
    a.emit_word(
        0xb8a0_7800 | (u32::from(m) << 16) | (u32::from(n) << 5) | u32::from(t),
    );
}

fn branch_negative(
    a: &mut RngdAssembler,
    register: u8,
    target: Label,
) -> Result<(), String> {
    a.cmp_imm64(register, 0)?;
    a.b_cond(Condition::Lt, target)
}

/// Apply one data-cache operation to the 64-byte lines of [X{base},
/// X{base}+X{bytes}). Uses X4..X6.
fn lines(
    a: &mut RngdAssembler,
    base: u8,
    bytes: u8,
    word: u32,
) -> Result<(), String> {
    let (next, done) = (a.label(), a.label());
    a.lsr_imm64(4, base, 6)?;
    a.lsl_imm64(4, 4, 6)?;
    a.add_reg64(5, base, bytes)?;
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(4, 5)?;
    a.b_cond(Condition::Cs, done)?;
    a.emit_word(word | 4);
    a.add_imm64(4, 4, 64)?;
    a.b(next)?;
    a.bind(done)?;
    a.dsb_sy();
    Ok(())
}

/// X{register} += X29 (the lead window of fused PE X2 > 0) when it names a
/// lead SCM address.
fn globalize(a: &mut RngdAssembler, register: u8) -> Result<(), String> {
    let keep = a.label();
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Eq, keep)?;
    a.mov_imm64(4, LOCAL_WINDOW)?;
    a.cmp_reg64(register, 4)?;
    a.b_cond(Condition::Cs, keep)?;
    a.add_reg64(register, register, 29)?;
    a.bind(keep)
}

/// A lone row (X13 = 1, slot X12 >= 0 at row X0) opens a group of up to
/// [`INDIRECT_ROWS`] rows on one indirect transfer: the table address of
/// group row k is the table base plus tail word k, `slot·row_bytes`, with
/// the table side's row stride 0. The group ends before a negative slot, a
/// delta past `i32::MAX`, a row whose successor continues its slot by one
/// (an ascending run moves as one direct transfer) and, for a scatter, a
/// slot the group already names: the writes of one transfer land in any
/// order. A group of two or more rows continues at `positive` with
/// X19 = 1 (source indirect, gather) or 2 (destination indirect, scatter);
/// one row continues at `direct`. Uses X5 and X14..X18.
fn indirect_group(
    a: &mut RngdAssembler,
    direction: Direction,
    direct: Label,
    positive: Label,
) -> Result<(), String> {
    let (grow, grown, lone) = (a.label(), a.label(), a.label());
    a.cmp_imm64(13, 1)?;
    a.b_cond(Condition::Ne, direct)?;
    a.mul_reg64(14, 12, 25)?;
    a.mov_imm64(15, 0x7fff_ffff)?;
    a.cmp_reg64(14, 15)?;
    a.b_cond(Condition::Hi, direct)?;
    a.lsl_imm64(5, 1, 8)?;
    a.add_reg64(5, 27, 5)?;
    a.store(Width::Word, 14, 5, 0x80)?;
    a.bind(grow)?;
    // X14 = candidate row, X15 = its slot.
    a.add_reg64(14, 0, 13)?;
    a.cmp_reg64(14, 24)?;
    a.b_cond(Condition::Cs, grown)?;
    a.cmp_imm64(13, INDIRECT_ROWS as u16)?;
    a.b_cond(Condition::Cs, grown)?;
    ldrsw_index(a, 15, 22, 14);
    branch_negative(a, 15, grown)?;
    a.add_imm64(16, 14, 1)?;
    a.cmp_reg64(16, 24)?;
    a.b_cond(Condition::Cs, lone)?;
    ldrsw_index(a, 17, 22, 16);
    a.add_imm64(18, 15, 1)?;
    a.cmp_reg64(17, 18)?;
    a.b_cond(Condition::Eq, grown)?;
    a.bind(lone)?;
    a.mul_reg64(16, 15, 25)?;
    a.mov_imm64(17, 0x7fff_ffff)?;
    a.cmp_reg64(16, 17)?;
    a.b_cond(Condition::Hi, grown)?;
    if direction == Direction::Scatter {
        let (scan, distinct) = (a.label(), a.label());
        a.mov_imm64(17, 0)?;
        a.bind(scan)?;
        a.cmp_reg64(17, 13)?;
        a.b_cond(Condition::Cs, distinct)?;
        a.add_reg64(18, 0, 17)?;
        ldrsw_index(a, 18, 22, 18);
        a.cmp_reg64(18, 15)?;
        a.b_cond(Condition::Eq, grown)?;
        a.add_imm64(17, 17, 1)?;
        a.b(scan)?;
        a.bind(distinct)?;
    }
    a.lsl_imm64(17, 13, 2)?;
    a.add_reg64(17, 5, 17)?;
    a.store(Width::Word, 16, 17, 0x80)?;
    a.add_imm64(13, 13, 1)?;
    a.b(grow)?;
    a.bind(grown)?;
    a.cmp_imm64(13, 1)?;
    a.b_cond(Condition::Eq, direct)?;
    a.mov_imm64(
        19,
        if direction == Direction::Scatter {
            2
        } else {
            1
        },
    )?;
    a.mul_reg64(15, 0, 25)?;
    a.add_reg64(15, 23, 15)?;
    a.mov_reg64(16, 25)?;
    if direction == Direction::Scatter {
        a.mov_reg64(17, 15)?;
        a.mov_reg64(18, 21)?;
    } else {
        a.mov_reg64(17, 21)?;
        a.mov_reg64(18, 15)?;
    }
    a.b(positive)
}

/// One gather or scatter body on `pes` DMA engines of the fused group.
/// Register use: X21 table, X22 slots, X23 rows, X24 count, X25 row bytes,
/// X26 fragment, X27 descriptors, X28 zero block, X29 lead window, X0 row
/// index, X1 batch transfers, X3 fragments per row, X9 TUC base, X10 tail,
/// X19 the gather's or scatter's indirect mode; the batch post builds its
/// command words in X6.
fn emit(
    arguments: RowArguments,
    direction: Direction,
    pes: u64,
) -> Result<NativeDeviceTask, String> {
    let frame = frame(pes);
    let batch = transfers(pes);
    let mut a = RngdAssembler::new();
    let (done, core, finished, timed_out) =
        (a.label(), a.label(), a.label(), a.label());
    a.reserve_stack(frame)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    let (table, rows) = match direction {
        Direction::Gather | Direction::Fill | Direction::Copy => {
            (arguments.first, arguments.second)
        }
        Direction::Scatter => (arguments.second, arguments.first),
    };
    // A copy holds its source stride in X22 and, past the argument loads,
    // its row stride in X19.
    let copy = direction == Direction::Copy;
    for (slot, register, base) in [
        (table, 21_u8, true),
        (arguments.slots, 22, !copy),
        (rows, 23, true),
        (arguments.count, 24, false),
        (arguments.row_bytes, 25, false),
        (arguments.stride, 19, false),
    ] {
        if direction == Direction::Fill && register == 22 {
            continue;
        }
        if !copy && register == 19 {
            continue;
        }
        a.load(Width::Dword, register, 19, slot * 8)?;
        if base {
            a.add_reg64(register, 20, register)?;
        }
    }
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, done)?;
    if !matches!(direction, Direction::Fill | Direction::Copy) {
        // Tables in the PE-local window take the core loop.
        a.mov_imm64(2, LOCAL_WINDOW)?;
        a.cmp_reg64(21, 2)?;
        a.b_cond(Condition::Cc, core)?;
    }
    // Fragment: the widest of 256/128/64/32 bytes dividing both bases and
    // the row bytes.
    a.orr_reg64(2, 21, 23)?;
    a.orr_reg64(2, 2, 25)?;
    if copy {
        a.orr_reg64(2, 2, 22)?;
        a.orr_reg64(2, 2, 19)?;
    }
    a.mov_imm64(26, 256)?;
    for (mask, fragment) in [(255_u64, 128_u64), (127, 64), (63, 32)] {
        let fits = a.label();
        a.mov_imm64(3, mask)?;
        a.and_reg64(3, 2, 3)?;
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Eq, fits)?;
        a.mov_imm64(26, fragment)?;
        a.bind(fits)?;
    }
    a.mov_imm64(3, 31)?;
    a.and_reg64(3, 2, 3)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, core)?;
    // X3 = fragments per row, at most a u16 limit.
    a.udiv_reg64(3, 25, 26)?;
    a.mov_imm64(4, 0xffff)?;
    a.cmp_reg64(3, 4)?;
    a.b_cond(Condition::Hi, core)?;
    // Rows in the PE-local window: a gather cleans and invalidates the
    // destination lines first, a scatter cleans its source lines.
    let rows_global = a.label();
    a.mov_imm64(2, LOCAL_WINDOW)?;
    a.cmp_reg64(23, 2)?;
    a.b_cond(Condition::Cs, rows_global)?;
    a.mul_reg64(7, 24, if copy { 19 } else { 25 })?;
    lines(
        &mut a,
        23,
        7,
        if direction == Direction::Scatter {
            DC_CVAC
        } else {
            DC_CIVAC
        },
    )?;
    a.bind(rows_global)?;
    if matches!(direction, Direction::Fill | Direction::Copy) {
        // A source in the PE-local window reaches the engines cleaned.
        let row_global = a.label();
        a.mov_imm64(2, LOCAL_WINDOW)?;
        a.cmp_reg64(21, 2)?;
        a.b_cond(Condition::Cs, row_global)?;
        if copy {
            a.mul_reg64(7, 24, 22)?;
            lines(&mut a, 21, 7, DC_CVAC)?;
        } else {
            lines(&mut a, 21, 25, DC_CVAC)?;
        }
        a.bind(row_global)?;
    }
    a.add_imm64(27, 31, (DESCRIPTORS + 255) as u16)?;
    a.align_down_256(27, 27)?;
    if direction == Direction::Gather {
        a.add_imm64(28, 31, (ZERO + 255) as u16)?;
        a.align_down_256(28, 28)?;
        for offset in (0..256).step_by(8) {
            a.store(Width::Dword, 31, 28, offset)?;
        }
        a.mov_imm64(7, 256)?;
        lines(&mut a, 28, 7, DC_CVAC)?;
    }
    // Fused PEs reach lead SCM through ((([0xfffe0]+0x80)<<3) + ([0xfffe8]&3))
    // << 29.
    a.mov_imm64(29, 0)?;
    if pes > 1 {
        a.mov_imm64(4, 0xfffe0)?;
        a.load(Width::Dword, 29, 4, 0)?;
        a.load(Width::Dword, 5, 4, 8)?;
        a.add_imm64(29, 29, 0x80)?;
        a.lsl_imm64(29, 29, 3)?;
        a.mov_imm64(4, 3)?;
        a.and_reg64(5, 5, 4)?;
        a.add_reg64(29, 29, 5)?;
        a.lsl_imm64(29, 29, 29)?;
    }
    // TUC queue: wait for the task's earlier commands, X10 = tail.
    a.mov_imm64(9, TUC)?;
    a.mov_imm64(11, POLL_LIMIT)?;
    let (idle, ready) = (a.label(), a.label());
    a.bind(idle)?;
    a.load(Width::Dword, 10, 9, 0x28)?;
    a.load(Width::Dword, 12, 9, 0x20)?;
    a.cmp_reg64(12, 10)?;
    a.b_cond(Condition::Eq, ready)?;
    a.sub_imm64(11, 11, 1)?;
    a.cmp_imm64(11, 0)?;
    a.b_cond(Condition::Ne, idle)?;
    a.b(timed_out)?;
    a.bind(ready)?;
    a.mov_imm64(12, 0xffff_ffff)?;
    a.store(Width::Dword, 12, 9, 0x200 + 8 * EMPTY_CELL)?;

    let (next, flush, after_flush, row_done) =
        (a.label(), a.label(), a.label(), a.label());
    let positive = a.label();
    if matches!(direction, Direction::Fill | Direction::Copy) {
        // X28 = rows per engine: ceil(count / pes), at most a u16 limit.
        a.add_imm64(28, 24, (pes - 1) as u16)?;
        a.lsr_imm64(28, 28, pes.trailing_zeros() as u8)?;
        a.mov_imm64(4, 0xffff)?;
        a.cmp_reg64(28, 4)?;
        a.csel64(28, 28, 4, Condition::Cc)?;
    }
    a.mov_imm64(0, 0)?;
    a.mov_imm64(1, 0)?;
    a.bind(next)?;
    a.cmp_reg64(0, 24)?;
    a.b_cond(Condition::Cs, flush)?;
    if matches!(direction, Direction::Fill | Direction::Copy) {
        // X13 = this engine's rows: a fill reads its one source row at a
        // zero stride, a copy its source rows at the source stride.
        a.sub_reg64(13, 24, 0)?;
        a.cmp_reg64(13, 28)?;
        a.csel64(13, 13, 28, Condition::Cc)?;
        if copy {
            a.mul_reg64(17, 0, 22)?;
            a.add_reg64(17, 21, 17)?;
            a.mul_reg64(18, 0, 19)?;
            a.add_reg64(18, 23, 18)?;
            a.mov_reg64(16, 22)?;
        } else {
            a.mov_reg64(17, 21)?;
            a.mul_reg64(18, 0, 25)?;
            a.add_reg64(18, 23, 18)?;
            a.mov_imm64(16, 0)?;
        }
        a.b(positive)?;
    }
    // X12 = slot, X13 = run length, X19 = the transfer's indirect mode.
    a.mov_imm64(19, 0)?;
    ldrsw_index(&mut a, 12, 22, 0);
    a.mov_imm64(13, 1)?;
    let negative = a.label();
    branch_negative(&mut a, 12, negative)?;
    // Ascending run: slots[i + n] == slot + n.
    let (extend, extended) = (a.label(), a.label());
    a.bind(extend)?;
    a.add_reg64(14, 0, 13)?;
    a.cmp_reg64(14, 24)?;
    a.b_cond(Condition::Cs, extended)?;
    a.mov_imm64(15, 0xffff)?;
    a.cmp_reg64(13, 15)?;
    a.b_cond(Condition::Cs, extended)?;
    ldrsw_index(&mut a, 15, 22, 14);
    a.add_reg64(16, 12, 13)?;
    a.cmp_reg64(15, 16)?;
    a.b_cond(Condition::Ne, extended)?;
    a.add_imm64(13, 13, 1)?;
    a.b(extend)?;
    a.bind(extended)?;
    let direct = a.label();
    if matches!(direction, Direction::Gather | Direction::Scatter) {
        indirect_group(&mut a, direction, direct, positive)?;
    }
    a.bind(direct)?;
    // X14 = table row address, X15 = rows address, X16 = source stride.
    a.mul_reg64(14, 12, 25)?;
    a.add_reg64(14, 21, 14)?;
    a.mul_reg64(15, 0, 25)?;
    a.add_reg64(15, 23, 15)?;
    a.mov_reg64(16, 25)?;
    match direction {
        Direction::Gather | Direction::Fill | Direction::Copy => {
            a.mov_reg64(17, 14)?;
            a.mov_reg64(18, 15)?;
        }
        Direction::Scatter => {
            a.mov_reg64(17, 15)?;
            a.mov_reg64(18, 14)?;
        }
    }
    a.b(positive)?;
    a.bind(negative)?;
    match direction {
        Direction::Scatter | Direction::Fill | Direction::Copy => {
            a.add_imm64(0, 0, 1)?;
            a.b(next)?;
        }
        Direction::Gather => {
            // Negative run; rows over 256 bytes zero on the core.
            let (extend, extended) = (a.label(), a.label());
            a.bind(extend)?;
            a.add_reg64(14, 0, 13)?;
            a.cmp_reg64(14, 24)?;
            a.b_cond(Condition::Cs, extended)?;
            a.mov_imm64(15, 0xffff)?;
            a.cmp_reg64(13, 15)?;
            a.b_cond(Condition::Cs, extended)?;
            ldrsw_index(&mut a, 15, 22, 14);
            a.cmp_imm64(15, 0)?;
            a.b_cond(Condition::Ge, extended)?;
            a.add_imm64(13, 13, 1)?;
            a.b(extend)?;
            a.bind(extended)?;
            a.mul_reg64(15, 0, 25)?;
            a.add_reg64(15, 23, 15)?;
            let zero_dma = a.label();
            a.cmp_imm64(25, 256)?;
            a.b_cond(Condition::Ls, zero_dma)?;
            // X14 = bytes to zero from X15.
            a.mul_reg64(14, 13, 25)?;
            let (store, stored) = (a.label(), a.label());
            a.bind(store)?;
            a.cmp_imm64(14, 0)?;
            a.b_cond(Condition::Eq, stored)?;
            a.store(Width::Byte, 31, 15, 0)?;
            a.add_imm64(15, 15, 1)?;
            a.sub_imm64(14, 14, 1)?;
            a.b(store)?;
            a.bind(stored)?;
            a.add_reg64(0, 0, 13)?;
            a.b(next)?;
            a.bind(zero_dma)?;
            a.mov_reg64(17, 28)?;
            a.mov_reg64(18, 15)?;
            a.mov_imm64(16, 0)?;
        }
    }
    a.bind(positive)?;
    // Descriptor X1 on PE X2 = X1 mod pes: limits [1, X3, n, 1..], strides
    // [F, F, stride] on both endpoints, the destination row stride W.
    a.mov_imm64(2, pes - 1)?;
    a.and_reg64(2, 1, 2)?;
    globalize(&mut a, 17)?;
    globalize(&mut a, 18)?;
    a.lsl_imm64(5, 1, 8)?;
    a.add_reg64(5, 27, 5)?;
    for offset in [0x00_u32, 0x08, 0x40, 0x48, 0x70, 0x78] {
        a.store(Width::Dword, 31, 5, offset)?;
    }
    a.store(Width::Dword, 17, 5, 0x10)?;
    a.store(Width::Dword, 18, 5, 0x18)?;
    a.mov_imm64(4, 0x0001_0000_0000_0001)?;
    a.lsl_imm64(6, 3, 16)?;
    a.orr_reg64(4, 4, 6)?;
    a.lsl_imm64(6, 13, 32)?;
    a.orr_reg64(4, 4, 6)?;
    a.store(Width::Dword, 4, 5, 0x20)?;
    a.store(Width::Dword, 4, 5, 0x50)?;
    a.mov_imm64(4, 0x0001_0001_0001_0001)?;
    a.store(Width::Dword, 4, 5, 0x28)?;
    a.store(Width::Dword, 4, 5, 0x58)?;
    a.lsl_imm64(4, 26, 32)?;
    a.orr_reg64(4, 4, 26)?;
    a.store(Width::Dword, 4, 5, 0x30)?;
    a.store(Width::Dword, 4, 5, 0x60)?;
    a.store(Width::Dword, 16, 5, 0x38)?;
    a.store(Width::Dword, if copy { 19 } else { 25 }, 5, 0x68)?;
    if matches!(direction, Direction::Gather | Direction::Scatter) {
        // Indirect transfer: mode, selected axis 2 with byte deltas, one
        // access, and the table side's row stride 0.
        let plain = a.label();
        a.cmp_imm64(19, 0)?;
        a.b_cond(Condition::Eq, plain)?;
        a.store(Width::Dword, 19, 5, 0x00)?;
        a.mov_imm64(4, 2 | (1 << 32))?;
        a.store(Width::Dword, 4, 5, 0x08)?;
        a.store(
            Width::Dword,
            31,
            5,
            if direction == Direction::Scatter {
                0x68
            } else {
                0x38
            },
        )?;
        for line in [128_u16, 192] {
            a.add_imm64(6, 5, line)?;
            a.dc_cvac(6)?;
        }
        a.bind(plain)?;
    }
    a.dc_cvac(5)?;
    a.add_imm64(6, 5, 64)?;
    a.dc_cvac(6)?;
    a.add_reg64(0, 0, 13)?;
    a.add_imm64(1, 1, 1)?;
    a.cmp_imm64(1, batch as u16)?;
    a.b_cond(Condition::Cc, next)?;
    // Post the X1 transfers: DMA_W c carries transfers c·pes .. c·pes+pes-1
    // on tag c, then one WAIT per tag, and drain the ring.
    a.bind(flush)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, row_done)?;
    a.dsb_sy();
    // X7 = DMA_W commands.
    a.add_imm64(7, 1, (pes - 1) as u16)?;
    a.lsr_imm64(7, 7, pes.trailing_zeros() as u8)?;
    for wait in [false, true] {
        let (post, posted) = (a.label(), a.label());
        a.mov_imm64(8, 0)?;
        a.bind(post)?;
        a.cmp_reg64(8, 7)?;
        a.b_cond(Condition::Cs, posted)?;
        if wait {
            a.mov_imm64(6, (17_u64 << 25) | (1 << 16))?;
            a.orr_reg64(6, 6, 8)?;
        } else {
            // Operand cells c·pes + p: descriptor c·pes + p of PE p on tag c,
            // or the empty slot past the batch's transfers.
            a.mov_imm64(6, 22_u64 << 25)?;
            for p in 0..4_u64 {
                let field = 19 - 6 * p as u8;
                if p >= pes {
                    a.mov_imm64(4, u64::from(EMPTY_CELL) << field)?;
                    a.orr_reg64(6, 6, 4)?;
                    continue;
                }
                let (empty, stored) = (a.label(), a.label());
                // X11 = transfer index, X12 = its cell value.
                a.lsl_imm64(11, 8, pes.trailing_zeros() as u8)?;
                if p > 0 {
                    a.add_imm64(11, 11, p as u16)?;
                }
                a.lsl_imm64(4, 11, field)?;
                a.orr_reg64(6, 6, 4)?;
                a.cmp_reg64(11, 1)?;
                a.b_cond(Condition::Cs, empty)?;
                a.lsl_imm64(12, 11, 8)?;
                a.add_reg64(12, 27, 12)?;
                if p > 0 {
                    a.add_reg64(12, 12, 29)?;
                }
                a.lsl_imm64(4, 8, 40)?;
                a.orr_reg64(12, 12, 4)?;
                a.b(stored)?;
                a.bind(empty)?;
                a.mov_imm64(12, 0xffff_ffff)?;
                a.bind(stored)?;
                a.lsl_imm64(4, 11, 3)?;
                a.add_reg64(4, 9, 4)?;
                a.store(Width::Dword, 12, 4, 0x200)?;
            }
        }
        a.mov_imm64(4, 63)?;
        a.and_reg64(4, 10, 4)?;
        a.lsl_imm64(4, 4, 2)?;
        a.add_reg64(4, 9, 4)?;
        a.store(Width::Word, 6, 4, 0x100)?;
        a.add_imm64(10, 10, 1)?;
        a.add_imm64(8, 8, 1)?;
        a.b(post)?;
        a.bind(posted)?;
    }
    a.dsb_sy();
    a.mov_imm64(4, 63)?;
    a.and_reg64(10, 10, 4)?;
    a.store(Width::Dword, 10, 9, 0x28)?;
    a.mov_imm64(11, POLL_LIMIT)?;
    let poll = a.label();
    a.bind(poll)?;
    a.load(Width::Dword, 12, 9, 0x20)?;
    a.cmp_reg64(12, 10)?;
    a.b_cond(Condition::Eq, after_flush)?;
    a.sub_imm64(11, 11, 1)?;
    a.cmp_imm64(11, 0)?;
    a.b_cond(Condition::Ne, poll)?;
    a.b(timed_out)?;
    a.bind(after_flush)?;
    a.dsb_sy();
    a.mov_imm64(1, 0)?;
    a.cmp_reg64(0, 24)?;
    a.b_cond(Condition::Cc, next)?;
    a.bind(row_done)?;
    if direction != Direction::Scatter {
        let global = a.label();
        a.mov_imm64(2, LOCAL_WINDOW)?;
        a.cmp_reg64(23, 2)?;
        a.b_cond(Condition::Cs, global)?;
        a.mul_reg64(7, 24, if copy { 19 } else { 25 })?;
        lines(&mut a, 23, 7, DC_IVAC)?;
        a.bind(global)?;
    }
    a.b(done)?;

    // Core loop: one byte a step.
    a.bind(core)?;
    let (row, row_next) = (a.label(), a.label());
    a.mov_imm64(0, 0)?;
    a.bind(row)?;
    a.cmp_reg64(0, 24)?;
    a.b_cond(Condition::Cs, done)?;
    a.mul_reg64(15, 0, if copy { 19 } else { 25 })?;
    a.add_reg64(15, 23, 15)?;
    let (copy_row, zero_row) = (a.label(), a.label());
    if direction == Direction::Fill {
        a.mov_reg64(14, 21)?;
    } else if copy {
        a.mul_reg64(14, 0, 22)?;
        a.add_reg64(14, 21, 14)?;
    } else {
        ldrsw_index(&mut a, 12, 22, 0);
        branch_negative(&mut a, 12, zero_row)?;
        a.mul_reg64(14, 12, 25)?;
        a.add_reg64(14, 21, 14)?;
    }
    a.bind(copy_row)?;
    let (byte, bytes_done) = (a.label(), a.label());
    match direction {
        Direction::Gather | Direction::Fill | Direction::Copy => {
            a.mov_reg64(17, 14)?;
            a.mov_reg64(18, 15)?;
        }
        Direction::Scatter => {
            a.mov_reg64(17, 15)?;
            a.mov_reg64(18, 14)?;
        }
    }
    a.mov_reg64(16, 25)?;
    a.bind(byte)?;
    a.cmp_imm64(16, 0)?;
    a.b_cond(Condition::Eq, bytes_done)?;
    a.load(Width::Byte, 3, 17, 0)?;
    a.store(Width::Byte, 3, 18, 0)?;
    a.add_imm64(17, 17, 1)?;
    a.add_imm64(18, 18, 1)?;
    a.sub_imm64(16, 16, 1)?;
    a.b(byte)?;
    a.bind(bytes_done)?;
    a.b(row_next)?;
    a.bind(zero_row)?;
    if direction == Direction::Gather {
        let (store, stored) = (a.label(), a.label());
        a.mov_reg64(16, 25)?;
        a.bind(store)?;
        a.cmp_imm64(16, 0)?;
        a.b_cond(Condition::Eq, stored)?;
        a.store(Width::Byte, 31, 15, 0)?;
        a.add_imm64(15, 15, 1)?;
        a.sub_imm64(16, 16, 1)?;
        a.b(store)?;
        a.bind(stored)?;
    }
    a.bind(row_next)?;
    a.add_imm64(0, 0, 1)?;
    a.b(row)?;

    a.bind(timed_out)?;
    a.mov_imm64(0, TIMEOUT_STATUS)?;
    a.b(finished)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(finished)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(frame)?;
    a.ret(30)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// Leaf lowering of the table gathers, table scatters, row fills and
/// strided row copies of each marked closure, selected by structure.
pub(crate) struct RowLeaves;

impl LeafLowering for RowLeaves {
    fn name(&self) -> &str {
        "source table rows"
    }

    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String> {
        use crate::compiler::native_codegen::{Composite, composite};
        let mut bodies = Vec::new();
        for &record in context.closure {
            let table = RowArguments {
                first: 0,
                slots: 1,
                second: 2,
                count: 3,
                row_bytes: 4,
                stride: 0,
            };
            let (direction, arguments) = match composite(context.image, record)
            {
                Some(Composite::Gather) => (Direction::Gather, table),
                Some(Composite::Scatter) => (Direction::Scatter, table),
                Some(Composite::Fill) => (
                    Direction::Fill,
                    RowArguments {
                        first: 0,
                        slots: 0,
                        second: 1,
                        count: 3,
                        row_bytes: 2,
                        stride: 0,
                    },
                ),
                Some(Composite::Copy) => (
                    Direction::Copy,
                    RowArguments {
                        first: 0,
                        slots: 1,
                        second: 2,
                        count: 5,
                        row_bytes: 4,
                        stride: 3,
                    },
                ),
                _ => continue,
            };
            // Gathers and fills write disjoint rows on the four engines of
            // the fused group; scatters keep source order on the lead engine.
            let pes = if direction == Direction::Scatter {
                1
            } else {
                4
            };
            let task = emit(arguments, direction, pes)?;
            bodies.push(LeafBody {
                record,
                task,
                native_stack_bytes: frame(pes) as usize,
            });
        }
        Ok(LeafLowered {
            bodies,
            workspace_bytes: 0,
        })
    }
}
