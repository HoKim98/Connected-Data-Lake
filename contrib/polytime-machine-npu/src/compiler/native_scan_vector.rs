//! The filtered product sum of the TPC-H Q6 scan ([`crate::compiler::native_scan::q6`])
//! on the vector unit of the PE that serves the linear class.
//!
//! The body enters where [`crate::compiler::native_scan::emit`] enters: the guest
//! registers R0..R9 at X19 (ship dates, their count, discounts, their count,
//! quantities, their count, prices, their count, the bounds and the total),
//! the guest block at X20 through the write-back alias and the page log at
//! X23. A pass DMA-stages `64 × R` rows of the four columns into the 64
//! slices of the PE, `R` rows a slice, and the Mains of [`stages`] reduce them
//! to two words a lane:
//!
//! - every column check is one 32-bit ring compare `(x - a) mod 2^32 < len`:
//!   the ship date compare is the scan's own, and for values in `[0, 2^31)`
//!   the discount and quantity compares equal the scan's 64-bit ones;
//! - the masks select the rows, each product `price × discount` stays below
//!   2^31, and each lane adds its products mod 2^32 and their high halves
//!   `product >> 16` exactly;
//! - the per-lane unsigned maxima of the three 64-bit columns tell whether
//!   the pass lies in that narrow domain: zero high words, low words below
//!   2^31, and the largest discount times the largest price below 2^31.
//!
//! The core rebuilds each lane's exact sum `2^16·H + ((W - 2^16·H) mod 2^32)`,
//! adds a narrow pass's sum to the `i128` total and its overflow flag, and
//! runs the scalar scan over a pass outside the narrow domain and over the
//! rows past the last whole pass. Pass sums are non-negative, so adding them
//! in pass order sets the overflow flag where the scan's row order sets it.
//! The total's granules enter the page log.

use polytime_machine_host::raw::PAGE_LOG_REGISTER;

use crate::compiler::{device::{NativeDeviceTask, sram_page_table},
    isa::{Condition, MainSfrImage, RngdAssembler, TucCommand, TucOperand, Width}, native_core::three};

/// SCM scratch of the body: the task ABI's Normal write-back window below
/// the incoming task stack, which the linear launcher leaves to its body.
const SCM: u64 = 0x31_4000;
const SCM_PAGES: u64 = SCM;
/// What the scratch holds between calls: the stamp of its templates, the
/// rows a slice their counts name, and the call constants in their fields.
const SCM_STATE: u64 = SCM + 0xc0;
const SCM_DESCRIPTORS: u64 = SCM + 0x100;
const SCM_MAINS: u64 = SCM + 0x1000;
/// Byte step between two Main images in the scratch.
const MAIN_STEP: u64 = 1344;

/// Rows of one column block a slice takes in a pass, at most.
pub const MAX_ROWS: u64 = 2048;
/// A pass's rows a slice: a multiple of this, so that each alternating run
/// holds whole chunks and each date block whole 32-byte flits.
const GRAIN: u64 = if 4 * CHUNK as u64 > 8 { 4 * CHUNK as u64 } else { 8 };
const SLICES: u64 = 64;
const SLICE_WINDOW: u64 = 0x1000_0000;
const SLICE_STRIDE: u64 = 0x40_0000;
const EMPTY_SLOT: u64 = 0xffff_ffff;

// Slice SRAM, for `MAX_ROWS` rows a slice.
const S_DATES: u32 = 0x0_0000;
const S_DISCOUNTS: u32 = 0x0_2000;
const S_QUANTITIES: u32 = 0x0_6000;
const S_PRICES: u32 = 0x0_a000;
const S_DATE_SHIFT: u32 = 0x0_e000;
const S_DATE_MASK: u32 = 0x1_0000;
const S_DATE_WIDE: u32 = 0x1_2000;
const S_DISCOUNT_SHIFT: u32 = 0x1_6000;
const S_DISCOUNT_MASK: u32 = 0x1_a000;
const S_QUANTITY_SHIFT: u32 = 0x1_e000;
const S_QUANTITY_MASK: u32 = 0x2_2000;
const S_MASK: u32 = 0x2_6000;
const S_MASK2: u32 = 0x2_a000;
const S_SELECTED: u32 = 0x2_e000;
const S_PRODUCT: u32 = 0x3_2000;
/// Result flits of a slice: product sums mod 2^32, high-half sums, and the
/// unsigned maxima of the discounts, quantities and prices (sign-flipped).
const S_RESULTS: u32 = 0x3_6000;
const RESULT_BYTES: u64 = 160;
/// Result bytes of one slice in the frame.
const RESULT_STRIDE: u64 = 256;

/// The second input set: the next pass's columns arrive there while the
/// Mains read the current pass's.
const SET_STRIDE: u32 = 0x4_0000;

/// The four columns: argument slot of the base, row bytes, slice SRAM.
const COLUMNS: [(u32, u64, u32); 4] =
    [(0, 4, S_DATES), (2, 8, S_DISCOUNTS), (4, 8, S_QUANTITIES), (6, 8, S_PRICES)];

/// Mode word of a vector unit: operation, operand selector, always.
const fn always(op: u64, arg: u64) -> u64 { 0xf000_0100 | arg << 4 | op }

// Unit offsets of the Main image.
const LOGIC_AND: usize = 0x258;
const LOGIC_XOR: usize = 0x288;
const FXP_ADD: usize = 0x2d8;
const FXP_MUL: usize = 0x308;
const FXP_RSHIFT: usize = 0x320;

// Operation codes.
const ADD_WRAP: u64 = 2;
const SUB_SAT: u64 = 4;
const SHIFT: u64 = 1;
const LOGIC_OP: u64 = 1;
const MUL: u64 = 2;
const INT_ADD: u32 = 0;
const INT_MAX: u32 = 1;
/// Alternating-run chunk: flits of one run before the other's.
const CHUNK: u16 = 16;

/// Route word: each unit of `chain` takes the previous one's output, the
/// first takes the cluster input `io`, the output nibble takes the last.
fn route(chain: &[usize], io: u32, out: usize) -> u32 {
    let mut word = 0;
    let mut previous = io;
    for &unit in chain {
        word |= previous << (4 * unit);
        previous = unit as u32 + 1;
    }
    word | previous << (4 * out)
}

fn unit(main: &mut MainSfrImage, at: usize, mode: u64, scalar: u32) -> Result<(), String> {
    main.set_u32(at, mode as u32)?;
    main.set_u32(at + 4, (mode >> 32) as u32)?;
    main.set_u32(at + 8, scalar)
}

/// One Main of a pass.
struct Stage {
    main: MainSfrImage,
    /// `(offset, bytes, shift)`: the field holds `R >> shift`.
    counts: Vec<(usize, u8, u8)>,
    /// `(offset, constant)`: the u32 field holds the call constant.
    scalars: Vec<(usize, u8)>,
    branch: Option<u64>,
}

/// A route-10 Main over 32-byte flits of the run at `source` committed as
/// 32-byte flits at `target`; `shift` turns `R` into the flit count.
fn flits(source: u32, target: u32, shift: u8) -> Result<Stage, String> {
    let mut m = MainSfrImage::zeroed();
    m.set_u32(0x0c, 0x80)?;
    for offset in 0x10..0x18 { m.set_u8(offset, 0xff)?; }
    for axis in 0..8 {
        m.set_u16(0x20 + 2 * axis, 1)?;
        m.set_u16(0x110 + 2 * axis, 1)?;
    }
    m.set_u32(0x18, source)?;
    m.set_u8(0x1c, 32)?;
    m.set_i32(0x30, 32)?;
    m.set_i32(0x34, 32)?;
    m.set_u16(0x54, 8)?;
    m.set_u8(0x59, 8)?;
    m.set_u8(0x5c, 1)?;
    m.set_u8(0x80, 10)?;
    m.set_u32(0x108, target)?;
    m.set_u8(0x10c, 32)?;
    m.set_u8(0x10d, 32)?;
    m.set_i32(0x120, 32)?;
    for offset in 0x140..0x160 { m.set_u8(offset, 0xff)?; }
    m.set_u16(0x160, 0x1005)?;
    m.set_u8(0x164, 0xff)?;
    m.set_u32(0x1c8, 0x0005_0000)?;
    m.set_u32(0x250, 0x0060_0000)?;
    m.set_u32(0x2d0, 0x0005_0000)?;
    m.set_u32(0x338, 0x0060_0000)?;
    m.set_u8(0x3f2, 1)?;
    m.set_u8(0x3f3, 1)?;
    m.set_u32(0x3f8, 0x4000)?;
    Ok(Stage { main: m, counts: vec![(0x22, 2, shift), (0x50, 4, shift), (0x110, 2, shift)], scalars: Vec::new(),
        branch: None })
}

/// [`flits`] whose flits reduce, per lane and in order, into one committed
/// flit at `target`: `op` names the row operation, `seed` its start value.
fn reduced(source: u32, target: u32, shift: u8, op: u32, seed: u32) -> Result<Stage, String> {
    let mut stage = flits(source, target, shift)?;
    let m = &mut stage.main;
    m.set_u16(0x110, 1)?;
    m.set_u32(0x3b0, 0x0105 | op << 16 | op << 20)?;
    m.set_u32(0x3b8, seed)?;
    m.set_u32(0x3bc, seed)?;
    for axis in 0..8 { m.set_u16(0x3c0 + 2 * axis, 1)?; }
    m.set_u16(0x3c0, 2)?;
    m.set_u8(0x3d0, 1)?;
    // Flit count, accumulation steps (bytes 3..4 of the reduce word) and the
    // accumulator axis of the steps.
    stage.counts = vec![(0x22, 2, shift), (0x50, 4, shift), (0x3b3, 2, shift), (0x3c2, 2, shift)];
    Ok(stage)
}

/// Alternating 16-flit chunks of the runs at `first` and `second`, `R >>
/// shift` flits each: the first run's chunk writes the register file of the
/// unit `module`, the second run's chunk reads it beside its own flit, and
/// the second run's results commit at `target`.
fn paired(first: u32, second: u32, target: u32, shift: u8, module: u8) -> Result<Stage, String> {
    let mut stage = flits(first, target, shift)?;
    let chunk_shift = CHUNK.trailing_zeros() as u8;
    let m = &mut stage.main;
    m.set_u16(0x22, CHUNK)?;
    m.set_u16(0x24, 2)?;
    m.set_i32(0x38, second as i32 - first as i32)?;
    m.set_i32(0x3c, 32 * i32::from(CHUNK))?;
    m.set_u16(0x1c0, 0x8821)?;
    let branch = 0x0000_0002 | u64::from(CHUNK) << 24;
    m.set_u32(0x230, branch as u32)?;
    m.set_u16(0x24e, 0x8002)?;
    m.set_u8(0x44c, module)?;
    m.set_u8(0x44d, module)?;
    m.set_u8(0x454, 0x23)?;
    m.set_u8(0x455, 0x02)?;
    for indexer in [0x4e8_usize, 0x508] {
        for axis in 0..8 { m.set_u16(indexer + 2 * axis, 1)?; }
        m.set_u16(indexer, CHUNK)?;
        m.set_u16(indexer + 16, 32)?;
    }
    stage.counts = vec![(0x26, 2, shift + chunk_shift), (0x50, 4, shift - 1), (0x110, 2, shift),
        (0x4ea, 2, shift + chunk_shift), (0x50a, 2, shift + chunk_shift)];
    stage.branch = Some(branch);
    Ok(stage)
}

/// The constant slots of a call: the ring compare's shift and limit of the
/// ship dates, discounts and quantities.
const C_DATE: u8 = 0;
const C_DISCOUNT: u8 = 2;
const C_QUANTITY: u8 = 4;

/// The ring shift of a column: `y = x + c` (mod 2^32) maps the ring
/// interval's start to `i32::MIN`.
fn ring_shift(source: u32, target: u32, shift: u8, constant: u8) -> Result<Stage, String> {
    let mut stage = flits(source, target, shift)?;
    stage.main.set_u32(0x2d0, route(&[0], 5, 4))?;
    unit(&mut stage.main, FXP_ADD, always(ADD_WRAP, 0), 0)?;
    stage.scalars.push((FXP_ADD + 8, constant));
    Ok(stage)
}

/// The ring mask of shifted words: `-1` where `y < c` (signed), else 0:
/// the saturating difference keeps the sign, the arithmetic shift spreads it.
fn ring_mask(source: u32, target: u32, shift: u8, constant: u8) -> Result<Stage, String> {
    let mut stage = flits(source, target, shift)?;
    stage.main.set_u32(0x2d0, route(&[0, 3], 5, 4))?;
    unit(&mut stage.main, FXP_ADD, always(SUB_SAT, 0), 0)?;
    unit(&mut stage.main, FXP_RSHIFT, always(SHIFT, 0), 31)?;
    stage.scalars.push((FXP_ADD + 8, constant));
    Ok(stage)
}

/// Lane-wise `first AND second` of two runs of `R >> shift` flits.
fn and(first: u32, second: u32, target: u32, shift: u8) -> Result<Stage, String> {
    let mut stage = paired(first, second, target, shift, 1)?;
    stage.main.set_u32(0x250, route(&[0], 6, 5))?;
    unit(&mut stage.main, LOGIC_AND, 0x0088_0000_0002_0020 | LOGIC_OP, 0)?;
    Ok(stage)
}

/// The Mains of one pass over input set `set`, in order.
fn stages(set: u32) -> Result<Vec<Stage>, String> {
    // Shifts that turn R rows into flit counts.
    const DATE_FLITS: u8 = 3;
    const WIDE_FLITS: u8 = 2;
    let [dates, discounts, quantities, prices] = COLUMNS.map(|(_, _, sram)| sram + set * SET_STRIDE);
    let mut stages = vec![
        // Ship dates: y = date - a + 2^31 (mod 2^32), mask = -(y < len - 2^31).
        ring_shift(dates, S_DATE_SHIFT, DATE_FLITS, C_DATE)?,
        ring_mask(S_DATE_SHIFT, S_DATE_MASK, DATE_FLITS, C_DATE + 1)?,
    ];
    // Each date mask word becomes the two words of its row's 64-bit lanes.
    let mut wide = flits(S_DATE_MASK, S_DATE_WIDE, WIDE_FLITS)?;
    wide.main.set_u32(0x0c, 0x0005_0080)?;
    wide.main.set_u8(0x1c, 16)?;
    wide.main.set_i32(0x30, 16)?;
    wide.main.set_i32(0x34, 16)?;
    wide.main.set_u16(0x54, 4)?;
    stages.push(wide);
    stages.extend([
        ring_shift(discounts, S_DISCOUNT_SHIFT, WIDE_FLITS, C_DISCOUNT)?,
        ring_mask(S_DISCOUNT_SHIFT, S_DISCOUNT_MASK, WIDE_FLITS, C_DISCOUNT + 1)?,
        ring_shift(quantities, S_QUANTITY_SHIFT, WIDE_FLITS, C_QUANTITY)?,
        ring_mask(S_QUANTITY_SHIFT, S_QUANTITY_MASK, WIDE_FLITS, C_QUANTITY + 1)?,
        and(S_DATE_WIDE, S_DISCOUNT_MASK, S_MASK, WIDE_FLITS)?,
        and(S_MASK, S_QUANTITY_MASK, S_MASK2, WIDE_FLITS)?,
        and(S_MASK2, discounts, S_SELECTED, WIDE_FLITS)?,
    ]);
    // Products of the selected discounts and the prices; the narrow domain
    // keeps each below 2^31.
    let mut product = paired(S_SELECTED, prices, S_PRODUCT, WIDE_FLITS, 8)?;
    product.main.set_u32(0x2d0, route(&[2], 5, 4))?;
    unit(&mut product.main, FXP_MUL, 0x0088_0000_0002_0020 | MUL, 0)?;
    stages.push(product);
    // Per lane: the products mod 2^32, and their high halves exactly.
    stages.push(reduced(S_PRODUCT, S_RESULTS, WIDE_FLITS, INT_ADD, 0)?);
    let mut high = reduced(S_PRODUCT, S_RESULTS + 32, WIDE_FLITS, INT_ADD, 0)?;
    high.main.set_u32(0x2d0, route(&[3], 5, 4))?;
    unit(&mut high.main, FXP_RSHIFT, always(SHIFT, 0), 16)?;
    stages.push(high);
    // Unsigned maxima of the 64-bit columns: sign-flipped, then signed.
    for (index, source) in [discounts, quantities, prices].into_iter().enumerate() {
        let mut maximum = reduced(source, S_RESULTS + 64 + 32 * index as u32, WIDE_FLITS, INT_MAX, 0x8000_0000)?;
        maximum.main.set_u32(0x250, route(&[2], 6, 5))?;
        unit(&mut maximum.main, LOGIC_XOR, always(LOGIC_OP, 0), 0x8000_0000)?;
        stages.push(maximum);
    }
    Ok(stages)
}

/// The Main templates of both input sets back to back at `MAIN_STEP`, and
/// the patch tables: `(SCM address u32, bytes u8, kind u8, shift or
/// constant u8, set u8)`; kind 0 stores `R >> shift`, kind 1 the call
/// constant.
fn templates(sets: &[Vec<Stage>]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    let mut images = Vec::new();
    let mut counts = Vec::new();
    let mut scalars = Vec::new();
    for (set, stages) in sets.iter().enumerate() {
        for (index, stage) in stages.iter().enumerate() {
            let ordinal = set * stages.len() + index;
            let at = SCM_MAINS + MAIN_STEP * ordinal as u64;
            images.extend_from_slice(stage.main.bytes());
            images.resize(MAIN_STEP as usize * (ordinal + 1), 0);
            for &(offset, bytes, shift) in &stage.counts {
                counts.extend_from_slice(&((at + offset as u64) as u32).to_le_bytes());
                counts.extend_from_slice(&[bytes, 0, shift, set as u8]);
            }
            for &(offset, constant) in &stage.scalars {
                scalars.extend_from_slice(&((at + offset as u64) as u32).to_le_bytes());
                scalars.extend_from_slice(&[4, 1, constant, set as u8]);
            }
        }
    }
    Ok((images, counts, scalars))
}

// Frame of the body (native stack, write-back alias).
const SAVED: u32 = 96;
const L_ROWS: u32 = SAVED;
const L_DONE: u32 = SAVED + 8;
const L_R: u32 = SAVED + 16;
/// The rows a slice each input set's counts name.
const L_PATCHED: u32 = SAVED + 24;
const L_BASE: u32 = SAVED + 40;
const L_TOTAL: u32 = SAVED + 48;
const L_LOW: u32 = SAVED + 56;
const L_HIGH: u32 = SAVED + 64;
const L_OVERFLOW: u32 = SAVED + 72;
const L_START: u32 = SAVED + 80;
const L_DAYS: u32 = SAVED + 88;
const L_DISCOUNT_LOW: u32 = SAVED + 96;
const L_SPAN: u32 = SAVED + 104;
const L_LIMIT: u32 = SAVED + 112;
const L_RESULTS: u32 = SAVED + 120;
const L_RESULTS_PA: u32 = SAVED + 128;
/// Column bases (guest offsets), then the call constants (u32 each).
const L_COLUMNS: u32 = SAVED + 136;
const L_CONSTANTS: u32 = SAVED + 168;
/// Nonzero while the scratch holds Main bytes its caches have not cleaned.
const L_DIRTY: u32 = SAVED + 192;
/// The input set of the current pass, and the next pass's start and rows.
const L_SET: u32 = SAVED + 200;
const L_NEXT_DONE: u32 = SAVED + 208;
const L_NEXT_R: u32 = SAVED + 216;
const LOCALS_END: u32 = SAVED + 224;
const FRAME: u32 = LOCALS_END + 256 + (SLICES * RESULT_STRIDE) as u32;
/// Native stack of the body.
pub const STACK_BYTES: usize = FRAME as usize + 16;

/// `X{dst} = PA` of the write-back VA in X{va}: `at s1e1r` and `par_el1`.
fn physical(a: &mut RngdAssembler, dst: u8, va: u8, scratch: u8) -> Result<(), String> {
    a.emit_word(0xd508_7800 | u32::from(va)); // at s1e1r, x{va}
    a.emit_word(0xd503_3fdf); // isb
    a.emit_word(0xd538_7400 | u32::from(dst)); // mrs x{dst}, par_el1
    a.mov_imm64(scratch, 0x0000_ffff_ffff_f000)?;
    a.and_reg64(dst, dst, scratch)?;
    a.mov_imm64(scratch, 0xfff)?;
    a.and_reg64(scratch, va, scratch)?;
    a.orr_reg64(dst, dst, scratch)
}

/// A data-cache operation `op` (a `dc` word without its register) over
/// `[X{at}, X{at} + X{bytes})`. Uses X8..X11.
fn cache_range(a: &mut RngdAssembler, op: u32, at: u8, bytes: u8) -> Result<(), String> {
    a.emit_word(0xd53b_002a); // mrs x10, ctr_el0
    a.lsr_imm64(10, 10, 16)?;
    a.mov_imm64(11, 15)?;
    a.and_reg64(10, 10, 11)?;
    a.mov_imm64(11, 4)?;
    a.emit_word(0x9aca_216a); // lslv x10, x11, x10
    a.sub_imm64(11, 10, 1)?;
    a.mov_imm64(8, u64::MAX)?;
    a.eor_reg64(11, 11, 8)?;
    a.and_reg64(8, at, 11)?;
    a.add_reg64(9, at, bytes)?;
    let (next, done) = (a.label(), a.label());
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(8, 9)?;
    a.b_cond(Condition::Cs, done)?;
    a.emit_word(op | 8);
    a.add_reg64(8, 8, 10)?;
    a.b(next)?;
    a.bind(done)?;
    a.dsb_sy();
    Ok(())
}

const DC_CVAC: u32 = 0xd50b_7a20;
const DC_IVAC: u32 = 0xd508_7620;
const DC_CIVAC: u32 = 0xd50b_7e20;

/// The scalar scan over rows `[X0, X1)`, added to the frame's total. Uses
/// X0..X17 and X24..X26.
fn scalar_rows(a: &mut RngdAssembler) -> Result<(), String> {
    let (next, skip, done) = (a.label(), a.label(), a.label());
    for (register, slot) in [(9_u8, 0_u32), (10, 1), (11, 2), (12, 3)] {
        a.load(Width::Dword, register, 31, L_COLUMNS + 8 * slot)?;
        a.add_reg64(register, 20, register)?;
    }
    a.load(Width::Dword, 13, 31, L_START)?;
    a.load(Width::Dword, 14, 31, L_DAYS)?;
    a.load(Width::Dword, 15, 31, L_DISCOUNT_LOW)?;
    a.load(Width::Dword, 16, 31, L_SPAN)?;
    a.load(Width::Dword, 17, 31, L_LIMIT)?;
    a.load(Width::Dword, 24, 31, L_LOW)?;
    a.load(Width::Dword, 25, 31, L_HIGH)?;
    a.load(Width::Dword, 26, 31, L_OVERFLOW)?;
    a.bind(next)?;
    a.cmp_reg64(0, 1)?;
    a.b_cond(Condition::Cs, done)?;
    a.emit_word(three(0xb860_7800, 2, 9, 0)); // ldr w2, [dates, x0, lsl #2]
    a.emit_word(three(0x4b00_0000, 2, 2, 13)); // sub w2, w2, w_start
    a.emit_word(three(0x6b00_001f, 0, 2, 14)); // cmp w2, w_days
    a.b_cond(Condition::Cs, skip)?;
    a.emit_word(three(0xf860_7800, 3, 10, 0)); // ldr x3, [discounts, x0, lsl #3]
    a.emit_word(three(0xcb00_0000, 4, 3, 15)); // sub x4, x3, low
    a.emit_word(three(0xeb00_001f, 0, 4, 16)); // cmp x4, span
    a.b_cond(Condition::Hi, skip)?;
    a.emit_word(three(0xf860_7800, 4, 11, 0)); // ldr x4, [quantities, x0, lsl #3]
    a.emit_word(three(0xeb00_001f, 0, 4, 17)); // cmp x4, limit
    a.b_cond(Condition::Ge, skip)?;
    a.emit_word(three(0xf860_7800, 4, 12, 0)); // ldr x4, [prices, x0, lsl #3]
    a.emit_word(three(0x9b00_7c00, 5, 4, 3)); // mul x5, x4, x3
    a.emit_word(three(0x9b40_7c00, 4, 4, 3)); // smulh x4, x4, x3
    a.emit_word(three(0xab00_0000, 24, 24, 5)); // adds low, low, x5
    a.emit_word(three(0xba00_0000, 25, 25, 4)); // adcs high, high, x4
    a.emit_word(0x9a9f_77e0 | 5); // cset x5, vs
    a.orr_reg64(26, 26, 5)?;
    a.bind(skip)?;
    a.add_imm64(0, 0, 1)?;
    a.b(next)?;
    a.bind(done)?;
    a.store(Width::Dword, 24, 31, L_LOW)?;
    a.store(Width::Dword, 25, 31, L_HIGH)?;
    a.store(Width::Dword, 26, 31, L_OVERFLOW)
}

/// `X{dst} = min(X{dst}, X{bound})` (unsigned).
fn umin(a: &mut RngdAssembler, dst: u8, bound: u8) -> Result<(), String> {
    a.cmp_reg64(dst, bound)?;
    a.csel64(dst, dst, bound, Condition::Cc)
}

/// The ring compare of the discounts in `[0, 2^31)`: the set of `x` with
/// `(x - low) mod 2^64 <= span` as `(a, len)`, `x - a mod 2^32 < len`.
/// X4 = low, X5 = span on entry; X2 = a, X3 = len on exit. Uses X6, X7.
fn discount_ring(a: &mut RngdAssembler) -> Result<(), String> {
    let (all, wrapped, set, low_high, joined, empty) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    a.mov_imm64(6, u64::MAX)?;
    a.cmp_reg64(5, 6)?;
    a.b_cond(Condition::Eq, all)?;
    a.mov_imm64(6, 0x7fff_ffff)?;
    a.emit_word(three(0xab00_0000, 7, 4, 5)); // adds x7, low, span: the end
    a.b_cond(Condition::Cs, wrapped)?;
    // [low, end] in the u64 order.
    a.cmp_reg64(4, 6)?;
    a.b_cond(Condition::Hi, empty)?;
    a.mov_reg64(2, 4)?;
    umin(a, 7, 6)?;
    a.sub_reg64(3, 7, 4)?;
    a.add_imm64(3, 3, 1)?;
    a.b(set)?;
    // [low, 2^64) and [0, end].
    a.bind(wrapped)?;
    umin(a, 7, 6)?;
    a.cmp_reg64(4, 6)?;
    a.b_cond(Condition::Ls, low_high)?;
    a.mov_imm64(2, 0)?;
    a.add_imm64(3, 7, 1)?;
    a.b(set)?;
    a.bind(low_high)?;
    a.add_imm64(3, 7, 1)?;
    a.cmp_reg64(3, 4)?;
    a.b_cond(Condition::Cs, joined)?;
    // From low through 2^32 and around to end.
    a.mov_reg64(2, 4)?;
    a.mov_imm64(6, 1 << 32)?;
    a.sub_reg64(6, 6, 4)?;
    a.add_reg64(3, 3, 6)?;
    a.b(set)?;
    a.bind(joined)?;
    a.bind(all)?;
    a.mov_imm64(2, 0)?;
    a.mov_imm64(3, 1 << 31)?;
    a.b(set)?;
    a.bind(empty)?;
    a.mov_imm64(2, 0)?;
    a.mov_imm64(3, 0)?;
    a.bind(set)
}

/// Store the ring constants of `(a, len)` in X2, X3 at constant `slot`:
/// the shift `2^31 - a` and the limit `len - 2^31` (mod 2^32). Uses X6.
fn ring_constants(a: &mut RngdAssembler, slot: u8) -> Result<(), String> {
    a.mov_imm64(6, 0x8000_0000)?;
    a.emit_word(three(0x4b00_0000, 2, 6, 2)); // sub w2, w6, w2
    a.emit_word(three(0x4a00_0000, 3, 3, 6)); // eor w3, w3, w6
    a.store(Width::Word, 2, 31, L_CONSTANTS + 4 * u32::from(slot))?;
    a.store(Width::Word, 3, 31, L_CONSTANTS + 4 * (u32::from(slot) + 1))
}

/// The TUC command list of one pass over input set `set`: the SRAM page
/// table, with `prefetch` the next pass's columns into the other set (tags
/// 6..9) beside the Mains, then the result flits (tag 5); with `inputs` the
/// set's own columns first (tags 1..4). Each batch holds at most 60 commands.
fn pass_batches(stages: usize, set: usize, inputs: bool, prefetch: bool, branches: &[Option<u64>])
    -> Result<Vec<Vec<(TucCommand, [TucOperand; 4])>>, String>
{
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let load = TucCommand::registers(4, [0; 4], false)?;
    let write = TucCommand::registers(2, [0, 1, 0, 0], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let slot = |index: u64, tag: u64| [imm((SCM_DESCRIPTORS + 256 * index) | tag << 40), imm(EMPTY_SLOT),
        imm(EMPTY_SLOT), imm(EMPTY_SLOT)];
    let columns = COLUMNS.len() as u64;
    let mut commands = vec![
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (load, [imm(0x00ff_0200_1000_0000 | SCM_PAGES), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
    ];
    if inputs {
        for column in 0..columns { commands.push((dma, slot(set as u64 * columns + column, column + 1))); }
        for tag in 1..=columns as u16 { commands.push((TucCommand::wait(false, 1, tag), empty)); }
    }
    if prefetch {
        let other = 1 - set as u64;
        for column in 0..columns { commands.push((dma, slot(other * columns + column, column + 6))); }
    }
    for index in 0..stages {
        let ordinal = set * stages + index;
        commands.push((load, [imm(0x00ff_1000_a500_0000 | (SCM_MAINS + MAIN_STEP * ordinal as u64)), imm(0),
            imm(0), imm(0)]));
        if let Some(word) = branches[index] {
            commands.push((write, [imm(word), imm(0x0000_0008_00ff_1230), imm(0), imm(0)]));
        }
        commands.extend([(TucCommand::execute(false, 0, 0x2b), empty), (TucCommand::wait(false, 0, 0), empty)]);
    }
    commands.extend([(dma, slot(2 * columns, 5)), (TucCommand::wait(false, 1, 5), empty)]);
    if prefetch {
        for tag in 6..6 + columns as u16 { commands.push((TucCommand::wait(false, 1, tag), empty)); }
    }
    Ok(commands.chunks(60).map(<[_]>::to_vec).collect())
}

/// The rows a slice of the pass starting at row X2: `min((rows - X2) / 64,
/// MAX_ROWS)` down to a multiple of [`GRAIN`], into X3. Uses X1, X4.
fn pass_rows(a: &mut RngdAssembler) -> Result<(), String> {
    a.load(Width::Dword, 1, 31, L_ROWS)?;
    a.sub_reg64(3, 1, 2)?;
    a.lsr_imm64(3, 3, 6)?;
    a.mov_imm64(4, MAX_ROWS)?;
    umin(a, 3, 4)?;
    a.mov_imm64(4, !(GRAIN - 1))?;
    a.and_reg64(3, 3, 4)
}

/// The input descriptors of set X0 for the pass of X3 rows a slice from row
/// X2: each column's `64 · R` rows, one fragment of `4R` bytes a 4-byte
/// column, two an 8-byte column. Uses X1, X5..X7, X22.
fn input_descriptors(a: &mut RngdAssembler) -> Result<(), String> {
    a.load(Width::Dword, 5, 31, L_BASE)?;
    for (index, &(_, width, sram)) in COLUMNS.iter().enumerate() {
        // X22 = the set's descriptor of this column.
        a.mov_imm64(22, 256 * COLUMNS.len() as u64)?;
        a.mul_reg64(22, 22, 0)?;
        a.mov_imm64(1, SCM_DESCRIPTORS + 256 * index as u64)?;
        a.add_reg64(22, 22, 1)?;
        for offset in (0..256_u32).step_by(8) { a.store(Width::Dword, 31, 22, offset)?; }
        a.load(Width::Dword, 1, 31, L_COLUMNS + 8 * index as u32)?;
        a.add_reg64(1, 1, 5)?;
        a.lsl_imm64(6, 2, width.trailing_zeros() as u8)?;
        a.add_reg64(1, 1, 6)?;
        a.store(Width::Dword, 1, 22, 0x10)?;
        a.mov_imm64(1, u64::from(SET_STRIDE))?;
        a.mul_reg64(1, 1, 0)?;
        a.mov_imm64(6, SLICE_WINDOW + u64::from(sram))?;
        a.add_reg64(1, 1, 6)?;
        a.store(Width::Dword, 1, 22, 0x18)?;
        a.mov_imm64(1, 1)?;
        a.mov_imm64(6, width / 4)?;
        a.mov_imm64(7, SLICES)?;
        for base in [0x20_u32, 0x50] {
            for axis in 0..8 {
                let register = match axis { 1 => 6, 2 => 7, _ => 1 };
                a.store(Width::Half, register, 22, base + 2 * axis)?;
            }
        }
        a.lsl_imm64(6, 3, 2)?;
        a.lsl_imm64(7, 3, width.trailing_zeros() as u8)?;
        for base in [0x30_u32, 0x60] {
            a.store(Width::Word, 6, 22, base)?;
            a.store(Width::Word, 6, 22, base + 4)?;
        }
        a.store(Width::Word, 7, 22, 0x38)?;
        a.mov_imm64(1, SLICE_STRIDE)?;
        a.store(Width::Word, 1, 22, 0x68)?;
    }
    Ok(())
}

/// The counts of input set X0's Mains for X3 rows a slice, when they name
/// another count: the patch table at X{table} of `entries` entries. Uses
/// X1, X2, X4..X8.
fn patch_counts(a: &mut RngdAssembler, table: crate::compiler::isa::Label, entries: u64) -> Result<(), String> {
    let (next, half, word, stored, done) = (a.label(), a.label(), a.label(), a.label(), a.label());
    a.lsl_imm64(8, 0, 3)?;
    a.add_imm64(8, 8, L_PATCHED as u16)?;
    a.mov_sp(7)?;
    a.add_reg64(8, 7, 8)?;
    a.load(Width::Dword, 4, 8, 0)?;
    a.cmp_reg64(4, 3)?;
    a.b_cond(Condition::Eq, done)?;
    a.store(Width::Dword, 3, 8, 0)?;
    a.mov_imm64(4, SCM_STATE + 8)?;
    a.lsl_imm64(5, 0, 3)?;
    a.add_reg64(4, 4, 5)?;
    a.store(Width::Dword, 3, 4, 0)?;
    a.mov_imm64(4, 1)?;
    a.store(Width::Dword, 4, 31, L_DIRTY)?;
    a.adr(1, table)?;
    a.mov_imm64(2, entries)?;
    a.bind(next)?;
    zero_branch(a, 2, done)?;
    a.load(Width::Byte, 4, 1, 7)?;
    a.cmp_reg64(4, 0)?;
    a.b_cond(Condition::Ne, stored)?;
    a.load(Width::Word, 4, 1, 0)?;
    a.load(Width::Byte, 5, 1, 4)?;
    a.load(Width::Byte, 6, 1, 6)?;
    a.emit_word(three(0x9ac0_2400, 7, 3, 6)); // lsrv x7, x3, x6
    a.cmp_imm64(5, 2)?;
    a.b_cond(Condition::Eq, half)?;
    a.b_cond(Condition::Hi, word)?;
    a.store(Width::Byte, 7, 4, 0)?;
    a.b(stored)?;
    a.bind(half)?;
    a.store(Width::Half, 7, 4, 0)?;
    a.b(stored)?;
    a.bind(word)?;
    a.store(Width::Word, 7, 4, 0)?;
    a.bind(stored)?;
    a.add_imm64(1, 1, 8)?;
    a.sub_imm64(2, 2, 1)?;
    a.b(next)?;
    a.bind(done)
}

/// The scan body over guest memory at X20, its argument words in the guest
/// registers R0..R9 at X19, the page log at X23.
pub fn emit() -> Result<NativeDeviceTask, String> {
    let sets = [stages(0)?, stages(1)?];
    let count = sets[0].len();
    let branches = sets[0].iter().map(|stage| stage.branch).collect::<Vec<_>>();
    let (images, counts, scalars) = templates(&sets)?;
    let mut a = RngdAssembler::new();
    let skip = a.label();
    let (pass, tail, stalled, narrow_sum, next_pass, scalar_entry, descriptors_entry, patch_entry) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    a.b(skip)?;
    let page_data = a.append_data_aligned(&sram_page_table(), 16)?;
    let image_data = a.append_data_aligned(&images, 16)?;
    let count_data = a.append_data_aligned(&counts, 8)?;
    let scalar_data = a.append_data_aligned(&scalars, 8)?;
    a.bind(skip)?;
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    // Column bases, the shortest column's rows, the bounds and the total.
    for (index, &(slot, _, _)) in COLUMNS.iter().enumerate() {
        a.load(Width::Word, 1, 19, slot * 8)?;
        a.store(Width::Dword, 1, 31, L_COLUMNS + 8 * index as u32)?;
    }
    a.load(Width::Word, 1, 19, 8)?;
    for slot in [3_u32, 5, 7] {
        a.load(Width::Word, 2, 19, slot * 8)?;
        umin(&mut a, 1, 2)?;
    }
    a.store(Width::Dword, 1, 31, L_ROWS)?;
    a.load(Width::Word, 1, 19, 9 * 8)?;
    a.store(Width::Dword, 1, 31, L_TOTAL)?;
    a.load(Width::Word, 1, 19, 8 * 8)?;
    a.add_reg64(1, 20, 1)?;
    a.load(Width::Word, 2, 1, 0)?;
    a.load(Width::Word, 3, 1, 4)?;
    a.emit_word(three(0x4b00_0000, 3, 3, 2)); // sub w3, w_end, w_start
    a.store(Width::Dword, 2, 31, L_START)?;
    a.store(Width::Dword, 3, 31, L_DAYS)?;
    // Ship dates: the scan's own ring compare.
    ring_constants(&mut a, C_DATE)?;
    a.load(Width::Dword, 4, 1, 8)?;
    a.load(Width::Dword, 5, 1, 16)?;
    a.sub_reg64(5, 5, 4)?;
    a.store(Width::Dword, 4, 31, L_DISCOUNT_LOW)?;
    a.store(Width::Dword, 5, 31, L_SPAN)?;
    a.load(Width::Dword, 7, 1, 24)?;
    a.store(Width::Dword, 7, 31, L_LIMIT)?;
    discount_ring(&mut a)?;
    ring_constants(&mut a, C_DISCOUNT)?;
    // Quantities below the limit: [0, clamp(limit, 0, 2^31)).
    a.load(Width::Dword, 3, 31, L_LIMIT)?;
    a.mov_imm64(2, 0)?;
    a.cmp_reg64(3, 2)?;
    a.csel64(3, 3, 2, Condition::Gt)?;
    a.mov_imm64(6, 1 << 31)?;
    a.cmp_reg64(3, 6)?;
    a.csel64(3, 3, 6, Condition::Lt)?;
    ring_constants(&mut a, C_QUANTITY)?;
    for local in [L_LOW, L_HIGH, L_OVERFLOW, L_DONE, L_SET] { a.store(Width::Dword, 31, 31, local)?; }
    // Physical addresses: the guest block and the frame's result area.
    physical(&mut a, 1, 20, 2)?;
    a.store(Width::Dword, 1, 31, L_BASE)?;
    a.add_imm64(1, 31, (LOCALS_END + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, L_RESULTS)?;
    physical(&mut a, 2, 1, 3)?;
    a.store(Width::Dword, 2, 31, L_RESULTS_PA)?;
    a.mov_imm64(3, SLICES * RESULT_STRIDE)?;
    cache_range(&mut a, DC_CIVAC, 1, 3)?;
    // The page table and the Main templates enter the scratch once for this
    // text (its address and the templates' word sum name them); the call
    // constants enter their fields when they change.
    let stamp = images.chunks(8).fold(0_u64, |sum, word|
        sum.wrapping_add(u64::from_le_bytes(word.try_into().unwrap_or_default())));
    {
        let (held, same, written) = (a.label(), a.label(), a.label());
        a.mov_imm64(24, SCM_STATE)?;
        a.adr(25, image_data)?;
        a.mov_imm64(1, stamp)?;
        a.eor_reg64(25, 25, 1)?;
        a.load(Width::Dword, 1, 24, 0)?;
        a.cmp_reg64(1, 25)?;
        a.b_cond(Condition::Eq, held)?;
        a.adr(1, page_data)?;
        a.mov_imm64(2, SCM_PAGES)?;
        a.mov_imm64(3, 16)?;
        crate::compiler::native_core::copy_words(&mut a, 1, 2, 3, 4, [5, 6, 7, 8])?;
        a.adr(1, image_data)?;
        a.mov_imm64(2, SCM_MAINS)?;
        a.mov_imm64(3, images.len() as u64 / 8)?;
        crate::compiler::native_core::copy_words(&mut a, 1, 2, 3, 4, [5, 6, 7, 8])?;
        a.store(Width::Dword, 25, 24, 0)?;
        a.store(Width::Dword, 31, 24, 8)?;
        a.store(Width::Dword, 31, 24, 16)?;
        a.b(written)?;
        a.bind(held)?;
        a.store(Width::Dword, 31, 31, L_DIRTY)?;
        for word in 0..3_u32 {
            a.load(Width::Dword, 1, 24, 24 + 8 * word)?;
            a.load(Width::Dword, 2, 31, L_CONSTANTS + 8 * word)?;
            a.cmp_reg64(1, 2)?;
            a.b_cond(Condition::Ne, written)?;
        }
        a.b(same)?;
        a.bind(written)?;
        for word in 0..3_u32 {
            a.load(Width::Dword, 1, 31, L_CONSTANTS + 8 * word)?;
            a.store(Width::Dword, 1, 24, 24 + 8 * word)?;
        }
        a.mov_imm64(1, 1)?;
        a.store(Width::Dword, 1, 31, L_DIRTY)?;
        let (next, done) = (a.label(), a.label());
        a.adr(1, scalar_data)?;
        a.mov_imm64(2, scalars.len() as u64 / 8)?;
        a.mov_sp(9)?;
        a.bind(next)?;
        zero_branch(&mut a, 2, done)?;
        a.load(Width::Word, 3, 1, 0)?;
        a.load(Width::Byte, 4, 1, 6)?;
        a.lsl_imm64(4, 4, 2)?;
        a.add_reg64(4, 9, 4)?;
        a.load(Width::Word, 5, 4, L_CONSTANTS)?;
        a.store(Width::Word, 5, 3, 0)?;
        a.add_imm64(1, 1, 8)?;
        a.sub_imm64(2, 2, 1)?;
        a.b(next)?;
        a.bind(done)?;
        a.bind(same)?;
        a.load(Width::Dword, 1, 24, 8)?;
        a.store(Width::Dword, 1, 31, L_PATCHED)?;
        a.load(Width::Dword, 1, 24, 16)?;
        a.store(Width::Dword, 1, 31, L_PATCHED + 8)?;
    }
    // The out descriptor: each slice's result flits to its frame slot.
    {
        a.mov_imm64(22, SCM_DESCRIPTORS + 256 * 2 * COLUMNS.len() as u64)?;
        for offset in (0..256_u32).step_by(8) { a.store(Width::Dword, 31, 22, offset)?; }
        a.mov_imm64(1, SLICE_WINDOW + u64::from(S_RESULTS))?;
        a.store(Width::Dword, 1, 22, 0x10)?;
        a.load(Width::Dword, 1, 31, L_RESULTS_PA)?;
        a.store(Width::Dword, 1, 22, 0x18)?;
        a.mov_imm64(1, 1)?;
        a.mov_imm64(2, SLICES)?;
        for base in [0x20_u32, 0x50] {
            for axis in 0..8 { a.store(Width::Half, if axis == 1 { 2 } else { 1 }, 22, base + 2 * axis)?; }
        }
        a.mov_imm64(1, RESULT_BYTES)?;
        a.store(Width::Word, 1, 22, 0x30)?;
        a.store(Width::Word, 1, 22, 0x60)?;
        a.mov_imm64(1, SLICE_STRIDE)?;
        a.store(Width::Word, 1, 22, 0x34)?;
        a.mov_imm64(1, RESULT_STRIDE)?;
        a.store(Width::Word, 1, 22, 0x64)?;
    }
    // The first pass: its rows, its set's counts and descriptors.
    a.mov_imm64(2, 0)?;
    pass_rows(&mut a)?;
    zero_branch(&mut a, 3, tail)?;
    a.store(Width::Dword, 3, 31, L_R)?;
    a.mov_imm64(0, 0)?;
    a.bl(patch_entry)?;
    a.mov_imm64(0, 0)?;
    a.mov_imm64(2, 0)?;
    a.load(Width::Dword, 3, 31, L_R)?;
    a.bl(descriptors_entry)?;

    // Passes of 64 · R rows: the next pass's columns arrive in the other set
    // while this pass's Mains run.
    a.bind(pass)?;
    a.load(Width::Dword, 2, 31, L_DONE)?;
    a.load(Width::Dword, 3, 31, L_R)?;
    a.lsl_imm64(3, 3, 6)?;
    a.add_reg64(2, 2, 3)?;
    a.store(Width::Dword, 2, 31, L_NEXT_DONE)?;
    pass_rows(&mut a)?;
    a.store(Width::Dword, 3, 31, L_NEXT_R)?;
    {
        let none = a.label();
        zero_branch(&mut a, 3, none)?;
        a.load(Width::Dword, 0, 31, L_SET)?;
        a.mov_imm64(1, 1)?;
        a.eor_reg64(0, 0, 1)?;
        a.bl(patch_entry)?;
        a.load(Width::Dword, 0, 31, L_SET)?;
        a.mov_imm64(1, 1)?;
        a.eor_reg64(0, 0, 1)?;
        a.load(Width::Dword, 2, 31, L_NEXT_DONE)?;
        a.load(Width::Dword, 3, 31, L_NEXT_R)?;
        a.bl(descriptors_entry)?;
        a.bind(none)?;
    }
    // The descriptors reach the SCM every pass, the Mains when they change.
    {
        let (descriptors, cleaned) = (a.label(), a.label());
        a.load(Width::Dword, 1, 31, L_DIRTY)?;
        zero_branch(&mut a, 1, descriptors)?;
        a.store(Width::Dword, 31, 31, L_DIRTY)?;
        a.mov_imm64(1, SCM_PAGES)?;
        a.mov_imm64(2, SCM_MAINS + MAIN_STEP * images.len() as u64 / MAIN_STEP - SCM_PAGES)?;
        cache_range(&mut a, DC_CVAC, 1, 2)?;
        a.b(cleaned)?;
        a.bind(descriptors)?;
        a.mov_imm64(1, SCM_DESCRIPTORS)?;
        a.mov_imm64(2, 256 * (2 * COLUMNS.len() as u64 + 1))?;
        cache_range(&mut a, DC_CVAC, 1, 2)?;
        a.bind(cleaned)?;
    }
    // The pass's batches: set, whether the first pass stages its own
    // columns, whether a next pass's columns arrive meanwhile. The queue
    // cursor X11 starts at the device tail.
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    {
        let submitted = a.label();
        let variants = [(0_usize, true, false), (0, true, true), (0, false, false), (0, false, true),
            (1, false, false), (1, false, true)];
        let labels = variants.iter().map(|_| a.label()).collect::<Vec<_>>();
        // Selector: set · 4 + first · 2 + prefetch, the first pass alone
        // staging its own columns.
        a.load(Width::Dword, 1, 31, L_SET)?;
        a.lsl_imm64(1, 1, 2)?;
        a.load(Width::Dword, 2, 31, L_DONE)?;
        {
            let later = a.label();
            a.cmp_imm64(2, 0)?;
            a.b_cond(Condition::Ne, later)?;
            a.add_imm64(1, 1, 2)?;
            a.bind(later)?;
        }
        a.load(Width::Dword, 2, 31, L_NEXT_R)?;
        {
            let last = a.label();
            a.cmp_imm64(2, 0)?;
            a.b_cond(Condition::Eq, last)?;
            a.add_imm64(1, 1, 1)?;
            a.bind(last)?;
        }
        for (&(set, first, prefetch), &label) in variants.iter().zip(&labels) {
            let code = set * 4 + usize::from(first) * 2 + usize::from(prefetch);
            a.cmp_imm64(1, code as u16)?;
            a.b_cond(Condition::Eq, label)?;
        }
        a.b(submitted)?;
        for (&(set, first, prefetch), &label) in variants.iter().zip(&labels) {
            a.bind(label)?;
            for commands in pass_batches(count, set, first, prefetch, &branches)? {
                a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(stalled))?;
            }
            a.b(submitted)?;
        }
        a.bind(submitted)?;
    }
    a.load(Width::Dword, 1, 31, L_RESULTS)?;
    a.mov_imm64(3, SLICES * RESULT_STRIDE)?;
    cache_range(&mut a, DC_IVAC, 1, 3)?;
    // Narrow domain and the exact lane sums: X2 the sum, X3 the bad bits,
    // X4 the largest discount, X5 the largest price.
    a.load(Width::Dword, 1, 31, L_RESULTS)?;
    a.mov_imm64(2, 0)?;
    a.mov_imm64(3, 0)?;
    a.mov_imm64(4, 0)?;
    a.mov_imm64(5, 0)?;
    a.mov_imm64(6, 0x8000_0000_8000_0000)?;
    a.mov_imm64(12, SLICES)?;
    {
        let slice = a.label();
        a.bind(slice)?;
        // The odd lanes hold the high words of the products, zero in the
        // narrow domain.
        for lane in (0..8_u32).step_by(2) {
            a.load(Width::Word, 7, 1, 4 * lane)?;
            a.load(Width::Word, 8, 1, 32 + 4 * lane)?;
            a.lsl_imm64(8, 8, 16)?;
            a.emit_word(three(0x4b00_0000, 7, 7, 8)); // sub w7, w7, w8 (mod 2^32)
            a.add_reg64(2, 2, 7)?;
            a.add_reg64(2, 2, 8)?;
        }
        for (column, track) in [(0_u32, Some(4_u8)), (1, None), (2, Some(5))] {
            for pair in 0..4_u32 {
                a.load(Width::Dword, 7, 1, 64 + 32 * column + 8 * pair)?;
                a.eor_reg64(7, 7, 6)?;
                a.lsr_imm64(8, 7, 31)?;
                a.orr_reg64(3, 3, 8)?;
                if let Some(register) = track { umax(&mut a, register, 7)?; }
            }
        }
        a.add_imm64(1, 1, RESULT_STRIDE as u16)?;
        a.sub_imm64(12, 12, 1)?;
        a.cmp_imm64(12, 0)?;
        a.b_cond(Condition::Ne, slice)?;
    }
    a.mul_reg64(4, 4, 5)?;
    a.lsr_imm64(4, 4, 31)?;
    a.orr_reg64(3, 3, 4)?;
    zero_branch(&mut a, 3, narrow_sum)?;
    // Outside the narrow domain: the scalar scan of the pass's rows.
    a.load(Width::Dword, 0, 31, L_DONE)?;
    a.load(Width::Dword, 1, 31, L_NEXT_DONE)?;
    a.bl(scalar_entry)?;
    a.b(next_pass)?;
    a.bind(narrow_sum)?;
    a.load(Width::Dword, 24, 31, L_LOW)?;
    a.load(Width::Dword, 25, 31, L_HIGH)?;
    a.load(Width::Dword, 26, 31, L_OVERFLOW)?;
    a.emit_word(three(0xab00_0000, 24, 24, 2)); // adds low, low, sum
    a.emit_word(three(0xba00_0000, 25, 25, 31)); // adcs high, high, xzr
    a.emit_word(0x9a9f_77e0 | 5); // cset x5, vs
    a.orr_reg64(26, 26, 5)?;
    a.store(Width::Dword, 24, 31, L_LOW)?;
    a.store(Width::Dword, 25, 31, L_HIGH)?;
    a.store(Width::Dword, 26, 31, L_OVERFLOW)?;
    a.bind(next_pass)?;
    a.load(Width::Dword, 1, 31, L_NEXT_DONE)?;
    a.store(Width::Dword, 1, 31, L_DONE)?;
    a.load(Width::Dword, 1, 31, L_NEXT_R)?;
    a.store(Width::Dword, 1, 31, L_R)?;
    a.load(Width::Dword, 1, 31, L_SET)?;
    a.mov_imm64(2, 1)?;
    a.eor_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, L_SET)?;
    a.load(Width::Dword, 1, 31, L_R)?;
    zero_branch(&mut a, 1, tail)?;
    a.b(pass)?;

    // A stalled batch: the scalar scan answers the rows left.
    a.bind(stalled)?;
    a.bind(tail)?;
    a.load(Width::Dword, 0, 31, L_DONE)?;
    a.load(Width::Dword, 1, 31, L_ROWS)?;
    a.bl(scalar_entry)?;

    // The total, and its granules in the page log.
    a.load(Width::Dword, 1, 31, L_TOTAL)?;
    a.add_reg64(1, 20, 1)?;
    a.load(Width::Dword, 2, 31, L_LOW)?;
    a.store(Width::Dword, 2, 1, 0)?;
    a.load(Width::Dword, 2, 31, L_HIGH)?;
    a.store(Width::Dword, 2, 1, 8)?;
    a.load(Width::Dword, 2, 31, L_OVERFLOW)?;
    a.store(Width::Byte, 2, 1, 16)?;
    a.load(Width::Dword, 14, 31, L_TOTAL)?;
    for offset in [0_u16, 16] {
        a.add_imm64(2, 14, offset)?;
        a.emit_word(0x5310_7c42); // lsr w2, w2, #16
        a.emit_word(three(0x3820_6800, 31, PAGE_LOG_REGISTER, 2)); // strb wzr, [x23, x2]
    }
    a.dsb_sy();
    a.mov_imm64(0, 0)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)?;

    // Subroutines, entered by `bl`.
    a.bind(scalar_entry)?;
    scalar_rows(&mut a)?;
    a.ret(30)?;
    a.bind(descriptors_entry)?;
    input_descriptors(&mut a)?;
    a.ret(30)?;
    a.bind(patch_entry)?;
    patch_counts(&mut a, count_data, counts.len() as u64 / 8)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 64 })
}

/// Branch to `target` when X{register} holds 0.
fn zero_branch(a: &mut RngdAssembler, register: u8, target: crate::compiler::isa::Label) -> Result<(), String> {
    a.cmp_imm64(register, 0)?;
    a.b_cond(Condition::Eq, target)
}

/// `X{dst} = max(X{dst}, X{value})` (unsigned).
fn umax(a: &mut RngdAssembler, dst: u8, value: u8) -> Result<(), String> {
    a.cmp_reg64(dst, value)?;
    a.csel64(dst, dst, value, Condition::Cs)
}
