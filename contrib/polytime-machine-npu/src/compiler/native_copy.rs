//! Bulk MemoryCopy spans on the lead PE's tensor DMA engine.
//!
//! The PE core reaches HBM through the firmware's Device mapping, one
//! access per round trip. The raw lowering hands every MemoryCopy of at
//! least [`THRESHOLD`] bytes to this routine. It moves the fragment-aligned
//! body of the span with direct DMA descriptors, 256-byte fragments when both
//! endpoints sit on 256-byte boundaries and 32-byte fragments on 32-byte
//! boundaries, and leaves the tail to the inline loop. Endpoints in the
//! PE-local window below `0x1000_0000` use the firmware's Normal WB mapping:
//! the routine cleans the source lines and cleans and invalidates the
//! destination lines before the transfer, and invalidates the destination
//! lines after it. Endpoints on the HBM write-back alias (from
//! [`ALIAS_START`]) take the same line maintenance at the alias, and the DMA
//! moves the HBM bytes the alias maps.

use crate::compiler::isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width};

/// Copies from this many bytes enter the routine.
pub const THRESHOLD: u64 = 256;
const SAVED: u32 = 29 * 8;
const FRAME: u32 = 1024;
/// Native stack the routine claims below its caller's SP.
pub const STACK_BYTES: usize = FRAME as usize;
const DESCRIPTOR_AREA: u16 = 256;
const WIDE_ROWS: u64 = 256;
const LOCAL_WINDOW: u64 = 0x1000_0000;
/// HBM as the PE maps it (`crate::runtime::driver::HBM_BASE`).
const HBM_BASE: u64 = 0xc0_0000_0000;
/// First VA of the write-back alias of HBM.
pub const ALIAS_START: u64 = HBM_BASE + crate::compiler::lower::rngd::rows::HBM_WRITE_BACK_ALIAS;

/// Saved general registers: X0..X8 and X12..X30 at 8-byte slots.
fn saved_registers() -> impl Iterator<Item = u8> {
    (0..=8_u8).chain(12..=30_u8)
}

#[derive(Clone, Copy)]
enum Maintenance { Clean, CleanInvalidate, Invalidate }

/// The routine's text for `polytime_machine_host::raw::Aarch64BulkCopy`.
/// Entry: X9 destination, X10 source, X11 byte count. Exit: the three
/// registers advanced past the moved bytes; every other register preserved.
pub fn emit() -> Result<Vec<u8>, String> {
    let mut a = RngdAssembler::new();
    let done = a.label();
    a.reserve_stack(FRAME)?;
    for (slot, register) in saved_registers().enumerate() {
        a.store(Width::Dword, register, 31, slot as u32 * 8)?;
    }
    a.mov_reg64(23, 9)?;
    a.mov_reg64(24, 10)?;
    a.mov_reg64(25, 11)?;
    a.add_imm64(26, 31, SAVED as u16)?;
    a.add_imm64(26, 26, DESCRIPTOR_AREA - 1)?;
    a.align_down_256(26, 26)?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 26, offset)?;
    }
    // 256-byte fragments for the 256-byte aligned body; 32-byte fragments
    // move what remains of a 32-byte aligned span.
    let fine = a.label();
    a.orr_reg64(0, 23, 24)?;
    a.mov_imm64(1, 255)?;
    a.and_reg64(1, 0, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, fine)?;
    span(&mut a, 8, done)?;
    a.bind(fine)?;
    a.orr_reg64(0, 23, 24)?;
    a.mov_imm64(1, 31)?;
    a.and_reg64(1, 0, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, done)?;
    span(&mut a, 5, done)?;
    a.bind(done)?;
    a.mov_reg64(9, 23)?;
    a.mov_reg64(10, 24)?;
    a.mov_reg64(11, 25)?;
    for (slot, register) in saved_registers().enumerate() {
        a.load(Width::Dword, register, 31, slot as u32 * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)?;
    a.finish()
}

/// Move the whole `1 << shift` fragments of X25 bytes from X24 to X23.
fn span(a: &mut RngdAssembler, shift: u8, done: Label) -> Result<(), String> {
    let fragment = 1_u64 << shift;
    let skipped = a.label();
    // X21: bytes the DMA moves; X22: destination start for the final invalidate.
    a.lsr_imm64(21, 25, shift)?;
    a.lsl_imm64(21, 21, shift)?;
    a.cmp_imm64(21, 0)?;
    a.b_cond(Condition::Eq, skipped)?;
    a.mov_reg64(22, 23)?;
    local_lines(a, 23, Maintenance::CleanInvalidate)?;
    local_lines(a, 24, Maintenance::Clean)?;
    // Wide pass: [1, 256, n] fragments.
    let narrow = a.label();
    a.lsr_imm64(27, 25, shift + 8)?;
    a.cmp_imm64(27, 0)?;
    a.b_cond(Condition::Eq, narrow)?;
    a.mov_imm64(0, 0xffff)?;
    a.cmp_reg64(27, 0)?;
    a.csel64(27, 27, 0, Condition::Cc)?;
    a.mov_imm64(1, WIDE_ROWS)?;
    a.mov_imm64(2, fragment * WIDE_ROWS)?;
    transfer(a, fragment, 1, 27, 2, done)?;
    a.lsl_imm64(0, 27, shift + 8)?;
    advance(a)?;
    // Narrow pass: [1, m] fragments for the remaining whole fragments.
    let moved = a.label();
    a.bind(narrow)?;
    a.lsr_imm64(27, 25, shift)?;
    a.cmp_imm64(27, 0)?;
    a.b_cond(Condition::Eq, moved)?;
    a.mov_imm64(1, 1)?;
    a.mov_imm64(2, 0)?;
    transfer(a, fragment, 27, 1, 2, done)?;
    a.lsl_imm64(0, 27, shift)?;
    advance(a)?;
    a.bind(moved)?;
    local_lines(a, 22, Maintenance::Invalidate)?;
    a.bind(skipped)
}

/// Apply `maintenance` to the cache lines of [X{base}, X{base}+X21) when the
/// span lies in the PE-local window or on the write-back alias. Uses X3..X6.
fn local_lines(a: &mut RngdAssembler, base: u8, maintenance: Maintenance)
    -> Result<(), String>
{
    let (skip, cached) = (a.label(), a.label());
    a.mov_imm64(3, ALIAS_START)?;
    a.cmp_reg64(base, 3)?;
    a.b_cond(Condition::Cs, cached)?;
    a.mov_imm64(3, LOCAL_WINDOW)?;
    a.cmp_reg64(base, 3)?;
    a.b_cond(Condition::Cs, skip)?;
    a.bind(cached)?;
    a.emit_word(0xd53b_0024); // mrs x4, ctr_el0
    a.lsr_imm64(4, 4, 16)?;
    a.mov_imm64(5, 15)?;
    a.and_reg64(4, 4, 5)?;
    a.mov_imm64(5, 4)?;
    a.emit_word(0x9ac4_20a4); // lslv x4, x5, x4
    a.sub_imm64(5, 4, 1)?;
    a.mov_imm64(6, u64::MAX)?;
    a.eor_reg64(5, 5, 6)?;
    a.and_reg64(5, base, 5)?;
    a.add_reg64(6, base, 21)?;
    let next = a.label();
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(5, 6)?;
    a.b_cond(Condition::Cs, skip)?;
    match maintenance {
        Maintenance::Clean => a.dc_cvac(5)?,
        Maintenance::CleanInvalidate => a.dc_civac(5)?,
        Maintenance::Invalidate => a.dc_ivac(5)?,
    }
    a.add_reg64(5, 5, 4)?;
    a.b(next)?;
    a.bind(skip)?;
    a.dsb_sy();
    Ok(())
}

/// Move X23/X24/X25 past X0 bytes.
fn advance(a: &mut RngdAssembler) -> Result<(), String> {
    a.add_reg64(23, 23, 0)?;
    a.add_reg64(24, 24, 0)?;
    a.sub_reg64(25, 25, 0)
}

/// Fill the descriptor at X26 with limits `[1, axis1, axis2]` and strides
/// `[fragment, fragment, stride2]` on both endpoints, publish it and run
/// one DMA on the lead PE. A device wait that expires leaves the span to the
/// inline loop.
fn transfer(a: &mut RngdAssembler, fragment: u64, axis1: u8, axis2: u8, stride2: u8,
    timed_out: Label) -> Result<(), String>
{
    // Alias endpoints move the HBM bytes they map.
    for (register, offset) in [(24_u8, 16_u32), (23, 24)] {
        let direct = a.label();
        a.mov_reg64(6, register)?;
        a.mov_imm64(7, ALIAS_START)?;
        a.cmp_reg64(6, 7)?;
        a.b_cond(Condition::Cc, direct)?;
        a.mov_imm64(7, crate::compiler::lower::rngd::rows::HBM_WRITE_BACK_ALIAS)?;
        a.sub_reg64(6, 6, 7)?;
        a.bind(direct)?;
        a.store(Width::Dword, 6, 26, offset)?;
    }
    a.mov_imm64(3, 1)?;
    a.mov_imm64(4, fragment)?;
    for (limits, strides) in [(32_u32, 48_u32), (80, 96)] {
        a.store(Width::Half, 3, 26, limits)?;
        a.store(Width::Half, axis1, 26, limits + 2)?;
        a.store(Width::Half, axis2, 26, limits + 4)?;
        for axis in 3..8 {
            a.store(Width::Half, 3, 26, limits + 2 * axis)?;
        }
        a.store(Width::Word, 4, 26, strides)?;
        a.store(Width::Word, 4, 26, strides + 4)?;
        a.store(Width::Word, stride2, 26, strides + 8)?;
    }
    a.dsb_sy();
    for line in (0..256).step_by(64) {
        a.add_imm64(5, 26, line)?;
        a.dc_cvac(5)?;
    }
    a.dsb_sy();
    let empty = TucOperand::Immediate(0xffff_ffff);
    let commands = [
        (TucCommand::dma_w([0, 1, 2, 3])?, [TucOperand::Register(26), empty, empty, empty]),
        (TucCommand::wait(false, 1, 0), [TucOperand::Immediate(0); 4]),
    ];
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(timed_out))?;
    a.submit_tuc_batch_with_completion(&commands, 12, [13, 14, 15, 16], Some(timed_out))
}


/// Rows of a slot list in one source-indirect transfer: destination row k
/// takes table row `slots[k]`. Entry: X9 destination rows, X10 table, X11
/// rows m (1..=32), X12 row bytes, X13 slot list (i32). The source side's
/// row stride is 0 and descriptor tail word k holds `slots[k]·row bytes`
/// (`benchmarks/rngd-dma-indirect-rows-*`). Fragments are the widest of
/// 256/128/64/32 bytes dividing both bases and the row bytes. Exit: X11 = 0
/// once the rows moved, else m for the caller's own copies (a table in the
/// PE-local window, a negative slot, a delta past `i32::MAX`, more than 32
/// rows, an expired wait); X9 and X10 hold scratch values; every other
/// register is preserved. A destination in the PE-local window takes the
/// cache maintenance of [`emit`].
pub fn emit_indexed_rows() -> Result<Vec<u8>, String> {
    let mut a = RngdAssembler::new();
    let (failed, restore, deltas, written) = (a.label(), a.label(), a.label(), a.label());
    a.reserve_stack(FRAME)?;
    for (slot, register) in saved_registers().enumerate() {
        a.store(Width::Dword, register, 31, slot as u32 * 8)?;
    }
    // X23 destination, X24 table, X25 rows, X20 row bytes, X17 slot list,
    // X19 fragment, X18 fragments per row, X26 descriptor.
    a.mov_reg64(23, 9)?;
    a.mov_reg64(24, 10)?;
    a.mov_reg64(25, 11)?;
    a.mov_reg64(20, 12)?;
    a.mov_reg64(17, 13)?;
    a.add_imm64(26, 31, SAVED as u16)?;
    a.add_imm64(26, 26, DESCRIPTOR_AREA - 1)?;
    a.align_down_256(26, 26)?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 26, offset)?;
    }
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, failed)?;
    a.cmp_imm64(25, 32)?;
    a.b_cond(Condition::Hi, failed)?;
    a.mov_imm64(1, LOCAL_WINDOW)?;
    a.cmp_reg64(24, 1)?;
    a.b_cond(Condition::Cc, failed)?;
    a.orr_reg64(0, 23, 24)?;
    a.orr_reg64(0, 0, 20)?;
    a.mov_imm64(19, 256)?;
    for (mask, fragment) in [(255_u64, 128_u64), (127, 64), (63, 32)] {
        let fits = a.label();
        a.mov_imm64(1, mask)?;
        a.and_reg64(1, 0, 1)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Eq, fits)?;
        a.mov_imm64(19, fragment)?;
        a.bind(fits)?;
    }
    a.mov_imm64(1, 31)?;
    a.and_reg64(1, 0, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, failed)?;
    a.udiv_reg64(18, 20, 19)?;
    a.mov_imm64(1, 0xffff)?;
    a.cmp_reg64(18, 1)?;
    a.b_cond(Condition::Hi, failed)?;
    // Tail word k = slots[k] · row bytes.
    a.add_imm64(7, 26, 0x80)?;
    a.mov_imm64(8, 0)?;
    a.mov_imm64(3, 0x7fff_ffff)?;
    a.bind(deltas)?;
    a.cmp_reg64(8, 25)?;
    a.b_cond(Condition::Cs, written)?;
    a.emit_word(0xb8a0_7800 | (8 << 16) | (17 << 5) | 2); // ldrsw x2, [x17, x8, lsl #2]
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Lt, failed)?;
    a.mul_reg64(2, 2, 20)?;
    a.cmp_reg64(2, 3)?;
    a.b_cond(Condition::Hi, failed)?;
    a.store(Width::Word, 2, 7, 0)?;
    a.add_imm64(7, 7, 4)?;
    a.add_imm64(8, 8, 1)?;
    a.b(deltas)?;
    a.bind(written)?;
    // Mode 1 (source indirect), selected axis 2, one access; limits
    // [1, F, m, 1]; strides [F, F, 0] at the table, [F, F, row bytes] at
    // the destination.
    a.store(Width::Dword, 24, 26, 0x10)?;
    a.store(Width::Dword, 23, 26, 0x18)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 26, 0x00)?;
    a.mov_imm64(1, 2 | (1 << 32))?;
    a.store(Width::Dword, 1, 26, 0x08)?;
    a.mov_imm64(1, 0x0001_0000_0000_0001)?;
    a.lsl_imm64(2, 18, 16)?;
    a.orr_reg64(1, 1, 2)?;
    a.lsl_imm64(2, 25, 32)?;
    a.orr_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 26, 0x20)?;
    a.store(Width::Dword, 1, 26, 0x50)?;
    a.mov_imm64(1, 0x0001_0001_0001_0001)?;
    a.store(Width::Dword, 1, 26, 0x28)?;
    a.store(Width::Dword, 1, 26, 0x58)?;
    a.lsl_imm64(1, 19, 32)?;
    a.orr_reg64(1, 1, 19)?;
    a.store(Width::Dword, 1, 26, 0x30)?;
    a.store(Width::Dword, 1, 26, 0x60)?;
    a.store(Width::Dword, 20, 26, 0x68)?;
    a.mul_reg64(21, 25, 20)?;
    a.mov_reg64(22, 23)?;
    local_lines(&mut a, 23, Maintenance::CleanInvalidate)?;
    a.dsb_sy();
    for line in (0..256).step_by(64) {
        a.add_imm64(5, 26, line)?;
        a.dc_cvac(5)?;
    }
    a.dsb_sy();
    let empty = TucOperand::Immediate(0xffff_ffff);
    let commands = [
        (TucCommand::dma_w([0, 1, 2, 3])?, [TucOperand::Register(26), empty, empty, empty]),
        (TucCommand::wait(false, 1, 0), [TucOperand::Immediate(0); 4]),
    ];
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(failed))?;
    a.submit_tuc_batch_with_completion(&commands, 12, [13, 14, 15, 16], Some(failed))?;
    local_lines(&mut a, 22, Maintenance::Invalidate)?;
    a.mov_imm64(11, 0)?;
    a.b(restore)?;
    a.bind(failed)?;
    a.mov_reg64(11, 25)?;
    a.bind(restore)?;
    for (slot, register) in saved_registers().enumerate() {
        a.load(Width::Dword, register, 31, slot as u32 * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)?;
    a.finish()
}
