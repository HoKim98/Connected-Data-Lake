//! Tensor/DPE matrix-vector callable entered from generated PolyASM functions.

use crate::{device::{NativeDeviceTask, NativeGroupedBf16Gemv},
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width}};

/// Guest integer-register slots selected by matrix instruction lowering.
#[derive(Clone, Copy, Debug)]
pub struct MatrixArguments {
    pub input: u32,
    pub weights: u32,
    pub bias: u32,
    pub output: u32,
    pub rows: u32,
    pub columns: u32,
}

/// Workspace follows the model's own scratch allocation in linear memory.
pub fn workspace_bytes(columns: &[u64]) -> Result<u64, String> {
    columns.iter().map(|&columns| {
        let geometry = NativeGroupedBf16Gemv::new(columns)?;
        Ok(geometry.input_bytes + geometry.weight_bytes + geometry.output_packet_bytes)
    }).collect::<Result<Vec<_>, String>>()?.into_iter().max()
        .ok_or_else(|| "matrix lowering needs an input width".into())
}

/// X19 is the guest register file and X20 the guest memory base. The source
/// function's six arguments remain in the slots chosen by instruction lowering.
/// Dimensions choose a compiled tile schedule; each tile computes 128 rows.
pub fn emit_callable(arguments: MatrixArguments, columns: &[u64], workspace: u64)
    -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let done = a.label();
    let failed = a.label();
    let returned = a.label();
    a.sub_imm64(31, 31, 256)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local, nullable) in [
        (arguments.input, 96, false), (arguments.weights, 104, false),
        (arguments.bias, 112, true), (arguments.output, 120, false),
    ] {
        a.load(Width::Dword, 2, 19, slot * 8)?;
        let null = a.label();
        if nullable { a.cmp_imm64(2, 0)?; a.b_cond(Condition::Eq, null)?; }
        a.add_reg64(2, 20, 2)?;
        a.bind(null)?;
        a.store(Width::Dword, 2, 31, local)?;
    }
    a.load(Width::Dword, 2, 19, arguments.rows * 8)?;
    a.store(Width::Dword, 2, 31, 128)?;
    a.load(Width::Dword, 1, 19, arguments.columns * 8)?;
    let schedules = columns.iter().map(|&columns| (columns, a.label())).collect::<Vec<_>>();
    for &(columns, label) in &schedules {
        a.mov_imm64(2, columns)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Eq, label)?;
    }
    a.b(failed)?;
    for (columns, label) in schedules {
        a.bind(label)?;
        let geometry = NativeGroupedBf16Gemv::new(columns)?;
        for (local, offset) in [(144, 0), (152, geometry.input_bytes),
            (160, geometry.input_bytes + geometry.weight_bytes)] {
            a.mov_imm64(2, workspace + offset)?;
            a.add_reg64(2, 20, 2)?;
            a.store(Width::Dword, 2, 31, local)?;
        }
        // Pad the input vector in device memory, then publish it for DMA.
        a.load(Width::Dword, 1, 31, 96)?;
        a.load(Width::Dword, 2, 31, 144)?;
        a.mov_imm64(3, columns)?;
        copy_halfwords(&mut a, 1, 2, 3)?;
        a.mov_imm64(3, geometry.padded_columns - columns)?;
        zero_halfwords(&mut a, 2, 3)?;
        a.load(Width::Dword, 1, 31, 144)?;
        cache_range(&mut a, 1, geometry.input_bytes, false)?;
        a.store(Width::Dword, 31, 31, 136)?;
        let rows = a.label();
        a.bind(rows)?;
        a.load(Width::Dword, 1, 31, 136)?;
        a.load(Width::Dword, 2, 31, 128)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Cs, done)?;
        a.sub_reg64(2, 2, 1)?;
        a.mov_imm64(3, 128)?;
        a.cmp_reg64(2, 3)?;
        a.csel64(2, 2, 3, Condition::Cc)?;
        a.store(Width::Dword, 2, 31, 168)?;
        a.mov_imm64(3, columns * 2)?;
        a.mul_reg64(1, 1, 3)?;
        a.load(Width::Dword, 3, 31, 104)?;
        a.add_reg64(1, 3, 1)?;
        let weights_ready = a.label();
        if geometry.padded_columns == columns {
            a.cmp_imm64(2, 128)?;
            a.b_cond(Condition::Eq, weights_ready)?;
        }
        // Tail rows and column padding use a reusable device-local tile.
        a.mov_reg64(5, 1)?;
        a.load(Width::Dword, 6, 31, 152)?;
        a.mov_reg64(7, 2)?;
        let copy_row = a.label();
        let copied_rows = a.label();
        a.bind(copy_row)?;
        a.cmp_imm64(7, 0)?;
        a.b_cond(Condition::Eq, copied_rows)?;
        a.mov_reg64(1, 5)?;
        a.mov_reg64(2, 6)?;
        a.mov_imm64(3, columns)?;
        copy_halfwords(&mut a, 1, 2, 3)?;
        a.mov_reg64(5, 1)?;
        a.mov_imm64(3, geometry.padded_columns - columns)?;
        zero_halfwords(&mut a, 2, 3)?;
        a.mov_reg64(6, 2)?;
        a.sub_imm64(7, 7, 1)?;
        a.b(copy_row)?;
        a.bind(copied_rows)?;
        a.load(Width::Dword, 1, 31, 168)?;
        a.mov_imm64(3, 128)?;
        a.sub_reg64(3, 3, 1)?;
        a.mov_imm64(4, geometry.padded_columns)?;
        a.mul_reg64(3, 3, 4)?;
        a.mov_reg64(2, 6)?;
        zero_halfwords(&mut a, 2, 3)?;
        a.load(Width::Dword, 1, 31, 152)?;
        a.bind(weights_ready)?;
        a.store(Width::Dword, 1, 31, 176)?;
        cache_range(&mut a, 1, geometry.weight_bytes, false)?;
        a.load(Width::Dword, 1, 31, 160)?;
        cache_range(&mut a, 1, geometry.output_packet_bytes, true)?;
        a.load(Width::Dword, 1, 31, 144)?;
        a.load(Width::Dword, 2, 31, 176)?;
        a.load(Width::Dword, 3, 31, 160)?;
        append_tile(&mut a, geometry, failed, returned)?;
        // DMA wrote FP32 packets. Bias and BF16 stores complete the source op.
        a.load(Width::Dword, 1, 31, 160)?;
        cache_range(&mut a, 1, geometry.output_packet_bytes, true)?;
        a.load(Width::Dword, 1, 31, 160)?;
        a.load(Width::Dword, 2, 31, 120)?;
        a.load(Width::Dword, 3, 31, 112)?;
        a.load(Width::Dword, 4, 31, 136)?;
        a.lsl_imm64(4, 4, 1)?;
        a.add_reg64(2, 2, 4)?;
        let no_bias = a.label();
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Eq, no_bias)?;
        a.add_reg64(3, 3, 4)?;
        a.bind(no_bias)?;
        a.load(Width::Dword, 4, 31, 168)?;
        let convert = a.label();
        let converted = a.label();
        a.bind(convert)?;
        a.cmp_imm64(4, 0)?;
        a.b_cond(Condition::Eq, converted)?;
        a.load_fp32(0, 1, 0)?;
        let skip_bias = a.label();
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Eq, skip_bias)?;
        a.load(Width::Half, 5, 3, 0)?;
        a.lsl_imm64(5, 5, 16)?;
        a.fmov_s_from_w(1, 5)?;
        a.fadd_s(0, 0, 1)?;
        a.add_imm64(3, 3, 2)?;
        a.bind(skip_bias)?;
        a.fmov_w_from_s(5, 0)?;
        a.lsr_imm64(6, 5, 16)?;
        a.mov_imm64(7, 1)?;
        a.and_reg64(6, 6, 7)?;
        a.mov_imm64(7, 0x7fff)?;
        a.add_reg64(5, 5, 7)?;
        a.add_reg64(5, 5, 6)?;
        a.lsr_imm64(5, 5, 16)?;
        a.store(Width::Half, 5, 2, 0)?;
        a.add_imm64(1, 1, 32)?;
        a.add_imm64(2, 2, 2)?;
        a.sub_imm64(4, 4, 1)?;
        a.b(convert)?;
        a.bind(converted)?;
        a.load(Width::Dword, 1, 31, 136)?;
        a.add_imm64(1, 1, 128)?;
        a.store(Width::Dword, 1, 31, 136)?;
        a.b(rows)?;
    }
    a.bind(failed)?;
    a.mov_imm64(0, 3)?;
    a.b(returned)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, 256)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

fn copy_halfwords(a: &mut RngdAssembler, source: u8, destination: u8, count: u8)
    -> Result<(), String>
{
    let next = a.label();
    let done = a.label();
    a.bind(next)?;
    a.cmp_imm64(count, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.load(Width::Half, 4, source, 0)?;
    a.store(Width::Half, 4, destination, 0)?;
    a.add_imm64(source, source, 2)?;
    a.add_imm64(destination, destination, 2)?;
    a.sub_imm64(count, count, 1)?;
    a.b(next)?;
    a.bind(done)
}

fn zero_halfwords(a: &mut RngdAssembler, destination: u8, count: u8)
    -> Result<(), String>
{
    let next = a.label();
    let done = a.label();
    a.bind(next)?;
    a.cmp_imm64(count, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.store(Width::Half, 31, destination, 0)?;
    a.add_imm64(destination, destination, 2)?;
    a.sub_imm64(count, count, 1)?;
    a.b(next)?;
    a.bind(done)
}

/// X1 is retained, X8..X11 are scratch, and CTR_EL0 defines the line size.
fn cache_range(a: &mut RngdAssembler, address: u8, bytes: u64, invalidate: bool)
    -> Result<(), String>
{
    a.emit_word(0xd53b_002a); // mrs x10, ctr_el0
    a.lsr_imm64(10, 10, 16)?;
    a.mov_imm64(11, 15)?;
    a.and_reg64(10, 10, 11)?;
    a.mov_imm64(11, 4)?;
    a.emit_word(0x9aca_216a); // lslv x10, x11, x10
    a.sub_imm64(11, 10, 1)?;
    a.mov_imm64(8, u64::MAX)?;
    a.eor_reg64(11, 11, 8)?;
    a.and_reg64(8, address, 11)?;
    a.mov_imm64(9, bytes)?;
    a.add_reg64(9, address, 9)?;
    let next = a.label();
    let done = a.label();
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(8, 9)?;
    a.b_cond(Condition::Cs, done)?;
    if invalidate { a.dc_ivac(8)?; } else { a.dc_cvac(8)?; }
    a.add_reg64(8, 8, 10)?;
    a.b(next)?;
    a.bind(done)?;
    a.dsb_sy();
    Ok(())
}

/// X1/X2/X3 are HBM input, row-major matrix, and output-packet addresses.
fn append_tile(a: &mut RngdAssembler, geometry: NativeGroupedBf16Gemv,
    failed: Label, returned: Label)
    -> Result<(), String>
{
    let config = geometry.configuration(0x1000, 0x1_0000_0000, 0x3_0000_0000)?;
    let entry = a.label();
    a.b(entry)?;
    let descriptors = config.dma.iter().map(|dma| a.append_data_aligned(&dma.encode(), 256))
        .collect::<Result<Vec<_>, _>>()?;
    let main = a.append_data_aligned(config.main_sfr.bytes(), 16)?;
    let trf = a.append_data_aligned(&config.trf_sfr, 64)?;
    let fill = a.append_data_aligned(&[0x80; 128], 64)?;
    a.bind(entry)?;
    for (label, pointer, offset) in [(descriptors[0], 1, 16),
        (descriptors[1], 2, 16), (descriptors[2], 3, 24)] {
        a.adr(16, label)?;
        a.store(Width::Dword, pointer, 16, offset)?;
    }
    for (register, label) in [(23, main), (28, trf), (29, fill)] { a.adr(register, label)?; }
    a.mov_imm64(24, 0xff_ffff)?;
    for register in [23, 28, 29] {
        a.cmp_reg64(register, 24)?;
        a.b_cond(Condition::Hi, failed)?;
    }
    a.mov_imm64(24, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 29, 24)?;
    for index in 0..4_u8 {
        a.add_imm64(5 + index, 28, u16::from(index) * 64)?;
        a.mov_imm64(24, 0xff_0100_0800_0000 + u64::from(index) * 0x40_0000_0000)?;
        a.orr_reg64(5 + index, 5 + index, 24)?;
    }
    a.mov_imm64(24, 0xff_1000_2c00_0000)?;
    a.orr_reg64(9, 23, 24)?;
    for (register, label) in [25, 26, 27].into_iter().zip(descriptors) { a.adr(register, label)?; }
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    let imm = TucOperand::Immediate;
    let reg = TucOperand::Register;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait = TucCommand::wait(false, 1, 0);
    let dma_args = |r| [reg(r), imm(0xffff_ffff), imm(0xffff_ffff), imm(0xffff_ffff)];
    let commands = [
        (TucCommand::imm_to_sfr(20, 1)?, empty),
        (op4, [reg(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(26, 128)?, empty),
        (dma, dma_args(25)), (wait, empty),
        (op4, [reg(5), imm(0), imm(0), imm(0)]),
        (op4, [reg(6), imm(0), imm(0), imm(0)]),
        (op4, [reg(7), imm(0), imm(0), imm(0)]),
        (op4, [reg(8), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(true, 0, 0x141), empty),
        (op4, [reg(9), imm(0), imm(0), imm(0)]),
        (dma, dma_args(26)), (wait, empty),
        (TucCommand::execute(false, 0, 0x27), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(27)), (wait, empty),
    ];
    a.dsb_sy();
    a.submit_tuc_batch_with_timeout(&commands, 11, [12, 13, 14, 15], Some(returned))?;
    a.drain_tuc_queue_with_timeout(11, 12, 13, 15, Some(returned))
}
