//! Tensor/DPE matrix-vector callable entered from generated PolyASM functions.

use crate::compiler::{device::{NativeDeviceTask, NativeGroupedBf16Gemv, sram_page_table},
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
    native_binary::{self, BinaryArguments, BinaryFormat, BinaryOperation}};

/// Callee-saved registers and tile locals shared with native stack planning.
const FRAME_BYTES: usize = 224;
pub const STACK_BYTES: usize = FRAME_BYTES + native_binary::STACK_BYTES;
const BIAS_VALUES_BYTES: u64 = 128 * 4;
const BIAS_WORKSPACE_BYTES: u64 = 2 * BIAS_VALUES_BYTES + native_binary::WORKSPACE_BYTES;

/// Loader-owned input allocation retained throughout the source invocation.
/// The deployment gives each read-only input its own block and marks host writes.
#[derive(Clone, Copy, Debug)]
pub struct ReadOnlyInput {
    pub invocation_word: u64,
    pub bytes: u64,
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatrixOutput { Bf16, F32 }

/// Workspace follows the model's own scratch allocation in linear memory.
pub fn workspace_bytes(columns: &[u64]) -> Result<u64, String> {
    columns.iter().map(|&columns| {
        let geometry = NativeGroupedBf16Gemv::new(columns)?;
        Ok(geometry.input_bytes + geometry.weight_bytes + geometry.output_packet_bytes
            + BIAS_WORKSPACE_BYTES)
    }).collect::<Result<Vec<_>, String>>()?.into_iter().max()
        .ok_or_else(|| "matrix lowering needs an input width".into())
}

/// X19 is the guest register file and X20 the guest memory base. The source
/// function's six arguments remain in the slots chosen by instruction lowering.
/// Dimensions choose a compiled tile schedule; each tile computes 128 rows.
pub fn emit_callable(arguments: MatrixArguments, columns: &[u64], workspace: u64,
    read_only: &[ReadOnlyInput])
    -> Result<NativeDeviceTask, String>
{
    emit_callable_output(arguments, columns, workspace, read_only, MatrixOutput::Bf16)
}

pub fn emit_callable_output(arguments: MatrixArguments, columns: &[u64], workspace: u64,
    read_only: &[ReadOnlyInput], output: MatrixOutput)
    -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let bias_staging = workspace + workspace_bytes(columns)? - BIAS_WORKSPACE_BYTES;
    let bias_add = native_binary::emit_callable_format(BinaryOperation::Add,
        BinaryArguments { lhs: 0, rhs: 1, output: 2, length: 3 },
        bias_staging + 2 * BIAS_VALUES_BYTES,
        if output == MatrixOutput::F32 { BinaryFormat::F32 } else { BinaryFormat::F32ToBf16 })?;
    let entry = a.label();
    a.b(entry)?;
    let bias_entry = a.append_data_aligned(&bias_add.bytes,
        bias_add.required_load_alignment as usize)?;
    a.bind(entry)?;
    let done = a.label();
    let failed = a.label();
    let returned = a.label();
    a.sub_imm64(31, 31, FRAME_BYTES as u16)?;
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
    // Keep deployment weights in their existing DMA-visible allocation.
    // A source-created matrix follows the workspace publication path below.
    a.store(Width::Dword, 31, 31, 184)?;
    let input_selected = a.label();
    for input in read_only {
        let next_input = a.label();
        a.load(Width::Dword, 2, 31, 104)?;
        a.mov_imm64(3, input.invocation_word)?;
        a.add_reg64(3, 20, 3)?;
        a.load(Width::Dword, 3, 3, 0)?;
        a.add_reg64(3, 20, 3)?;
        a.cmp_reg64(2, 3)?;
        a.b_cond(Condition::Ne, next_input)?;
        a.load(Width::Dword, 4, 31, 128)?;
        a.mul_reg64(4, 4, 1)?;
        a.lsl_imm64(4, 4, 1)?;
        a.mov_imm64(5, input.bytes)?;
        a.cmp_reg64(4, 5)?;
        a.b_cond(Condition::Hi, next_input)?;
        a.mov_imm64(2, 1)?;
        a.store(Width::Dword, 2, 31, 184)?;
        a.b(input_selected)?;
        a.bind(next_input)?;
    }
    a.bind(input_selected)?;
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
        // Workspace stores use the firmware's C0 Device mapping.
        a.dsb_sy();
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
        let weights_published = a.label();
        let pack_weights = a.label();
        if geometry.padded_columns == columns {
            a.cmp_imm64(2, 128)?;
            a.b_cond(Condition::Eq, weights_ready)?;
            a.cmp_imm64(2, 64)?;
            a.b_cond(Condition::Hi, pack_weights)?;
            a.mov_imm64(3, 31)?;
            a.and_reg64(4, 1, 3)?;
            a.cmp_imm64(4, 0)?;
            a.b_cond(Condition::Eq, weights_ready)?;
        }
        a.bind(pack_weights)?;
        // Active rows retain column padding in a reusable device-local tile.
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
        let active_rows_ready = a.label();
        a.cmp_imm64(1, 64)?;
        a.b_cond(Condition::Ls, active_rows_ready)?;
        a.mov_imm64(3, 128)?;
        a.sub_reg64(3, 3, 1)?;
        a.mov_imm64(4, geometry.padded_columns)?;
        a.mul_reg64(3, 3, 4)?;
        a.mov_reg64(2, 6)?;
        zero_halfwords(&mut a, 2, 3)?;
        a.bind(active_rows_ready)?;
        a.load(Width::Dword, 1, 31, 152)?;
        a.b(weights_published)?;
        a.bind(weights_ready)?;
        if geometry.padded_columns == columns && !read_only.is_empty() {
            a.load(Width::Dword, 2, 31, 184)?;
            a.cmp_imm64(2, 0)?;
            a.b_cond(Condition::Ne, weights_published)?;
        }
        // A direct source matrix may live in the caller's Normal WB frame.
        a.load(Width::Dword, 9, 31, 168)?;
        a.mov_imm64(10, columns * 2)?;
        a.mul_reg64(9, 9, 10)?;
        clean_range_bytes(&mut a, 1)?;
        a.bind(weights_published)?;
        a.store(Width::Dword, 1, 31, 176)?;
        a.dsb_sy();
        a.load(Width::Dword, 1, 31, 144)?;
        a.load(Width::Dword, 2, 31, 176)?;
        a.load(Width::Dword, 3, 31, 160)?;
        append_tile(&mut a, geometry, output, failed, returned)?;
        // The matrix Commit supplies the final format for a null bias. A live
        // bias combines FP32 matrix packets in the vector Add/Commit pipeline.
        a.dsb_sy();
        a.load(Width::Dword, 1, 31, 160)?;
        a.load(Width::Dword, 2, 31, 120)?;
        a.load(Width::Dword, 3, 31, 112)?;
        a.load(Width::Dword, 4, 31, 136)?;
        a.lsl_imm64(5, 4, if output == MatrixOutput::F32 { 2 } else { 1 })?;
        a.add_reg64(2, 2, 5)?;
        let copy_result = a.label();
        let converted = a.label();
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Eq, copy_result)?;
        a.lsl_imm64(4, 4, 1)?;
        a.add_reg64(3, 3, 4)?;
        a.mov_imm64(5, bias_staging)?;
        a.add_reg64(5, 20, 5)?;
        a.add_imm64(6, 5, BIAS_VALUES_BYTES as u16)?;
        a.load(Width::Dword, 7, 31, 168)?;
        let pack_bias = a.label();
        a.bind(pack_bias)?;
        a.load(Width::Word, 8, 1, 0)?;
        a.store(Width::Word, 8, 5, 0)?;
        a.load(Width::Half, 8, 3, 0)?;
        a.lsl_imm64(8, 8, 16)?;
        a.store(Width::Word, 8, 6, 0)?;
        a.add_imm64(1, 1, 32)?;
        a.add_imm64(3, 3, 2)?;
        a.add_imm64(5, 5, 4)?;
        a.add_imm64(6, 6, 4)?;
        a.sub_imm64(7, 7, 1)?;
        a.cmp_imm64(7, 0)?;
        a.b_cond(Condition::Ne, pack_bias)?;
        // Four integer argument slots live above the matrix tile locals. The
        // nested array callable shares linear memory and owns its own frame.
        a.mov_imm64(1, bias_staging)?;
        a.store(Width::Dword, 1, 31, 192)?;
        a.add_imm64(1, 1, BIAS_VALUES_BYTES as u16)?;
        a.store(Width::Dword, 1, 31, 200)?;
        a.sub_reg64(2, 2, 20)?;
        a.store(Width::Dword, 2, 31, 208)?;
        a.load(Width::Dword, 1, 31, 168)?;
        a.store(Width::Dword, 1, 31, 216)?;
        a.add_imm64(19, 31, 192)?;
        a.dsb_sy();
        a.bl(bias_entry)?;
        a.load(Width::Dword, 19, 31, 0)?;
        a.cmp_imm64(0, 0)?;
        a.b_cond(Condition::Ne, returned)?;
        a.b(converted)?;
        a.bind(copy_result)?;
        a.load(Width::Dword, 4, 31, 168)?;
        let copy_packet = a.label();
        a.bind(copy_packet)?;
        a.cmp_imm64(4, 0)?;
        a.b_cond(Condition::Eq, converted)?;
        let width = if output == MatrixOutput::F32 { Width::Word } else { Width::Half };
        a.load(width, 5, 1, 0)?;
        a.store(width, 5, 2, 0)?;
        a.add_imm64(1, 1, 32)?;
        a.add_imm64(2, 2, if output == MatrixOutput::F32 { 4 } else { 2 })?;
        a.sub_imm64(4, 4, 1)?;
        a.b(copy_packet)?;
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
    a.add_imm64(31, 31, FRAME_BYTES as u16)?;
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
fn clean_range(a: &mut RngdAssembler, address: u8, bytes: u64)
    -> Result<(), String>
{
    a.mov_imm64(9, bytes)?;
    clean_range_bytes(a, address)
}

/// X9 carries the source span byte count.
fn clean_range_bytes(a: &mut RngdAssembler, address: u8) -> Result<(), String> {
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
    a.add_reg64(9, address, 9)?;
    let next = a.label();
    let done = a.label();
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(8, 9)?;
    a.b_cond(Condition::Cs, done)?;
    a.dc_cvac(8)?;
    a.add_reg64(8, 8, 10)?;
    a.b(next)?;
    a.bind(done)?;
    a.dsb_sy();
    Ok(())
}

/// X1/X2/X3 are HBM input, row-major matrix, and output-packet addresses.
fn append_tile(a: &mut RngdAssembler, geometry: NativeGroupedBf16Gemv, output: MatrixOutput,
    failed: Label, returned: Label)
    -> Result<(), String>
{
    let config = geometry.configuration(0x1000, 0x1_0000_0000, 0x3_0000_0000)?;
    let bf16_config = geometry.configuration_bf16(0x1000, 0x1_0000_0000, 0x3_0000_0000)?;
    let entry = a.label();
    a.b(entry)?;
    let descriptors = config.dma.iter().map(|dma| a.append_data_aligned(&dma.encode(), 256))
        .collect::<Result<Vec<_>, _>>()?;
    let main = a.append_data_aligned(config.main_sfr.bytes(), 16)?;
    let main_bf16 = a.append_data_aligned(bf16_config.main_sfr.bytes(), 16)?;
    let trf = a.append_data_aligned(&config.trf_sfr, 64)?;
    let fill = a.append_data_aligned(&sram_page_table(), 64)?;
    a.bind(entry)?;
    // Keep DMA records in the loader's PE image allocation. Each tile retires
    // its DMA commands before the next tile patches these three records.
    for ((label, destination), (pointer, offset)) in descriptors.into_iter()
        .zip([25, 26, 27]).zip([(1, 16), (2, 16), (3, 24)]) {
        a.adr(destination, label)?;
        a.store(Width::Dword, pointer, destination, offset)?;
        if destination == 26 {
            // One group loads only its live slices. The unchanged Main
            // schedule computes all packets and the caller copies live rows.
            a.load(Width::Dword, 24, 31, 168)?;
            a.cmp_imm64(24, 64)?;
            a.mov_imm64(16, 64)?;
            a.csel64(16, 24, 16, Condition::Ls)?;
            a.store(Width::Half, 16, destination, 34)?;
            a.store(Width::Half, 16, destination, 82)?;
            a.mov_imm64(16, 1)?;
            a.mov_imm64(24, 2)?;
            a.csel64(16, 16, 24, Condition::Ls)?;
            a.store(Width::Half, 16, destination, 36)?;
            a.store(Width::Half, 16, destination, 84)?;
        }
        clean_range(a, destination, 256)?;
    }
    a.adr(23, main)?;
    if output == MatrixOutput::Bf16 {
        a.adr(28, main_bf16)?;
        a.load(Width::Dword, 24, 31, 112)?;
        a.cmp_imm64(24, 0)?;
        a.csel64(23, 28, 23, Condition::Eq)?;
    }
    a.adr(28, trf)?;
    a.adr(29, fill)?;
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
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    let imm = TucOperand::Immediate;
    let reg = TucOperand::Register;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait = TucCommand::wait(false, 1, 0);
    let dma_args = |r| [reg(r), imm(0xffff_ffff), imm(0xffff_ffff), imm(0xffff_ffff)];
    let commands = [
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (op4, [reg(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
        (dma, dma_args(25)), (wait, empty),
        (op4, [reg(5), imm(0), imm(0), imm(0)]),
        (op4, [reg(6), imm(0), imm(0), imm(0)]),
        (op4, [reg(7), imm(0), imm(0), imm(0)]),
        (op4, [reg(8), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(true, 0, 0x141), empty),
        (TucCommand::wait(true, 0, 0), empty),
        (op4, [reg(9), imm(0), imm(0), imm(0)]),
        (dma, dma_args(26)), (wait, empty),
        (TucCommand::execute(false, 0, 0x27), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(27)), (wait, empty),
    ];
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(returned))
}
