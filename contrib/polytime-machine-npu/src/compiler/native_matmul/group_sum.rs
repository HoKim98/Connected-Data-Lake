//! Ascending K-partial accumulation in the device vector unit.

use crate::compiler::{
    device_vector::{self, BinaryFormat, BinaryOperation},
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
    native_matrix::MatrixOutput,
};
pub(super) use crate::consts::compiler::native_matmul::group_sum::STACK_BYTES;

/// Source holds [G,128,32-byte packet]. Staging holds [G,64,32-byte packet]
/// and a 2048-byte accumulator. The final 128 packets occupy the source prefix.
pub(super) fn emit(
    a: &mut RngdAssembler,
    groups: u16,
    source: u8,
    staging: u8,
    output: MatrixOutput,
    returned: Label,
) -> Result<(), String> {
    let input_bytes = u64::from(groups) * 2048;
    let configuration = device_vector::binary_configuration(
        BinaryOperation::Add,
        BinaryFormat::F32,
        0,
        input_bytes,
        input_bytes,
    )?;
    let final_format = if output == MatrixOutput::Bf16 {
        BinaryFormat::F32ToBf16
    } else {
        BinaryFormat::F32
    };
    let final_configuration = device_vector::binary_configuration(
        BinaryOperation::Add,
        final_format,
        0,
        input_bytes,
        input_bytes,
    )?;
    let entry = a.label();
    a.b(entry)?;
    let descriptors = configuration
        .dma
        .iter()
        .map(|dma| a.append_data_aligned(&dma.encode(), 256))
        .collect::<Result<Vec<_>, _>>()?;
    let main = a.append_data_aligned(configuration.main_sfr.bytes(), 16)?;
    let final_main =
        a.append_data_aligned(final_configuration.main_sfr.bytes(), 16)?;
    a.bind(entry)?;
    a.sub_imm64(31, 31, STACK_BYTES as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.mov_reg64(21, source)?;
    a.mov_reg64(22, staging)?;
    a.mov_imm64(24, input_bytes)?;
    a.add_reg64(23, 22, 24)?;

    // Pair columns s and s+64 in two of the four live FP32 lanes.
    a.mov_reg64(20, 21)?;
    a.mov_reg64(2, 22)?;
    a.mov_imm64(7, 4096)?;
    a.mov_imm64(19, u64::from(groups))?;
    let next_group = a.label();
    let next_column = a.label();
    a.bind(next_group)?;
    a.mov_reg64(1, 20)?;
    a.mov_imm64(3, 64)?;
    a.bind(next_column)?;
    a.load(Width::Word, 4, 1, 0)?;
    a.store(Width::Word, 4, 2, 0)?;
    a.load(Width::Word, 4, 1, 2048)?;
    a.store(Width::Word, 4, 2, 4)?;
    for offset in [8, 16, 24] {
        a.store(Width::Dword, 31, 2, offset)?;
    }
    a.add_imm64(1, 1, 32)?;
    a.add_imm64(2, 2, 32)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, next_column)?;
    a.add_reg64(20, 20, 7)?;
    a.sub_imm64(19, 19, 1)?;
    a.cmp_imm64(19, 0)?;
    a.b_cond(Condition::Ne, next_group)?;

    // Seed p0 by integer transfers, then perform p1..pG-1 on the VPU.
    a.mov_reg64(1, 22)?;
    a.mov_reg64(2, 23)?;
    a.mov_imm64(3, 256)?;
    let seed = a.label();
    a.bind(seed)?;
    a.load(Width::Dword, 4, 1, 0)?;
    a.store(Width::Dword, 4, 2, 0)?;
    a.add_imm64(1, 1, 8)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, seed)?;
    super::publish_span(a, 22, input_bytes + 2048)?;
    for ((label, register), (pointer, field)) in descriptors
        .into_iter()
        .zip([25, 26, 27, 28])
        .zip([(22, 16), (23, 16), (23, 16), (23, 24)])
    {
        a.adr(register, label)?;
        a.store(Width::Dword, pointer, register, field)?;
        super::publish_span(a, register, 256)?;
    }
    a.adr(29, main)?;
    super::publish_span(a, 29, 1320)?;
    a.adr(30, final_main)?;
    super::publish_span(a, 30, 1320)?;
    a.mov_imm64(24, 0xff_1000_a500_0000)?;
    for register in [29, 30] {
        a.orr_reg64(register, register, 24)?;
    }
    a.add_imm64(20, 22, 2048)?;
    a.mov_imm64(19, u64::from(groups - 1))?;
    let fold = a.label();
    let failed = a.label();
    let cleanup = a.label();
    a.bind(fold)?;
    a.store(Width::Dword, 20, 25, 16)?;
    super::publish_span(a, 25, 256)?;
    a.cmp_imm64(19, 1)?;
    a.csel64(24, 30, 29, Condition::Eq)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(failed))?;
    let imm = TucOperand::Immediate;
    let reg = TucOperand::Register;
    let empty = [imm(0); 4];
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait = TucCommand::wait(false, 1, 0);
    let dma_args =
        |r| [reg(r), imm(0xffff_ffff), imm(0xffff_ffff), imm(0xffff_ffff)];
    let commands = [
        (dma, dma_args(27)),
        (wait, empty),
        (dma, dma_args(25)),
        (wait, empty),
        (dma, dma_args(26)),
        (wait, empty),
        (
            TucCommand::registers(13, [0, 1, 2, 3], false)?,
            configuration.vrf_load.map(imm),
        ),
        (TucCommand::wait(true, 0, 0), empty),
        (
            TucCommand::registers(4, [0; 4], false)?,
            [reg(24), imm(0), imm(0), imm(0)],
        ),
        (TucCommand::execute(false, 0, 0x2b), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(28)),
        (wait, empty),
    ];
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        &commands,
        11,
        [12, 13, 14, 15],
        Some(failed),
    )?;
    a.dsb_sy();
    a.add_imm64(20, 20, 2048)?;
    a.sub_imm64(19, 19, 1)?;
    a.cmp_imm64(19, 0)?;
    a.b_cond(Condition::Ne, fold)?;

    let width = if output == MatrixOutput::Bf16 {
        Width::Half
    } else {
        Width::Word
    };
    let lane_bytes = if output == MatrixOutput::Bf16 { 2 } else { 4 };
    a.mov_reg64(1, 23)?;
    a.mov_reg64(2, 21)?;
    a.add_imm64(3, 21, 2048)?;
    a.mov_imm64(7, 64)?;
    let unpack = a.label();
    a.bind(unpack)?;
    a.load(width, 4, 1, 0)?;
    a.store(width, 4, 2, 0)?;
    a.load(width, 4, 1, lane_bytes)?;
    a.store(width, 4, 3, 0)?;
    for register in [1, 2, 3] {
        a.add_imm64(register, register, 32)?;
    }
    a.sub_imm64(7, 7, 1)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Ne, unpack)?;
    a.mov_imm64(0, 0)?;
    a.b(cleanup)?;
    a.bind(failed)?;
    a.mov_imm64(0, 3)?;
    a.bind(cleanup)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, STACK_BYTES as u16)?;
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Ne, returned)
}
