//! Callable FP32 array reductions through RNGD tree accumulators.

use crate::compiler::{
    device::{NativeDeviceTask, sram_page_table},
    device_reduce,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
};

use crate::consts::compiler::native_reduce::{
    BATCH_PACKETS, FRAME_BYTES, FRESH_ELEMENTS, INPUT_BYTES,
};
pub(crate) use crate::consts::compiler::native_reduce::{
    STACK_BYTES, WORKSPACE_BYTES,
};
pub(crate) use device_reduce::ReduceOperation;

/// Input and length are guest integer slots; output_float is a byte offset
/// within the guest FP register bank rooted at X19.
#[derive(Copy, Clone, Debug)]
pub(crate) struct ReduceArguments {
    pub(crate) input: u32,
    pub(crate) length: u32,
    pub(crate) output_float: u32,
}

/// FP32 sums retain aligned four-value trees and seed the next temporal
/// accumulator with the preceding batch. Integer transfers retain FP32 bits.
pub(crate) fn emit_callable(
    operation: ReduceOperation,
    arguments: ReduceArguments,
    workspace: u64,
) -> Result<NativeDeviceTask, String> {
    emit_callable_input(operation, arguments, workspace, false)
}

/// BF16 inputs expand exactly to FP32 before the square and temporal sum.
pub(crate) fn emit_bf16_square_callable(
    arguments: ReduceArguments,
    workspace: u64,
) -> Result<NativeDeviceTask, String> {
    emit_callable_input(ReduceOperation::Sum, arguments, workspace, true)
}

fn emit_callable_input(
    operation: ReduceOperation,
    arguments: ReduceArguments,
    workspace: u64,
    square_bf16: bool,
) -> Result<NativeDeviceTask, String> {
    let single_lane = square_bf16;
    let carry_word = operation == ReduceOperation::Max;
    let mut a = RngdAssembler::new();
    let returned = a.label();
    let next_batch = a.label();
    let done = a.label();
    a.sub_imm64(31, 31, FRAME_BYTES as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.mov_imm64(1, u64::from(arguments.input) * 8)?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Dword, 1, 1, 0)?;
    a.add_reg64(1, 20, 1)?;
    a.store(Width::Dword, 1, 31, 96)?;
    a.mov_imm64(1, u64::from(arguments.length) * 8)?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Dword, 1, 1, 0)?;
    a.store(Width::Dword, 1, 31, 104)?;
    a.mov_imm64(1, u64::from(operation.identity_bits()))?;
    a.store(Width::Word, 1, 31, 112)?;
    a.mov_imm64(21, workspace)?;
    a.add_reg64(21, 20, 21)?;
    a.mov_imm64(22, INPUT_BYTES)?;
    a.add_reg64(22, 21, 22)?;
    a.bind(next_batch)?;
    a.load(Width::Dword, 3, 31, 104)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(
        4,
        if single_lane {
            u64::from(BATCH_PACKETS)
        } else {
            FRESH_ELEMENTS - u64::from(carry_word)
        },
    )?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, 120)?;
    a.mov_reg64(2, 21)?;
    a.mov_imm64(4, INPUT_BYTES / 8)?;
    let identity = u64::from(operation.identity_bits());
    a.mov_imm64(5, identity | (identity << 32))?;
    let fill = a.label();
    a.bind(fill)?;
    a.store(Width::Dword, 5, 2, 0)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(4, 4, 1)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, fill)?;
    for offset in (0..device_reduce::OUTPUT_BYTES as u32).step_by(8) {
        a.store(Width::Dword, 31, 22, offset)?;
    }
    if carry_word {
        a.load(Width::Word, 4, 31, 112)?;
        a.store(Width::Word, 4, 21, 0)?;
    }
    a.load(Width::Dword, 1, 31, 96)?;
    a.add_imm64(2, 21, if carry_word { 4 } else { 0 })?;
    let pack = a.label();
    a.bind(pack)?;
    a.load(
        if square_bf16 {
            Width::Half
        } else {
            Width::Word
        },
        4,
        1,
        0,
    )?;
    a.store(
        if square_bf16 {
            Width::Half
        } else {
            Width::Word
        },
        4,
        2,
        0,
    )?;
    a.add_imm64(1, 1, if square_bf16 { 2 } else { 4 })?;
    a.add_imm64(2, 2, if single_lane { 16 } else { 4 })?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, pack)?;
    a.store(Width::Dword, 1, 31, 96)?;
    a.dsb_sy();
    append_batch(&mut a, operation, returned, square_bf16)?;
    a.dsb_sy();
    a.load(Width::Word, 4, 22, 0)?;
    a.store(Width::Word, 4, 31, 112)?;
    a.load(Width::Dword, 3, 31, 104)?;
    a.load(Width::Dword, 4, 31, 120)?;
    a.sub_reg64(3, 3, 4)?;
    a.store(Width::Dword, 3, 31, 104)?;
    a.b(next_batch)?;
    a.bind(done)?;
    a.load(Width::Word, 2, 31, 112)?;
    a.mov_imm64(1, u64::from(arguments.output_float))?;
    a.add_reg64(1, 19, 1)?;
    a.store(Width::Word, 2, 1, 0)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, FRAME_BYTES as u16)?;
    a.ret(30)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

fn append_batch(
    a: &mut RngdAssembler,
    operation: ReduceOperation,
    returned: Label,
    square_bf16: bool,
) -> Result<(), String> {
    let mut configuration = device_reduce::configuration_for_packets(
        operation,
        0,
        INPUT_BYTES,
        BATCH_PACKETS,
    )?;
    if square_bf16 {
        use crate::compiler::isa::FpClusterSource::{
            Hang, ToClusterIo, ToMul0,
        };
        // The fetch adapter expands eight BF16 lanes to one FP32 flit.
        // Lane zero carries the source value and depth zero retains its order.
        configuration.main_sfr.set_u32(0x0c, 0x0008_0080)?;
        configuration.main_sfr.set_u8(0x1c, 16)?;
        configuration.main_sfr.set_i32(0x30, 16)?;
        configuration
            .main_sfr
            .set_u32(0x50, u32::from(BATCH_PACKETS))?;
        configuration.main_sfr.set_u16(0x54, 4)?;
        configuration.main_sfr.set_u8(0x3b0, 0x05)?;
        configuration.main_sfr.set_u8(0x3f3, 1)?;
        for axis in 0..8 {
            configuration.main_sfr.set_u16(
                0x3c0 + axis * 2,
                match axis {
                    0 => 2,
                    1 => BATCH_PACKETS,
                    _ => 1,
                },
            )?;
            configuration.main_sfr.set_u8(
                0x3d0 + axis,
                match axis {
                    0 => 1,
                    2 => 2,
                    _ => 0,
                },
            )?;
        }
        configuration.dma[0].source_limits[0] = BATCH_PACKETS / 2;
        configuration.dma[0].destination_limits[0] = BATCH_PACKETS / 2;
        configuration.main_sfr.set_fp_sources([
            Hang,
            Hang,
            Hang,
            ToClusterIo,
            Hang,
            ToMul0,
        ])?;
        configuration.main_sfr.set_u32(0x380, 0xf0000111)?;
    }
    let entry = a.label();
    a.b(entry)?;
    let descriptors = configuration
        .dma
        .iter()
        .map(|dma| a.append_data_aligned(&dma.encode(), 256))
        .collect::<Result<Vec<_>, _>>()?;
    let main = a.append_data_aligned(configuration.main_sfr.bytes(), 16)?;
    let pages = a.append_data_aligned(&sram_page_table(), 64)?;
    a.bind(entry)?;
    for ((label, descriptor), (pointer, offset)) in descriptors
        .into_iter()
        .zip([25, 26, 27])
        .zip([(21, 16), (22, 16), (22, 24)])
    {
        a.adr(descriptor, label)?;
        a.store(Width::Dword, pointer, descriptor, offset)?;
        a.clean_descriptor(descriptor)?;
    }
    a.adr(23, main)?;
    a.adr(29, pages)?;
    a.clean_descriptor(29)?;
    a.mov_imm64(30, 0xff_0200_1000_0000)?;
    a.orr_reg64(29, 29, 30)?;
    if operation == ReduceOperation::Sum {
        a.load(Width::Word, 1, 31, 112)?;
        a.store(Width::Word, 1, 23, 0x3b8)?;
        a.add_imm64(24, 23, 0x3b8)?;
        a.clean_descriptor(24)?;
    }
    a.mov_imm64(24, 0xff_1000_a500_0000)?;
    a.orr_reg64(23, 23, 24)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    let imm = TucOperand::Immediate;
    let reg = TucOperand::Register;
    let empty = [imm(0); 4];
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait = TucCommand::wait(false, 1, 0);
    let dma_args = |register| {
        [
            reg(register),
            imm(0xffff_ffff),
            imm(0xffff_ffff),
            imm(0xffff_ffff),
        ]
    };
    let commands = [
        (
            TucCommand::imm_to_sfr(0, 1)?,
            [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)],
        ),
        (
            TucCommand::registers(4, [0; 4], false)?,
            [reg(29), imm(0), imm(0), imm(0)],
        ),
        (
            TucCommand::imm_to_sfr(0, 128)?,
            [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)],
        ),
        (dma, dma_args(26)),
        (wait, empty),
        (dma, dma_args(25)),
        (wait, empty),
        (
            TucCommand::registers(4, [0; 4], false)?,
            [reg(23), imm(0), imm(0), imm(0)],
        ),
        (TucCommand::execute(false, 0, 0x2b), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(27)),
        (wait, empty),
    ];
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        &commands,
        11,
        [12, 13, 14, 15],
        Some(returned),
    )
}
