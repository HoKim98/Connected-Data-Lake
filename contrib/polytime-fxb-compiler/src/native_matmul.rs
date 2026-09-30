//! BF16 matrix multiplication with SRAM K-leaf panels and device FP32 folds.

use crate::{device::{NativeDeviceTask, NativeGroupedBf16Gemv, sram_page_table},
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width,
        TUC_YIELD_STACK_BYTES}};

mod device;
mod group_sum;

pub use crate::native_matrix::{MatrixOutput, ReadOnlyInput};

const FRAME_BYTES: usize = 224;
pub const STACK_BYTES: usize = FRAME_BYTES + group_sum::STACK_BYTES + TUC_YIELD_STACK_BYTES;
const PANEL_ROWS: u64 = NativeGroupedBf16Gemv::OUTPUT_ROWS;

/// Integer-register slots for X[M,input_stride], W[N,weight_stride], Y[M,N],
/// M, N, and K. Optional row strides use BF16 elements and default to K.
#[derive(Clone, Copy, Debug)]
pub struct MatmulArguments {
    pub input: u32,
    pub weights: u32,
    pub output: u32,
    pub rows: u32,
    pub outputs: u32,
    pub columns: u32,
    pub input_stride: Option<u32>,
    pub weight_stride: Option<u32>,
}

/// One input tile, one resident weight panel, and one packet result tile.
pub fn workspace_bytes(columns: &[u64]) -> Result<u64, String> {
    columns.iter().copied().filter(|&columns| columns > 0)
        .flat_map(|columns| device::GROUPS.into_iter().map(move |groups| (columns, groups)))
        .map(|(columns, groups)| {
            Ok(device::Tile::new(columns, groups, MatrixOutput::F32)?.workspace_bytes())
        }).collect::<Result<Vec<_>, String>>()?.into_iter().max()
        .ok_or_else(|| "batched BF16 lowering needs a positive input width".into())
}

/// X19 carries the guest register file and X20 the guest memory base.
/// Source input matrices retain their contents throughout the call, and Y
/// occupies its own allocation. The launch owns the Tensor Unit until return.
/// Each 128-row weight panel supplies all M input vectors in K-leaf order.
pub fn emit_callable(arguments: MatmulArguments, columns: &[u64], workspace: u64,
    read_only: &[ReadOnlyInput])
    -> Result<NativeDeviceTask, String>
{
    emit_callable_output(arguments, columns, workspace, read_only, MatrixOutput::Bf16)
}

/// Retain FP32 contraction results or round them to BF16 in Commit.
pub fn emit_callable_output(arguments: MatmulArguments, columns: &[u64],
    workspace: u64, read_only: &[ReadOnlyInput], output: MatrixOutput)
    -> Result<NativeDeviceTask, String>
{
    let (output_width, output_bytes, output_shift) = match output {
        MatrixOutput::Bf16 => (Width::Half, 2, 1),
        MatrixOutput::F32 => (Width::Word, 4, 2),
    };
    let mut a = RngdAssembler::new();
    let done = a.label();
    let failed = a.label();
    let returned = a.label();
    a.sub_imm64(31, 31, FRAME_BYTES as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local) in [(arguments.input, 96), (arguments.weights, 104),
        (arguments.output, 112)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for (slot, local) in [(arguments.rows, 120), (arguments.outputs, 128)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Eq, done)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 19, arguments.columns * 8)?;
    for (slot, local) in [(arguments.input_stride, 192),
        (arguments.weight_stride, 200)] {
        if let Some(slot) = slot {
            a.load(Width::Dword, 2, 19, slot * 8)?;
        } else {
            a.mov_reg64(2, 1)?;
        }
        a.lsl_imm64(2, 2, 1)?;
        a.store(Width::Dword, 2, 31, local)?;
    }
    let nonempty = a.label();
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, nonempty)?;
    a.load(Width::Dword, 2, 31, 112)?;
    a.load(Width::Dword, 3, 31, 120)?;
    a.load(Width::Dword, 4, 31, 128)?;
    a.mul_reg64(3, 3, 4)?;
    if output == MatrixOutput::F32 { a.lsl_imm64(3, 3, 1)?; }
    zero_halfwords(&mut a, 2, 3)?;
    a.b(done)?;
    a.bind(nonempty)?;
    a.store(Width::Dword, 31, 31, 208)?;
    let weight_selected = a.label();
    for input in read_only {
        let next = a.label();
        a.load(Width::Dword, 2, 31, 104)?;
        a.mov_imm64(3, input.invocation_word)?;
        a.add_reg64(3, 20, 3)?;
        a.load(Width::Dword, 3, 3, 0)?;
        a.add_reg64(3, 20, 3)?;
        a.cmp_reg64(2, 3)?;
        a.b_cond(Condition::Ne, next)?;
        a.load(Width::Dword, 3, 31, 128)?;
        a.load(Width::Dword, 4, 31, 200)?;
        a.mul_reg64(3, 3, 4)?;
        a.mov_imm64(4, input.bytes)?;
        a.cmp_reg64(3, 4)?;
        a.b_cond(Condition::Hi, next)?;
        a.mov_imm64(2, 1)?;
        a.store(Width::Dword, 2, 31, 208)?;
        a.b(weight_selected)?;
        a.bind(next)?;
    }
    a.bind(weight_selected)?;
    let dispatch = columns.iter().copied().filter(|&columns| columns > 0)
        .map(|columns| (columns, a.label())).collect::<Vec<_>>();
    let schedules = dispatch.iter().flat_map(|&(columns, _)| {
        device::GROUPS.into_iter().map(move |groups| (columns, groups))
    }).map(|(columns, groups)| (columns, groups, a.label())).collect::<Vec<_>>();
    for &(columns, label) in &dispatch {
        a.mov_imm64(2, columns)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Eq, label)?;
    }
    a.b(failed)?;
    for (columns, label) in dispatch {
        a.bind(label)?;
        let branch = |groups| schedules.iter()
            .find(|&&(width, count, _)| width == columns && count == groups)
            .map(|&(_, _, label)| label).expect("compiled K-group branch");
        a.load(Width::Dword, 2, 31, 128)?;
        a.cmp_imm64(2, 1)?;
        a.b_cond(Condition::Eq, branch(1))?;
        a.load(Width::Dword, 2, 31, 208)?;
        a.cmp_imm64(2, 0)?;
        a.b_cond(Condition::Eq, branch(1))?;
        a.load(Width::Dword, 2, 31, 200)?;
        a.mov_imm64(3, columns * 2)?;
        a.cmp_reg64(2, 3)?;
        a.b_cond(Condition::Hi, branch(16))?;
        a.load(Width::Dword, 2, 31, 128)?;
        a.mov_imm64(3, columns)?;
        a.cmp_reg64(2, 3)?;
        a.b_cond(Condition::Hi, branch(4))?;
        a.b_cond(Condition::Cc, branch(64))?;
        a.b(branch(8))?;
    }
    for (columns, groups, label) in schedules {
        a.bind(label)?;
        let tile = device::Tile::new(columns, groups, output)?;
        let geometry = tile.vector;
        for (local, offset) in [(160, 0), (168, tile.input_bytes),
            (176, tile.input_bytes + tile.weight_scratch_bytes)] {
            a.mov_imm64(1, workspace + offset)?;
            a.add_reg64(1, 20, 1)?;
            a.store(Width::Dword, 1, 31, local)?;
        }
        let data = append_schedule_data(&mut a, tile, output)?;
        for (descriptor, register, local, field) in [
            (data.input, 25, 160, 16), (data.output, 27, 176, 24)] {
            a.adr(register, descriptor)?;
            a.load(Width::Dword, 1, 31, local)?;
            a.store(Width::Dword, 1, register, field)?;
            publish_record(&mut a, register)?;
        }
        a.adr(26, data.weights)?;
        a.adr(23, data.main)?;
        a.adr(28, data.trf)?;
        a.adr(29, data.fill)?;
        a.mov_imm64(24, 0xff_ffff)?;
        for register in [23, 28, 29] {
            a.cmp_reg64(register, 24)?;
            a.b_cond(Condition::Hi, failed)?;
        }
        a.store(Width::Dword, 31, 31, 136)?;
        let next_panel = a.label();
        let next_input = a.label();
        let panel_done = a.label();
        a.bind(next_panel)?;
        a.load(Width::Dword, 1, 31, 136)?;
        a.load(Width::Dword, 2, 31, 128)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Cs, done)?;
        a.sub_reg64(2, 2, 1)?;
        a.mov_imm64(3, PANEL_ROWS)?;
        a.cmp_reg64(2, 3)?;
        a.csel64(2, 2, 3, Condition::Cc)?;
        a.store(Width::Dword, 2, 31, 152)?;
        a.load(Width::Dword, 3, 31, 200)?;
        a.mul_reg64(1, 1, 3)?;
        a.load(Width::Dword, 3, 31, 104)?;
        a.add_reg64(1, 3, 1)?;
        let packed = a.label();
        let copy_panel = a.label();
        if columns == geometry.padded_columns {
            a.load(Width::Dword, 3, 31, 200)?;
            a.mov_imm64(4, geometry.logical_input_bytes)?;
            a.cmp_reg64(3, 4)?;
            a.b_cond(Condition::Ne, copy_panel)?;
            let aligned_panel = a.label();
            a.cmp_imm64(2, PANEL_ROWS as u16)?;
            a.b_cond(Condition::Ne, copy_panel)?;
            a.b(aligned_panel)?;
            a.bind(aligned_panel)?;
            a.mov_imm64(3, 31)?;
            a.and_reg64(3, 1, 3)?;
            a.cmp_imm64(3, 0)?;
            a.b_cond(Condition::Ne, copy_panel)?;
            // HBM uses the firmware's Device mapping; SCM uses Normal WB.
            let published = a.label();
            a.mov_imm64(3, 0xc000_000000)?;
            a.cmp_reg64(1, 3)?;
            a.b_cond(Condition::Cs, published)?;
            a.load(Width::Dword, 2, 31, 152)?;
            a.mov_imm64(3, geometry.input_bytes)?;
            a.mul_reg64(2, 2, 3)?;
            publish_span_register(&mut a, 1, 2)?;
            a.bind(published)?;
            a.b(packed)?;
        }
        a.bind(copy_panel)?;
        a.mov_reg64(5, 1)?;
        a.load(Width::Dword, 6, 31, 168)?;
        a.mov_reg64(7, 2)?;
        let copy_row = a.label();
        let copied_rows = a.label();
        a.bind(copy_row)?;
        a.cmp_imm64(7, 0)?;
        a.b_cond(Condition::Eq, copied_rows)?;
        a.mov_reg64(1, 5)?;
        a.mov_reg64(2, 6)?;
        pack_k_leaves(&mut a, tile)?;
        a.load(Width::Dword, 3, 31, 200)?;
        a.add_reg64(5, 5, 3)?;
        a.mov_reg64(6, 2)?;
        a.sub_imm64(7, 7, 1)?;
        a.b(copy_row)?;
        a.bind(copied_rows)?;
        a.load(Width::Dword, 1, 31, 152)?;
        a.mov_imm64(3, PANEL_ROWS)?;
        a.sub_reg64(3, 3, 1)?;
        a.mov_imm64(4, geometry.padded_columns)?;
        a.mul_reg64(3, 3, 4)?;
        a.mov_reg64(2, 6)?;
        zero_halfwords(&mut a, 2, 3)?;
        a.load(Width::Dword, 1, 31, 168)?;
        a.bind(packed)?;
        a.mov_reg64(21, 1)?;
        a.store(Width::Dword, 1, 26, 16)?;
        publish_record(&mut a, 26)?;
        // A whole-K panel remains resident. K leaves reload their own SRAM
        // panel while the packed HBM weights serve successive input vectors.
        if tile.groups == 1 { submit_weights(&mut a, returned)?; }
        a.store(Width::Dword, 31, 31, 144)?;
        a.bind(next_input)?;
        a.load(Width::Dword, 1, 31, 144)?;
        a.load(Width::Dword, 2, 31, 120)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Cs, panel_done)?;
        a.sub_reg64(2, 2, 1)?;
        a.mov_imm64(3, u64::from(tile.rows))?;
        a.cmp_reg64(2, 3)?;
        a.csel64(2, 2, 3, Condition::Cc)?;
        a.store(Width::Dword, 2, 31, 184)?;
        a.load(Width::Dword, 3, 31, 192)?;
        a.mul_reg64(1, 1, 3)?;
        a.load(Width::Dword, 3, 31, 96)?;
        a.add_reg64(1, 3, 1)?;
        let copy_input = a.label();
        let input_ready = a.label();
        if geometry.padded_columns == columns {
            a.load(Width::Dword, 3, 31, 192)?;
            a.mov_imm64(4, geometry.logical_input_bytes)?;
            a.cmp_reg64(3, 4)?;
            a.b_cond(Condition::Ne, copy_input)?;
            a.mov_imm64(3, 31)?;
            a.and_reg64(3, 1, 3)?;
            a.cmp_imm64(3, 0)?;
            a.b_cond(Condition::Ne, copy_input)?;
            // Aligned dense input tiles retain their source allocation. The
            // incoming task frame occupies the firmware's Normal WB window;
            // HBM rows use the Device mapping and publish through DSB.
            a.mov_imm64(3, 0x314000)?;
            a.cmp_reg64(1, 3)?;
            a.b_cond(Condition::Cc, input_ready)?;
            a.mov_imm64(3, 0x360000)?;
            a.cmp_reg64(1, 3)?;
            a.b_cond(Condition::Cs, input_ready)?;
            a.load(Width::Dword, 2, 31, 184)?;
            a.mov_imm64(3, geometry.input_bytes)?;
            a.mul_reg64(2, 2, 3)?;
            publish_span_register(&mut a, 1, 2)?;
            a.b(input_ready)?;
        }
        a.bind(copy_input)?;
        a.mov_reg64(5, 1)?;
        a.load(Width::Dword, 6, 31, 160)?;
        a.load(Width::Dword, 7, 31, 184)?;
        let pack_row = a.label();
        a.bind(pack_row)?;
        a.mov_reg64(1, 5)?;
        a.mov_reg64(2, 6)?;
        pack_k_leaves(&mut a, tile)?;
        a.load(Width::Dword, 3, 31, 192)?;
        a.add_reg64(5, 5, 3)?;
        a.mov_reg64(6, 2)?;
        a.sub_imm64(7, 7, 1)?;
        a.cmp_imm64(7, 0)?;
        a.b_cond(Condition::Ne, pack_row)?;
        a.load(Width::Dword, 1, 31, 160)?;
        a.bind(input_ready)?;
        if tile.groups > 1 {
            a.mov_reg64(22, 1)?;
            a.store(Width::Dword, 31, 31, 216)?;
            let next_leaf = a.label();
            a.bind(next_leaf)?;
            a.load(Width::Dword, 1, 31, 216)?;
            a.mov_imm64(2, tile.leaf_columns * 2)?;
            a.mul_reg64(2, 1, 2)?;
            a.add_reg64(3, 21, 2)?;
            a.store(Width::Dword, 3, 26, 16)?;
            a.add_reg64(3, 22, 2)?;
            a.store(Width::Dword, 3, 25, 16)?;
            a.mov_imm64(2, geometry.output_packet_bytes)?;
            a.mul_reg64(1, 1, 2)?;
            a.load(Width::Dword, 2, 31, 176)?;
            a.add_reg64(1, 2, 1)?;
            a.store(Width::Dword, 1, 27, 24)?;
            publish_record(&mut a, 26)?;
            publish_record(&mut a, 27)?;
            publish_tile(&mut a)?;
            a.dsb_sy();
            submit_weights(&mut a, returned)?;
            submit_input(&mut a, tile, returned)?;
            a.load(Width::Dword, 1, 31, 216)?;
            a.add_imm64(1, 1, 1)?;
            a.store(Width::Dword, 1, 31, 216)?;
            a.cmp_imm64(1, tile.groups)?;
            a.b_cond(Condition::Cc, next_leaf)?;
            a.load(Width::Dword, 1, 31, 176)?;
            a.load(Width::Dword, 2, 31, 168)?;
            a.mov_imm64(3, geometry.weight_bytes)?;
            a.add_reg64(2, 2, 3)?;
            group_sum::emit(&mut a, tile.groups, 1, 2, output, returned)?;
        } else {
            a.store(Width::Dword, 1, 25, 16)?;
            publish_tile(&mut a)?;
            a.dsb_sy();
            submit_input(&mut a, tile, returned)?;
        }
        a.load(Width::Dword, 6, 31, 176)?;
        a.load(Width::Dword, 2, 31, 144)?;
        a.load(Width::Dword, 3, 31, 128)?;
        a.mul_reg64(2, 2, 3)?;
        a.load(Width::Dword, 3, 31, 136)?;
        a.add_reg64(2, 2, 3)?;
        a.lsl_imm64(2, 2, output_shift)?;
        a.load(Width::Dword, 3, 31, 112)?;
        a.add_reg64(5, 3, 2)?;
        a.load(Width::Dword, 7, 31, 184)?;
        let next_result_row = a.label();
        a.bind(next_result_row)?;
        a.mov_reg64(1, 6)?;
        a.mov_reg64(2, 5)?;
        a.load(Width::Dword, 3, 31, 152)?;
        let next_result = a.label();
        let results_done = a.label();
        a.bind(next_result)?;
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Eq, results_done)?;
        a.load(output_width, 4, 1, 0)?;
        a.store(output_width, 4, 2, 0)?;
        a.add_imm64(1, 1, 32)?;
        a.add_imm64(2, 2, output_bytes)?;
        a.sub_imm64(3, 3, 1)?;
        a.b(next_result)?;
        a.bind(results_done)?;
        a.add_imm64(6, 6, output_bytes)?;
        a.load(Width::Dword, 3, 31, 128)?;
        a.lsl_imm64(3, 3, output_shift)?;
        a.add_reg64(5, 5, 3)?;
        a.sub_imm64(7, 7, 1)?;
        a.cmp_imm64(7, 0)?;
        a.b_cond(Condition::Ne, next_result_row)?;
        a.load(Width::Dword, 1, 31, 144)?;
        a.load(Width::Dword, 2, 31, 184)?;
        a.add_reg64(1, 1, 2)?;
        a.store(Width::Dword, 1, 31, 144)?;
        a.b(next_input)?;
        a.bind(panel_done)?;
        a.load(Width::Dword, 1, 31, 136)?;
        a.add_imm64(1, 1, PANEL_ROWS as u16)?;
        a.store(Width::Dword, 1, 31, 136)?;
        a.b(next_panel)?;
    }
    a.bind(failed)?;
    a.mov_imm64(0, 3)?;
    a.b(returned)?;
    a.bind(done)?;
    a.dsb_sy();
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, FRAME_BYTES as u16)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

struct ScheduleData {
    input: Label,
    weights: Label,
    output: Label,
    main: Label,
    trf: Label,
    fill: Label,
}

fn append_schedule_data(a: &mut RngdAssembler, tile: device::Tile, output: MatrixOutput)
    -> Result<ScheduleData, String>
{
    let configuration = tile.configuration(output)?;
    let entry = a.label();
    a.b(entry)?;
    let input = a.append_data_aligned(&configuration.dma[0].encode(), 256)?;
    let weights = a.append_data_aligned(&configuration.dma[1].encode(), 256)?;
    let output = a.append_data_aligned(&configuration.dma[2].encode(), 256)?;
    let main = a.append_data_aligned(configuration.main_sfr.bytes(), 16)?;
    let trf = a.append_data_aligned(&configuration.trf_sfr, 64)?;
    let fill = a.append_data_aligned(&sram_page_table(), 64)?;
    a.bind(entry)?;
    Ok(ScheduleData { input, weights, output, main, trf, fill })
}

fn submit_weights(a: &mut RngdAssembler, returned: Label) -> Result<(), String> {
    a.mov_imm64(24, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 29, 24)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    let imm = TucOperand::Immediate;
    let commands = [
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (TucCommand::registers(4, [0; 4], false)?, [TucOperand::Register(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
        (TucCommand::dma_w([0, 1, 2, 3])?, [TucOperand::Register(26),
            imm(0xffff_ffff), imm(0xffff_ffff), imm(0xffff_ffff)]),
        (TucCommand::wait(false, 1, 0), [imm(0); 4]),
    ];
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(returned))
}

fn submit_input(a: &mut RngdAssembler, tile: device::Tile, returned: Label)
    -> Result<(), String> {
    a.mov_imm64(24, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 29, 24)?;
    for index in 0..4_u8 {
        a.add_imm64(5 + index, 28, u16::from(index) * 64)?;
        a.mov_imm64(24, 0xff_0100_0800_0000 + u64::from(index) * 0x40_0000_0000)?;
        a.orr_reg64(5 + index, 5 + index, 24)?;
    }
    a.mov_imm64(24, 0xff_1000_a500_0000)?;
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
        (TucCommand::execute(false, 0, 0x27), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(27)), (wait, empty),
    ];
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(returned))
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

/// Pack each logical K leaf at its product-group rounding boundary.
fn pack_k_leaves(a: &mut RngdAssembler, tile: device::Tile) -> Result<(), String> {
    for group in 0..u64::from(tile.groups) {
        let start = group * tile.logical_leaf;
        let count = tile.vector.input_columns.saturating_sub(start).min(tile.logical_leaf);
        let physical = NativeGroupedBf16Gemv::BF16_PER_FLIT;
        let packed = if tile.products_per_root < physical {
            let blocks = count / tile.products_per_root;
            if blocks > 0 {
                a.mov_imm64(8, blocks)?;
                let next_block = a.label();
                a.bind(next_block)?;
                a.mov_imm64(3, tile.products_per_root)?;
                copy_halfwords(a, 1, 2, 3)?;
                a.mov_imm64(3, physical - tile.products_per_root)?;
                zero_halfwords(a, 2, 3)?;
                a.sub_imm64(8, 8, 1)?;
                a.cmp_imm64(8, 0)?;
                a.b_cond(Condition::Ne, next_block)?;
            }
            let tail = count % tile.products_per_root;
            if tail > 0 {
                a.mov_imm64(3, tail)?;
                copy_halfwords(a, 1, 2, 3)?;
                a.mov_imm64(3, physical - tail)?;
                zero_halfwords(a, 2, 3)?;
            }
            count.div_ceil(tile.products_per_root) * physical
        } else {
            if count > 0 {
                a.mov_imm64(3, count)?;
                copy_halfwords(a, 1, 2, 3)?;
            }
            count
        };
        let padding = tile.leaf_columns - packed;
        if padding > 0 {
            a.mov_imm64(3, padding)?;
            zero_halfwords(a, 2, 3)?;
        }
    }
    Ok(())
}

fn publish_tile(a: &mut RngdAssembler) -> Result<(), String> {
    publish_record(a, 25)?;
    publish_span(a, 23, 1320)?;
    publish_span(a, 28, 256)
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

fn publish_record(a: &mut RngdAssembler, address: u8) -> Result<(), String> {
    publish_span(a, address, 256)
}

/// The firmware maps task SCM as Normal WB and advertises its cache-line size.
fn publish_span(a: &mut RngdAssembler, address: u8, bytes: u64)
    -> Result<(), String>
{
    a.mov_imm64(9, bytes)?;
    publish_cache_lines(a, address)
}

fn publish_span_register(a: &mut RngdAssembler, address: u8, bytes: u8)
    -> Result<(), String>
{
    a.mov_reg64(9, bytes)?;
    publish_cache_lines(a, address)
}

fn publish_cache_lines(a: &mut RngdAssembler, address: u8)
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
