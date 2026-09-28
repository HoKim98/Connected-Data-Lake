//! BF16 matrix multiplication with a resident SRAM weight panel.

use crate::{device::{NativeDeviceTask, NativeGroupedBf16Gemv, sram_page_table},
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width,
        TUC_YIELD_STACK_BYTES}};

mod device;

pub use crate::native_matrix::MatrixOutput;

const FRAME_BYTES: usize = 192;
pub const STACK_BYTES: usize = FRAME_BYTES + TUC_YIELD_STACK_BYTES;
const PANEL_ROWS: u64 = NativeGroupedBf16Gemv::OUTPUT_ROWS;

/// Integer-register slots for X[M,K], W[N,K], Y[M,N], M, N, and K.
#[derive(Clone, Copy, Debug)]
pub struct MatmulArguments {
    pub input: u32,
    pub weights: u32,
    pub output: u32,
    pub rows: u32,
    pub outputs: u32,
    pub columns: u32,
}

/// One input tile, one resident weight panel, and one packet result tile.
pub fn workspace_bytes(columns: &[u64]) -> Result<u64, String> {
    columns.iter().copied().filter(|&columns| columns > 0).map(|columns| {
        Ok(device::Tile::new(columns)?.workspace_bytes())
    }).collect::<Result<Vec<_>, String>>()?.into_iter().max()
        .ok_or_else(|| "batched BF16 lowering needs a positive input width".into())
}

/// X19 carries the guest register file and X20 the guest memory base.
/// Source input matrices retain their contents throughout the call, and Y
/// occupies its own allocation. The launch owns the Tensor Unit until return.
/// Each 128-row weight panel stays in SRAM across all M input vectors.
pub fn emit_callable(arguments: MatmulArguments, columns: &[u64], workspace: u64)
    -> Result<NativeDeviceTask, String>
{
    emit_callable_output(arguments, columns, workspace, MatrixOutput::Bf16)
}

/// Retain FP32 contraction results or round them to BF16 in Commit.
pub fn emit_callable_output(arguments: MatmulArguments, columns: &[u64],
    workspace: u64, output: MatrixOutput) -> Result<NativeDeviceTask, String>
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
    let schedules = columns.iter().copied().filter(|&columns| columns > 0)
        .map(|columns| (columns, a.label())).collect::<Vec<_>>();
    for &(columns, label) in &schedules {
        a.mov_imm64(2, columns)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Eq, label)?;
    }
    a.b(failed)?;
    for (columns, label) in schedules {
        a.bind(label)?;
        let tile = device::Tile::new(columns)?;
        let geometry = tile.vector;
        for (local, offset) in [(160, 0), (168, tile.input_bytes),
            (176, tile.input_bytes + geometry.weight_bytes)] {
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
        a.mov_imm64(3, geometry.logical_input_bytes)?;
        a.mul_reg64(1, 1, 3)?;
        a.load(Width::Dword, 3, 31, 104)?;
        a.add_reg64(1, 3, 1)?;
        let packed = a.label();
        let copy_panel = a.label();
        if columns == geometry.padded_columns {
            let aligned_panel = a.label();
            a.cmp_imm64(2, PANEL_ROWS as u16)?;
            a.b_cond(Condition::Eq, aligned_panel)?;
            a.cmp_imm64(2, NativeGroupedBf16Gemv::PHYSICAL_SLICES as u16)?;
            a.b_cond(Condition::Hi, copy_panel)?;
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
        a.mov_imm64(3, columns)?;
        copy_halfwords(&mut a, 1, 2, 3)?;
        a.mov_reg64(5, 1)?;
        a.mov_imm64(3, geometry.padded_columns - columns)?;
        zero_halfwords(&mut a, 2, 3)?;
        a.mov_reg64(6, 2)?;
        a.sub_imm64(7, 7, 1)?;
        a.b(copy_row)?;
        a.bind(copied_rows)?;
        a.load(Width::Dword, 1, 31, 152)?;
        let active_rows_ready = a.label();
        a.cmp_imm64(1, NativeGroupedBf16Gemv::PHYSICAL_SLICES as u16)?;
        a.b_cond(Condition::Ls, active_rows_ready)?;
        a.mov_imm64(3, PANEL_ROWS)?;
        a.sub_reg64(3, 3, 1)?;
        a.mov_imm64(4, geometry.padded_columns)?;
        a.mul_reg64(3, 3, 4)?;
        a.mov_reg64(2, 6)?;
        zero_halfwords(&mut a, 2, 3)?;
        a.bind(active_rows_ready)?;
        a.load(Width::Dword, 1, 31, 168)?;
        a.bind(packed)?;
        a.store(Width::Dword, 1, 26, 16)?;
        // Each resident panel publishes its active slice and Time dimensions.
        // The grouped Main schedule retains the common 128-packet output.
        a.load(Width::Dword, 1, 31, 152)?;
        a.cmp_imm64(1, NativeGroupedBf16Gemv::PHYSICAL_SLICES as u16)?;
        a.mov_imm64(2, NativeGroupedBf16Gemv::PHYSICAL_SLICES)?;
        a.csel64(2, 1, 2, Condition::Ls)?;
        a.store(Width::Half, 2, 26, 34)?;
        a.store(Width::Half, 2, 26, 82)?;
        a.mov_imm64(2, 1)?;
        a.mov_imm64(3, NativeGroupedBf16Gemv::TIME_GROUPS)?;
        a.csel64(2, 2, 3, Condition::Ls)?;
        a.store(Width::Half, 2, 26, 36)?;
        a.store(Width::Half, 2, 26, 84)?;
        publish_record(&mut a, 26)?;
        // The panel DMA retires once. Subsequent input iterations only read
        // the weight region through the main-context contraction stream.
        submit_weights(&mut a, returned)?;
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
        a.mov_imm64(3, geometry.logical_input_bytes)?;
        a.mul_reg64(1, 1, 3)?;
        a.load(Width::Dword, 3, 31, 96)?;
        a.add_reg64(1, 3, 1)?;
        let copy_input = a.label();
        let input_ready = a.label();
        if geometry.padded_columns == columns {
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
        a.mov_imm64(3, columns)?;
        copy_halfwords(&mut a, 1, 2, 3)?;
        a.mov_reg64(5, 1)?;
        a.mov_imm64(3, geometry.padded_columns - columns)?;
        zero_halfwords(&mut a, 2, 3)?;
        a.mov_reg64(6, 2)?;
        a.sub_imm64(7, 7, 1)?;
        a.cmp_imm64(7, 0)?;
        a.b_cond(Condition::Ne, pack_row)?;
        a.load(Width::Dword, 1, 31, 160)?;
        a.bind(input_ready)?;
        a.store(Width::Dword, 1, 25, 16)?;
        publish_tile(&mut a, geometry)?;
        a.dsb_sy();
        submit_input(&mut a, returned)?;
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
        a.mov_imm64(3, geometry.output_packet_bytes)?;
        a.add_reg64(6, 6, 3)?;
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

fn submit_input(a: &mut RngdAssembler, returned: Label) -> Result<(), String> {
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

/// Publish the live M extent to each producer and consumer of the tile.
fn publish_tile(a: &mut RngdAssembler, geometry: NativeGroupedBf16Gemv)
    -> Result<(), String>
{
    a.load(Width::Dword, 1, 31, 184)?;
    for (register, offsets) in [(25, [40, 88]), (27, [38, 86])] {
        for offset in offsets { a.store(Width::Half, 1, register, offset)?; }
    }
    for offset in [0x24, 0xa4, 0x112] {
        a.store(Width::Half, 1, 23, offset)?;
    }
    a.mov_imm64(2, u64::from(geometry.reduction_flits) * 2)?;
    a.mul_reg64(2, 2, 1)?;
    a.store(Width::Word, 2, 23, 0x50)?;
    a.store(Width::Half, 2, 28, 0x40)?;
    a.lsl_imm64(3, 2, 2)?;
    a.store(Width::Half, 3, 28, 0x10)?;
    a.store(Width::Half, 3, 28, 0x44)?;
    a.lsl_imm64(2, 2, 28)?;
    a.mov_imm64(3, 0x0010_0100_0000_0004)?;
    a.orr_reg64(2, 2, 3)?;
    a.store(Width::Dword, 2, 28, 0x80)?;
    publish_record(a, 25)?;
    publish_record(a, 27)?;
    publish_span(a, 23, 352)?;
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
