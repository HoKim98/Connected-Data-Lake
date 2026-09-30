//! FP32 and BF16 array arithmetic on the RNGD vector units.

use crate::{device::NativeDeviceTask, device_vector,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width,
        TUC_YIELD_STACK_BYTES}};

pub use device_vector::{BinaryFormat, BinaryOperation};

const FRAME_BYTES: usize = 144;
pub const STACK_BYTES: usize = FRAME_BYTES + TUC_YIELD_STACK_BYTES;
const PACKET_SPAN: u64 = device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;
pub const WORKSPACE_BYTES: u64 = 3 * PACKET_SPAN;
const BATCH_ELEMENTS: u64 =
    device_vector::PHYSICAL_SLICES * device_vector::FP32_LANES_PER_PACKET;

/// Guest integer slots carrying the two inputs, result pointer, and length.
#[derive(Clone, Copy, Debug)]
pub struct BinaryArguments {
    pub lhs: u32,
    pub rhs: u32,
    pub output: u32,
    pub length: u32,
}

/// Integer argument slots and the byte offset of the FP32 scalar in the
/// floating-point register file.
#[derive(Clone, Copy, Debug)]
pub struct ScalarArguments {
    pub input: u32,
    pub output: u32,
    pub length: u32,
    pub scalar_float: u32,
}

#[derive(Clone, Copy)]
enum RightInput {
    Array(u32),
    Scalar(u32),
}

pub fn emit_callable(operation: BinaryOperation, arguments: BinaryArguments,
    workspace: u64) -> Result<NativeDeviceTask, String>
{
    emit_callable_format(operation, arguments, workspace, BinaryFormat::F32)
}

/// Each slice combines four values. Forward-overlapping output advances one
/// element at a time to retain the source loop's load/store dependencies.
pub fn emit_callable_format(operation: BinaryOperation, arguments: BinaryArguments,
    workspace: u64, format: BinaryFormat) -> Result<NativeDeviceTask, String>
{
    emit_binary(operation, arguments.lhs, RightInput::Array(arguments.rhs),
        arguments.output, arguments.length, workspace, format)
}

/// Multiply a BF16 array by one FP32 scalar and narrow each result in Commit.
pub fn emit_scalar_callable(arguments: ScalarArguments, workspace: u64)
    -> Result<NativeDeviceTask, String>
{
    emit_scalar_callable_operation(BinaryOperation::Mul, arguments, workspace,
        BinaryFormat::Bf16)
}

/// Apply a binary operation with a dynamic FP32 scalar as its right operand.
/// F32ToBf16 reads FP32 array elements and rounds the hardware result in Commit.
pub fn emit_scalar_callable_operation(operation: BinaryOperation,
    arguments: ScalarArguments, workspace: u64, format: BinaryFormat)
    -> Result<NativeDeviceTask, String>
{
    emit_binary(operation, arguments.input,
        RightInput::Scalar(arguments.scalar_float), arguments.output,
        arguments.length, workspace, format)
}

fn emit_binary(operation: BinaryOperation, lhs: u32, rhs: RightInput,
    output: u32, length: u32, workspace: u64, format: BinaryFormat)
    -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let returned = a.label();
    let next_batch = a.label();
    let gather_batch = a.label();
    let done = a.label();
    let input_layout = |right: bool| match format {
        BinaryFormat::Bf16 => (Width::Half, 2),
        BinaryFormat::F32Bf16ToBf16 if right => (Width::Half, 2),
        _ => (Width::Word, 4),
    };
    let (output_width, output_element_bytes) = match format {
        BinaryFormat::F32 => (Width::Word, 4),
        BinaryFormat::Bf16 | BinaryFormat::F32ToBf16
            | BinaryFormat::F32Bf16ToBf16 => (Width::Half, 2),
    };
    a.sub_imm64(31, 31, FRAME_BYTES as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local) in [(lhs, 96), (output, 112)] {
        a.mov_imm64(1, u64::from(slot) * 8)?;
        a.add_reg64(1, 19, 1)?;
        a.load(Width::Dword, 1, 1, 0)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    match rhs {
        RightInput::Array(slot) => {
            a.mov_imm64(1, u64::from(slot) * 8)?;
            a.add_reg64(1, 19, 1)?;
            a.load(Width::Dword, 1, 1, 0)?;
            a.add_reg64(1, 20, 1)?;
        }
        RightInput::Scalar(offset) => {
            a.mov_imm64(1, u64::from(offset))?;
            a.add_reg64(1, 19, 1)?;
            a.load(Width::Word, 1, 1, 0)?;
        }
    }
    a.store(Width::Dword, 1, 31, 104)?;
    a.mov_imm64(1, u64::from(length) * 8)?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Dword, 1, 1, 0)?;
    a.store(Width::Dword, 1, 31, 120)?;
    a.mov_imm64(4, BATCH_ELEMENTS)?;
    a.load(Width::Dword, 2, 31, 112)?;
    for local in [96, 104] {
        if local == 104 && matches!(rhs, RightInput::Scalar(_)) { continue; }
        a.load(Width::Dword, 3, 31, 120)?;
        a.lsl_imm64(3, 3, if input_layout(local == 104).1 == 4 { 2 } else { 1 })?;
        let independent = a.label();
        a.load(Width::Dword, 1, 31, local)?;
        a.cmp_reg64(2, 1)?;
        a.b_cond(Condition::Ls, independent)?;
        a.sub_reg64(5, 2, 1)?;
        a.cmp_reg64(5, 3)?;
        a.b_cond(Condition::Cs, independent)?;
        a.mov_imm64(4, 1)?;
        a.bind(independent)?;
    }
    a.store(Width::Dword, 4, 31, 136)?;
    a.mov_imm64(21, workspace)?;
    a.add_reg64(21, 20, 21)?;
    a.add_imm64(22, 21, PACKET_SPAN as u16)?;
    a.add_imm64(23, 22, PACKET_SPAN as u16)?;
    a.bind(next_batch)?;
    a.load(Width::Dword, 3, 31, 120)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, done)?;
    if matches!(format, BinaryFormat::F32 | BinaryFormat::F32ToBf16) {
        let packed_batch = a.label();
        // A DMA reads one 32-byte flit at every sixteen-byte source stride.
        // Keep the final four elements in the staged path so every read stays
        // within the source array, including its final packet.
        a.cmp_imm64(3, (BATCH_ELEMENTS + 4) as u16)?;
        a.b_cond(Condition::Cc, packed_batch)?;
        a.load(Width::Dword, 4, 31, 136)?;
        a.cmp_imm64(4, BATCH_ELEMENTS as u16)?;
        a.b_cond(Condition::Ne, packed_batch)?;
        a.mov_imm64(5, 7)?;
        for local in [96, 104] {
            if local == 104 && matches!(rhs, RightInput::Scalar(_)) { continue; }
            a.load(Width::Dword, 1, 31, local)?;
            a.and_reg64(2, 1, 5)?;
            a.cmp_imm64(2, 0)?;
            a.b_cond(Condition::Ne, packed_batch)?;
        }
        a.mov_imm64(3, BATCH_ELEMENTS)?;
        a.store(Width::Dword, 3, 31, 128)?;
        a.load(Width::Dword, 21, 31, 96)?;
        a.add_imm64(1, 21, (BATCH_ELEMENTS * 4) as u16)?;
        a.store(Width::Dword, 1, 31, 96)?;
        if matches!(rhs, RightInput::Array(_)) {
            a.load(Width::Dword, 22, 31, 104)?;
            a.add_imm64(1, 22, (BATCH_ELEMENTS * 4) as u16)?;
            a.store(Width::Dword, 1, 31, 104)?;
        }
        a.dsb_sy();
        append_batch(&mut a, operation, format,
            matches!(rhs, RightInput::Scalar(_)), true, returned)?;
        a.b(gather_batch)?;
        a.bind(packed_batch)?;
        a.mov_imm64(21, workspace)?;
        a.add_reg64(21, 20, 21)?;
        a.add_imm64(22, 21, PACKET_SPAN as u16)?;
        a.load(Width::Dword, 3, 31, 120)?;
    }
    a.load(Width::Dword, 4, 31, 136)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, 128)?;
    // Each live lane is supplied by the pack loop and overwritten by the
    // elementwise pipeline. The tail keeps its private, unused lane values.
    for (local, packet) in [(96, 21), (104, 22)] {
        let scalar = local == 104 && matches!(rhs, RightInput::Scalar(_));
        if scalar { continue; }
        let (input_width, input_element_bytes) = input_layout(local == 104);
        a.load(Width::Dword, 1, 31, local)?;
        a.mov_reg64(2, packet)?;
        a.load(Width::Dword, 3, 31, 128)?;
        a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
        let pack = a.label();
        let lane = a.label();
        a.bind(pack)?;
        a.load(input_width, 4, 1, 0)?;
        if input_element_bytes == 2 { a.lsl_imm64(4, 4, 16)?; }
        a.add_imm64(1, 1, input_element_bytes)?;
        a.store(Width::Word, 4, 2, 0)?;
        a.add_imm64(2, 2, 4)?;
        a.sub_imm64(6, 6, 1)?;
        a.cmp_imm64(6, 0)?;
        a.b_cond(Condition::Ne, lane)?;
        a.add_imm64(2, 2,
            (device_vector::PACKET_BYTES - device_vector::FP32_LANES_PER_PACKET * 4) as u16)?;
        a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
        a.bind(lane)?;
        a.sub_imm64(3, 3, 1)?;
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Ne, pack)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.dsb_sy();
    append_batch(&mut a, operation, format,
        matches!(rhs, RightInput::Scalar(_)), false, returned)?;
    a.bind(gather_batch)?;
    a.dsb_sy();
    a.mov_reg64(1, 23)?;
    a.load(Width::Dword, 2, 31, 112)?;
    a.load(Width::Dword, 3, 31, 128)?;
    a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
    let unpack = a.label();
    let lane = a.label();
    a.bind(unpack)?;
    a.load(output_width, 4, 1, 0)?;
    a.store(output_width, 4, 2, 0)?;
    a.add_imm64(1, 1, output_element_bytes)?;
    a.add_imm64(2, 2, output_element_bytes)?;
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, lane)?;
    a.add_imm64(1, 1, (device_vector::PACKET_BYTES
        - device_vector::FP32_LANES_PER_PACKET * u64::from(output_element_bytes)) as u16)?;
    a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
    a.bind(lane)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, unpack)?;
    a.store(Width::Dword, 2, 31, 112)?;
    a.load(Width::Dword, 3, 31, 120)?;
    a.load(Width::Dword, 4, 31, 128)?;
    a.sub_reg64(3, 3, 4)?;
    a.store(Width::Dword, 3, 31, 120)?;
    a.b(next_batch)?;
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

fn append_batch(a: &mut RngdAssembler, operation: BinaryOperation,
    format: BinaryFormat, scalar: bool, contiguous_input: bool,
    returned: Label) -> Result<(), String>
{
    let configuration = if contiguous_input {
        device_vector::contiguous_f32_input_configuration(operation, format,
            scalar, 0, PACKET_SPAN, 2 * PACKET_SPAN)?
    } else if scalar {
        device_vector::scalar_configuration(operation, format, 0, 2 * PACKET_SPAN)?
    } else {
        device_vector::binary_configuration(operation, format,
            0, PACKET_SPAN, 2 * PACKET_SPAN)?
    };
    let entry = a.label();
    a.b(entry)?;
    let descriptors = configuration.dma.iter()
        .map(|dma| a.append_data_aligned(&dma.encode(), 256))
        .collect::<Result<Vec<_>, _>>()?;
    let main = a.append_data_aligned(configuration.main_sfr.bytes(), 16)?;
    a.bind(entry)?;
    for ((label, descriptor), (pointer, offset)) in descriptors.into_iter()
        .zip([25, 26, 27, 28]).zip([(21, 16), (22, 16), (23, 16), (23, 24)]) {
        a.adr(descriptor, label)?;
        a.store(Width::Dword, pointer, descriptor, offset)?;
        clean_descriptor(a, descriptor)?;
    }
    a.adr(24, main)?;
    if scalar {
        a.load(Width::Word, 1, 31, 104)?;
        a.add_imm64(9, 24, (operation.mode_offset() + 8) as u16)?;
        a.store(Width::Word, 1, 9, 0)?;
        a.dc_cvac(9)?;
        a.dsb_sy();
    }
    a.mov_imm64(29, 0xff_1000_a500_0000)?;
    a.orr_reg64(24, 24, 29)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    let imm = TucOperand::Immediate;
    let reg = TucOperand::Register;
    let empty = [imm(0); 4];
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait = TucCommand::wait(false, 1, 0);
    let dma_args = |register| [reg(register), imm(0xffff_ffff),
        imm(0xffff_ffff), imm(0xffff_ffff)];
    let mut commands = vec![
        (dma, dma_args(27)), (wait, empty),
        (dma, dma_args(25)), (wait, empty),
    ];
    if !scalar {
        commands.extend([
            (dma, dma_args(26)), (wait, empty),
            (TucCommand::registers(13, [0, 1, 2, 3], false)?,
                configuration.vrf_load.map(imm)),
            // StoVRF runs the register-file preload in the Sub context.
            (TucCommand::wait(true, 0, 0), empty),
        ]);
    }
    commands.extend([
        (TucCommand::registers(4, [0; 4], false)?,
            [reg(24), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(false, 0, 0x2b), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(28)), (wait, empty),
    ]);
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15],
        Some(returned))
}

fn clean_descriptor(a: &mut RngdAssembler, address: u8) -> Result<(), String> {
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
    a.add_imm64(9, address, 256)?;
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
