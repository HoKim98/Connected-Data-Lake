//! FP32 and BF16 array arithmetic on the RNGD vector units.
//!
//! Each batch carries one four-lane packet per physical slice. The input and
//! result packets live in the body's native frame in PE-local SCM, which the
//! firmware maps Normal WB: the core packs them at SCM speed and cleans their
//! lines before a DMA reads them. A full batch whose output holds the
//! batch's lane group alignment receives its results from one dense DMA
//! straight into the output; other batches gather the result packets.
//! Outputs and contiguous inputs in the PE-local window get the matching
//! clean and invalidate around each transfer.

use crate::compiler::{
    device::NativeDeviceTask,
    device_vector,
    isa::{
        Condition, Label, RngdAssembler, TUC_YIELD_STACK_BYTES, TucCommand,
        TucOperand, Width,
    },
};

use crate::consts::compiler::native_binary::{
    BATCH_ELEMENTS, COUNT, FRAME_BYTES, LHS, LIMIT, LOCAL_WINDOW, LOCALS,
    OUTPUT, PACKET_SPAN, REMAINING, RHS,
};
pub use crate::consts::compiler::native_binary::{
    STACK_BYTES, WORKSPACE_BYTES,
};
pub use device_vector::{BinaryFormat, BinaryOperation};

/// Guest integer slots carrying the two inputs, result pointer, and length.
#[derive(Copy, Clone, Debug)]
pub struct BinaryArguments {
    pub lhs: u32,
    pub rhs: u32,
    pub output: u32,
    pub length: u32,
}

/// Integer argument slots and the byte offset of the FP32 scalar in the
/// floating-point register file.
#[derive(Copy, Clone, Debug)]
pub struct ScalarArguments {
    pub input: u32,
    pub output: u32,
    pub length: u32,
    pub scalar_float: u32,
}

#[derive(Copy, Clone)]
enum RightInput {
    Array(u32),
    Scalar(u32),
}

pub fn emit_callable(
    operation: BinaryOperation,
    arguments: BinaryArguments,
    workspace: u64,
) -> Result<NativeDeviceTask, String> {
    emit_callable_format(operation, arguments, workspace, BinaryFormat::F32)
}

/// Each slice combines four values. Forward-overlapping output advances one
/// element at a time to retain the source loop's load/store dependencies.
pub fn emit_callable_format(
    operation: BinaryOperation,
    arguments: BinaryArguments,
    _workspace: u64,
    format: BinaryFormat,
) -> Result<NativeDeviceTask, String> {
    emit_binary(
        operation,
        arguments.lhs,
        RightInput::Array(arguments.rhs),
        arguments.output,
        arguments.length,
        format,
    )
}

/// Multiply a BF16 array by one FP32 scalar and narrow each result in Commit.
pub fn emit_scalar_callable(
    arguments: ScalarArguments,
    workspace: u64,
) -> Result<NativeDeviceTask, String> {
    emit_scalar_callable_operation(
        BinaryOperation::Mul,
        arguments,
        workspace,
        BinaryFormat::Bf16,
    )
}

/// Apply a binary operation with a dynamic FP32 scalar as its right operand.
/// F32ToBf16 reads FP32 array elements and rounds the hardware result in
/// Commit.
pub fn emit_scalar_callable_operation(
    operation: BinaryOperation,
    arguments: ScalarArguments,
    _workspace: u64,
    format: BinaryFormat,
) -> Result<NativeDeviceTask, String> {
    emit_binary(
        operation,
        arguments.input,
        RightInput::Scalar(arguments.scalar_float),
        arguments.output,
        arguments.length,
        format,
    )
}

/// Where one batch's inputs and results travel.
#[derive(Copy, Clone, PartialEq, Eq)]
struct Route {
    /// FP32 inputs stream from their arrays through overlapping DMA flits.
    contiguous_input: bool,
    /// Results move densely into the output instead of the result packets.
    dense_output: bool,
}

fn emit_binary(
    operation: BinaryOperation,
    lhs: u32,
    rhs: RightInput,
    output: u32,
    length: u32,
    format: BinaryFormat,
) -> Result<NativeDeviceTask, String> {
    let scalar = matches!(rhs, RightInput::Scalar(_));
    let mut a = RngdAssembler::new();
    let returned = a.label();
    let next_batch = a.label();
    let batch_done = a.label();
    let done = a.label();
    let input_layout = |right: bool| match format {
        BinaryFormat::Bf16 => (Width::Half, 2_u64),
        BinaryFormat::F32Bf16ToBf16 if right => (Width::Half, 2),
        _ => (Width::Word, 4),
    };
    let (output_width, output_element_bytes) = match format {
        BinaryFormat::F32 => (Width::Word, 4_u64),
        BinaryFormat::Bf16
        | BinaryFormat::F32ToBf16
        | BinaryFormat::F32Bf16ToBf16
        | BinaryFormat::SiluRoundedF32ToBf16
        | BinaryFormat::SiluBf16ToBf16 => (Width::Half, 2),
    };
    // One packet's live result bytes.
    let lane_group =
        output_element_bytes * device_vector::FP32_LANES_PER_PACKET;
    a.reserve_stack(FRAME_BYTES)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local) in [(lhs, LHS), (output, OUTPUT)] {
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
    a.store(Width::Dword, 1, 31, RHS)?;
    a.mov_imm64(1, u64::from(length) * 8)?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Dword, 1, 1, 0)?;
    a.store(Width::Dword, 1, 31, REMAINING)?;
    // Forward-overlapping output keeps the source's element order.
    a.mov_imm64(4, BATCH_ELEMENTS)?;
    a.load(Width::Dword, 2, 31, OUTPUT)?;
    for local in [LHS, RHS] {
        if local == RHS && scalar {
            continue;
        }
        a.load(Width::Dword, 3, 31, REMAINING)?;
        a.lsl_imm64(
            3,
            3,
            if input_layout(local == RHS).1 == 4 {
                2
            } else {
                1
            },
        )?;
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
    a.store(Width::Dword, 4, 31, LIMIT)?;
    // Packet spans: X21 left, X22 right, X23 results, 256-byte aligned SCM.
    packet_bases(&mut a)?;
    // Earlier stack users may hold dirty lines over the packets.
    a.mov_reg64(1, 21)?;
    a.mov_imm64(2, 3 * PACKET_SPAN)?;
    lines(&mut a, 1, 2, 0xd50b_7e20)?; // dc civac

    a.bind(next_batch)?;
    a.load(Width::Dword, 3, 31, REMAINING)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.load(Width::Dword, 4, 31, LIMIT)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, COUNT)?;
    // Dense output: a full batch whose output holds the lane-group alignment.
    let staged_output = a.label();
    a.cmp_imm64(3, BATCH_ELEMENTS as u16)?;
    a.b_cond(Condition::Ne, staged_output)?;
    a.load(Width::Dword, 1, 31, OUTPUT)?;
    a.mov_imm64(2, lane_group - 1)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, staged_output)?;
    emit_route(
        &mut a,
        operation,
        format,
        scalar,
        rhs,
        true,
        input_layout,
        batch_done,
        returned,
        lane_group,
    )?;
    a.bind(staged_output)?;
    emit_route(
        &mut a,
        operation,
        format,
        scalar,
        rhs,
        false,
        input_layout,
        batch_done,
        returned,
        lane_group,
    )?;
    // Gather the result packets of a staged batch.
    let gathered = a.label();
    let narrow_gather = a.label();
    a.mov_reg64(1, 23)?;
    a.mov_imm64(2, PACKET_SPAN)?;
    lines(&mut a, 1, 2, 0xd508_7620)?; // dc ivac
    a.mov_reg64(1, 23)?;
    a.load(Width::Dword, 2, 31, OUTPUT)?;
    a.load(Width::Dword, 3, 31, COUNT)?;
    a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
    let unpack = a.label();
    let lane = a.label();
    a.bind(narrow_gather)?;
    a.bind(unpack)?;
    a.load(output_width, 4, 1, 0)?;
    a.store(output_width, 4, 2, 0)?;
    a.add_imm64(1, 1, output_element_bytes as u16)?;
    a.add_imm64(2, 2, output_element_bytes as u16)?;
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, lane)?;
    a.add_imm64(1, 1, (device_vector::PACKET_BYTES - lane_group) as u16)?;
    a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
    a.bind(lane)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, unpack)?;
    a.bind(gathered)?;
    a.load(Width::Dword, 3, 31, COUNT)?;
    a.load(Width::Dword, 2, 31, OUTPUT)?;
    a.mov_imm64(4, output_element_bytes)?;
    a.mul_reg64(4, 3, 4)?;
    a.add_reg64(2, 2, 4)?;
    a.store(Width::Dword, 2, 31, OUTPUT)?;
    a.bind(batch_done)?;
    a.load(Width::Dword, 3, 31, REMAINING)?;
    a.load(Width::Dword, 4, 31, COUNT)?;
    a.sub_reg64(3, 3, 4)?;
    a.store(Width::Dword, 3, 31, REMAINING)?;
    a.b(next_batch)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME_BYTES)?;
    a.ret(30)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// X21/X22/X23 = the three aligned packet spans of the frame.
fn packet_bases(a: &mut RngdAssembler) -> Result<(), String> {
    a.add_imm64(21, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(21, 21)?;
    a.add_imm64(22, 21, PACKET_SPAN as u16)?;
    a.add_imm64(23, 22, PACKET_SPAN as u16)
}

/// Apply the cache operation `word | Xt` to every line of [X{base},
/// X{base}+X{bytes}) when the span starts in the PE-local window. Uses X8..X11.
fn lines(
    a: &mut RngdAssembler,
    base: u8,
    bytes: u8,
    word: u32,
) -> Result<(), String> {
    let skip = a.label();
    a.mov_imm64(8, LOCAL_WINDOW)?;
    a.cmp_reg64(base, 8)?;
    a.b_cond(Condition::Cs, skip)?;
    a.cache_line_start(base)?;
    a.add_reg64(11, base, bytes)?;
    let next = a.label();
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(8, 11)?;
    a.b_cond(Condition::Cs, skip)?;
    a.emit_word(word | 8);
    a.add_reg64(8, 8, 10)?;
    a.b(next)?;
    a.bind(skip)?;
    a.dsb_sy();
    Ok(())
}

/// One batch through `dense_output`: pack or stream the inputs, run the
/// device program and deliver the results. Dense routes end at
/// `batch_done` with the output advanced; staged routes fall through to
/// the packet gather.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
fn emit_route(
    a: &mut RngdAssembler,
    operation: BinaryOperation,
    format: BinaryFormat,
    scalar: bool,
    rhs: RightInput,
    dense_output: bool,
    input_layout: impl Fn(bool) -> (Width, u64),
    batch_done: Label,
    returned: Label,
    lane_group: u64,
) -> Result<(), String> {
    let packed = a.label();
    let delivered = a.label();
    if matches!(format, BinaryFormat::F32 | BinaryFormat::F32ToBf16) {
        // A DMA reads one 32-byte flit at every sixteen-byte source stride.
        // Keep the final four elements in the packed path so every read stays
        // within the source array, including its final packet.
        a.load(Width::Dword, 3, 31, REMAINING)?;
        a.cmp_imm64(3, (BATCH_ELEMENTS + 4) as u16)?;
        a.b_cond(Condition::Cc, packed)?;
        a.load(Width::Dword, 3, 31, COUNT)?;
        a.cmp_imm64(3, BATCH_ELEMENTS as u16)?;
        a.b_cond(Condition::Ne, packed)?;
        a.mov_imm64(5, 7)?;
        for local in [LHS, RHS] {
            if local == RHS && scalar {
                continue;
            }
            a.load(Width::Dword, 1, 31, local)?;
            a.and_reg64(2, 1, 5)?;
            a.cmp_imm64(2, 0)?;
            a.b_cond(Condition::Ne, packed)?;
        }
        let mut streams = vec![(LHS, 21_u8)];
        if !scalar {
            streams.push((RHS, 22));
        }
        for (local, register) in streams {
            a.load(Width::Dword, register, 31, local)?;
            a.mov_imm64(2, BATCH_ELEMENTS * 4 + 16)?;
            lines(a, register, 2, 0xd50b_7a20)?; // dc cvac
            a.add_imm64(1, register, (BATCH_ELEMENTS * 4) as u16)?;
            a.store(Width::Dword, 1, 31, local)?;
        }
        a.dsb_sy();
        batch(
            a,
            operation,
            format,
            scalar,
            Route {
                contiguous_input: true,
                dense_output,
            },
            returned,
            lane_group,
        )?;
        packet_bases(a)?;
        a.b(delivered)?;
    }
    a.bind(packed)?;
    // Each live lane is supplied by the pack loop and overwritten by the
    // elementwise pipeline. The tail keeps its private, unused lane values.
    for (local, packet) in [(LHS, 21_u8), (RHS, 22)] {
        if local == RHS && scalar {
            continue;
        }
        let (input_width, input_element_bytes) = input_layout(local == RHS);
        a.load(Width::Dword, 1, 31, local)?;
        a.mov_reg64(2, packet)?;
        a.load(Width::Dword, 3, 31, COUNT)?;
        let narrow = a.label();
        let packed_input = a.label();
        let four_lane = a.label();
        a.cmp_imm64(3, BATCH_ELEMENTS as u16)?;
        a.b_cond(Condition::Ne, narrow)?;
        if input_element_bytes == 2 {
            // Sixteen BF16 lanes per 32-byte load widen into four packets.
            a.mov_imm64(6, 15)?;
            a.and_reg64(6, 1, 6)?;
            a.cmp_imm64(6, 0)?;
            a.b_cond(Condition::Ne, four_lane)?;
            a.mov_imm64(6, device_vector::PHYSICAL_SLICES / 4)?;
            let wide = a.label();
            a.bind(wide)?;
            a.emit_word(0xacc1_0420); // ldp q0, q1, [x1], #32
            a.emit_word(0x2e61_3802); // shll v2.4s, v0.4h, #16
            a.emit_word(0x6e61_3803); // shll2 v3.4s, v0.8h, #16
            a.emit_word(0x2e61_3824); // shll v4.4s, v1.4h, #16
            a.emit_word(0x6e61_3825); // shll2 v5.4s, v1.8h, #16
            for register in 2..=5_u32 {
                a.emit_word(0x3c82_0440 | register); // str qN, [x2], #32
            }
            a.sub_imm64(6, 6, 1)?;
            a.cmp_imm64(6, 0)?;
            a.b_cond(Condition::Ne, wide)?;
            a.b(packed_input)?;
        }
        a.bind(four_lane)?;
        a.mov_imm64(
            6,
            input_element_bytes * device_vector::FP32_LANES_PER_PACKET - 1,
        )?;
        a.and_reg64(6, 1, 6)?;
        a.cmp_imm64(6, 0)?;
        a.b_cond(Condition::Ne, narrow)?;
        a.mov_imm64(6, device_vector::PHYSICAL_SLICES)?;
        let lanes = a.label();
        a.bind(lanes)?;
        if input_element_bytes == 4 {
            a.emit_word(0x3cc1_0420); // ldr q0, [x1], #16
        } else {
            a.emit_word(0xfc40_8420); // ldr d0, [x1], #8
            a.emit_word(0x2e61_3800); // shll v0.4s, v0.4h, #16
        }
        a.emit_word(0x3c82_0440); // str q0, [x2], #32
        a.sub_imm64(6, 6, 1)?;
        a.cmp_imm64(6, 0)?;
        a.b_cond(Condition::Ne, lanes)?;
        a.b(packed_input)?;
        a.bind(narrow)?;
        a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
        let pack = a.label();
        let lane = a.label();
        a.bind(pack)?;
        a.load(input_width, 4, 1, 0)?;
        if input_element_bytes == 2 {
            a.lsl_imm64(4, 4, 16)?;
        }
        a.add_imm64(1, 1, input_element_bytes as u16)?;
        a.store(Width::Word, 4, 2, 0)?;
        a.add_imm64(2, 2, 4)?;
        a.sub_imm64(6, 6, 1)?;
        a.cmp_imm64(6, 0)?;
        a.b_cond(Condition::Ne, lane)?;
        a.add_imm64(
            2,
            2,
            (device_vector::PACKET_BYTES
                - device_vector::FP32_LANES_PER_PACKET * 4) as u16,
        )?;
        a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
        a.bind(lane)?;
        a.sub_imm64(3, 3, 1)?;
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Ne, pack)?;
        a.bind(packed_input)?;
        a.store(Width::Dword, 1, 31, local)?;
        a.mov_reg64(1, packet)?;
        a.mov_imm64(2, PACKET_SPAN)?;
        lines(a, 1, 2, 0xd50b_7a20)?; // dc cvac
    }
    let _ = rhs;
    a.dsb_sy();
    batch(
        a,
        operation,
        format,
        scalar,
        Route {
            contiguous_input: false,
            dense_output,
        },
        returned,
        lane_group,
    )?;
    a.bind(delivered)?;
    if dense_output {
        a.load(Width::Dword, 2, 31, OUTPUT)?;
        a.mov_imm64(1, lane_group * device_vector::PHYSICAL_SLICES)?;
        a.add_reg64(3, 2, 1)?;
        a.store(Width::Dword, 3, 31, OUTPUT)?;
        lines(a, 2, 1, 0xd508_7620)?; // dc ivac
        a.b(batch_done)?;
    }
    Ok(())
}

/// Publish one batch's descriptors and run DMA, VRF preload, EXEC and the
/// result transfer. Contiguous inputs read from X21/X22 as array pointers;
/// dense results land at the output local's address.
fn batch(
    a: &mut RngdAssembler,
    operation: BinaryOperation,
    format: BinaryFormat,
    scalar: bool,
    route: Route,
    returned: Label,
    lane_group: u64,
) -> Result<(), String> {
    let mut configuration = if route.contiguous_input {
        device_vector::contiguous_f32_input_configuration(
            operation,
            format,
            scalar,
            0,
            PACKET_SPAN,
            2 * PACKET_SPAN,
        )?
    } else if scalar {
        device_vector::scalar_configuration(
            operation,
            format,
            0,
            2 * PACKET_SPAN,
        )?
    } else {
        device_vector::binary_configuration(
            operation,
            format,
            0,
            PACKET_SPAN,
            2 * PACKET_SPAN,
        )?
    };
    if route.dense_output {
        // Slice packets' live lane groups land back to back in the output.
        let result = &mut configuration.dma[3];
        let group = lane_group as i32;
        result.source_strides[0] = group;
        result.destination_strides[0] = group;
        result.destination_strides[1] = group;
    }
    let entry = a.label();
    a.b(entry)?;
    let descriptors = configuration
        .dma
        .iter()
        .map(|dma| a.append_data_aligned(&dma.encode(), 256))
        .collect::<Result<Vec<_>, _>>()?;
    let main = a.append_data_aligned(configuration.main_sfr.bytes(), 16)?;
    a.bind(entry)?;
    if route.dense_output {
        // The output local stands in for the result packets' address; the
        // dense route's output lines are cleaned and invalidated first.
        a.load(Width::Dword, 24, 31, OUTPUT)?;
        a.mov_imm64(2, lane_group * device_vector::PHYSICAL_SLICES)?;
        lines(a, 24, 2, 0xd50b_7e20)?; // dc civac
    }
    let result_pointer = if route.dense_output { 24 } else { 23 };
    for ((label, descriptor), (pointer, offset)) in descriptors
        .into_iter()
        .zip([25, 26, 27, 28])
        .zip([(21, 16), (22, 16), (23, 16), (result_pointer, 24)])
    {
        a.adr(descriptor, label)?;
        a.store(Width::Dword, pointer, descriptor, offset)?;
        a.clean_descriptor(descriptor)?;
    }
    a.adr(24, main)?;
    if scalar {
        a.load(Width::Word, 1, 31, RHS)?;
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
    let dma_args = |register| {
        [
            reg(register),
            imm(0xffff_ffff),
            imm(0xffff_ffff),
            imm(0xffff_ffff),
        ]
    };
    let mut commands = vec![
        (dma, dma_args(27)),
        (wait, empty),
        (dma, dma_args(25)),
        (wait, empty),
    ];
    if !scalar {
        commands.extend([
            (dma, dma_args(26)),
            (wait, empty),
            (
                TucCommand::registers(13, [0, 1, 2, 3], false)?,
                configuration.vrf_load.map(imm),
            ),
            // StoVRF runs the register-file preload in the Sub context.
            (TucCommand::wait(true, 0, 0), empty),
        ]);
    }
    commands.extend([
        (
            TucCommand::registers(4, [0; 4], false)?,
            [reg(24), imm(0), imm(0), imm(0)],
        ),
        (TucCommand::execute(false, 0, 0x2b), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(28)),
        (wait, empty),
    ]);
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        &commands,
        11,
        [12, 13, 14, 15],
        Some(returned),
    )
}
