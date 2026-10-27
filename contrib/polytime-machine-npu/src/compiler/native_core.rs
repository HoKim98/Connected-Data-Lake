//! Elementwise and pair-rotation bodies on the PE core's Advanced SIMD unit.
//!
//! A device pass moves 256 elements per TUC round trip, which costs
//! microseconds of fixed work. The core's vector unit computes the same
//! IEEE FP32 products and sums eight lanes at a time with the source's
//! round-to-nearest-even BF16 narrowing, so these bodies keep the exact
//! source values. Operands in HBM move through SCM chunks with the lead-PE
//! tensor DMA (the embedded [`crate::compiler::native_copy`] routine); operands
//! already in the PE-local window are read and written in place.

use crate::compiler::{
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, Width},
    native_matrix::{MatrixArguments, MatrixOutput},
};
use crate::consts::compiler::native_core::{
    A_PTR, A_USE, B_PTR, B_USE, BIAS_PTR, BUFFER_STRIDE, CHUNK, CHUNK_BYTES,
    COLUMNS, COUNT, DC_CVAC, DC_IVAC, DESCRIPTORS, EXP_LANES, EXP_SPLATS,
    FRAME, LEFT, LOCAL_WINDOW, LOCALS, NORM_FRAME, NORM_LOCALS, NORM_MAX_WIDTH,
    O_PTR, O_USE, ONE, PIPE_CHUNKS, PIPE_INDEX, PIPE_TOTAL, RANGE_SUMS,
    RANGE_UNITS, RANGED_FRAME, ROWS, SAVED, SCALAR, SCALE_HALVES, SCALE_SLOTS,
    SPLAT, W_PTR, X_PTR, X_USE, Y_PTR,
};
pub(crate) use crate::consts::compiler::native_core::{
    ELEMENTWISE_EXP, HALF, LSB,
};
pub(crate) use crate::consts::compiler::native_core::{
    INVERSE_RUN_BYTES, NORM_STACK_BYTES, RANGED_STACK_BYTES, STACK_BYTES,
};

/// Element-wise operations with their operand and result formats.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Elementwise {
    /// `bf16(bf16(a) * bf16(b))`.
    MulBf16,
    /// `bf16(f32(a) + bf16(b))`.
    AddF32Bf16ToBf16,
    /// `bf16(bf16(a) + bf16(b))`.
    AddBf16,
    /// `bf16(f32(a) * f32(b))`.
    MulF32ToBf16,
    /// `f32(a) * scalar`.
    ScaleF32,
    /// `bf16(bf16(a) * scalar)`.
    ScaleBf16,
    /// `bf16(1 / (1 + exp(-a)) * a)` over FP32 `a`.
    SiluF32ToBf16,
    /// `bf16(bf16(1 / (1 + exp(-a)) * a) * bf16(b))` over FP32 `a` and `b`.
    SiluProductRoundedF32,
    /// `bf16(bf16(1 / (1 + exp(-a)) * a) * bf16(b))` over FP32 `a` and BF16
    /// `b`.
    SiluProductBf16,
    /// `f32(a) + f32(b)`.
    AddF32,
    /// `f32(a) * f32(b)`.
    MulF32,
    /// `bf16(f32(a) + f32(b))`.
    AddF32ToBf16,
    /// `f32(a)` of BF16 `a`.
    WidenBf16,
    /// `bf16(a)` of FP32 `a`.
    NarrowF32,
    /// `f32(a) + bf16(b)`.
    AddF32Bf16ToF32,
    /// `1 / (1 + exp(-a))` of FP32 `a`.
    SigmoidF32,
    /// `exp(a)` of FP32 `a`.
    ExpF32,
}

impl Elementwise {
    fn left_bytes(self) -> u64 {
        match self {
            Self::MulBf16
            | Self::AddBf16
            | Self::ScaleBf16
            | Self::WidenBf16 => 2,
            _ => 4,
        }
    }

    fn right_bytes(self) -> Option<u64> {
        match self {
            Self::MulBf16
            | Self::AddF32Bf16ToBf16
            | Self::AddBf16
            | Self::SiluProductBf16
            | Self::AddF32Bf16ToF32 => Some(2),
            Self::MulF32ToBf16
            | Self::SiluProductRoundedF32
            | Self::AddF32
            | Self::MulF32
            | Self::AddF32ToBf16 => Some(4),
            Self::ScaleF32
            | Self::ScaleBf16
            | Self::SiluF32ToBf16
            | Self::WidenBf16
            | Self::NarrowF32
            | Self::SigmoidF32
            | Self::ExpF32 => None,
        }
    }

    fn output_bytes(self) -> u64 {
        match self {
            Self::ScaleF32
            | Self::AddF32
            | Self::MulF32
            | Self::WidenBf16
            | Self::AddF32Bf16ToF32
            | Self::SigmoidF32
            | Self::ExpF32 => 4,
            _ => 2,
        }
    }
}

/// Integer register slots of the operands; `right` is absent for a scalar
/// operation, whose FP32 scalar is the first float argument.
#[derive(Copy, Clone, Debug)]
pub(crate) struct ElementwiseArguments {
    pub(crate) left: u32,
    pub(crate) right: Option<u32>,
    pub(crate) output: u32,
    pub(crate) length: u32,
    /// Byte offset of the FP32 scalar in the register file.
    pub(crate) scalar: u32,
}

pub(crate) fn three(base: u32, d: u8, n: u8, m: u8) -> u32 {
    base | (u32::from(m) << 16) | (u32::from(n) << 5) | u32::from(d)
}

/// `vDst.8h = rne_bf16(vLo.4s : vHi.4s)`: add each value's BF16 LSB, then
/// take the high halves of `+ 0x7fff`. Clobbers vLo, vHi and v{scratch}.
pub(crate) fn narrow8(
    a: &mut RngdAssembler,
    lo: u8,
    hi: u8,
    dst: u8,
    scratch: u8,
) {
    a.emit_word(three(0x4e20_1c00, scratch, lo, LSB)); // and vS, vLo, v30
    a.emit_word(three(0x6f30_1400, lo, scratch, 0)); // usra vLo.4s, vS.4s, #16
    a.emit_word(three(0x4e20_1c00, scratch, hi, LSB)); // and vS, vHi, v30
    a.emit_word(three(0x6f30_1400, hi, scratch, 0)); // usra vHi.4s, vS.4s, #16
    a.emit_word(three(0x0e60_4000, dst, lo, HALF)); // addhn vD.4h, vLo.4s, v17.4s
    a.emit_word(three(0x4e60_4000, dst, hi, HALF)); // addhn2 vD.8h, vHi.4s, v17.4s
}

/// Emit the replacement body of one elementwise operation.
pub(crate) fn emit_elementwise(
    operation: Elementwise,
    arguments: ElementwiseArguments,
) -> Result<NativeDeviceTask, String> {
    emit_elementwise_with(operation, arguments, true)
}

fn emit_elementwise_with(
    operation: Elementwise,
    arguments: ElementwiseArguments,
    pipelined: bool,
) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    emit_elementwise_into(&mut a, operation, arguments, pipelined, copy_entry)?;
    // The copy routine: DMA for the aligned body, bytes for the tail.
    append_copy(&mut a, copy_entry)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// The PE-local body of [`emit_elementwise_local`] at the assembler's
/// position, staging through the copy routine at `copy_entry` that the
/// caller places once for several bodies.
pub(crate) fn emit_elementwise_local_into(
    a: &mut RngdAssembler,
    operation: Elementwise,
    arguments: ElementwiseArguments,
    copy_entry: Label,
) -> Result<(), String> {
    emit_elementwise_into(a, operation, arguments, false, copy_entry)
}

fn emit_elementwise_into(
    a: &mut RngdAssembler,
    operation: Elementwise,
    arguments: ElementwiseArguments,
    pipelined: bool,
    copy_entry: Label,
) -> Result<(), String> {
    let done = a.label();
    let returned = a.label();
    let scalar_path = a.label();
    let next_chunk = a.label();
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local) in [
        (Some(arguments.left), A_PTR),
        (arguments.right, B_PTR),
        (Some(arguments.output), O_PTR),
    ] {
        match slot {
            Some(slot) => {
                a.load(Width::Dword, 1, 19, slot * 8)?;
                a.add_reg64(1, 20, 1)?;
                a.store(Width::Dword, 1, 31, local)?;
            }
            None => a.store(Width::Dword, 31, 31, local)?,
        }
    }
    a.load(Width::Dword, 1, 19, arguments.length * 8)?;
    a.store(Width::Dword, 1, 31, LEFT)?;
    a.mov_imm64(1, u64::from(arguments.scalar))?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Word, 1, 1, 0)?;
    a.store(Width::Word, 1, 31, SCALAR)?;
    if matches!(
        operation,
        Elementwise::SiluF32ToBf16
            | Elementwise::SiluProductRoundedF32
            | Elementwise::SiluProductBf16
            | Elementwise::SigmoidF32
            | Elementwise::ExpF32
    ) {
        exp_constants(a, &ELEMENTWISE_EXP, 1)?;
    }
    // Constants: v16 = splat(1), v17 = splat(0x7fff), v18 = splat(scalar).
    a.mov_imm64(1, 1)?;
    a.emit_word(three(0x4e04_0c00, ONE, 1, 0)); // dup v16.4s, w1
    a.mov_imm64(1, 0x7fff)?;
    a.emit_word(three(0x4e04_0c00, HALF, 1, 0)); // dup v17.4s, w1
    a.load(Width::Word, 1, 31, SCALAR)?;
    a.emit_word(three(0x4e04_0c00, SPLAT, 1, 0)); // dup v18.4s, w1
    a.mov_imm64(1, 0x1_0000)?;
    a.emit_word(three(0x4e04_0c00, LSB, 1, 0)); // dup v30.4s, w1
    // An output that starts inside an input after its base keeps the source's
    // element order: the scalar path runs one element per step.
    let inputs = [(A_PTR, operation.left_bytes())]
        .into_iter()
        .chain(operation.right_bytes().map(|bytes| (B_PTR, bytes)));
    for (local, bytes) in inputs {
        let independent = a.label();
        a.load(Width::Dword, 1, 31, local)?;
        a.load(Width::Dword, 2, 31, O_PTR)?;
        a.cmp_reg64(2, 1)?;
        a.b_cond(Condition::Ls, independent)?;
        a.load(Width::Dword, 3, 31, LEFT)?;
        a.mov_imm64(4, bytes)?;
        a.mul_reg64(3, 3, 4)?;
        a.add_reg64(3, 1, 3)?;
        a.cmp_reg64(2, 3)?;
        a.b_cond(Condition::Cc, scalar_path)?;
        a.bind(independent)?;
    }

    if pipelined {
        pipeline(a, operation, returned)?;
    }
    a.bind(next_chunk)?;
    a.load(Width::Dword, 3, 31, LEFT)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(4, CHUNK)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, COUNT)?;
    // Stage each input that lives outside the PE-local window.
    let staged = [(A_PTR, A_USE, operation.left_bytes(), 0_u32)]
        .into_iter()
        .chain(
            operation
                .right_bytes()
                .map(|bytes| (B_PTR, B_USE, bytes, 1)),
        );
    for (pointer, used, bytes, buffer) in staged {
        let local = a.label();
        let ready = a.label();
        a.load(Width::Dword, 1, 31, pointer)?;
        a.mov_imm64(2, LOCAL_WINDOW)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Cc, local)?;
        buffer_address(a, 9, buffer)?;
        a.store(Width::Dword, 9, 31, used)?;
        a.mov_reg64(10, 1)?;
        a.load(Width::Dword, 11, 31, COUNT)?;
        a.mov_imm64(12, bytes)?;
        a.mul_reg64(11, 11, 12)?;
        call_copy(a, copy_entry)?;
        a.b(ready)?;
        a.bind(local)?;
        a.store(Width::Dword, 1, 31, used)?;
        a.bind(ready)?;
    }
    // Results go to a staging buffer when the output lives in HBM.
    let output_local = a.label();
    let output_ready = a.label();
    a.load(Width::Dword, 1, 31, O_PTR)?;
    a.mov_imm64(2, LOCAL_WINDOW)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cc, output_local)?;
    buffer_address(a, 1, 2)?;
    a.bind(output_local)?;
    a.store(Width::Dword, 1, 31, O_USE)?;
    a.bind(output_ready)?;
    // X1 left, X2 right, X3 output, X4 count.
    a.load(Width::Dword, 1, 31, A_USE)?;
    a.load(Width::Dword, 2, 31, B_USE)?;
    a.load(Width::Dword, 3, 31, O_USE)?;
    a.load(Width::Dword, 4, 31, COUNT)?;
    compute(a, operation)?;
    // Copy staged results out and advance every pointer.
    let written = a.label();
    a.load(Width::Dword, 1, 31, O_PTR)?;
    a.mov_imm64(2, LOCAL_WINDOW)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cc, written)?;
    a.mov_reg64(9, 1)?;
    a.load(Width::Dword, 10, 31, O_USE)?;
    a.load(Width::Dword, 11, 31, COUNT)?;
    a.mov_imm64(12, operation.output_bytes())?;
    a.mul_reg64(11, 11, 12)?;
    call_copy(a, copy_entry)?;
    a.bind(written)?;
    a.load(Width::Dword, 5, 31, COUNT)?;
    for (local, bytes) in [
        (A_PTR, operation.left_bytes()),
        (O_PTR, operation.output_bytes()),
    ]
    .into_iter()
    .chain(operation.right_bytes().map(|bytes| (B_PTR, bytes)))
    {
        a.load(Width::Dword, 1, 31, local)?;
        a.mov_imm64(2, bytes)?;
        a.mul_reg64(2, 5, 2)?;
        a.add_reg64(1, 1, 2)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 31, LEFT)?;
    a.sub_reg64(1, 1, 5)?;
    a.store(Width::Dword, 1, 31, LEFT)?;
    a.b(next_chunk)?;

    // Element-ordered path for forward-overlapping outputs.
    a.bind(scalar_path)?;
    a.load(Width::Dword, 1, 31, A_PTR)?;
    a.load(Width::Dword, 2, 31, B_PTR)?;
    a.load(Width::Dword, 3, 31, O_PTR)?;
    a.load(Width::Dword, 4, 31, LEFT)?;
    scalar_loop(a, operation)?;

    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)
}

/// Apply `word` (`DC IVAC`/`DC CVAC` without its register) to the 64-byte
/// lines of [X{base}, X{base} + X{bytes}). Uses X5, X6.
fn lines(
    a: &mut RngdAssembler,
    word: u32,
    base: u8,
    bytes: u8,
) -> Result<(), String> {
    let next = a.label();
    let finished = a.label();
    a.mov_reg64(5, base)?;
    a.add_reg64(6, base, bytes)?;
    a.bind(next)?;
    a.cmp_reg64(5, 6)?;
    a.b_cond(Condition::Cs, finished)?;
    a.emit_word(word | 5);
    a.add_imm64(5, 5, 64)?;
    a.b(next)?;
    a.bind(finished)?;
    a.dsb_sy();
    Ok(())
}

/// X{dst} = the frame's DMA descriptor `index`.
fn descriptor_address(
    a: &mut RngdAssembler,
    dst: u8,
    index: u32,
) -> Result<(), String> {
    buffer_address(a, dst, 0)?;
    a.mov_imm64(5, u64::from(DESCRIPTORS + 256 * index))?;
    a.add_reg64(dst, dst, 5)
}

/// Write descriptor `index` for X{bytes} bytes (whole 256-byte fragments)
/// from X{source} to X{destination}, clean it and leave its address in
/// X{26 + index}. Uses X5..X8, X28.
fn write_descriptor(
    a: &mut RngdAssembler,
    index: u32,
    destination: u8,
    source: u8,
    bytes: u8,
) -> Result<(), String> {
    let register = 26 + index as u8;
    descriptor_address(a, register, index)?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, register, offset)?;
    }
    a.store(Width::Dword, source, register, 0x10)?;
    a.store(Width::Dword, destination, register, 0x18)?;
    a.mov_imm64(5, 1)?;
    a.lsr_imm64(6, bytes, 8)?;
    a.mov_imm64(7, 256)?;
    for (limits, strides) in [(0x20_u32, 0x30_u32), (0x50, 0x60)] {
        a.store(Width::Half, 5, register, limits)?;
        a.store(Width::Half, 6, register, limits + 2)?;
        for axis in 2..8 {
            a.store(Width::Half, 5, register, limits + 2 * axis)?;
        }
        a.store(Width::Word, 7, register, strides)?;
        a.store(Width::Word, 7, register, strides + 4)?;
    }
    a.dsb_sy();
    for line in (0..256).step_by(64) {
        a.add_imm64(8, register, line)?;
        a.dc_cvac(8)?;
    }
    a.dsb_sy();
    Ok(())
}

/// Wait for the posted batch, then post DMA_W for descriptors X26.. (count
/// `count`) and a tag wait. A stalled queue returns status 37 at `stalled`.
fn post(
    a: &mut RngdAssembler,
    count: usize,
    stalled: Label,
) -> Result<(), String> {
    use crate::compiler::isa::{TucCommand, TucOperand};
    let empty = TucOperand::Immediate(0xffff_ffff);
    let mut commands = (0..count)
        .map(|index| {
            Ok((
                TucCommand::dma_w([0, 1, 2, 3])?,
                [TucOperand::Register(26 + index as u8), empty, empty, empty],
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    commands
        .push((TucCommand::wait(false, 1, 0), [TucOperand::Immediate(0); 4]));
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_timeout(
        &commands,
        12,
        [13, 14, 15, 16],
        Some(stalled),
    )
}

/// HBM operands on 256-byte boundaries stream through two buffer sets: the
/// tensor DMA loads chunk i+1 and stores chunk i-1 while the core computes
/// chunk i. Whole 128-element units take this path; the remainder and every
/// other operand placement continue at the synchronous chunk loop.
fn pipeline(
    a: &mut RngdAssembler,
    operation: Elementwise,
    done: Label,
) -> Result<(), String> {
    let skip = a.label();
    let stalled = a.label();
    let operands = [(A_PTR, operation.left_bytes())]
        .into_iter()
        .chain(operation.right_bytes().map(|bytes| (B_PTR, bytes)))
        .chain([(O_PTR, operation.output_bytes())])
        .collect::<Vec<_>>();
    for &(local, _) in &operands {
        a.load(Width::Dword, 1, 31, local)?;
        a.mov_imm64(2, LOCAL_WINDOW)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Cc, skip)?;
        a.mov_imm64(2, 255)?;
        a.and_reg64(1, 1, 2)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Ne, skip)?;
    }
    // Two or more chunks of whole units.
    a.load(Width::Dword, 1, 31, LEFT)?;
    a.lsr_imm64(1, 1, 7)?;
    a.lsl_imm64(1, 1, 7)?;
    a.mov_imm64(2, 2 * CHUNK)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cc, skip)?;
    a.store(Width::Dword, 1, 31, PIPE_TOTAL)?;
    a.add_imm64(1, 1, (CHUNK - 1) as u16)?;
    a.lsr_imm64(1, 1, CHUNK.trailing_zeros() as u8)?;
    a.store(Width::Dword, 1, 31, PIPE_CHUNKS)?;
    a.store(Width::Dword, 31, 31, PIPE_INDEX)?;
    let inputs = operands.len() - 1;
    // X17 = elements of chunk X1 (index): min(CHUNK, total - index·CHUNK).
    let chunk_elements =
        |a: &mut RngdAssembler, index: u8| -> Result<(), String> {
            a.load(Width::Dword, 17, 31, PIPE_TOTAL)?;
            a.lsl_imm64(7, index, CHUNK.trailing_zeros() as u8)?;
            a.sub_reg64(17, 17, 7)?;
            a.mov_imm64(7, CHUNK)?;
            a.cmp_reg64(17, 7)?;
            a.csel64(17, 17, 7, Condition::Cc)
        };
    // Descriptors loading chunk X3 into buffer set X4: inputs 0.. use
    // descriptors 0.., each `local + index·CHUNK·bytes → buffer 3·set + j`.
    let load_chunk =
        |a: &mut RngdAssembler, first: u32| -> Result<(), String> {
            chunk_elements(a, 3)?;
            for (j, &(local, bytes)) in operands[..inputs].iter().enumerate() {
                a.load(Width::Dword, 9, 31, local)?;
                a.mov_imm64(10, CHUNK * bytes)?;
                a.mul_reg64(10, 10, 3)?;
                a.add_reg64(9, 9, 10)?;
                a.mov_imm64(10, 3)?;
                a.mul_reg64(10, 10, 4)?;
                a.add_imm64(10, 10, j as u16)?;
                a.mov_imm64(11, u64::from(BUFFER_STRIDE))?;
                a.mul_reg64(10, 10, 11)?;
                buffer_address(a, 11, 0)?;
                a.add_reg64(10, 10, 11)?;
                a.mov_imm64(11, bytes)?;
                a.mul_reg64(11, 11, 17)?;
                lines(a, DC_IVAC, 10, 11)?;
                write_descriptor(a, first + j as u32, 10, 9, 11)?;
            }
            Ok(())
        };
    // Descriptor storing chunk X3 from buffer set X4's output.
    let store_chunk =
        |a: &mut RngdAssembler, index: u32| -> Result<(), String> {
            let (local, bytes) = operands[inputs];
            chunk_elements(a, 3)?;
            a.load(Width::Dword, 9, 31, local)?;
            a.mov_imm64(10, CHUNK * bytes)?;
            a.mul_reg64(10, 10, 3)?;
            a.add_reg64(9, 9, 10)?;
            a.mov_imm64(10, 3)?;
            a.mul_reg64(10, 10, 4)?;
            a.add_imm64(10, 10, 2)?;
            a.mov_imm64(11, u64::from(BUFFER_STRIDE))?;
            a.mul_reg64(10, 10, 11)?;
            buffer_address(a, 11, 0)?;
            a.add_reg64(10, 10, 11)?;
            a.mov_imm64(11, bytes)?;
            a.mul_reg64(11, 11, 17)?;
            lines(a, DC_CVAC, 10, 11)?;
            write_descriptor(a, index, 9, 10, 11)
        };
    // Prologue: chunk 0 into set 0.
    a.mov_imm64(3, 0)?;
    a.mov_imm64(4, 0)?;
    load_chunk(a, 0)?;
    post(a, inputs, stalled)?;
    let next = a.label();
    let finished = a.label();
    a.bind(next)?;
    // Chunk i: the batch that loaded it has retired once the queue drains.
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    a.load(Width::Dword, 3, 31, PIPE_INDEX)?;
    a.load(Width::Dword, 1, 31, PIPE_CHUNKS)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Cs, finished)?;
    a.mov_imm64(1, 1)?;
    a.and_reg64(4, 3, 1)?;
    chunk_elements(a, 3)?;
    for (j, &(_, bytes)) in operands[..inputs].iter().enumerate() {
        a.mov_imm64(10, 3)?;
        a.mul_reg64(10, 10, 4)?;
        a.add_imm64(10, 10, j as u16)?;
        a.mov_imm64(11, u64::from(BUFFER_STRIDE))?;
        a.mul_reg64(10, 10, 11)?;
        buffer_address(a, 11, 0)?;
        a.add_reg64(10, 10, 11)?;
        a.mov_imm64(11, bytes)?;
        a.mul_reg64(11, 11, 17)?;
        lines(a, DC_IVAC, 10, 11)?;
    }
    // Batch: store chunk i-1 (set (i-1)&1) and load chunk i+1 (set (i+1)&1).
    let with_store = a.label();
    let posted = a.label();
    let load_only = a.label();
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, with_store)?;
    // i = 0: load chunk 1.
    a.mov_imm64(3, 1)?;
    a.mov_imm64(4, 1)?;
    load_chunk(a, 0)?;
    post(a, inputs, stalled)?;
    a.b(posted)?;
    a.bind(with_store)?;
    a.sub_imm64(3, 3, 1)?;
    a.mov_imm64(1, 1)?;
    a.and_reg64(4, 3, 1)?;
    store_chunk(a, inputs as u32)?;
    a.load(Width::Dword, 3, 31, PIPE_INDEX)?;
    a.add_imm64(3, 3, 1)?;
    a.load(Width::Dword, 1, 31, PIPE_CHUNKS)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Cs, load_only)?;
    a.mov_imm64(1, 1)?;
    a.and_reg64(4, 3, 1)?;
    load_chunk(a, 0)?;
    post(a, inputs + 1, stalled)?;
    a.b(posted)?;
    a.bind(load_only)?;
    // Last chunk: the store alone (descriptor `inputs` moves to slot 0).
    a.mov_reg64(26, 26 + inputs as u8)?;
    post(a, 1, stalled)?;
    a.bind(posted)?;
    // Compute chunk i from set i&1.
    a.load(Width::Dword, 3, 31, PIPE_INDEX)?;
    a.mov_imm64(1, 1)?;
    a.and_reg64(4, 3, 1)?;
    chunk_elements(a, 3)?;
    a.mov_imm64(10, 3 * u64::from(BUFFER_STRIDE))?;
    a.mul_reg64(10, 10, 4)?;
    buffer_address(a, 11, 0)?;
    a.add_reg64(1, 10, 11)?;
    a.mov_imm64(10, u64::from(BUFFER_STRIDE))?;
    a.add_reg64(2, 1, 10)?;
    a.add_reg64(3, 2, 10)?;
    a.mov_reg64(4, 17)?;
    compute(a, operation)?;
    a.load(Width::Dword, 3, 31, PIPE_INDEX)?;
    a.add_imm64(3, 3, 1)?;
    a.store(Width::Dword, 3, 31, PIPE_INDEX)?;
    a.b(next)?;
    a.bind(finished)?;
    // The last chunk's store: chunk chunks-1 from set (chunks-1)&1.
    a.load(Width::Dword, 3, 31, PIPE_CHUNKS)?;
    a.sub_imm64(3, 3, 1)?;
    a.mov_imm64(1, 1)?;
    a.and_reg64(4, 3, 1)?;
    store_chunk(a, 0)?;
    post(a, 1, stalled)?;
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    // Advance past the pipelined elements.
    a.load(Width::Dword, 5, 31, PIPE_TOTAL)?;
    for &(local, bytes) in &operands {
        a.load(Width::Dword, 1, 31, local)?;
        a.mov_imm64(2, bytes)?;
        a.mul_reg64(2, 5, 2)?;
        a.add_reg64(1, 1, 2)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 31, LEFT)?;
    a.sub_reg64(1, 1, 5)?;
    a.store(Width::Dword, 1, 31, LEFT)?;
    a.b(skip)?;
    a.bind(stalled)?;
    a.b(done)?;
    a.bind(skip)
}

/// X{dst} = aligned chunk buffer `index` of the frame.
fn buffer_address(
    a: &mut RngdAssembler,
    dst: u8,
    index: u32,
) -> Result<(), String> {
    a.add_imm64(dst, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(dst, dst)?;
    if index > 0 {
        a.mov_imm64(28, u64::from(index * BUFFER_STRIDE))?;
        a.add_reg64(dst, dst, 28)?;
    }
    Ok(())
}

/// Append the [`crate::compiler::native_copy`] routine at `entry`, 64-byte
/// aligned.
pub(crate) fn append_copy(
    a: &mut RngdAssembler,
    entry: Label,
) -> Result<(), String> {
    while !a.word_count().is_multiple_of(16) {
        a.emit_word(0xd503_201f);
    }
    a.bind(entry)?;
    for word in crate::compiler::native_copy::emit()?.chunks(4) {
        a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    Ok(())
}

/// Append the [`crate::compiler::native_copy::emit_indexed_rows`] routine at
/// `entry`, 64-byte aligned.
pub(crate) fn append_indexed_rows(
    a: &mut RngdAssembler,
    entry: Label,
) -> Result<(), String> {
    while !a.word_count().is_multiple_of(16) {
        a.emit_word(0xd503_201f);
    }
    a.bind(entry)?;
    for word in crate::compiler::native_copy::emit_indexed_rows()?.chunks(4) {
        a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    Ok(())
}

/// Copy X`words` 8-byte words from X`src` to X`dst`, both advancing past
/// them: four words a step through paired loads and stores of X`temps`
/// while four remain (X`steps` counts them), then single words. X`words`
/// ends at 0.
pub(crate) fn copy_words(
    a: &mut RngdAssembler,
    src: u8,
    dst: u8,
    words: u8,
    steps: u8,
    temps: [u8; 4],
) -> Result<(), String> {
    let (quad, single, word, done) =
        (a.label(), a.label(), a.label(), a.label());
    let [t0, t1, t2, t3] = temps.map(u32::from);
    let (n, d) = (u32::from(src), u32::from(dst));
    a.lsr_imm64(steps, words, 2)?;
    a.mov_imm64(t0 as u8, 3)?;
    a.and_reg64(words, words, t0 as u8)?;
    a.cmp_imm64(steps, 0)?;
    a.b_cond(Condition::Eq, single)?;
    a.bind(quad)?;
    a.emit_word(0xa8c1_0000 | (t1 << 10) | (n << 5) | t0); // ldp t0, t1, [src], #16
    a.emit_word(0xa8c1_0000 | (t3 << 10) | (n << 5) | t2); // ldp t2, t3, [src], #16
    a.emit_word(0xa881_0000 | (t1 << 10) | (d << 5) | t0); // stp t0, t1, [dst], #16
    a.emit_word(0xa881_0000 | (t3 << 10) | (d << 5) | t2); // stp t2, t3, [dst], #16
    a.sub_imm64(steps, steps, 1)?;
    a.cmp_imm64(steps, 0)?;
    a.b_cond(Condition::Ne, quad)?;
    a.bind(single)?;
    a.cmp_imm64(words, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.bind(word)?;
    a.emit_word(0xf840_8400 | (n << 5) | t0); // ldr t0, [src], #8
    a.emit_word(0xf800_8400 | (d << 5) | t0); // str t0, [dst], #8
    a.sub_imm64(words, words, 1)?;
    a.cmp_imm64(words, 0)?;
    a.b_cond(Condition::Ne, word)?;
    a.bind(done)
}

/// Copy X11 bytes from X10 to X9: the embedded routine moves the aligned
/// body and a word or byte loop moves what it leaves. Uses X9..X12.
pub(crate) fn call_copy(
    a: &mut RngdAssembler,
    copy_entry: Label,
) -> Result<(), String> {
    a.bl(copy_entry)?;
    let tail = a.label();
    let finished = a.label();
    let words = a.label();
    // Eight-byte steps while both ends stay eight-byte aligned.
    a.orr_reg64(12, 9, 10)?;
    a.lsl_imm64(12, 12, 61)?;
    a.cmp_imm64(12, 0)?;
    a.b_cond(Condition::Ne, tail)?;
    a.bind(words)?;
    a.cmp_imm64(11, 8)?;
    a.b_cond(Condition::Cc, tail)?;
    a.load(Width::Dword, 12, 10, 0)?;
    a.store(Width::Dword, 12, 9, 0)?;
    a.add_imm64(9, 9, 8)?;
    a.add_imm64(10, 10, 8)?;
    a.sub_imm64(11, 11, 8)?;
    a.b(words)?;
    a.bind(tail)?;
    a.cmp_imm64(11, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.load(Width::Byte, 12, 10, 0)?;
    a.store(Width::Byte, 12, 9, 0)?;
    a.add_imm64(9, 9, 1)?;
    a.add_imm64(10, 10, 1)?;
    a.sub_imm64(11, 11, 1)?;
    a.b(tail)?;
    a.bind(finished)
}

/// Vector loop over X4 elements, eight per step, then the scalar tail.
fn compute(
    a: &mut RngdAssembler,
    operation: Elementwise,
) -> Result<(), String> {
    let vector = a.label();
    let tail = a.label();
    // Products and sums of BF16 right operands: sixteen elements a step as
    // two independent eight-lane groups for the in-order dual issue.
    if matches!(
        operation,
        Elementwise::MulBf16
            | Elementwise::AddF32Bf16ToBf16
            | Elementwise::AddBf16
    ) {
        let wide = a.label();
        a.bind(wide)?;
        a.cmp_imm64(4, 16)?;
        a.b_cond(Condition::Cc, vector)?;
        a.emit_word(prefetch(1, 512));
        a.emit_word(prefetch(2, 512));
        a.emit_word(0xacc1_5454); // ldp q20, q21, [x2], #32
        if operation != Elementwise::AddF32Bf16ToBf16 {
            a.emit_word(0xacc1_0420); // ldp q0, q1, [x1], #32
            widen(a, 2, 3, 0);
            widen(a, 22, 23, 1);
        } else {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            a.emit_word(0xacc1_5c36); // ldp q22, q23, [x1], #32
        }
        widen(a, 4, 5, 20);
        widen(a, 24, 25, 21);
        let op = if operation == Elementwise::MulBf16 {
            0x6e20_dc00
        } else {
            0x4e20_d400
        };
        a.emit_word(three(op, 2, 2, 4));
        a.emit_word(three(op, 22, 22, 24));
        a.emit_word(three(op, 3, 3, 5));
        a.emit_word(three(op, 23, 23, 25));
        narrow8(a, 2, 3, 6, 7);
        narrow8(a, 22, 23, 26, 27);
        a.emit_word(0xac81_6866); // stp q6, q26, [x3], #32
        a.sub_imm64(4, 4, 16)?;
        a.b(wide)?;
    }
    a.bind(vector)?;
    a.cmp_imm64(4, 8)?;
    a.b_cond(Condition::Cc, tail)?;
    // SCM line fills cost about 20 ns on the in-order core; prefetches
    // 512 bytes ahead of each input stream overlap them.
    a.emit_word(prefetch(1, 512));
    if operation.right_bytes().is_some() {
        a.emit_word(prefetch(2, 512));
    }
    match operation {
        Elementwise::MulBf16 | Elementwise::AddBf16 => {
            a.emit_word(0x3cc1_0420); // ldr q0, [x1], #16
            a.emit_word(0x3cc1_0441); // ldr q1, [x2], #16
            widen(a, 2, 3, 0);
            widen(a, 4, 5, 1);
            // fmul for the product, fadd for the sum.
            let op = if operation == Elementwise::MulBf16 {
                0x6e20_dc00
            } else {
                0x4e20_d400
            };
            a.emit_word(three(op, 2, 2, 4));
            a.emit_word(three(op, 3, 3, 5));
        }
        Elementwise::AddF32Bf16ToBf16 | Elementwise::AddF32Bf16ToF32 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            a.emit_word(0x3cc1_0441); // ldr q1, [x2], #16
            widen(a, 4, 5, 1);
            a.emit_word(three(0x4e20_d400, 2, 2, 4)); // fadd
            a.emit_word(three(0x4e20_d400, 3, 3, 5));
            if operation == Elementwise::AddF32Bf16ToF32 {
                a.emit_word(0xac81_0c62); // stp q2, q3, [x3], #32
            }
        }
        Elementwise::MulF32ToBf16 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            a.emit_word(0xacc1_1444); // ldp q4, q5, [x2], #32
            a.emit_word(three(0x6e20_dc00, 2, 2, 4));
            a.emit_word(three(0x6e20_dc00, 3, 3, 5));
        }
        Elementwise::SiluProductRoundedF32 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            silu8(a, [2, 3]);
            // Both factors take their BF16 values before the product.
            narrow8(a, 2, 3, 1, 7);
            widen(a, 2, 3, 1);
            a.emit_word(0xacc1_1444); // ldp q4, q5, [x2], #32
            narrow8(a, 4, 5, 0, 7);
            widen(a, 4, 5, 0);
            a.emit_word(three(0x6e20_dc00, 2, 2, 4));
            a.emit_word(three(0x6e20_dc00, 3, 3, 5));
        }
        Elementwise::SiluProductBf16 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            silu8(a, [2, 3]);
            narrow8(a, 2, 3, 1, 7);
            widen(a, 2, 3, 1);
            a.emit_word(0x3cc1_0440); // ldr q0, [x2], #16
            widen(a, 4, 5, 0);
            a.emit_word(three(0x6e20_dc00, 2, 2, 4));
            a.emit_word(three(0x6e20_dc00, 3, 3, 5));
        }
        Elementwise::ScaleF32 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            a.emit_word(three(0x6e20_dc00, 2, 2, SPLAT));
            a.emit_word(three(0x6e20_dc00, 3, 3, SPLAT));
            a.emit_word(0xac81_0c62); // stp q2, q3, [x3], #32
        }
        Elementwise::ScaleBf16 => {
            a.emit_word(0x3cc1_0420); // ldr q0, [x1], #16
            widen(a, 2, 3, 0);
            a.emit_word(three(0x6e20_dc00, 2, 2, SPLAT));
            a.emit_word(three(0x6e20_dc00, 3, 3, SPLAT));
        }
        Elementwise::SiluF32ToBf16 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            silu8(a, [2, 3]);
        }
        Elementwise::AddF32
        | Elementwise::MulF32
        | Elementwise::AddF32ToBf16 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            a.emit_word(0xacc1_1444); // ldp q4, q5, [x2], #32
            // fmul for the product, fadd for the sums.
            let op = if operation == Elementwise::MulF32 {
                0x6e20_dc00
            } else {
                0x4e20_d400
            };
            a.emit_word(three(op, 2, 2, 4));
            a.emit_word(three(op, 3, 3, 5));
            if operation != Elementwise::AddF32ToBf16 {
                a.emit_word(0xac81_0c62); // stp q2, q3, [x3], #32
            }
        }
        Elementwise::WidenBf16 => {
            a.emit_word(0x3cc1_0420); // ldr q0, [x1], #16
            widen(a, 2, 3, 0);
            a.emit_word(0xac81_0c62); // stp q2, q3, [x3], #32
        }
        Elementwise::NarrowF32 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
        }
        Elementwise::SigmoidF32 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            sigmoid8(a, [2, 3]);
            a.emit_word(0xac81_0c62); // stp q2, q3, [x3], #32
        }
        Elementwise::ExpF32 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            exp8(a, &ELEMENTWISE_EXP, [2, 3]);
            a.emit_word(0xac81_0c62); // stp q2, q3, [x3], #32
        }
    }
    if operation.output_bytes() == 2 {
        narrow8(a, 2, 3, 6, 7);
        a.emit_word(0x3c81_0466); // str q6, [x3], #16
    }
    a.sub_imm64(4, 4, 8)?;
    a.b(vector)?;
    a.bind(tail)?;
    scalar_loop(a, operation)
}

/// `sN` = its nearest-even BF16 value as FP32. Uses X5..X7.
fn round_s(a: &mut RngdAssembler, register: u8) -> Result<(), String> {
    a.fmov_w_from_s(5, register)?;
    a.lsr_imm64(6, 5, 16)?;
    a.mov_imm64(7, 1)?;
    a.and_reg64(6, 6, 7)?;
    a.add_reg64(5, 5, 6)?;
    a.mov_imm64(7, 0x7fff)?;
    a.add_reg64(5, 5, 7)?;
    a.lsr_imm64(5, 5, 16)?;
    a.lsl_imm64(5, 5, 16)?;
    a.fmov_s_from_w(register, 5)
}

/// `prfm pldl1keep, [xN, #offset]` for an offset of whole 8-byte units.
pub(crate) fn prefetch(base: u8, offset: u32) -> u32 {
    0xf980_0000 | ((offset / 8) << 10) | (u32::from(base) << 5)
}

/// `vlo.4s, vhi.4s = widen(vsrc.8h)` BF16 lanes to FP32 bits.
pub(crate) fn widen(a: &mut RngdAssembler, low: u8, high: u8, source: u8) {
    a.emit_word(three(0x2e61_3800, low, source, 0)); // shll vL.4s, vS.4h, #16
    a.emit_word(three(0x6e61_3800, high, source, 0)); // shll2 vH.4s, vS.8h, #16
}

/// One element per step over X4 elements from X1/X2 to X3.
fn scalar_loop(
    a: &mut RngdAssembler,
    operation: Elementwise,
) -> Result<(), String> {
    let next = a.label();
    let finished = a.label();
    a.bind(next)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    // s0 = left, s1 = right.
    match operation.left_bytes() {
        2 => {
            a.load(Width::Half, 5, 1, 0)?;
            a.lsl_imm64(5, 5, 16)?;
            a.fmov_s_from_w(0, 5)?;
        }
        _ => a.load_fp32(0, 1, 0)?,
    }
    a.add_imm64(1, 1, operation.left_bytes() as u16)?;
    match operation.right_bytes() {
        Some(2) => {
            a.load(Width::Half, 5, 2, 0)?;
            a.lsl_imm64(5, 5, 16)?;
            a.fmov_s_from_w(1, 5)?;
            a.add_imm64(2, 2, 2)?;
            if operation == Elementwise::SiluProductBf16 {
                a.emit_word(0x4ea1_1c3f); // mov v31.16b, v1.16b: the SiLU takes v0..v7
            }
        }
        Some(_) => {
            a.load_fp32(1, 2, 0)?;
            a.add_imm64(2, 2, 4)?;
            if operation == Elementwise::SiluProductRoundedF32 {
                // v31 = the right value's nearest-even BF16 value: the SiLU
                // below takes v0..v7.
                round_s(a, 1)?;
                a.emit_word(0x4ea1_1c3f); // mov v31.16b, v1.16b
            }
        }
        None => a.emit_word(0x1e20_4241), // fmov s1, s18
    }
    match operation {
        Elementwise::AddF32Bf16ToBf16
        | Elementwise::AddBf16
        | Elementwise::AddF32
        | Elementwise::AddF32ToBf16
        | Elementwise::AddF32Bf16ToF32 => a.fadd_s(0, 0, 1)?,
        Elementwise::WidenBf16 | Elementwise::NarrowF32 => {}
        Elementwise::SigmoidF32 => {
            a.emit_word(0x4ea0_1c02); // mov v2.16b, v0.16b
            sigmoid8(a, [2, 3]);
            a.emit_word(0x4ea2_1c40); // mov v0.16b, v2.16b
        }
        Elementwise::ExpF32 => exp8(a, &ELEMENTWISE_EXP, [0, 1]),
        Elementwise::SiluF32ToBf16 => {
            a.emit_word(0x4ea0_1c02); // mov v2.16b, v0.16b
            silu8(a, [2, 3]);
            a.emit_word(0x4ea2_1c40); // mov v0.16b, v2.16b
        }
        Elementwise::SiluProductRoundedF32 | Elementwise::SiluProductBf16 => {
            a.emit_word(0x4ea0_1c02); // mov v2.16b, v0.16b
            silu8(a, [2, 3]);
            a.emit_word(0x4ea2_1c40); // mov v0.16b, v2.16b
            round_s(a, 0)?;
            a.fmul_s(0, 0, 31)?;
        }
        _ => a.fmul_s(0, 0, 1)?,
    }
    if operation.output_bytes() == 4 {
        a.store_fp32(0, 3, 0)?;
        a.add_imm64(3, 3, 4)?;
    } else {
        a.fmov_w_from_s(5, 0)?;
        a.lsr_imm64(6, 5, 16)?;
        a.mov_imm64(7, 1)?;
        a.and_reg64(6, 6, 7)?;
        a.add_reg64(5, 5, 6)?;
        a.mov_imm64(7, 0x7fff)?;
        a.add_reg64(5, 5, 7)?;
        a.lsr_imm64(5, 5, 16)?;
        a.store(Width::Half, 5, 3, 0)?;
        a.add_imm64(3, 3, 2)?;
    }
    a.sub_imm64(4, 4, 1)?;
    a.b(next)?;
    a.bind(finished)
}

/// Vector registers of [`exp8`]: `constants` holds K0, K1, K2, the lower
/// and upper bounds, the bias and 1.0; each argument vector has four
/// temporaries.
#[derive(Copy, Clone, Debug)]
pub(crate) struct ExpRegisters {
    pub(crate) constants: [u8; 7],
    pub(crate) temporaries: [[u8; 4]; 2],
}

impl ExpRegisters {
    fn one(&self) -> u8 {
        self.constants[6]
    }
}

/// Load the exponential constants into their registers through X{scratch}.
pub(crate) fn exp_constants(
    a: &mut RngdAssembler,
    registers: &ExpRegisters,
    scratch: u8,
) -> Result<(), String> {
    for (register, lanes) in registers.constants[..3].iter().zip(EXP_LANES) {
        for (lane, bits) in lanes.into_iter().enumerate() {
            a.mov_imm64(scratch, u64::from(bits))?;
            let imm5 = ((lane as u32) << 3) | 4;
            a.emit_word(
                0x4e00_1c00
                    | (imm5 << 16)
                    | (u32::from(scratch) << 5)
                    | u32::from(*register),
            ); // ins vK.s[lane], wS
        }
    }
    for (register, bits) in registers.constants[3..].iter().zip(EXP_SPLATS) {
        a.mov_imm64(scratch, u64::from(bits))?;
        a.emit_word(three(0x4e04_0c00, *register, scratch, 0)); // dup vR.4s, wS
    }
    Ok(())
}

/// `FMUL`/`FMLA`/`FMLS` (by element) `vD.4s op= vN.4s * vM.s[lane]`.
fn by_lane(a: &mut RngdAssembler, base: u32, d: u8, n: u8, m: u8, lane: u8) {
    let (m, lane) = (u32::from(m), u32::from(lane));
    a.emit_word(
        base | ((lane & 1) << 21)
            | (((m >> 4) & 1) << 20)
            | ((m & 15) << 16)
            | (((lane >> 1) & 1) << 11)
            | (u32::from(n) << 5)
            | u32::from(d),
    );
}

/// `dup vD.4s, vN.s[lane]`.
pub(crate) fn dup_lane(a: &mut RngdAssembler, d: u8, n: u8, lane: u8) {
    let imm5 = (u32::from(lane) << 3) | 4;
    a.emit_word(
        0x4e00_0400 | (imm5 << 16) | (u32::from(n) << 5) | u32::from(d),
    );
}

/// `vX.4s = exp(vX.4s)` for the two argument vectors `x`, one instruction of
/// each in turn, as the binary32 `2^n * p(r)`: `n` rounds `x * log2(e)` to
/// nearest, `r = x - n * ln(2)` in two fused steps, `p` is the degree-7
/// Taylor polynomial in Horner form, and the scale `2^n` applies as two
/// halves so that overflow and gradual underflow round once. The argument
/// clamps to [-104, 89], where the exponential already rounds to zero or
/// overflows; NaN stays NaN. Registers stay within the caller-saved set the
/// assignment names.
pub(crate) fn exp8(
    a: &mut RngdAssembler,
    registers: &ExpRegisters,
    x: [u8; 2],
) {
    exp_lanes(a, registers.constants, &x, &registers.temporaries);
}

/// [`exp8`] over the vectors `x`, vector i with temporaries `temporaries[i]`;
/// the vectors' steps interleave.
pub(crate) fn exp_lanes(
    a: &mut RngdAssembler,
    constants: [u8; 7],
    x: &[u8],
    temporaries: &[[u8; 4]],
) {
    let [k0, k1, k2, lower, upper, bias, one] = constants;
    let each = |a: &mut RngdAssembler,
                step: &dyn Fn(&mut RngdAssembler, u8, [u8; 4])| {
        for (&argument, &temporaries) in x.iter().zip(temporaries) {
            step(a, argument, temporaries);
        }
    };
    each(a, &|a, x, _| a.emit_word(three(0x4e20_f400, x, x, lower))); // fmax
    each(a, &|a, x, _| a.emit_word(three(0x4ea0_f400, x, x, upper))); // fmin
    each(a, &|a, x, t| by_lane(a, 0x4f80_9000, t[1], x, k0, 0)); // t1 = x * log2e
    each(a, &|a, _, t| a.emit_word(three(0x4e21_a800, t[2], t[1], 0))); // fcvtns t2 = n
    each(a, &|a, _, t| a.emit_word(three(0x4e21_d800, t[3], t[2], 0))); // scvtf t3
    each(a, &|a, x, t| by_lane(a, 0x4f80_5000, x, t[3], k0, 1)); // fmls x -= n*ln2_high
    each(a, &|a, x, t| by_lane(a, 0x4f80_5000, x, t[3], k0, 2)); // fmls x -= n*ln2_low
    // Horner: p = c7; p = c_k + p * r for k = 6..0 (c1 = c0 = 1); p ends in t3.
    each(a, &|a, _, t| dup_lane(a, t[1], k1, 0));
    let coefficients = [
        (k1, 1_u8),
        (k1, 2),
        (k1, 3),
        (k2, 0),
        (k2, 1),
        (one, 4),
        (one, 4),
    ];
    for (step, (register, lane)) in coefficients.into_iter().enumerate() {
        let (current, next) = if step % 2 == 0 { (1, 3) } else { (3, 1) };
        each(a, &|a, _, t| {
            if lane == 4 {
                a.emit_word(three(0x4ea0_1c00, t[next], register, register)); // mov next = 1
            } else {
                dup_lane(a, t[next], register, lane);
            }
        });
        each(a, &|a, x, t| {
            a.emit_word(three(0x4e20_cc00, t[next], t[current], x))
        }); // fmla
    }
    each(a, &|a, _, t| a.emit_word(three(0x4f3f_0400, t[0], t[2], 0))); // sshr t0 = n >> 1
    each(a, &|a, _, t| {
        a.emit_word(three(0x6ea0_8400, t[1], t[2], t[0]))
    }); // sub t1 = n - t0
    each(a, &|a, _, t| {
        a.emit_word(three(0x4ea0_8400, t[0], t[0], bias))
    }); // add bias
    each(a, &|a, _, t| {
        a.emit_word(three(0x4ea0_8400, t[1], t[1], bias))
    });
    each(a, &|a, _, t| a.emit_word(three(0x4f37_5400, t[0], t[0], 0))); // shl #23
    each(a, &|a, _, t| a.emit_word(three(0x4f37_5400, t[1], t[1], 0)));
    each(a, &|a, x, t| a.emit_word(three(0x6e20_dc00, x, t[3], t[0]))); // x = p * 2^(n/2)
    each(a, &|a, x, t| a.emit_word(three(0x6e20_dc00, x, x, t[1]))); // x *= 2^(n - n/2)
}

/// `vG.4s = 1 / (1 + exp(-vG)) * vG` for the vectors `g`, with [`exp8`] on
/// v0 and v1.
/// `vG = 1 / (1 + exp(-vG))` for the two registers `g`; v0, v1 scratch.
fn sigmoid8(a: &mut RngdAssembler, g: [u8; 2]) {
    let one = ELEMENTWISE_EXP.one();
    let x = [0_u8, 1];
    for (x, g) in x.into_iter().zip(g) {
        a.emit_word(three(0x6ea0_f800, x, g, 0));
    } // fneg
    exp8(a, &ELEMENTWISE_EXP, x);
    for x in x {
        a.emit_word(three(0x4e20_d400, x, x, one));
    } // fadd 1 + e
    for (x, g) in x.into_iter().zip(g) {
        a.emit_word(three(0x6e20_fc00, g, one, x));
    } // fdiv 1 / (1 + e)
}

fn silu8(a: &mut RngdAssembler, g: [u8; 2]) {
    let one = ELEMENTWISE_EXP.one();
    let x = [0_u8, 1];
    for (x, g) in x.into_iter().zip(g) {
        a.emit_word(three(0x6ea0_f800, x, g, 0));
    } // fneg
    exp8(a, &ELEMENTWISE_EXP, x);
    for x in x {
        a.emit_word(three(0x4e20_d400, x, x, one));
    } // fadd 1 + e
    for x in x {
        a.emit_word(three(0x6e20_fc00, x, one, x));
    } // fdiv 1 / (1 + e)
    for (x, g) in x.into_iter().zip(g) {
        a.emit_word(three(0x6e20_dc00, g, x, g));
    } // fmul
}

/// Integer register slots of `transform_pairs(input, coefficients, output,
/// pairs, groups)`.
#[derive(Copy, Clone, Debug)]
pub(crate) struct PairArguments {
    pub(crate) input: u32,
    pub(crate) coefficients: u32,
    pub(crate) output: u32,
    pub(crate) pairs: u32,
    pub(crate) groups: u32,
}

/// Pair rotation `[l, r] -> [bf16(l*a + r*b), bf16(l*c + r*d)]` for every
/// pair of every group, four pairs per vector step. The products and the sum
/// round separately, as the source's `left * a + right * b` does.
pub(crate) fn emit_pairwise(
    arguments: PairArguments,
) -> Result<NativeDeviceTask, String> {
    emit_pairwise_rows(arguments, None)
}

/// [`emit_pairwise`] over `rows` consecutive rows of `groups` groups, row r
/// taking the coefficients `coefficients[r·pairs·4 ..]`: the source
/// `transform_rows(input, coefficients, output, pairs, groups, rows)`.
pub(crate) fn emit_pairwise_rows(
    arguments: PairArguments,
    rows: Option<u32>,
) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    a.sub_imm64(31, 31, SAVED as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, register) in [
        (arguments.input, 1_u8),
        (arguments.coefficients, 2),
        (arguments.output, 3),
    ] {
        a.load(Width::Dword, register, 19, slot * 8)?;
        a.add_reg64(register, 20, register)?;
    }
    a.load(Width::Dword, 4, 19, arguments.pairs * 8)?;
    a.load(Width::Dword, 24, 19, arguments.groups * 8)?;
    // X15 counts the rows left; one row without a rows slot.
    match rows {
        Some(slot) => a.load(Width::Dword, 15, 19, slot * 8)?,
        None => a.mov_imm64(15, 1)?,
    }
    let (row, rows_done) = (a.label(), a.label());
    a.bind(row)?;
    a.cmp_imm64(15, 0)?;
    a.b_cond(Condition::Eq, rows_done)?;
    a.mov_reg64(5, 24)?;
    a.mov_imm64(12, 1)?;
    a.emit_word(three(0x4e04_0c00, ONE, 12, 0)); // dup v16.4s, w12
    a.mov_imm64(12, 0x7fff)?;
    a.emit_word(three(0x4e04_0c00, HALF, 12, 0)); // dup v17.4s, w12
    a.mov_imm64(12, 0x1_0000)?;
    a.emit_word(three(0x4e04_0c00, LSB, 12, 0)); // dup v30.4s, w12
    // Rows of whole four-pair chunks: each chunk's coefficients widen once
    // and serve every group, two groups per step.
    let (by_group, chunk, chunk_done, two_groups, one_group, chunk_next) = (
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
    );
    a.mov_imm64(12, 3)?;
    a.and_reg64(12, 4, 12)?;
    a.cmp_imm64(12, 0)?;
    a.b_cond(Condition::Ne, by_group)?;
    a.emit_word(0xd37e_f48d); // lsl x13, x4, #2: one group's bytes
    a.mov_imm64(11, 0)?;
    a.bind(chunk)?;
    a.cmp_reg64(11, 4)?;
    a.b_cond(Condition::Cs, chunk_done)?;
    a.emit_word(0x8b0b_0c4a); // add x10, x2, x11, lsl #3
    a.emit_word(0x0c40_0554); // ld4 {v20.4h-v23.4h}, [x10]
    for register in [20_u8, 21, 22, 23] {
        a.emit_word(three(0x2e61_3800, register, register, 0)); // shll v.4s, v.4h, #16
    }
    a.lsl_imm64(12, 11, 1)?;
    a.add_reg64(6, 1, 12)?;
    a.emit_word(0x8b04_04c7); // add x7, x6, x4, lsl #1
    a.add_reg64(8, 3, 12)?;
    a.emit_word(0x8b04_0509); // add x9, x8, x4, lsl #1
    a.mov_reg64(5, 24)?;
    a.bind(two_groups)?;
    a.cmp_imm64(5, 2)?;
    a.b_cond(Condition::Cc, one_group)?;
    // Group g at X6..X9, group g + 1 one group's bytes (X13) further.
    a.emit_word(0xfd40_00c0); // ldr d0, [x6]
    a.emit_word(0xfd40_00e1); // ldr d1, [x7]
    a.emit_word(0xfc6d_68c8); // ldr d8, [x6, x13]
    a.emit_word(0xfc6d_68e9); // ldr d9, [x7, x13]
    for register in [0_u8, 1, 8, 9] {
        a.emit_word(three(0x2e61_3800, register, register, 0)); // shll v.4s, v.4h, #16
    }
    for (d, n, m) in [
        (2_u8, 0_u8, 20_u8),
        (3, 1, 21),
        (10, 8, 20),
        (11, 9, 21),
        (4, 0, 22),
        (5, 1, 23),
        (12, 8, 22),
        (13, 9, 23),
    ] {
        a.emit_word(three(0x6e20_dc00, d, n, m)); // fmul
    }
    for (d, m) in [(2_u8, 3_u8), (10, 11), (4, 5), (12, 13)] {
        a.emit_word(three(0x4e20_d400, d, d, m)); // fadd
    }
    for (source, target, scratch) in
        [(2_u8, 6_u8, 3_u8), (4, 7, 5), (10, 14, 11), (12, 15, 13)]
    {
        a.emit_word(three(0x4e20_1c00, scratch, source, LSB)); // and vS, vX, v30
        a.emit_word(three(0x6f30_1400, source, scratch, 0)); // usra vX.4s, vS.4s, #16
        a.emit_word(three(0x0e60_4000, target, source, HALF)); // addhn vT.4h, vX.4s, v17.4s
    }
    a.emit_word(0xfd00_0106); // str d6, [x8]
    a.emit_word(0xfd00_0127); // str d7, [x9]
    a.emit_word(0xfc2d_690e); // str d14, [x8, x13]
    a.emit_word(0xfc2d_692f); // str d15, [x9, x13]
    for register in [6_u8, 7, 8, 9] {
        a.emit_word(
            0x8b0d_0400 | (u32::from(register) << 5) | u32::from(register),
        ); // add xR, xR, x13, lsl #1
    }
    a.sub_imm64(5, 5, 2)?;
    a.b(two_groups)?;
    a.bind(one_group)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, chunk_next)?;
    a.emit_word(0xfd40_00c0); // ldr d0, [x6]
    a.emit_word(0xfd40_00e1); // ldr d1, [x7]
    for register in [0_u8, 1] {
        a.emit_word(three(0x2e61_3800, register, register, 0)); // shll v.4s, v.4h, #16
    }
    for (d, n, m) in [(2_u8, 0_u8, 20_u8), (3, 1, 21), (4, 0, 22), (5, 1, 23)] {
        a.emit_word(three(0x6e20_dc00, d, n, m)); // fmul
    }
    for (d, m) in [(2_u8, 3_u8), (4, 5)] {
        a.emit_word(three(0x4e20_d400, d, d, m)); // fadd
    }
    for (source, target, scratch) in [(2_u8, 6_u8, 3_u8), (4, 7, 5)] {
        a.emit_word(three(0x4e20_1c00, scratch, source, LSB)); // and vS, vX, v30
        a.emit_word(three(0x6f30_1400, source, scratch, 0)); // usra vX.4s, vS.4s, #16
        a.emit_word(three(0x0e60_4000, target, source, HALF)); // addhn vT.4h, vX.4s, v17.4s
    }
    a.emit_word(0xfd00_0106); // str d6, [x8]
    a.emit_word(0xfd00_0127); // str d7, [x9]
    a.bind(chunk_next)?;
    a.add_imm64(11, 11, 4)?;
    a.b(chunk)?;
    a.bind(chunk_done)?;
    // Next row: X1 and X3 move one row (groups · X13 bytes), X2 past the
    // row's pairs·4 coefficients.
    a.mul_reg64(12, 24, 13)?;
    a.add_reg64(1, 1, 12)?;
    a.add_reg64(3, 3, 12)?;
    for _ in 0..8 {
        a.add_reg64(2, 2, 4)?;
    }
    a.sub_imm64(15, 15, 1)?;
    a.b(row)?;
    a.bind(by_group)?;
    let group = a.label();
    let done = a.label();
    a.bind(group)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, done)?;
    // X6/X7 left/right inputs, X8/X9 left/right outputs, X10 coefficients.
    a.mov_reg64(6, 1)?;
    a.add_reg64(7, 1, 4)?;
    a.add_reg64(7, 7, 4)?;
    a.mov_reg64(8, 3)?;
    a.add_reg64(9, 3, 4)?;
    a.add_reg64(9, 9, 4)?;
    a.mov_reg64(10, 2)?;
    a.mov_reg64(11, 4)?;
    let vector = a.label();
    let tail = a.label();
    let group_done = a.label();
    a.bind(vector)?;
    a.cmp_imm64(11, 4)?;
    a.b_cond(Condition::Cc, tail)?;
    a.emit_word(prefetch(6, 256));
    a.emit_word(prefetch(7, 256));
    a.emit_word(prefetch(10, 512));
    a.emit_word(0xfc40_84c0); // ldr d0, [x6], #8
    a.emit_word(0xfc40_84e1); // ldr d1, [x7], #8
    a.emit_word(0x0cdf_0554); // ld4 {v20.4h-v23.4h}, [x10], #32
    for register in [0_u8, 1, 20, 21, 22, 23] {
        a.emit_word(three(0x2e61_3800, register, register, 0)); // shll v.4s, v.4h, #16
    }
    a.emit_word(three(0x6e20_dc00, 2, 0, 20)); // fmul v2 = l*a
    a.emit_word(three(0x6e20_dc00, 3, 1, 21)); // fmul v3 = r*b
    a.emit_word(three(0x4e20_d400, 2, 2, 3)); // fadd v2 = v2+v3
    a.emit_word(three(0x6e20_dc00, 4, 0, 22)); // fmul v4 = l*c
    a.emit_word(three(0x6e20_dc00, 5, 1, 23)); // fmul v5 = r*d
    a.emit_word(three(0x4e20_d400, 4, 4, 5)); // fadd v4 = v4+v5
    for (source, target) in [(2_u8, 6_u8), (4, 7)] {
        a.emit_word(three(0x4e20_1c00, 5, source, LSB)); // and v5, vS, v30
        a.emit_word(three(0x6f30_1400, source, 5, 0)); // usra vS.4s, v5.4s, #16
        a.emit_word(three(0x0e60_4000, target, source, HALF)); // addhn vT.4h, vS.4s, v17.4s
    }
    a.emit_word(0xfc00_8506); // str d6, [x8], #8
    a.emit_word(0xfc00_8527); // str d7, [x9], #8
    a.sub_imm64(11, 11, 4)?;
    a.b(vector)?;
    a.bind(tail)?;
    a.cmp_imm64(11, 0)?;
    a.b_cond(Condition::Eq, group_done)?;
    for (register, source, offset) in [
        (0_u8, 6_u8, 0_u32),
        (1, 7, 0),
        (20, 10, 0),
        (21, 10, 2),
        (22, 10, 4),
        (23, 10, 6),
    ] {
        a.load(Width::Half, 12, source, offset)?;
        a.lsl_imm64(12, 12, 16)?;
        a.fmov_s_from_w(register, 12)?;
    }
    a.fmul_s(2, 0, 20)?;
    a.fmul_s(3, 1, 21)?;
    a.fadd_s(2, 2, 3)?;
    a.fmul_s(4, 0, 22)?;
    a.fmul_s(5, 1, 23)?;
    a.fadd_s(4, 4, 5)?;
    for (value, output) in [(2_u8, 8_u8), (4, 9)] {
        a.fmov_w_from_s(12, value)?;
        a.lsr_imm64(13, 12, 16)?;
        a.mov_imm64(14, 1)?;
        a.and_reg64(13, 13, 14)?;
        a.add_reg64(12, 12, 13)?;
        a.mov_imm64(14, 0x7fff)?;
        a.add_reg64(12, 12, 14)?;
        a.lsr_imm64(12, 12, 16)?;
        a.store(Width::Half, 12, output, 0)?;
        a.add_imm64(output, output, 2)?;
    }
    a.add_imm64(6, 6, 2)?;
    a.add_imm64(7, 7, 2)?;
    a.add_imm64(10, 10, 8)?;
    a.sub_imm64(11, 11, 1)?;
    a.b(tail)?;
    a.bind(group_done)?;
    // Next group: 2*pairs BF16 elements further.
    a.add_reg64(1, 1, 4)?;
    a.add_reg64(1, 1, 4)?;
    a.add_reg64(1, 1, 4)?;
    a.add_reg64(1, 1, 4)?;
    a.add_reg64(3, 3, 4)?;
    a.add_reg64(3, 3, 4)?;
    a.add_reg64(3, 3, 4)?;
    a.add_reg64(3, 3, 4)?;
    a.sub_imm64(5, 5, 1)?;
    a.b(group)?;
    a.bind(done)?;
    // Next row: the groups advanced X1 and X3 by one row; X2 moves past the
    // row's pairs·4 coefficients.
    for _ in 0..8 {
        a.add_reg64(2, 2, 4)?;
    }
    a.sub_imm64(15, 15, 1)?;
    a.b(row)?;
    a.bind(rows_done)?;
    a.mov_imm64(0, 0)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, SAVED as u16)?;
    a.ret(30)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// Leaf lowering of the row-wise pair transforms `(input, coefficients,
/// output, pairs, groups, rows)` of each marked closure, selected by structure.
pub(crate) struct PairRowLeaves;

impl crate::compiler::descriptor::LeafLowering for PairRowLeaves {
    fn name(&self) -> &str {
        "source pair rows"
    }

    fn lower(
        &self,
        context: &crate::compiler::descriptor::LeafContext<'_>,
    ) -> Result<crate::compiler::descriptor::LeafLowered, String> {
        use crate::compiler::native_codegen::{Composite, composite};
        let mut bodies = Vec::new();
        // Stages whose calls carry fewer rows than the vector units' least
        // row group at the widest admitted row keep the core body alone.
        let rows = context
            .stage
            .get("bucket")
            .and_then(|bucket| bucket.get("tokenwise"))
            .and_then(|tokenwise| tokenwise.get("input_size"))
            .and_then(polytime_core::json::Value::as_u64);
        let core_only = rows.is_some_and(|rows| {
            rows < crate::compiler::native_stream::CORE_PAIR_ELEMENTS
                / crate::compiler::native_stream::PAIR_ROW_ELEMENTS
        });
        let arguments = PairArguments {
            input: 0,
            coefficients: 1,
            output: 2,
            pairs: 3,
            groups: 4,
        };
        for &record in context.closure {
            if composite(context.image, record) != Some(Composite::PairRows) {
                continue;
            }
            // Row groups rotate on the vector units; the body keeps this
            // core body for the shapes it leaves.
            let (task, native_stack_bytes) = if core_only {
                (emit_pairwise_rows(arguments, Some(5))?, SAVED as usize)
            } else {
                (
                    crate::compiler::native_stream::emit_pair_rows(
                        arguments, 5,
                    )?,
                    crate::compiler::native_stream::PAIR_STACK_BYTES,
                )
            };
            bodies.push(crate::compiler::descriptor::LeafBody {
                record,
                task,
                native_stack_bytes,
            });
        }
        Ok(crate::compiler::descriptor::LeafLowered {
            bodies,
            workspace_bytes: 0,
        })
    }
}

/// `mov sD, vN.s[lane]`.
fn lane(a: &mut RngdAssembler, d: u8, n: u8, index: u8) {
    let imm5 = (u32::from(index) << 3) | 4;
    a.emit_word(
        0x5e00_0400 | (imm5 << 16) | (u32::from(n) << 5) | u32::from(d),
    );
}

/// Row-major BF16 matrix-vector product `y[r] = (sum_c w[r, c] * x[c]) + b[r]`
/// with one FP32 accumulator per row that adds the products in column order,
/// as the source's loop does; a null bias adds +0.0. The vector unit widens
/// and multiplies eight columns per step and the accumulator takes the eight
/// products lane by lane. Rows of at most one chunk that live in HBM move into
/// SCM first; the input vector moves once.
pub(crate) fn emit_matrix_vector(
    arguments: MatrixArguments,
    output: MatrixOutput,
) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let done = a.label();
    let next_row = a.label();
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local, nullable) in [
        (arguments.input, X_PTR, false),
        (arguments.weights, W_PTR, false),
        (arguments.bias, BIAS_PTR, true),
        (arguments.output, Y_PTR, false),
    ] {
        let null = a.label();
        a.load(Width::Dword, 1, 19, slot * 8)?;
        if nullable {
            a.cmp_imm64(1, 0)?;
            a.b_cond(Condition::Eq, null)?;
        }
        a.add_reg64(1, 20, 1)?;
        a.bind(null)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 19, arguments.rows * 8)?;
    a.store(Width::Dword, 1, 31, ROWS)?;
    a.load(Width::Dword, 1, 19, arguments.columns * 8)?;
    a.store(Width::Dword, 1, 31, COLUMNS)?;
    // The input vector: staged once when it lives in HBM and fits a chunk.
    a.load(Width::Dword, 1, 31, X_PTR)?;
    a.store(Width::Dword, 1, 31, X_USE)?;
    stage_row(&mut a, X_PTR, X_USE, 0, copy_entry)?;

    a.bind(next_row)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, done)?;
    // X2: the weight row in use; a row equal to the input shares its copy.
    let weights_ready = a.label();
    let own_row = a.label();
    a.load(Width::Dword, 1, 31, W_PTR)?;
    a.load(Width::Dword, 2, 31, X_PTR)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Ne, own_row)?;
    a.load(Width::Dword, 1, 31, X_USE)?;
    a.store(Width::Dword, 1, 31, B_USE)?;
    a.b(weights_ready)?;
    a.bind(own_row)?;
    a.store(Width::Dword, 1, 31, B_USE)?;
    stage_row(&mut a, W_PTR, B_USE, 1, copy_entry)?;
    a.bind(weights_ready)?;
    a.load(Width::Dword, 1, 31, X_USE)?;
    a.load(Width::Dword, 2, 31, B_USE)?;
    a.load(Width::Dword, 4, 31, COLUMNS)?;
    a.mov_imm64(5, 0)?;
    a.fmov_s_from_w(0, 5)?;
    // Eight columns per step when both rows sit in the PE-local window.
    let tail = a.label();
    let vector = a.label();
    a.mov_imm64(5, LOCAL_WINDOW)?;
    a.cmp_reg64(1, 5)?;
    a.b_cond(Condition::Cs, tail)?;
    a.cmp_reg64(2, 5)?;
    a.b_cond(Condition::Cs, tail)?;
    a.bind(vector)?;
    a.cmp_imm64(4, 8)?;
    a.b_cond(Condition::Cc, tail)?;
    // s0 holds the accumulator; the columns load into v20 and v21.
    a.emit_word(prefetch(1, 512));
    a.emit_word(prefetch(2, 512));
    a.emit_word(0x3cc1_0434); // ldr q20, [x1], #16
    a.emit_word(0x3cc1_0455); // ldr q21, [x2], #16
    widen(&mut a, 2, 3, 20);
    widen(&mut a, 4, 5, 21);
    a.emit_word(three(0x6e20_dc00, 2, 4, 2)); // fmul v2 = w * x
    a.emit_word(three(0x6e20_dc00, 3, 5, 3));
    for product in [2_u8, 3] {
        a.fadd_s(0, 0, product)?;
        for index in 1..4 {
            lane(&mut a, 6, product, index);
            a.fadd_s(0, 0, 6)?;
        }
    }
    a.sub_imm64(4, 4, 8)?;
    a.b(vector)?;
    // Remaining columns one at a time.
    let summed = a.label();
    a.bind(tail)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, summed)?;
    a.load(Width::Half, 5, 2, 0)?;
    a.lsl_imm64(5, 5, 16)?;
    a.fmov_s_from_w(1, 5)?;
    a.load(Width::Half, 5, 1, 0)?;
    a.lsl_imm64(5, 5, 16)?;
    a.fmov_s_from_w(2, 5)?;
    a.fmul_s(1, 1, 2)?;
    a.fadd_s(0, 0, 1)?;
    a.add_imm64(1, 1, 2)?;
    a.add_imm64(2, 2, 2)?;
    a.sub_imm64(4, 4, 1)?;
    a.b(tail)?;
    a.bind(summed)?;
    // Bias: BF16 per row, or +0.0.
    let no_bias = a.label();
    let biased = a.label();
    a.load(Width::Dword, 1, 31, BIAS_PTR)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, no_bias)?;
    a.load(Width::Half, 5, 1, 0)?;
    a.lsl_imm64(5, 5, 16)?;
    a.add_imm64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, BIAS_PTR)?;
    a.b(biased)?;
    a.bind(no_bias)?;
    a.mov_imm64(5, 0)?;
    a.bind(biased)?;
    a.fmov_s_from_w(1, 5)?;
    a.fadd_s(0, 0, 1)?;
    a.load(Width::Dword, 1, 31, Y_PTR)?;
    match output {
        MatrixOutput::F32 => {
            a.store_fp32(0, 1, 0)?;
            a.add_imm64(1, 1, 4)?;
        }
        MatrixOutput::Bf16 => {
            a.fmov_w_from_s(5, 0)?;
            a.lsr_imm64(6, 5, 16)?;
            a.mov_imm64(7, 1)?;
            a.and_reg64(6, 6, 7)?;
            a.add_reg64(5, 5, 6)?;
            a.mov_imm64(7, 0x7fff)?;
            a.add_reg64(5, 5, 7)?;
            a.lsr_imm64(5, 5, 16)?;
            a.store(Width::Half, 5, 1, 0)?;
            a.add_imm64(1, 1, 2)?;
        }
    }
    a.store(Width::Dword, 1, 31, Y_PTR)?;
    a.load(Width::Dword, 1, 31, W_PTR)?;
    a.load(Width::Dword, 2, 31, COLUMNS)?;
    a.add_reg64(1, 1, 2)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, W_PTR)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.sub_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, ROWS)?;
    a.b(next_row)?;

    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)?;
    append_copy(&mut a, copy_entry)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// When the BF16 row at local `pointer` lives in HBM and its `COLUMNS`
/// elements fit one chunk, copy it into chunk buffer `buffer` and store that
/// buffer's address in local `used`.
fn stage_row(
    a: &mut RngdAssembler,
    pointer: u32,
    used: u32,
    buffer: u32,
    copy_entry: Label,
) -> Result<(), String> {
    let kept = a.label();
    a.load(Width::Dword, 1, 31, pointer)?;
    a.mov_imm64(2, LOCAL_WINDOW)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cc, kept)?;
    a.load(Width::Dword, 11, 31, COLUMNS)?;
    a.add_reg64(11, 11, 11)?;
    a.mov_imm64(2, u64::from(CHUNK_BYTES))?;
    a.cmp_reg64(11, 2)?;
    a.b_cond(Condition::Hi, kept)?;
    buffer_address(a, 9, buffer)?;
    a.store(Width::Dword, 9, 31, used)?;
    a.mov_reg64(10, 1)?;
    call_copy(a, copy_entry)?;
    a.bind(kept)
}

/// Register-file slots of `rms_norm_rows(input, gamma, output, rows, width,
/// epsilon)`: four integer slots and the byte offset of the FP32 epsilon.
#[derive(Copy, Clone, Debug)]
pub(crate) struct NormArguments {
    pub(crate) input: u32,
    pub(crate) gamma: u32,
    pub(crate) output: u32,
    pub(crate) rows: u32,
    pub(crate) width: u32,
    pub(crate) epsilon: u32,
}

/// `v{d}.4s = bf16(v{d})` kept as FP32 bits: round to nearest even and
/// clear the low half. Uses v{scratch}; v16 = 1, v17 = 0x7fff, v18 = mask.
fn round_keep(a: &mut RngdAssembler, d: u8, scratch: u8) {
    a.emit_word(three(0x4e20_1c00, scratch, d, LSB)); // and vS, vD, v30
    a.emit_word(three(0x6f30_1400, d, scratch, 0)); // usra vD.4s, vS.4s, #16
    a.emit_word(three(0x4ea0_8400, d, d, HALF)); // add vD.4s, vD.4s, v17.4s
    a.emit_word(three(0x4e20_1c00, d, d, 18)); // and vD, vD, v18
}

/// The RMSNorm scale pass of block rows `rows` (one or two): `y = bf16(x ·
/// inverse[row])`, then `bf16(y · gamma)`, eight columns a step. Row r
/// reads X(6 + r), gamma X23, writes X24 + r · X26; v7 holds the inverses.
/// Square sums of up to four BF16 rows in the source's lane order: lane j
/// of a row adds the squares of columns j, j + 8, … (one FP32 product, one
/// FP32 sum each) and the eight lanes combine as ((l0 + l4) + (l1 + l5)) +
/// ((l2 + l6) + (l3 + l7)). Row r reads X{pointers[r]} (advanced past the
/// row) over X{width} columns, a multiple of eight, and its sum lands in lane
/// r of v{target}. Uses X5, v0..v3, v8..v15, v24..v31.
pub(crate) fn lane_square_sums(
    a: &mut RngdAssembler,
    pointers: &[u8],
    width: u8,
    target: u8,
) -> Result<(), String> {
    let rows = pointers.len() as u8;
    for register in (8..8 + 2 * rows).chain([target]) {
        a.emit_word(0x6f00_e400 | u32::from(register)); // movi vR.2d, #0
    }
    a.mov_reg64(5, width)?;
    let (sum, summed) = (a.label(), a.label());
    a.bind(sum)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, summed)?;
    for (row, &pointer) in pointers.iter().enumerate() {
        a.emit_word(prefetch(pointer, 512));
        a.emit_word(0x3cc1_0400 | (u32::from(pointer) << 5) | row as u32); // ldr qR, [xP], #16
    }
    for row in 0..rows {
        widen(a, 24 + 2 * row, 25 + 2 * row, row);
    }
    for row in 0..rows {
        for half in 0..2_u8 {
            let value = 24 + 2 * row + half;
            a.emit_word(three(0x6e20_dc00, value, value, value)); // fmul x * x
        }
    }
    for row in 0..rows {
        for half in 0..2_u8 {
            let lanes = 8 + 2 * row + half;
            a.emit_word(three(0x4e20_d400, lanes, lanes, 24 + 2 * row + half)); // fadd lane += x * x
        }
    }
    a.sub_imm64(5, 5, 8)?;
    a.b(sum)?;
    a.bind(summed)?;
    for row in 0..rows {
        let low = 8 + 2 * row;
        a.emit_word(three(0x4e20_d400, low, low, low + 1)); // fadd l_j + l_(j+4)
        a.emit_word(three(0x6e20_d400, low, low, low)); // faddp: (c0 + c1), (c2 + c3)
        a.emit_word(0x7e30_d800 | (u32::from(low) << 5) | u32::from(low)); // faddp s: sum
        // ins v{target}.s[row], v{low}.s[0]
        a.emit_word(
            0x6e00_0400
                | ((u32::from(row) << 3 | 4) << 16)
                | (u32::from(low) << 5)
                | u32::from(target),
        );
    }
    Ok(())
}

fn scale_rows(a: &mut RngdAssembler, rows: &[u8]) -> Result<(), String> {
    for (&row, &(input, output, _, _, _, _)) in rows.iter().zip(&SCALE_SLOTS) {
        a.mov_reg64(input, 6 + row)?;
        a.mov_imm64(1, u64::from(row))?;
        a.mul_reg64(1, 1, 26)?;
        a.add_reg64(output, 24, 1)?;
    }
    a.mov_reg64(11, 23)?;
    a.mov_reg64(5, 22)?;
    let (step, finished) = (a.label(), a.label());
    a.bind(step)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.emit_word(0x3cc1_0561); // ldr q1, [x11], #16
    for (_, &(input, _, raw, _, _, _)) in rows.iter().zip(&SCALE_SLOTS) {
        a.emit_word(prefetch(input, 512));
        a.emit_word(0x3cc1_0400 | (u32::from(input) << 5) | u32::from(raw)); // ldr qR, [xI], #16
    }
    widen(a, 5, 6, 1); // gamma
    for (&row, &(_, _, raw, low, high, _)) in rows.iter().zip(&SCALE_SLOTS) {
        widen(a, low, high, raw);
        by_lane(a, 0x4f80_9000, low, low, 7, row); // fmul x · inverse
        by_lane(a, 0x4f80_9000, high, high, 7, row);
    }
    for (_, &(_, _, _, low, high, scratch)) in rows.iter().zip(&SCALE_SLOTS) {
        round_keep(a, low, scratch);
        round_keep(a, high, scratch);
    }
    for (_, &(_, _, _, low, high, _)) in rows.iter().zip(&SCALE_SLOTS) {
        a.emit_word(three(0x6e20_dc00, low, low, 5)); // fmul y · gamma
        a.emit_word(three(0x6e20_dc00, high, high, 6));
    }
    for (_, &(_, output, raw, low, high, scratch)) in
        rows.iter().zip(&SCALE_SLOTS)
    {
        narrow8(a, low, high, raw, scratch);
        a.emit_word(0x3c81_0400 | (u32::from(output) << 5) | u32::from(raw)); // str qR, [xO], #16
    }
    a.sub_imm64(5, 5, 8)?;
    a.b(step)?;
    a.bind(finished)
}

/// RMS normalisation over rows on the core's vector unit: four rows at a time
/// (one row alone), each row's square sum in the source's eight column lanes
/// ([`lane_square_sums`]), then `1 / sqrt(sum / width + epsilon)`,
/// `y = bf16(x * inverse)` and `bf16(y * gamma)`. Rows outside the PE-local
/// window, widths off whole eight-element steps and widths above
/// 4096 take the element-ordered path.
pub(crate) fn emit_rms_norm_rows(
    arguments: NormArguments,
) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let done = a.label();
    let scalar_path = a.label();
    a.reserve_stack(NORM_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    // X21 input, X23 gamma, X24 output, X25 rows, X22 width, X26 row bytes.
    for (slot, register) in [
        (arguments.input, 21_u8),
        (arguments.gamma, 23),
        (arguments.output, 24),
    ] {
        a.load(Width::Dword, register, 19, slot * 8)?;
        a.add_reg64(register, 20, register)?;
    }
    a.load(Width::Dword, 25, 19, arguments.rows * 8)?;
    a.load(Width::Dword, 22, 19, arguments.width * 8)?;
    a.add_reg64(26, 22, 22)?;
    // v16 = 1, v17 = 0x7fff, v18 = 0xffff0000, v19 = epsilon, v20 = width,
    // v21 = 1.0.
    for (register, value) in [
        (16_u8, 1_u64),
        (17, 0x7fff),
        (18, 0xffff_0000),
        (21, 0x3f80_0000),
    ] {
        a.mov_imm64(1, value)?;
        a.emit_word(three(0x4e04_0c00, register, 1, 0)); // dup vR.4s, w1
    }
    a.mov_imm64(1, u64::from(arguments.epsilon))?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Word, 1, 1, 0)?;
    a.emit_word(three(0x4e04_0c00, 19, 1, 0)); // dup v19.4s, w1
    a.emit_word(0x9e23_02c0 | 20); // ucvtf s20, x22
    dup_lane(&mut a, 20, 20, 0);
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, done)?;
    // Vector path admission: whole steps, at most NORM_MAX_WIDTH, local rows.
    a.cmp_imm64(22, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(1, 7)?;
    a.and_reg64(1, 22, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, scalar_path)?;
    a.mov_imm64(1, NORM_MAX_WIDTH)?;
    a.cmp_reg64(22, 1)?;
    a.b_cond(Condition::Hi, scalar_path)?;
    a.mov_imm64(1, LOCAL_WINDOW)?;
    a.cmp_reg64(21, 1)?;
    a.b_cond(Condition::Cs, scalar_path)?;
    a.cmp_reg64(24, 1)?;
    a.b_cond(Condition::Cs, scalar_path)?;
    // Gamma in HBM moves once into the frame's 256-byte aligned buffer.
    let gamma_local = a.label();
    a.cmp_reg64(23, 1)?;
    a.b_cond(Condition::Cc, gamma_local)?;
    a.add_imm64(9, 31, (NORM_LOCALS + 64 + 255) as u16)?;
    a.align_down_256(9, 9)?;
    a.mov_reg64(27, 9)?;
    a.mov_reg64(10, 23)?;
    a.mov_reg64(11, 26)?;
    call_copy(&mut a, copy_entry)?;
    a.mov_reg64(23, 27)?;
    a.bind(gamma_local)?;

    // Blocks of four rows: X1..X4 sum pointers, X6..X9 row bases.
    let next_block = a.label();
    a.bind(next_block)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(1, 4)?;
    a.cmp_reg64(25, 1)?;
    a.csel64(27, 25, 1, Condition::Cc)?; // X27 = rows in this block
    for row in 0..4_u8 {
        // Row min(row, n - 1) of the block.
        a.mov_imm64(1, u64::from(row))?;
        a.sub_imm64(2, 27, 1)?;
        a.cmp_reg64(1, 2)?;
        a.csel64(1, 1, 2, Condition::Cc)?;
        a.mul_reg64(1, 1, 26)?;
        a.add_reg64(6 + row, 21, 1)?;
    }
    for row in 0..4_u8 {
        a.mov_reg64(1 + row, 6 + row)?;
    }
    // One row takes its two lane chains alone; more rows share the pass.
    let (block_sums, summed) = (a.label(), a.label());
    a.cmp_imm64(27, 1)?;
    a.b_cond(Condition::Ne, block_sums)?;
    lane_square_sums(&mut a, &[1], 22, 22)?;
    a.b(summed)?;
    a.bind(block_sums)?;
    lane_square_sums(&mut a, &[1, 2, 3, 4], 22, 22)?;
    a.bind(summed)?;
    // v7 = 1 / sqrt(sum / width + epsilon) per row lane.
    a.emit_word(three(0x6e20_fc00, 7, 22, 20)); // fdiv v7 = sum / width
    a.emit_word(three(0x4e20_d400, 7, 7, 19)); // fadd v7 += epsilon
    a.emit_word(three(0x6ea1_f800, 7, 7, 0)); // fsqrt v7
    a.emit_word(three(0x6e20_fc00, 7, 21, 7)); // fdiv v7 = 1 / v7
    a.mov_imm64(1, 0x1_0000)?;
    a.emit_word(three(0x4e04_0c00, LSB, 1, 0)); // dup v30.4s, w1
    // Rows in pairs: one gamma load serves both, and the two rows' chains
    // interleave. Row r reads X(6 + r) and writes output + r · row bytes.
    for first in [0_u8, 2] {
        let (single, done_pair) = (a.label(), a.label());
        a.cmp_imm64(27, u16::from(first))?;
        a.b_cond(Condition::Ls, done_pair)?;
        a.cmp_imm64(27, u16::from(first + 1))?;
        a.b_cond(Condition::Ls, single)?;
        scale_rows(&mut a, &[first, first + 1])?;
        a.b(done_pair)?;
        a.bind(single)?;
        scale_rows(&mut a, &[first])?;
        a.bind(done_pair)?;
    }
    // Advance by the block.
    a.mul_reg64(1, 27, 26)?;
    a.add_reg64(21, 21, 1)?;
    a.add_reg64(24, 24, 1)?;
    a.sub_reg64(25, 25, 27)?;
    a.b(next_block)?;

    // Element-ordered path: one row at a time with scalar FP32 operations.
    a.bind(scalar_path)?;
    let row_loop = a.label();
    a.bind(row_loop)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, done)?;
    // Lane j (s8 + j) adds the squares of columns j, j + 8, … in order.
    a.mov_imm64(1, 0)?;
    for lane in 8..16_u8 {
        a.fmov_s_from_w(lane, 1)?;
    }
    a.mov_reg64(10, 21)?;
    a.mov_reg64(5, 22)?;
    let (square, tail, squared) = (a.label(), a.label(), a.label());
    a.bind(square)?;
    a.cmp_imm64(5, 8)?;
    a.b_cond(Condition::Cc, tail)?;
    for lane in 0..8_u8 {
        a.load(Width::Half, 1, 10, 2 * u32::from(lane))?;
        a.lsl_imm64(1, 1, 16)?;
        a.fmov_s_from_w(1, 1)?;
        a.fmul_s(1, 1, 1)?;
        a.fadd_s(8 + lane, 8 + lane, 1)?;
    }
    a.add_imm64(10, 10, 16)?;
    a.sub_imm64(5, 5, 8)?;
    a.b(square)?;
    a.bind(tail)?;
    for lane in 0..7_u8 {
        a.cmp_imm64(5, u16::from(lane))?;
        a.b_cond(Condition::Ls, squared)?;
        a.load(Width::Half, 1, 10, 2 * u32::from(lane))?;
        a.lsl_imm64(1, 1, 16)?;
        a.fmov_s_from_w(1, 1)?;
        a.fmul_s(1, 1, 1)?;
        a.fadd_s(8 + lane, 8 + lane, 1)?;
    }
    a.bind(squared)?;
    // ((l0 + l4) + (l1 + l5)) + ((l2 + l6) + (l3 + l7)).
    for lane in 0..4_u8 {
        a.fadd_s(8 + lane, 8 + lane, 12 + lane)?;
    }
    a.fadd_s(8, 8, 9)?;
    a.fadd_s(10, 10, 11)?;
    a.fadd_s(0, 8, 10)?;
    a.fdiv_s(0, 0, 20)?;
    a.fadd_s(0, 0, 19)?;
    a.fsqrt_s(0, 0)?;
    a.fdiv_s(0, 21, 0)?;
    a.mov_reg64(10, 21)?;
    a.mov_reg64(11, 23)?;
    a.mov_reg64(12, 24)?;
    a.mov_reg64(5, 22)?;
    let element = a.label();
    let row_done = a.label();
    a.bind(element)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, row_done)?;
    a.load(Width::Half, 1, 10, 0)?;
    a.lsl_imm64(1, 1, 16)?;
    a.fmov_s_from_w(1, 1)?;
    a.fmul_s(1, 1, 0)?;
    for (scalar, gamma) in [(true, false), (false, true)] {
        if gamma {
            a.load(Width::Half, 2, 11, 0)?;
            a.lsl_imm64(2, 2, 16)?;
            a.fmov_s_from_w(2, 2)?;
            a.fmul_s(1, 1, 2)?;
        }
        a.fmov_w_from_s(2, 1)?;
        a.lsr_imm64(3, 2, 16)?;
        a.mov_imm64(4, 1)?;
        a.and_reg64(3, 3, 4)?;
        a.add_reg64(2, 2, 3)?;
        a.mov_imm64(4, 0x7fff)?;
        a.add_reg64(2, 2, 4)?;
        a.lsr_imm64(2, 2, 16)?;
        if scalar {
            a.lsl_imm64(2, 2, 16)?;
            a.fmov_s_from_w(1, 2)?;
        }
    }
    a.store(Width::Half, 2, 12, 0)?;
    for register in [10_u8, 11, 12] {
        a.add_imm64(register, register, 2)?;
    }
    a.sub_imm64(5, 5, 1)?;
    a.b(element)?;
    a.bind(row_done)?;
    a.add_reg64(21, 21, 26)?;
    a.add_reg64(24, 24, 26)?;
    a.sub_imm64(25, 25, 1)?;
    a.b(row_loop)?;

    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(NORM_FRAME)?;
    a.ret(30)?;
    append_copy(&mut a, copy_entry)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// Register-file slots of `rms_norm_rows(input, gamma, output, rows, width,
/// epsilon, partials, mirrored)`: integer slots and the byte offset of the
/// FP32 epsilon.
#[derive(Copy, Clone, Debug)]
pub(crate) struct RangedNormArguments {
    pub(crate) input: u32,
    pub(crate) gamma: u32,
    pub(crate) output: u32,
    pub(crate) rows: u32,
    pub(crate) width: u32,
    pub(crate) epsilon: u32,
    pub(crate) partials: u32,
    pub(crate) mirrored: u32,
}

/// `s{d} = f32(bf16 at [x{base}])`, the pointer advancing by two. Uses X1.
fn bf16_scalar(a: &mut RngdAssembler, d: u8, base: u8) -> Result<(), String> {
    a.load(Width::Half, 1, base, 0)?;
    a.add_imm64(base, base, 2)?;
    a.lsl_imm64(1, 1, 16)?;
    a.fmov_s_from_w(d, 1)
}

/// RMSNorm rows with ranged square sums, one row at a time on the core.
/// Per row: `partials` column ranges of `width / partials` columns (the last
/// takes the rest); a range sums FP32 squares in column order, or with
/// `mirrored` at 1 sums four-column blocks `(s0 + s3) + (s1 + s2)` in block
/// order and its leftover columns after them; range sum `p` adds
/// `p / width + epsilon / partials` to the total in range order; the
/// inverse is `1 / sqrt(total)`; each output is `bf16((x · inverse) ·
/// gamma)` with both products in FP32. Eight columns a step when the row,
/// gamma and output addresses are 16-byte aligned, one column a step
/// otherwise. A gamma row in HBM moves once into the frame.
pub(crate) fn emit_rms_norm_ranged(
    arguments: RangedNormArguments,
) -> Result<NativeDeviceTask, String> {
    emit_ranged(arguments, RangedOutput::Rows)
}

/// The ranged square sums and inverses of [`emit_rms_norm_ranged`] alone:
/// row r's inverse `1 / sqrt(total)` fills the 256 bytes at `output +
/// 256·r` as 64 FP32 copies, the run that the vector units' scale pass
/// replicates across a row. The gamma slot goes unread.
pub(crate) fn emit_rms_inverse_runs(
    arguments: RangedNormArguments,
) -> Result<NativeDeviceTask, String> {
    emit_ranged(arguments, RangedOutput::InverseRuns)
}

/// What the ranged body writes per row.
#[derive(Copy, Clone, PartialEq, Eq)]
enum RangedOutput {
    /// `bf16((x · inverse) · gamma)` over the row.
    Rows,
    /// The row's inverse as a 256-byte FP32 run.
    InverseRuns,
}

fn emit_ranged(
    arguments: RangedNormArguments,
    output: RangedOutput,
) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let done = a.label();
    a.reserve_stack(RANGED_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    // X21 input, X23 gamma, X24 output, X25 rows, X22 width, X26 row bytes,
    // X28 partials, X29 mirrored.
    for (slot, register) in [
        (arguments.input, 21_u8),
        (arguments.gamma, 23),
        (arguments.output, 24),
    ] {
        a.load(Width::Dword, register, 19, slot * 8)?;
        a.add_reg64(register, 20, register)?;
    }
    a.load(Width::Dword, 25, 19, arguments.rows * 8)?;
    a.load(Width::Dword, 22, 19, arguments.width * 8)?;
    a.load(Width::Dword, 28, 19, arguments.partials * 8)?;
    a.load(Width::Dword, 29, 19, arguments.mirrored * 8)?;
    a.add_reg64(26, 22, 22)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.cmp_imm64(22, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.cmp_imm64(28, 0)?;
    a.b_cond(Condition::Eq, done)?;
    // X27 = width / partials.
    a.udiv_reg64(27, 22, 28)?;
    ranged_constants(&mut a, arguments.epsilon)?;
    // Gamma in HBM moves once into the frame's 256-byte aligned buffer.
    let gamma_local = a.label();
    if output == RangedOutput::InverseRuns {
        a.b(gamma_local)?;
    }
    a.mov_imm64(1, LOCAL_WINDOW)?;
    a.cmp_reg64(23, 1)?;
    a.b_cond(Condition::Cc, gamma_local)?;
    a.mov_imm64(1, NORM_MAX_WIDTH)?;
    a.cmp_reg64(22, 1)?;
    a.b_cond(Condition::Hi, gamma_local)?;
    a.add_imm64(9, 31, (NORM_LOCALS + 64 + 255) as u16)?;
    a.align_down_256(9, 9)?;
    a.mov_reg64(27, 9)?;
    a.mov_reg64(10, 23)?;
    a.mov_reg64(11, 26)?;
    call_copy(&mut a, copy_entry)?;
    a.mov_reg64(23, 27)?;
    a.udiv_reg64(27, 22, 28)?;
    a.bind(gamma_local)?;
    let row_loop = a.label();
    ranged_lanes(&mut a, arguments.epsilon, row_loop, done, output)?;

    a.bind(row_loop)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, done)?;
    // s8 = total over the ranges; X6 = range, X7 = its first column.
    a.mov_imm64(1, 0)?;
    a.fmov_s_from_w(8, 1)?;
    a.mov_imm64(6, 0)?;
    a.mov_imm64(7, 0)?;
    let (range, blocks, columns, summed) =
        (a.label(), a.label(), a.label(), a.label());
    a.bind(range)?;
    // X11 = the range's columns: the span, or the rest for the last range.
    a.add_imm64(5, 6, 1)?;
    a.sub_reg64(11, 22, 7)?;
    a.cmp_reg64(5, 28)?;
    a.csel64(11, 27, 11, Condition::Cc)?;
    a.add_reg64(10, 7, 7)?;
    a.add_reg64(10, 21, 10)?;
    a.add_reg64(7, 7, 11)?;
    a.fmov_s_from_w(9, 1)?; // s9 = +0 (w1 holds 0)
    a.cmp_imm64(29, 0)?;
    a.b_cond(Condition::Eq, columns)?;
    a.bind(blocks)?;
    a.cmp_imm64(11, 4)?;
    a.b_cond(Condition::Cc, columns)?;
    for lane in 0..4_u8 {
        bf16_scalar(&mut a, lane, 10)?;
        a.fmul_s(lane, lane, lane)?;
    }
    a.fadd_s(4, 0, 3)?;
    a.fadd_s(5, 1, 2)?;
    a.fadd_s(4, 4, 5)?;
    a.fadd_s(9, 9, 4)?;
    a.sub_imm64(11, 11, 4)?;
    a.mov_imm64(1, 0)?;
    a.b(blocks)?;
    a.bind(columns)?;
    a.cmp_imm64(11, 0)?;
    a.b_cond(Condition::Eq, summed)?;
    bf16_scalar(&mut a, 0, 10)?;
    a.fmul_s(0, 0, 0)?;
    a.fadd_s(9, 9, 0)?;
    a.sub_imm64(11, 11, 1)?;
    a.b(columns)?;
    a.bind(summed)?;
    a.fdiv_s(9, 9, 20)?;
    a.fadd_s(9, 9, 19)?;
    a.fadd_s(8, 8, 9)?;
    a.mov_imm64(1, 0)?;
    a.add_imm64(6, 6, 1)?;
    a.cmp_reg64(6, 28)?;
    a.b_cond(Condition::Cc, range)?;
    row_output(&mut a, output)?;
    a.add_reg64(21, 21, 26)?;
    a.sub_imm64(25, 25, 1)?;
    a.b(row_loop)?;

    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(RANGED_FRAME)?;
    a.ret(30)?;
    append_copy(&mut a, copy_entry)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// The ranged RMSNorm constants: v20 = splat(width), v21 = splat(1.0),
/// v19 = splat(epsilon / partials) from X22 and X28, and the BF16 rounding
/// constants v17 = 0x7fff and v30 = 0x10000 of [`narrow8`]. Uses X1.
fn ranged_constants(a: &mut RngdAssembler, epsilon: u32) -> Result<(), String> {
    a.emit_word(0x9e23_02c0 | 20); // ucvtf s20, x22
    dup_lane(a, 20, 20, 0);
    a.mov_imm64(1, 0x3f80_0000)?;
    a.emit_word(three(0x4e04_0c00, 21, 1, 0)); // dup v21.4s, w1
    a.mov_imm64(1, u64::from(epsilon))?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Word, 1, 1, 0)?;
    a.fmov_s_from_w(19, 1)?;
    a.emit_word(0x9e23_0380 | 18); // ucvtf s18, x28
    a.fdiv_s(19, 19, 18)?;
    dup_lane(a, 19, 19, 0);
    for (register, value) in [(HALF, 0x7fff_u64), (LSB, 0x1_0000)] {
        a.mov_imm64(1, value)?;
        a.emit_word(three(0x4e04_0c00, register, 1, 0)); // dup vR.4s, w1
    }
    Ok(())
}

/// One finished row's output from its total in s8: the scaled row at X24
/// (advancing X24 by the row bytes in X26), or its inverse run at X24
/// (advancing X24 by [`INVERSE_RUN_BYTES`]). Uses the scale pass's
/// registers.
fn row_output(
    a: &mut RngdAssembler,
    output: RangedOutput,
) -> Result<(), String> {
    match output {
        RangedOutput::Rows => {
            scale_ranged_row(a)?;
            a.add_reg64(24, 24, 26)
        }
        RangedOutput::InverseRuns => {
            a.fsqrt_s(8, 8)?;
            a.fdiv_s(0, 21, 8)?;
            dup_lane(a, 7, 0, 0);
            for step in 0..(INVERSE_RUN_BYTES / 16) as u32 {
                a.emit_word(0x3d80_0000 | (step << 10) | (24 << 5) | 7); // str q7, [x24, #16·step]
            }
            a.add_imm64(24, 24, INVERSE_RUN_BYTES as u16)
        }
    }
}

/// The scale pass of one row: `inverse = 1 / sqrt(s8)` into v7, then
/// `bf16((x · inverse) · gamma)` from X21 and X23 into X24 over X22
/// columns, sixteen a step in two interleaved halves and then eight a step
/// when the three addresses are 16-byte aligned. Uses X1..X4, X10..X13,
/// v0..v14, v24 and v25.
fn scale_ranged_row(a: &mut RngdAssembler) -> Result<(), String> {
    a.fsqrt_s(8, 8)?;
    a.fdiv_s(0, 21, 8)?;
    dup_lane(a, 7, 0, 0);
    a.mov_reg64(10, 21)?;
    a.mov_reg64(11, 23)?;
    a.mov_reg64(12, 24)?;
    a.mov_reg64(13, 22)?;
    let (pair, vector, scalar, row_done) =
        (a.label(), a.label(), a.label(), a.label());
    a.orr_reg64(1, 10, 11)?;
    a.orr_reg64(1, 1, 12)?;
    a.mov_imm64(2, 15)?;
    a.and_reg64(1, 1, 2)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, scalar)?;
    a.bind(pair)?;
    a.cmp_imm64(13, 16)?;
    a.b_cond(Condition::Cc, vector)?;
    for [x, _, ..] in SCALE_HALVES {
        a.emit_word(0x3cc1_0540 | u32::from(x));
    } // ldr qX, [x10], #16
    for [_, g, ..] in SCALE_HALVES {
        a.emit_word(0x3cc1_0560 | u32::from(g));
    } // ldr qG, [x11], #16
    for [x, g, low, high, g_low, g_high, ..] in SCALE_HALVES {
        widen(a, low, high, x);
        widen(a, g_low, g_high, g);
    }
    for [_, _, low, high, ..] in SCALE_HALVES {
        a.emit_word(three(0x6e20_dc00, low, low, 7)); // fmul x · inverse
        a.emit_word(three(0x6e20_dc00, high, high, 7));
    }
    for [_, _, low, high, g_low, g_high, ..] in SCALE_HALVES {
        a.emit_word(three(0x6e20_dc00, low, low, g_low)); // fmul · gamma
        a.emit_word(three(0x6e20_dc00, high, high, g_high));
    }
    for part in [2_usize, 3] {
        for half in SCALE_HALVES {
            a.emit_word(three(0x4e20_1c00, half[7], half[part], LSB)); // and vS, v, v30
        }
        for half in SCALE_HALVES {
            a.emit_word(three(0x6f30_1400, half[part], half[7], 0)); // usra v.4s, vS.4s, #16
        }
    }
    for [_, _, low, _, _, _, packed, _] in SCALE_HALVES {
        a.emit_word(three(0x0e60_4000, packed, low, HALF)); // addhn vP.4h, vL.4s, v17.4s
    }
    for [_, _, _, high, _, _, packed, _] in SCALE_HALVES {
        a.emit_word(three(0x4e60_4000, packed, high, HALF)); // addhn2 vP.8h, vH.4s, v17.4s
    }
    for [.., packed, _] in SCALE_HALVES {
        a.emit_word(0x3c81_0580 | u32::from(packed));
    } // str qP, [x12], #16
    a.sub_imm64(13, 13, 16)?;
    a.b(pair)?;
    a.bind(vector)?;
    a.cmp_imm64(13, 8)?;
    a.b_cond(Condition::Cc, scalar)?;
    a.emit_word(0x3cc1_0540); // ldr q0, [x10], #16
    a.emit_word(0x3cc1_0561); // ldr q1, [x11], #16
    widen(a, 2, 3, 0);
    widen(a, 4, 5, 1);
    a.emit_word(three(0x6e20_dc00, 2, 2, 7)); // fmul x · inverse
    a.emit_word(three(0x6e20_dc00, 3, 3, 7));
    a.emit_word(three(0x6e20_dc00, 2, 2, 4)); // fmul · gamma
    a.emit_word(three(0x6e20_dc00, 3, 3, 5));
    narrow8(a, 2, 3, 6, 24);
    a.emit_word(0x3c81_0586); // str q6, [x12], #16
    a.sub_imm64(13, 13, 8)?;
    a.b(vector)?;
    a.bind(scalar)?;
    a.cmp_imm64(13, 0)?;
    a.b_cond(Condition::Eq, row_done)?;
    bf16_scalar(a, 1, 10)?;
    a.fmul_s(1, 1, 7)?; // s7: the inverse, lane 0 of v7
    bf16_scalar(a, 2, 11)?;
    a.fmul_s(1, 1, 2)?;
    a.fmov_w_from_s(2, 1)?;
    a.lsr_imm64(3, 2, 16)?;
    a.mov_imm64(4, 1)?;
    a.and_reg64(3, 3, 4)?;
    a.add_reg64(2, 2, 3)?;
    a.mov_imm64(4, 0x7fff)?;
    a.add_reg64(2, 2, 4)?;
    a.lsr_imm64(2, 2, 16)?;
    a.store(Width::Half, 2, 12, 0)?;
    a.add_imm64(12, 12, 2)?;
    a.sub_imm64(13, 13, 1)?;
    a.b(scalar)?;
    a.bind(row_done)
}

/// Ranged square sums with the ranges in vector lanes. A row of `width =
/// partials · span` columns is `partials` contiguous ranges, so the rows of a
/// block are one run of ranges; four ranges form a unit whose four lanes sum
/// their ranges' squares in the scalar path's order (column order, or
/// four-column blocks `(s0 + s3) + (s1 + s2)` in block order). A step loads
/// four columns of each range of four units (`ldr d` at range offsets),
/// widens them, transposes each unit's 4×4 block so that a vector holds one
/// column of its four ranges, squares and adds. Each block of at most
/// `RANGE_UNITS` units stores its sums in the frame; each row then folds
/// `sum / width + epsilon / partials` over its ranges in order and runs the
/// scale pass. Shapes other than `partials` and `span` multiples of four with
/// `partials ≤ 4 · RANGE_UNITS / 4`, `partials · span = width` and an 8-byte
/// aligned input continue at `fallback`; the finished rows branch to `done`.
fn ranged_lanes(
    a: &mut RngdAssembler,
    epsilon: u32,
    fallback: Label,
    done: Label,
    output: RangedOutput,
) -> Result<(), String> {
    a.mov_imm64(1, 3)?;
    a.and_reg64(1, 28, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, fallback)?;
    a.mov_imm64(1, 3)?;
    a.and_reg64(1, 27, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, fallback)?;
    a.cmp_imm64(27, 4)?;
    a.b_cond(Condition::Cc, fallback)?;
    a.cmp_imm64(28, RANGE_UNITS as u16)?;
    a.b_cond(Condition::Hi, fallback)?;
    a.mul_reg64(1, 27, 28)?;
    a.cmp_reg64(1, 22)?;
    a.b_cond(Condition::Ne, fallback)?;
    a.mov_imm64(1, 7)?;
    a.and_reg64(1, 21, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, fallback)?;
    // X14/X15/X16 = 2/4/6 · span bytes: range offsets in a unit; X17 = unit
    // bytes; X8 = units per row; X7 = rows per block; X9 = range sums.
    a.add_reg64(14, 27, 27)?;
    a.add_reg64(15, 14, 14)?;
    a.add_reg64(16, 15, 14)?;
    a.add_reg64(17, 15, 15)?;
    a.lsr_imm64(8, 28, 2)?;
    a.mov_imm64(1, RANGE_UNITS)?;
    a.udiv_reg64(7, 1, 8)?;
    a.mov_sp(9)?;
    a.mov_imm64(1, u64::from(RANGE_SUMS))?;
    a.add_reg64(9, 9, 1)?;
    let (block, batch, batch_done, sums_done) =
        (a.label(), a.label(), a.label(), a.label());
    let (fold_row, fold, block_done) = (a.label(), a.label(), a.label());
    let (seq_step, mirror_step) = (a.label(), a.label());
    a.bind(block)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, done)?;
    // X6 = rows of the block, X3 = its units left, X2 = the batch's first
    // unit, X5 = the batch's sums.
    a.cmp_reg64(25, 7)?;
    a.csel64(6, 25, 7, Condition::Cc)?;
    a.mul_reg64(3, 6, 8)?;
    a.mov_reg64(2, 21)?;
    a.mov_reg64(5, 9)?;
    a.bind(batch)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, sums_done)?;
    // Unit k of the batch reads unit min(k, left - 1).
    a.sub_imm64(4, 3, 1)?;
    for unit in 0..4_u8 {
        a.mov_imm64(1, u64::from(unit))?;
        a.cmp_reg64(1, 4)?;
        a.csel64(1, 1, 4, Condition::Cc)?;
        a.mul_reg64(1, 1, 17)?;
        a.add_reg64(10 + unit, 2, 1)?;
    }
    for unit in 0..4_u8 {
        a.emit_word(0x6f00_e400 | u32::from(24 + unit)); // movi v(24 + k).2d, #0
    }
    // The lines of this batch and the next leave SCM ahead of their loads,
    // one PRFM per 64-byte line: the in-order core otherwise waits on each
    // line fill in turn.
    let (prefetch, prefetched) = (a.label(), a.label());
    a.lsl_imm64(1, 17, 3)?;
    a.mov_reg64(0, 2)?;
    a.add_reg64(1, 2, 1)?;
    a.bind(prefetch)?;
    a.cmp_reg64(0, 1)?;
    a.b_cond(Condition::Cs, prefetched)?;
    a.emit_word(0xf980_0000); // prfm pldl1keep, [x0]
    a.add_imm64(0, 0, 64)?;
    a.b(prefetch)?;
    a.bind(prefetched)?;
    a.mov_reg64(0, 27)?;
    let lanes = |a: &mut RngdAssembler,
                 mirrored: bool,
                 wide: Label|
     -> Result<(), String> {
        // Eight columns a step while eight remain and the unit pointers and
        // the span bytes sit on 16-byte boundaries: `ldr q` per range, the
        // 4×8 BF16 block transposed by TRN .8h then .4s, widened by SHLL and
        // SHLL2 into one vector per column (lanes = the unit's ranges). Two
        // units interleave: v0..v11 and v12..v23.
        let step = a.label();
        a.bind(wide)?;
        a.cmp_imm64(0, 8)?;
        a.b_cond(Condition::Cc, step)?;
        a.orr_reg64(1, 10, 11)?;
        a.orr_reg64(1, 1, 12)?;
        a.orr_reg64(1, 1, 13)?;
        a.orr_reg64(1, 1, 14)?;
        a.mov_imm64(4, 15)?;
        a.and_reg64(1, 1, 4)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Ne, step)?;
        for pair in [[0_u8, 1], [2, 3]] {
            let bases = [0_u8, 12];
            for (&unit, &v) in pair.iter().zip(&bases) {
                let pointer = u32::from(10 + unit);
                a.emit_word(0x3dc0_0000 | (pointer << 5) | u32::from(v)); // ldr q, [xP]
                for (range, offset) in [(1_u8, 14_u32), (2, 15), (3, 16)] {
                    // ldr q(v + range), [xP, xOffset]
                    a.emit_word(
                        0x3ce0_6800
                            | (offset << 16)
                            | (pointer << 5)
                            | u32::from(v + range),
                    );
                }
            }
            for &v in &bases {
                a.emit_word(three(0x4e40_2800, v + 4, v, v + 1)); // trn1 .8h
                a.emit_word(three(0x4e40_6800, v + 5, v, v + 1)); // trn2 .8h
                a.emit_word(three(0x4e40_2800, v + 6, v + 2, v + 3));
                a.emit_word(three(0x4e40_6800, v + 7, v + 2, v + 3));
            }
            for &v in &bases {
                a.emit_word(three(0x4e80_2800, v, v + 4, v + 6)); // columns 0 | 4
                a.emit_word(three(0x4e80_6800, v + 1, v + 4, v + 6)); // columns 2 | 6
                a.emit_word(three(0x4e80_2800, v + 2, v + 5, v + 7)); // columns 1 | 5
                a.emit_word(three(0x4e80_6800, v + 3, v + 5, v + 7)); // columns 3 | 7
            }
            // Column c into v + 4 + c: low halves by SHLL, high halves by
            // SHLL2.
            for &v in &bases {
                for (column, source, high) in [
                    (0_u8, 0_u8, false),
                    (1, 2, false),
                    (2, 1, false),
                    (3, 3, false),
                    (4, 0, true),
                    (5, 2, true),
                    (6, 1, true),
                    (7, 3, true),
                ] {
                    let base = if high { 0x6e61_3800 } else { 0x2e61_3800 };
                    a.emit_word(three(base, v + 4 + column, v + source, 0));
                }
            }
            if mirrored {
                // Four-column blocks (s0 + s3) + (s1 + s2) in block order.
                for block in [0_u8, 4] {
                    for &v in &bases {
                        for column in 0..4_u8 {
                            let c = v + 4 + block + column;
                            a.emit_word(three(0x6e20_dc00, c, c, c)); // fmul x · x
                        }
                    }
                    for (target, other) in [(0_u8, 3_u8), (1, 2), (0, 1)] {
                        for &v in &bases {
                            let c = v + 4 + block;
                            a.emit_word(three(
                                0x4e20_d400,
                                c + target,
                                c + target,
                                c + other,
                            ));
                        }
                    }
                    for (&unit, &v) in pair.iter().zip(&bases) {
                        a.emit_word(three(
                            0x4e20_d400,
                            24 + unit,
                            24 + unit,
                            v + 4 + block,
                        ));
                    }
                }
            } else {
                // Column order; a BF16 square is exact in FP32, so the fused
                // multiply-add rounds as the product and the sum do.
                for column in 0..8_u8 {
                    for (&unit, &v) in pair.iter().zip(&bases) {
                        let c = v + 4 + column;
                        a.emit_word(three(0x4e20_cc00, 24 + unit, c, c)); // fmla acc, x, x
                    }
                }
            }
        }
        for unit in 0..4_u8 {
            a.add_imm64(10 + unit, 10 + unit, 16)?;
        }
        a.sub_imm64(0, 0, 8)?;
        a.b(wide)?;
        a.bind(step)?;
        a.cmp_imm64(0, 0)?;
        a.b_cond(Condition::Eq, batch_done)?;
        for unit in 0..4_u8 {
            let (pointer, first) = (u32::from(10 + unit), u32::from(4 * unit));
            a.emit_word(0xfd40_0000 | (pointer << 5) | first); // ldr d, [xP]
            for (range, offset) in [(1_u32, 14_u32), (2, 15), (3, 16)] {
                // ldr d(first + range), [xP, xOffset]
                a.emit_word(
                    0xfc60_6800
                        | (offset << 16)
                        | (pointer << 5)
                        | (first + range),
                );
            }
        }
        for unit in 0..4_u8 {
            a.add_imm64(10 + unit, 10 + unit, 8)?;
        }
        for register in 0..16_u8 {
            a.emit_word(three(0x2e61_3800, register, register, 0)); // shll v.4s, v.4h, #16
        }
        for pair in [0_u8, 2] {
            for unit in pair..pair + 2 {
                let (v, t) = (4 * unit, 16 + 4 * (unit - pair));
                a.emit_word(three(0x4e80_2800, t, v, v + 1)); // trn1 .4s
                a.emit_word(three(0x4e80_6800, t + 1, v, v + 1)); // trn2 .4s
                a.emit_word(three(0x4e80_2800, t + 2, v + 2, v + 3));
                a.emit_word(three(0x4e80_6800, t + 3, v + 2, v + 3));
            }
            for unit in pair..pair + 2 {
                let (v, t) = (4 * unit, 16 + 4 * (unit - pair));
                a.emit_word(three(0x4ec0_2800, v, t, t + 2)); // trn1 .2d: column 0
                a.emit_word(three(0x4ec0_6800, v + 2, t, t + 2)); // trn2 .2d: column 2
                a.emit_word(three(0x4ec0_2800, v + 1, t + 1, t + 3)); // column 1
                a.emit_word(three(0x4ec0_6800, v + 3, t + 1, t + 3)); // column 3
            }
        }
        for register in 0..16_u8 {
            a.emit_word(three(0x6e20_dc00, register, register, register)); // fmul x · x
        }
        if mirrored {
            for (target, other) in [(0_u8, 3_u8), (1, 2), (0, 1)] {
                for unit in 0..4_u8 {
                    let v = 4 * unit;
                    a.emit_word(three(
                        0x4e20_d400,
                        v + target,
                        v + target,
                        v + other,
                    ));
                }
            }
            for unit in 0..4_u8 {
                a.emit_word(three(0x4e20_d400, 24 + unit, 24 + unit, 4 * unit));
            }
        } else {
            for column in 0..4_u8 {
                for unit in 0..4_u8 {
                    a.emit_word(three(
                        0x4e20_d400,
                        24 + unit,
                        24 + unit,
                        4 * unit + column,
                    ));
                }
            }
        }
        a.sub_imm64(0, 0, 4)?;
        a.b(step)
    };
    a.cmp_imm64(29, 0)?;
    a.b_cond(Condition::Ne, mirror_step)?;
    lanes(a, false, seq_step)?;
    lanes(a, true, mirror_step)?;
    a.bind(batch_done)?;
    for unit in 0..4_u32 {
        // str q(24 + k), [x5, #16k]
        a.emit_word(0x3d80_0000 | (unit << 10) | (5 << 5) | (24 + unit));
    }
    a.add_imm64(5, 5, 64)?;
    a.lsl_imm64(1, 17, 2)?;
    a.add_reg64(2, 2, 1)?;
    a.mov_imm64(1, 4)?;
    a.cmp_reg64(3, 1)?;
    a.csel64(1, 3, 1, Condition::Cc)?;
    a.sub_reg64(3, 3, 1)?;
    a.b(batch)?;
    a.bind(sums_done)?;
    // The transposes reused v16..v23; restore the constants.
    ranged_constants(a, epsilon)?;
    a.mov_reg64(5, 9)?;
    a.bind(fold_row)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, block_done)?;
    a.mov_imm64(1, 0)?;
    a.fmov_s_from_w(8, 1)?;
    a.mov_reg64(1, 8)?;
    a.bind(fold)?;
    a.emit_word(0x3cc1_04a0); // ldr q0, [x5], #16
    a.emit_word(three(0x6e20_fc00, 0, 0, 20)); // fdiv sum / width
    a.emit_word(three(0x4e20_d400, 0, 0, 19)); // fadd + epsilon / partials
    a.fadd_s(8, 8, 0)?;
    for lane in 1..4_u8 {
        dup_lane(a, 1, 0, lane);
        a.fadd_s(8, 8, 1)?;
    }
    a.sub_imm64(1, 1, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, fold)?;
    row_output(a, output)?;
    a.add_reg64(21, 21, 26)?;
    a.sub_imm64(25, 25, 1)?;
    a.sub_imm64(6, 6, 1)?;
    a.b(fold_row)?;
    a.bind(block_done)?;
    a.b(block)
}

/// Leaf lowering of the row-wise RMS normalizations `(input, gamma, output,
/// rows, width, epsilon)` of each marked closure, selected by structure.
pub(crate) struct NormLeaves;

impl crate::compiler::descriptor::LeafLowering for NormLeaves {
    fn name(&self) -> &str {
        "source RMSNorm"
    }

    fn lower(
        &self,
        context: &crate::compiler::descriptor::LeafContext<'_>,
    ) -> Result<crate::compiler::descriptor::LeafLowered, String> {
        use crate::compiler::native_codegen::{Composite, composite};
        let mut bodies = Vec::new();
        for &record in context.closure {
            match composite(context.image, record) {
                Some(Composite::NormRows) => {
                    // Scale and gamma products on the vector units; the body
                    // keeps this core body for the shapes it leaves.
                    let task = crate::compiler::native_stream::emit_rms_norm(
                        NormArguments {
                            input: 0,
                            gamma: 1,
                            output: 2,
                            rows: 3,
                            width: 4,
                            epsilon:
                                crate::compiler::native_codegen::float_offset(0),
                        },
                    )?;
                    bodies.push(crate::compiler::descriptor::LeafBody {
                        record,
                        task,
                        native_stack_bytes:
                            crate::compiler::native_stream::NORM_STACK_BYTES,
                    });
                }
                Some(Composite::NormRanges) => {
                    let arguments = RangedNormArguments {
                        input: 0,
                        gamma: 1,
                        output: 2,
                        rows: 3,
                        width: 4,
                        epsilon: crate::compiler::native_codegen::float_offset(
                            0,
                        ),
                        partials: 5,
                        mirrored: 6,
                    };
                    // Stages whose calls carry at most the core's row count
                    // keep the core body; more rows scale on the slices.
                    let rows = context
                        .stage
                        .get("bucket")
                        .and_then(|bucket| bucket.get("tokenwise"))
                        .and_then(|tokenwise| tokenwise.get("input_size"))
                        .and_then(polytime_core::json::Value::as_u64);
                    let (task, native_stack_bytes) = if rows.is_some_and(|rows|
                        rows <= crate::compiler::native_stream::CORE_NORM_ROWS) {
                        (emit_rms_norm_ranged(arguments)?, RANGED_STACK_BYTES)
                    } else {
                        (crate::compiler::native_stream::emit_rms_norm_ranged(arguments)?,
                            crate::compiler::native_stream::RANGED_NORM_STACK_BYTES)
                    };
                    bodies.push(crate::compiler::descriptor::LeafBody {
                        record,
                        task,
                        native_stack_bytes,
                    });
                }
                _ => {}
            }
        }
        Ok(crate::compiler::descriptor::LeafLowered {
            bodies,
            workspace_bytes: 0,
        })
    }
}
