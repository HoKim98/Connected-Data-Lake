//! Elementwise and pair-rotation bodies on the PE core's Advanced SIMD unit.
//!
//! A device pass moves 256 elements per TUC round trip, which costs
//! microseconds of fixed work. The core's vector unit computes the same
//! IEEE FP32 products and sums eight lanes at a time with the source's
//! round-to-nearest-even BF16 narrowing, so these bodies keep the exact
//! source values. Operands in HBM move through SCM chunks with the lead-PE
//! tensor DMA (the embedded [`crate::native_copy`] routine); operands already
//! in the PE-local window are read and written in place.

use crate::{device::NativeDeviceTask, isa::{Condition, Label, RngdAssembler, Width},
    native_matrix::{MatrixArguments, MatrixOutput}};

/// Elements per chunk; every staged chunk holds at most 16 KiB.
const CHUNK: u64 = 4096;
const CHUNK_BYTES: u32 = CHUNK as u32 * 4;
const LOCAL_WINDOW: u64 = 0x1000_0000;
const SAVED: u32 = 96;
// Frame locals.
const A_PTR: u32 = 96;
const B_PTR: u32 = 104;
const O_PTR: u32 = 112;
const LEFT: u32 = 120;
const COUNT: u32 = 128;
const SCALAR: u32 = 136;
const A_USE: u32 = 144;
const B_USE: u32 = 152;
const O_USE: u32 = 160;
// Pipelined HBM path: elements in whole 128-element units, chunk count and
// the current chunk.
const PIPE_TOTAL: u32 = 176;
const PIPE_CHUNKS: u32 = 184;
const PIPE_INDEX: u32 = 192;
const LOCALS: u32 = 256;
/// Saved registers, locals, alignment slack, six chunk buffers (two sets
/// of left, right and output) and three DMA descriptors. Chunk buffers sit
/// `BUFFER_STRIDE` apart: the extra kilobyte keeps the streams of one step
/// on different data-cache sets.
const BUFFER_STRIDE: u32 = CHUNK_BYTES + 1024;
const DESCRIPTORS: u32 = 6 * BUFFER_STRIDE;
const FRAME: u32 = LOCALS + 256 + DESCRIPTORS + 3 * 256;
/// Native stack of an elementwise body and its embedded copy routine.
pub const STACK_BYTES: usize = FRAME as usize + crate::native_copy::STACK_BYTES + 16;

/// Element-wise operations with their operand and result formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Elementwise {
    /// `bf16(bf16(a) * bf16(b))`.
    MulBf16,
    /// `bf16(f32(a) + bf16(b))`.
    AddF32Bf16ToBf16,
    /// `bf16(f32(a) * f32(b))`.
    MulF32ToBf16,
    /// `f32(a) * scalar`.
    ScaleF32,
    /// `bf16(bf16(a) * scalar)`.
    ScaleBf16,
    /// `bf16(1 / (1 + exp(-a)) * a)` over FP32 `a`.
    SiluF32ToBf16,
}

impl Elementwise {
    fn left_bytes(self) -> u64 {
        match self { Self::MulBf16 | Self::ScaleBf16 => 2, _ => 4 }
    }
    fn right_bytes(self) -> Option<u64> {
        match self {
            Self::MulBf16 | Self::AddF32Bf16ToBf16 => Some(2),
            Self::MulF32ToBf16 => Some(4),
            Self::ScaleF32 | Self::ScaleBf16 | Self::SiluF32ToBf16 => None,
        }
    }
    fn output_bytes(self) -> u64 {
        match self { Self::ScaleF32 => 4, _ => 2 }
    }
}

/// Integer register slots of the operands; `right` is absent for a scalar
/// operation, whose FP32 scalar is the first float argument.
#[derive(Clone, Copy, Debug)]
pub struct ElementwiseArguments {
    pub left: u32,
    pub right: Option<u32>,
    pub output: u32,
    pub length: u32,
    /// Byte offset of the FP32 scalar in the register file.
    pub scalar: u32,
}

pub(crate) fn three(base: u32, d: u8, n: u8, m: u8) -> u32 {
    base | (u32::from(m) << 16) | (u32::from(n) << 5) | u32::from(d)
}

/// Vector register numbers: v16 splat 1, v17 splat 0x7fff, v18 scalar.
const ONE: u8 = 16;
pub(crate) const HALF: u8 = 17;
const SPLAT: u8 = 18;

/// v30 = splat(0x10000): the BF16 LSB of an FP32 bit pattern.
pub(crate) const LSB: u8 = 30;

/// `vDst.8h = rne_bf16(vLo.4s : vHi.4s)`: add each value's BF16 LSB, then
/// take the high halves of `+ 0x7fff`. Clobbers vLo, vHi and v{scratch}.
pub(crate) fn narrow8(a: &mut RngdAssembler, lo: u8, hi: u8, dst: u8, scratch: u8) {
    a.emit_word(three(0x4e20_1c00, scratch, lo, LSB)); // and vS, vLo, v30
    a.emit_word(three(0x6f30_1400, lo, scratch, 0)); // usra vLo.4s, vS.4s, #16
    a.emit_word(three(0x4e20_1c00, scratch, hi, LSB)); // and vS, vHi, v30
    a.emit_word(three(0x6f30_1400, hi, scratch, 0)); // usra vHi.4s, vS.4s, #16
    a.emit_word(three(0x0e60_4000, dst, lo, HALF)); // addhn vD.4h, vLo.4s, v17.4s
    a.emit_word(three(0x4e60_4000, dst, hi, HALF)); // addhn2 vD.8h, vHi.4s, v17.4s
}

/// Emit the replacement body of one elementwise operation.
pub fn emit_elementwise(operation: Elementwise, arguments: ElementwiseArguments)
    -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let done = a.label();
    let returned = a.label();
    let scalar_path = a.label();
    let next_chunk = a.label();
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local) in [(Some(arguments.left), A_PTR), (arguments.right, B_PTR),
        (Some(arguments.output), O_PTR)] {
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
    if operation == Elementwise::SiluF32ToBf16 {
        exp_constants(&mut a, &ELEMENTWISE_EXP, 1)?;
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
    let inputs = [(A_PTR, operation.left_bytes())].into_iter()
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

    pipeline(&mut a, operation, returned)?;
    a.bind(next_chunk)?;
    a.load(Width::Dword, 3, 31, LEFT)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(4, CHUNK)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, COUNT)?;
    // Stage each input that lives outside the PE-local window.
    let staged = [(A_PTR, A_USE, operation.left_bytes(), 0_u32)].into_iter()
        .chain(operation.right_bytes().map(|bytes| (B_PTR, B_USE, bytes, 1)));
    for (pointer, used, bytes, buffer) in staged {
        let local = a.label();
        let ready = a.label();
        a.load(Width::Dword, 1, 31, pointer)?;
        a.mov_imm64(2, LOCAL_WINDOW)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Cc, local)?;
        buffer_address(&mut a, 9, buffer)?;
        a.store(Width::Dword, 9, 31, used)?;
        a.mov_reg64(10, 1)?;
        a.load(Width::Dword, 11, 31, COUNT)?;
        a.mov_imm64(12, bytes)?;
        a.mul_reg64(11, 11, 12)?;
        call_copy(&mut a, copy_entry)?;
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
    buffer_address(&mut a, 1, 2)?;
    a.bind(output_local)?;
    a.store(Width::Dword, 1, 31, O_USE)?;
    a.bind(output_ready)?;
    // X1 left, X2 right, X3 output, X4 count.
    a.load(Width::Dword, 1, 31, A_USE)?;
    a.load(Width::Dword, 2, 31, B_USE)?;
    a.load(Width::Dword, 3, 31, O_USE)?;
    a.load(Width::Dword, 4, 31, COUNT)?;
    compute(&mut a, operation)?;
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
    call_copy(&mut a, copy_entry)?;
    a.bind(written)?;
    a.load(Width::Dword, 5, 31, COUNT)?;
    for (local, bytes) in [(A_PTR, operation.left_bytes()), (O_PTR, operation.output_bytes())]
        .into_iter().chain(operation.right_bytes().map(|bytes| (B_PTR, bytes))) {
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
    scalar_loop(&mut a, operation)?;

    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)?;
    // The copy routine: DMA for the aligned body, bytes for the tail.
    append_copy(&mut a, copy_entry)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// Apply `word` (`DC IVAC`/`DC CVAC` without its register) to the 64-byte
/// lines of [X{base}, X{base} + X{bytes}). Uses X5, X6.
fn lines(a: &mut RngdAssembler, word: u32, base: u8, bytes: u8) -> Result<(), String> {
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

const DC_IVAC: u32 = 0xd508_7620;
const DC_CVAC: u32 = 0xd50b_7a20;

/// X{dst} = the frame's DMA descriptor `index`.
fn descriptor_address(a: &mut RngdAssembler, dst: u8, index: u32) -> Result<(), String> {
    buffer_address(a, dst, 0)?;
    a.mov_imm64(5, u64::from(DESCRIPTORS + 256 * index))?;
    a.add_reg64(dst, dst, 5)
}

/// Write descriptor `index` for X{bytes} bytes (whole 256-byte fragments)
/// from X{source} to X{destination}, clean it and leave its address in
/// X{26 + index}. Uses X5..X8, X28.
fn write_descriptor(a: &mut RngdAssembler, index: u32, destination: u8, source: u8, bytes: u8)
    -> Result<(), String>
{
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
        for axis in 2..8 { a.store(Width::Half, 5, register, limits + 2 * axis)?; }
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
fn post(a: &mut RngdAssembler, count: usize, stalled: Label) -> Result<(), String> {
    use crate::isa::{TucCommand, TucOperand};
    let empty = TucOperand::Immediate(0xffff_ffff);
    let mut commands = (0..count).map(|index| Ok((TucCommand::dma_w([0, 1, 2, 3])?,
        [TucOperand::Register(26 + index as u8), empty, empty, empty])))
        .collect::<Result<Vec<_>, String>>()?;
    commands.push((TucCommand::wait(false, 1, 0), [TucOperand::Immediate(0); 4]));
    a.begin_tuc_queue_with_timeout(12, 13, 14, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_timeout(&commands, 12, [13, 14, 15, 16], Some(stalled))
}

/// HBM operands on 256-byte boundaries stream through two buffer sets: the
/// tensor DMA loads chunk i+1 and stores chunk i-1 while the core computes
/// chunk i. Whole 128-element units take this path; the remainder and every
/// other operand placement continue at the synchronous chunk loop.
fn pipeline(a: &mut RngdAssembler, operation: Elementwise, done: Label) -> Result<(), String> {
    let skip = a.label();
    let stalled = a.label();
    let operands = [(A_PTR, operation.left_bytes())].into_iter()
        .chain(operation.right_bytes().map(|bytes| (B_PTR, bytes)))
        .chain([(O_PTR, operation.output_bytes())]).collect::<Vec<_>>();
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
    let chunk_elements = |a: &mut RngdAssembler, index: u8| -> Result<(), String> {
        a.load(Width::Dword, 17, 31, PIPE_TOTAL)?;
        a.lsl_imm64(7, index, CHUNK.trailing_zeros() as u8)?;
        a.sub_reg64(17, 17, 7)?;
        a.mov_imm64(7, CHUNK)?;
        a.cmp_reg64(17, 7)?;
        a.csel64(17, 17, 7, Condition::Cc)
    };
    // Descriptors loading chunk X3 into buffer set X4: inputs 0.. use
    // descriptors 0.., each `local + index·CHUNK·bytes → buffer 3·set + j`.
    let load_chunk = |a: &mut RngdAssembler, first: u32| -> Result<(), String> {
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
    let store_chunk = |a: &mut RngdAssembler, index: u32| -> Result<(), String> {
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
fn buffer_address(a: &mut RngdAssembler, dst: u8, index: u32) -> Result<(), String> {
    a.add_imm64(dst, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(dst, dst)?;
    if index > 0 {
        a.mov_imm64(28, u64::from(index * BUFFER_STRIDE))?;
        a.add_reg64(dst, dst, 28)?;
    }
    Ok(())
}

/// Append the [`crate::native_copy`] routine at `entry`, 64-byte aligned.
pub fn append_copy(a: &mut RngdAssembler, entry: Label) -> Result<(), String> {
    while a.word_count() % 16 != 0 { a.emit_word(0xd503_201f); }
    a.bind(entry)?;
    for word in crate::native_copy::emit()?.chunks(4) {
        a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    Ok(())
}

/// Copy X11 bytes from X10 to X9: the embedded routine moves the aligned
/// body and a word or byte loop moves what it leaves. Uses X9..X12.
pub fn call_copy(a: &mut RngdAssembler, copy_entry: Label) -> Result<(), String> {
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
fn compute(a: &mut RngdAssembler, operation: Elementwise) -> Result<(), String> {
    let vector = a.label();
    let tail = a.label();
    // Products and sums of BF16 right operands: sixteen elements a step as
    // two independent eight-lane groups for the in-order dual issue.
    if matches!(operation, Elementwise::MulBf16 | Elementwise::AddF32Bf16ToBf16) {
        let wide = a.label();
        a.bind(wide)?;
        a.cmp_imm64(4, 16)?;
        a.b_cond(Condition::Cc, vector)?;
        a.emit_word(prefetch(1, 512));
        a.emit_word(prefetch(2, 512));
        a.emit_word(0xacc1_5454); // ldp q20, q21, [x2], #32
        if operation == Elementwise::MulBf16 {
            a.emit_word(0xacc1_0420); // ldp q0, q1, [x1], #32
            widen(a, 2, 3, 0);
            widen(a, 22, 23, 1);
        } else {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            a.emit_word(0xacc1_5c36); // ldp q22, q23, [x1], #32
        }
        widen(a, 4, 5, 20);
        widen(a, 24, 25, 21);
        let op = if operation == Elementwise::MulBf16 { 0x6e20_dc00 } else { 0x4e20_d400 };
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
    if operation.right_bytes().is_some() { a.emit_word(prefetch(2, 512)); }
    match operation {
        Elementwise::MulBf16 => {
            a.emit_word(0x3cc1_0420); // ldr q0, [x1], #16
            a.emit_word(0x3cc1_0441); // ldr q1, [x2], #16
            widen(a, 2, 3, 0);
            widen(a, 4, 5, 1);
            a.emit_word(three(0x6e20_dc00, 2, 2, 4)); // fmul
            a.emit_word(three(0x6e20_dc00, 3, 3, 5));
        }
        Elementwise::AddF32Bf16ToBf16 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            a.emit_word(0x3cc1_0441); // ldr q1, [x2], #16
            widen(a, 4, 5, 1);
            a.emit_word(three(0x4e20_d400, 2, 2, 4)); // fadd
            a.emit_word(three(0x4e20_d400, 3, 3, 5));
        }
        Elementwise::MulF32ToBf16 => {
            a.emit_word(0xacc1_0c22); // ldp q2, q3, [x1], #32
            a.emit_word(0xacc1_1444); // ldp q4, q5, [x2], #32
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
    }
    if operation != Elementwise::ScaleF32 {
        narrow8(a, 2, 3, 6, 7);
        a.emit_word(0x3c81_0466); // str q6, [x3], #16
    }
    a.sub_imm64(4, 4, 8)?;
    a.b(vector)?;
    a.bind(tail)?;
    scalar_loop(a, operation)
}

/// `prfm pldl1keep, [xN, #offset]` for an offset of whole 8-byte units.
pub fn prefetch(base: u8, offset: u32) -> u32 {
    0xf980_0000 | ((offset / 8) << 10) | (u32::from(base) << 5)
}

/// `vlo.4s, vhi.4s = widen(vsrc.8h)` BF16 lanes to FP32 bits.
pub(crate) fn widen(a: &mut RngdAssembler, low: u8, high: u8, source: u8) {
    a.emit_word(three(0x2e61_3800, low, source, 0)); // shll vL.4s, vS.4h, #16
    a.emit_word(three(0x6e61_3800, high, source, 0)); // shll2 vH.4s, vS.8h, #16
}

/// One element per step over X4 elements from X1/X2 to X3.
fn scalar_loop(a: &mut RngdAssembler, operation: Elementwise) -> Result<(), String> {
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
        }
        Some(_) => {
            a.load_fp32(1, 2, 0)?;
            a.add_imm64(2, 2, 4)?;
        }
        None => a.emit_word(0x1e20_4241), // fmov s1, s18
    }
    match operation {
        Elementwise::AddF32Bf16ToBf16 => a.fadd_s(0, 0, 1)?,
        Elementwise::SiluF32ToBf16 => {
            a.emit_word(0x4ea0_1c02); // mov v2.16b, v0.16b
            silu8(a, [2, 3]);
            a.emit_word(0x4ea2_1c40); // mov v0.16b, v2.16b
        }
        _ => a.fmul_s(0, 0, 1)?,
    }
    if operation == Elementwise::ScaleF32 {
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

/// Lane constants of the exponential: `K0 = [log2(e), ln(2) high, ln(2) low,
/// 1.0]`, `K1 = [1/7!, 1/6!, 1/5!, 1/4!]`, `K2 = [1/3!, 1/2!, 0, 0]`.
const EXP_LANES: [[u32; 4]; 3] = [
    [0x3fb8_aa3b, 0x3f31_7200, 0x35bf_be8e, 0x3f80_0000],
    [0x3950_0d01, 0x3ab6_0b61, 0x3c08_8889, 0x3d2a_aaab],
    [0x3e2a_aaab, 0x3f00_0000, 0, 0],
];
/// Splatted constants: the argument bounds -104 and 89, the binary32
/// exponent bias and 1.0.
const EXP_SPLATS: [u32; 4] = [0xc2d0_0000, 0x42b2_0000, 127, 0x3f80_0000];

/// Vector registers of [`exp8`]: `constants` holds K0, K1, K2, the lower
/// and upper bounds, the bias and 1.0; each argument vector has four
/// temporaries.
#[derive(Clone, Copy, Debug)]
pub struct ExpRegisters {
    pub constants: [u8; 7],
    pub temporaries: [[u8; 4]; 2],
}

impl ExpRegisters {
    fn one(&self) -> u8 { self.constants[6] }
}

/// The elementwise bodies' assignment: constants in v19..v25, temporaries
/// v4..v7 and v26..v29; the SiLU arguments sit in v0 and v1.
pub(crate) const ELEMENTWISE_EXP: ExpRegisters = ExpRegisters {
    constants: [19, 20, 21, 22, 23, 24, 25],
    temporaries: [[4, 5, 6, 7], [26, 27, 28, 29]],
};

/// Load the exponential constants into their registers through X{scratch}.
pub fn exp_constants(a: &mut RngdAssembler, registers: &ExpRegisters, scratch: u8)
    -> Result<(), String>
{
    for (register, lanes) in registers.constants[..3].iter().zip(EXP_LANES) {
        for (lane, bits) in lanes.into_iter().enumerate() {
            a.mov_imm64(scratch, u64::from(bits))?;
            let imm5 = ((lane as u32) << 3) | 4;
            a.emit_word(0x4e00_1c00 | (imm5 << 16) | (u32::from(scratch) << 5)
                | u32::from(*register)); // ins vK.s[lane], wS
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
    a.emit_word(base | ((lane & 1) << 21) | (((m >> 4) & 1) << 20) | ((m & 15) << 16)
        | (((lane >> 1) & 1) << 11) | (u32::from(n) << 5) | u32::from(d));
}

/// `dup vD.4s, vN.s[lane]`.
pub(crate) fn dup_lane(a: &mut RngdAssembler, d: u8, n: u8, lane: u8) {
    let imm5 = (u32::from(lane) << 3) | 4;
    a.emit_word(0x4e00_0400 | (imm5 << 16) | (u32::from(n) << 5) | u32::from(d));
}

/// `vX.4s = exp(vX.4s)` for the two argument vectors `x`, one instruction of
/// each in turn, as the binary32 `2^n * p(r)`: `n` rounds `x * log2(e)` to
/// nearest, `r = x - n * ln(2)` in two fused steps, `p` is the degree-7
/// Taylor polynomial in Horner form, and the scale `2^n` applies as two
/// halves so that overflow and gradual underflow round once. The argument
/// clamps to [-104, 89], where the exponential already rounds to zero or
/// overflows; NaN stays NaN. Registers stay within the caller-saved set the
/// assignment names.
pub fn exp8(a: &mut RngdAssembler, registers: &ExpRegisters, x: [u8; 2]) {
    let [k0, k1, k2, lower, upper, bias, one] = registers.constants;
    let each = |a: &mut RngdAssembler, step: &dyn Fn(&mut RngdAssembler, u8, [u8; 4])| {
        for (argument, temporaries) in x.into_iter().zip(registers.temporaries) {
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
    let coefficients = [(k1, 1_u8), (k1, 2), (k1, 3), (k2, 0), (k2, 1), (one, 4), (one, 4)];
    for (step, (register, lane)) in coefficients.into_iter().enumerate() {
        let (current, next) = if step % 2 == 0 { (1, 3) } else { (3, 1) };
        each(a, &|a, _, t| if lane == 4 {
            a.emit_word(three(0x4ea0_1c00, t[next], register, register)); // mov next = 1
        } else {
            dup_lane(a, t[next], register, lane);
        });
        each(a, &|a, x, t| a.emit_word(three(0x4e20_cc00, t[next], t[current], x))); // fmla
    }
    each(a, &|a, _, t| a.emit_word(three(0x4f3f_0400, t[0], t[2], 0))); // sshr t0 = n >> 1
    each(a, &|a, _, t| a.emit_word(three(0x6ea0_8400, t[1], t[2], t[0]))); // sub t1 = n - t0
    each(a, &|a, _, t| a.emit_word(three(0x4ea0_8400, t[0], t[0], bias))); // add bias
    each(a, &|a, _, t| a.emit_word(three(0x4ea0_8400, t[1], t[1], bias)));
    each(a, &|a, _, t| a.emit_word(three(0x4f37_5400, t[0], t[0], 0))); // shl #23
    each(a, &|a, _, t| a.emit_word(three(0x4f37_5400, t[1], t[1], 0)));
    each(a, &|a, x, t| a.emit_word(three(0x6e20_dc00, x, t[3], t[0]))); // x = p * 2^(n/2)
    each(a, &|a, x, t| a.emit_word(three(0x6e20_dc00, x, x, t[1]))); // x *= 2^(n - n/2)
}

/// `vG.4s = 1 / (1 + exp(-vG)) * vG` for the vectors `g`, with [`exp8`] on
/// v0 and v1.
fn silu8(a: &mut RngdAssembler, g: [u8; 2]) {
    let one = ELEMENTWISE_EXP.one();
    let x = [0_u8, 1];
    for (x, g) in x.into_iter().zip(g) { a.emit_word(three(0x6ea0_f800, x, g, 0)); } // fneg
    exp8(a, &ELEMENTWISE_EXP, x);
    for x in x { a.emit_word(three(0x4e20_d400, x, x, one)); } // fadd 1 + e
    for x in x { a.emit_word(three(0x6e20_fc00, x, one, x)); } // fdiv 1 / (1 + e)
    for (x, g) in x.into_iter().zip(g) { a.emit_word(three(0x6e20_dc00, g, x, g)); } // fmul
}

/// Integer register slots of `transform_pairs(input, coefficients, output,
/// pairs, groups)`.
#[derive(Clone, Copy, Debug)]
pub struct PairArguments {
    pub input: u32,
    pub coefficients: u32,
    pub output: u32,
    pub pairs: u32,
    pub groups: u32,
}

/// Pair rotation `[l, r] -> [bf16(l*a + r*b), bf16(l*c + r*d)]` for every
/// pair of every group, four pairs per vector step. The products and the sum
/// round separately, as the source's `left * a + right * b` does.
pub fn emit_pairwise(arguments: PairArguments) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    a.sub_imm64(31, 31, SAVED as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, register) in [(arguments.input, 1_u8), (arguments.coefficients, 2),
        (arguments.output, 3)] {
        a.load(Width::Dword, register, 19, slot * 8)?;
        a.add_reg64(register, 20, register)?;
    }
    a.load(Width::Dword, 4, 19, arguments.pairs * 8)?;
    a.load(Width::Dword, 5, 19, arguments.groups * 8)?;
    a.mov_imm64(12, 1)?;
    a.emit_word(three(0x4e04_0c00, ONE, 12, 0)); // dup v16.4s, w12
    a.mov_imm64(12, 0x7fff)?;
    a.emit_word(three(0x4e04_0c00, HALF, 12, 0)); // dup v17.4s, w12
    a.mov_imm64(12, 0x1_0000)?;
    a.emit_word(three(0x4e04_0c00, LSB, 12, 0)); // dup v30.4s, w12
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
    for (register, source, offset) in [(0_u8, 6_u8, 0_u32), (1, 7, 0), (20, 10, 0), (21, 10, 2),
        (22, 10, 4), (23, 10, 6)] {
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
    a.mov_imm64(0, 0)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, SAVED as u16)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

// Matrix-vector frame locals.
const X_PTR: u32 = 96;
const W_PTR: u32 = 104;
const BIAS_PTR: u32 = 112;
const Y_PTR: u32 = 120;
const ROWS: u32 = 128;
const COLUMNS: u32 = 136;
const X_USE: u32 = 144;

/// `mov sD, vN.s[lane]`.
fn lane(a: &mut RngdAssembler, d: u8, n: u8, index: u8) {
    let imm5 = (u32::from(index) << 3) | 4;
    a.emit_word(0x5e00_0400 | (imm5 << 16) | (u32::from(n) << 5) | u32::from(d));
}

/// Row-major BF16 matrix-vector product `y[r] = (sum_c w[r, c] * x[c]) + b[r]`
/// with one FP32 accumulator per row that adds the products in column order,
/// as the source's loop does; a null bias adds +0.0. The vector unit widens
/// and multiplies eight columns per step and the accumulator takes the eight
/// products lane by lane. Rows of at most one chunk that live in HBM move into
/// SCM first; the input vector moves once.
pub fn emit_matrix_vector(arguments: MatrixArguments, output: MatrixOutput)
    -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let done = a.label();
    let next_row = a.label();
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local, nullable) in [(arguments.input, X_PTR, false),
        (arguments.weights, W_PTR, false), (arguments.bias, BIAS_PTR, true),
        (arguments.output, Y_PTR, false)] {
        let null = a.label();
        a.load(Width::Dword, 1, 19, slot * 8)?;
        if nullable { a.cmp_imm64(1, 0)?; a.b_cond(Condition::Eq, null)?; }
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
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// When the BF16 row at local `pointer` lives in HBM and its `COLUMNS`
/// elements fit one chunk, copy it into chunk buffer `buffer` and store that
/// buffer's address in local `used`.
fn stage_row(a: &mut RngdAssembler, pointer: u32, used: u32, buffer: u32, copy_entry: Label)
    -> Result<(), String>
{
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
#[derive(Clone, Copy, Debug)]
pub struct NormArguments {
    pub input: u32,
    pub gamma: u32,
    pub output: u32,
    pub rows: u32,
    pub width: u32,
    pub epsilon: u32,
}

/// Widest row of the vector path: the staged gamma row fills 8 KiB.
const NORM_MAX_WIDTH: u64 = 4096;
const NORM_LOCALS: u32 = 96;
const NORM_FRAME: u32 = NORM_LOCALS + 64 + 256 + NORM_MAX_WIDTH as u32 * 2;
/// Native stack of the RMSNorm body and its embedded copy routine.
pub const NORM_STACK_BYTES: usize = NORM_FRAME as usize + crate::native_copy::STACK_BYTES + 16;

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
fn scale_rows(a: &mut RngdAssembler, rows: &[u8]) -> Result<(), String> {
    // Per row: input pointer, output pointer, raw, low, high, round scratch.
    const SLOTS: [(u8, u8, u8, u8, u8, u8); 2] = [(10, 12, 0, 2, 3, 4), (13, 14, 26, 24, 25, 27)];
    for (&row, &(input, output, _, _, _, _)) in rows.iter().zip(&SLOTS) {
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
    for (_, &(input, _, raw, _, _, _)) in rows.iter().zip(&SLOTS) {
        a.emit_word(prefetch(input, 512));
        a.emit_word(0x3cc1_0400 | (u32::from(input) << 5) | u32::from(raw)); // ldr qR, [xI], #16
    }
    widen(a, 5, 6, 1); // gamma
    for (&row, &(_, _, raw, low, high, _)) in rows.iter().zip(&SLOTS) {
        widen(a, low, high, raw);
        by_lane(a, 0x4f80_9000, low, low, 7, row); // fmul x · inverse
        by_lane(a, 0x4f80_9000, high, high, 7, row);
    }
    for (_, &(_, _, _, low, high, scratch)) in rows.iter().zip(&SLOTS) {
        round_keep(a, low, scratch);
        round_keep(a, high, scratch);
    }
    for (_, &(_, _, _, low, high, _)) in rows.iter().zip(&SLOTS) {
        a.emit_word(three(0x6e20_dc00, low, low, 5)); // fmul y · gamma
        a.emit_word(three(0x6e20_dc00, high, high, 6));
    }
    for (_, &(_, output, raw, low, high, scratch)) in rows.iter().zip(&SLOTS) {
        narrow8(a, low, high, raw, scratch);
        a.emit_word(0x3c81_0400 | (u32::from(output) << 5) | u32::from(raw)); // str qR, [xO], #16
    }
    a.sub_imm64(5, 5, 8)?;
    a.b(step)?;
    a.bind(finished)
}

/// Qwen2 RMSNorm over rows on the core's vector unit: four rows at a time,
/// each row's square sum in its own FP32 lane in column order (the source's
/// sequential `sum += x * x`), then `1 / sqrt(sum / width + epsilon)`,
/// `y = bf16(x * inverse)` and `bf16(y * gamma)`. Rows outside the PE-local
/// window, widths that are not whole eight-element steps and widths above
/// 4096 take the element-ordered path.
pub fn emit_rms_norm_rows(arguments: NormArguments) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let done = a.label();
    let scalar_path = a.label();
    a.reserve_stack(NORM_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    // X21 input, X23 gamma, X24 output, X25 rows, X22 width, X26 row bytes.
    for (slot, register) in [(arguments.input, 21_u8), (arguments.gamma, 23), (arguments.output, 24)] {
        a.load(Width::Dword, register, 19, slot * 8)?;
        a.add_reg64(register, 20, register)?;
    }
    a.load(Width::Dword, 25, 19, arguments.rows * 8)?;
    a.load(Width::Dword, 22, 19, arguments.width * 8)?;
    a.add_reg64(26, 22, 22)?;
    // v16 = 1, v17 = 0x7fff, v18 = 0xffff0000, v19 = epsilon, v20 = width,
    // v21 = 1.0.
    for (register, value) in [(16_u8, 1_u64), (17, 0x7fff), (18, 0xffff_0000), (21, 0x3f80_0000)] {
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
    for row in 0..4_u8 { a.mov_reg64(1 + row, 6 + row)?; }
    a.emit_word(0x6f00_e416); // movi v22.2d, #0
    a.mov_reg64(5, 22)?;
    let sum = a.label();
    let summed = a.label();
    a.bind(sum)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, summed)?;
    for row in 0..4_u8 {
        a.emit_word(prefetch(1 + row, 512));
        a.emit_word(0x3cc1_0400 | (u32::from(1 + row) << 5) | u32::from(row)); // ldr qR, [xR+1], #16
    }
    for row in 0..4_u8 {
        widen(&mut a, 24 + 2 * row, 25 + 2 * row, row);
    }
    // Columns 0..3 from the low halves, 4..7 from the high halves; each
    // column vector holds the four rows' values.
    for half in 0..2_u8 {
        let [r0, r1, r2, r3] = [24 + half, 26 + half, 28 + half, 30 + half];
        a.emit_word(three(0x4e80_2800, 4, r0, r1)); // trn1 v4.4s
        a.emit_word(three(0x4e80_6800, 5, r0, r1)); // trn2 v5.4s
        a.emit_word(three(0x4e80_2800, 6, r2, r3)); // trn1 v6.4s
        a.emit_word(three(0x4e80_6800, 23, r2, r3)); // trn2 v23.4s
        a.emit_word(three(0x4ec0_2800, 0, 4, 6)); // trn1 v0.2d: column 0
        a.emit_word(three(0x4ec0_2800, 1, 5, 23)); // trn1 v1.2d: column 1
        a.emit_word(three(0x4ec0_6800, 2, 4, 6)); // trn2 v2.2d: column 2
        a.emit_word(three(0x4ec0_6800, 3, 5, 23)); // trn2 v3.2d: column 3
        for column in 0..4_u8 {
            a.emit_word(three(0x6e20_dc00, column, column, column)); // fmul x * x
            a.emit_word(three(0x4e20_d400, 22, 22, column)); // fadd sum += x * x
        }
    }
    a.sub_imm64(5, 5, 8)?;
    a.b(sum)?;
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
    a.mov_imm64(1, 0)?;
    a.fmov_s_from_w(0, 1)?;
    a.mov_reg64(10, 21)?;
    a.mov_reg64(5, 22)?;
    let square = a.label();
    let squared = a.label();
    a.bind(square)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, squared)?;
    a.load(Width::Half, 1, 10, 0)?;
    a.lsl_imm64(1, 1, 16)?;
    a.fmov_s_from_w(1, 1)?;
    a.fmul_s(1, 1, 1)?;
    a.fadd_s(0, 0, 1)?;
    a.add_imm64(10, 10, 2)?;
    a.sub_imm64(5, 5, 1)?;
    a.b(square)?;
    a.bind(squared)?;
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
    for register in [10_u8, 11, 12] { a.add_imm64(register, register, 2)?; }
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
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// Leaf lowering of the source `rms_norm_rows(input, gamma, output, rows,
/// width, epsilon)` records of each marked closure.
pub struct NormLeaves;

impl crate::descriptor::LeafLowering for NormLeaves {
    fn name(&self) -> &str { "source RMSNorm" }

    fn lower(&self, context: &crate::descriptor::LeafContext<'_>)
        -> Result<crate::descriptor::LeafLowered, String>
    {
        use polyasm_format::executable::ScalarType;
        let mut bodies = Vec::new();
        for &record in context.closure {
            let Some(symbol) = context.image.record_name(record) else { continue };
            let Some(function) = context.image.program().function_by_record(record) else { continue };
            let types = function.params.iter().map(|parameter| parameter.ty).collect::<Vec<_>>();
            if !crate::native_codegen::names(symbol, "rms_norm_rows")
                || types != [ScalarType::I64, ScalarType::I64, ScalarType::I64, ScalarType::I64,
                    ScalarType::I64, ScalarType::F32]
                || !function.returns.is_empty() { continue; }
            // Scale and gamma products on the vector units; the body keeps
            // this core body for the shapes it leaves.
            let task = crate::native_stream::emit_rms_norm(NormArguments { input: 0, gamma: 1,
                output: 2, rows: 3, width: 4, epsilon: crate::native_codegen::float_offset(0) })?;
            bodies.push(crate::descriptor::LeafBody { record, task,
                native_stack_bytes: crate::native_stream::NORM_STACK_BYTES });
        }
        Ok(crate::descriptor::LeafLowered { bodies, workspace_bytes: 0 })
    }
}
