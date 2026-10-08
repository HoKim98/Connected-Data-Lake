//! Scalar FP32 expressions lowered to ordered RNGD vector operations.

use crate::compiler::{
    device::NativeDeviceTask,
    device_vector::{self, BinaryFormat, BinaryOperation, UnaryOperation},
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width,
        TUC_YIELD_STACK_BYTES},
    native_reduce::{self, ReduceArguments, ReduceOperation},
};

const FRAME_BYTES: usize = 96;
/// The composite frame keeps the link register while one part body runs.
const COMPOSITE_FRAME_BYTES: usize = 16;
const PART_STACK_BYTES: usize = if native_reduce::STACK_BYTES > FRAME_BYTES + TUC_YIELD_STACK_BYTES {
    native_reduce::STACK_BYTES
} else { FRAME_BYTES + TUC_YIELD_STACK_BYTES };
pub const STACK_BYTES: usize = COMPOSITE_FRAME_BYTES + PART_STACK_BYTES;

#[derive(Clone, Copy, Debug)]
pub enum ScalarValue {
    /// Byte offset in the guest register file.
    Register(u32),
    Constant(u32),
    Temporary(usize),
}

#[derive(Clone, Copy, Debug)]
pub enum ScalarOperation { Add, Sub, Mul, Div, Sqrt, Exp }

#[derive(Clone, Copy, Debug)]
pub struct ScalarInstruction {
    pub operation: ScalarOperation,
    pub lhs: ScalarValue,
    pub rhs: Option<ScalarValue>,
}

#[derive(Clone, Debug)]
pub struct ScalarExpression {
    pub instructions: Vec<ScalarInstruction>,
    pub result: ScalarValue,
    pub output_float: u32,
    /// A device reduction whose FP32 result enters the expression through
    /// its output register before the expression runs.
    pub prologue: Option<ReducedPrologue>,
}

/// One array reduction ahead of a scalar expression, as in `1/sqrt(sum(x*x)/n + e)`.
#[derive(Clone, Debug)]
pub struct ReducedPrologue {
    pub operation: ReduceOperation,
    pub square_bf16: bool,
    pub arguments: ReduceArguments,
    /// Floating register copies made before the reduction writes its output,
    /// as (source, destination) byte offsets in the guest register file.
    pub moves: Vec<(u32, u32)>,
    /// An integer slot converted to FP32 into a floating register offset,
    /// signed or unsigned.
    pub converted: Option<ConvertedInteger>,
}

#[derive(Clone, Copy, Debug)]
pub struct ConvertedInteger { pub slot: u32, pub signed: bool, pub float: u32 }

fn expression_bytes(expression: &ScalarExpression) -> u64 {
    (64 + expression.instructions.len() as u64 * 4).next_multiple_of(64)
}

pub fn workspace_bytes(expression: &ScalarExpression) -> Result<u64, String> {
    let bytes = expression_bytes(expression);
    Ok(match expression.prologue {
        Some(_) => bytes.next_multiple_of(256) + native_reduce::WORKSPACE_BYTES,
        None => bytes,
    })
}

/// Independent arithmetic units share one packet schedule when their
/// intermediate value belongs exclusively to the next operation. A reduced
/// prologue runs its reduction body first and hands its result over through
/// the guest register file.
pub fn emit_callable(expression: &ScalarExpression, workspace: u64)
    -> Result<NativeDeviceTask, String>
{
    match &expression.prologue {
        None => emit_expression(expression, workspace),
        Some(prologue) => emit_reduced(expression, prologue, workspace),
    }
}

/// Places one position-independent body at a 256-byte boundary of the image.
fn embed(a: &mut RngdAssembler, body: &[u8], label: Label) -> Result<(), String> {
    while a.word_count() % 64 != 0 { a.emit_word(0); }
    a.bind(label)?;
    for chunk in body.chunks(4) {
        let mut word = [0_u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        a.emit_word(u32::from_le_bytes(word));
    }
    Ok(())
}

fn emit_reduced(expression: &ScalarExpression, prologue: &ReducedPrologue, workspace: u64)
    -> Result<NativeDeviceTask, String>
{
    let reduce_workspace = workspace + expression_bytes(expression).next_multiple_of(256);
    let reduction = if prologue.square_bf16 {
        native_reduce::emit_bf16_square_callable(prologue.arguments, reduce_workspace)?
    } else {
        native_reduce::emit_callable(prologue.operation, prologue.arguments, reduce_workspace)?
    };
    let scalar = emit_expression(expression, workspace)?;
    let mut a = RngdAssembler::new();
    let (reduce, evaluate, done) = (a.label(), a.label(), a.label());
    a.sub_imm64(31, 31, COMPOSITE_FRAME_BYTES as u16)?;
    a.store(Width::Dword, 30, 31, 0)?;
    for &(source, destination) in &prologue.moves {
        a.mov_imm64(1, u64::from(source))?;
        a.add_reg64(1, 19, 1)?;
        a.load(Width::Word, 2, 1, 0)?;
        a.mov_imm64(1, u64::from(destination))?;
        a.add_reg64(1, 19, 1)?;
        a.store(Width::Word, 2, 1, 0)?;
    }
    a.bl(reduce)?;
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Ne, done)?;
    if let Some(converted) = prologue.converted {
        a.mov_imm64(1, u64::from(converted.slot) * 8)?;
        a.add_reg64(1, 19, 1)?;
        a.load(Width::Dword, 2, 1, 0)?;
        // scvtf/ucvtf s0, x2
        a.emit_word(if converted.signed { 0x9e22_0040 } else { 0x9e23_0040 });
        a.fmov_w_from_s(2, 0)?;
        a.mov_imm64(1, u64::from(converted.float))?;
        a.add_reg64(1, 19, 1)?;
        a.store(Width::Word, 2, 1, 0)?;
    }
    a.bl(evaluate)?;
    a.bind(done)?;
    a.load(Width::Dword, 30, 31, 0)?;
    a.add_imm64(31, 31, COMPOSITE_FRAME_BYTES as u16)?;
    a.ret(30)?;
    embed(&mut a, &reduction.bytes, reduce)?;
    embed(&mut a, &scalar.bytes, evaluate)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

fn emit_expression(expression: &ScalarExpression, workspace: u64)
    -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let returned = a.label();
    a.sub_imm64(31, 31, FRAME_BYTES as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.mov_imm64(21, workspace)?;
    a.add_reg64(21, 20, 21)?;
    a.add_imm64(22, 21, 32)?;
    let mut index = 0;
    while index < expression.instructions.len() {
        let instruction = &expression.instructions[index];
        let successor = unary_successor(expression, index);
        let result_index = index + usize::from(successor.is_some());
        load_value(&mut a, instruction.lhs, 2)?;
        a.store(Width::Word, 2, 21, 0)?;
        a.store(Width::Word, 31, 21, 4)?;
        for offset in (8..64).step_by(8) {
            a.store(Width::Dword, 31, 21, offset)?;
        }
        if let Some(rhs) = instruction.rhs { load_value(&mut a, rhs, 28)?; }
        a.dsb_sy();
        append_operation(&mut a, instruction.operation, successor, returned)?;
        a.dsb_sy();
        a.load(Width::Word, 2, 22, 0)?;
        a.mov_imm64(1, 64 + result_index as u64 * 4)?;
        a.add_reg64(1, 21, 1)?;
        a.store(Width::Word, 2, 1, 0)?;
        index = result_index + 1;
    }
    load_value(&mut a, expression.result, 2)?;
    a.mov_imm64(1, u64::from(expression.output_float))?;
    a.add_reg64(1, 19, 1)?;
    a.store(Width::Word, 2, 1, 0)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, FRAME_BYTES as u16)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

fn unary_successor(expression: &ScalarExpression, index: usize) -> Option<UnaryOperation> {
    if !matches!(expression.instructions[index].operation,
        ScalarOperation::Add | ScalarOperation::Sub) { return None; }
    let next = expression.instructions.get(index + 1)?;
    let operation = match next.operation {
        ScalarOperation::Sqrt => UnaryOperation::Sqrt,
        ScalarOperation::Exp => UnaryOperation::Exp,
        _ => return None,
    };
    let uses = |value| matches!(value, ScalarValue::Temporary(temporary) if temporary == index);
    if !uses(next.lhs) || next.rhs.is_some() || uses(expression.result)
        || expression.instructions[index + 2..].iter().any(|instruction|
            uses(instruction.lhs) || instruction.rhs.is_some_and(uses)) {
        return None;
    }
    Some(operation)
}

fn load_value(a: &mut RngdAssembler, value: ScalarValue, into: u8)
    -> Result<(), String>
{
    match value {
        ScalarValue::Register(offset) => {
            a.mov_imm64(1, u64::from(offset))?;
            a.add_reg64(1, 19, 1)?;
            a.load(Width::Word, into, 1, 0)?;
        }
        ScalarValue::Constant(bits) => a.mov_imm64(into, u64::from(bits))?,
        ScalarValue::Temporary(index) => {
            a.mov_imm64(1, 64 + index as u64 * 4)?;
            a.add_reg64(1, 21, 1)?;
            a.load(Width::Word, into, 1, 0)?;
        }
    }
    Ok(())
}

fn append_operation(a: &mut RngdAssembler, operation: ScalarOperation,
    successor: Option<UnaryOperation>, returned: Label)
    -> Result<(), String>
{
    let (mut configuration, immediate_offset) = match operation {
        ScalarOperation::Sqrt | ScalarOperation::Exp => {
            let operation = if matches!(operation, ScalarOperation::Sqrt) {
                UnaryOperation::Sqrt
            } else { UnaryOperation::Exp };
            (device_vector::configuration(operation, 0, 32)?, None)
        }
        _ => {
            let operation = match operation {
                ScalarOperation::Add => BinaryOperation::Add,
                ScalarOperation::Sub => BinaryOperation::Sub,
                ScalarOperation::Mul => BinaryOperation::Mul,
                ScalarOperation::Div => BinaryOperation::Div,
                _ => unreachable!(),
            };
            let config = device_vector::scalar_configuration(operation,
                BinaryFormat::F32, 0, 32)?;
            let immediate = (operation.mode_offset() + 8) as u32;
            let [input, _, seed, output] = config.dma;
            let mut dma = [input, seed, output];
            for descriptor in &mut dma {
                descriptor.source_limits[1] = 1;
                descriptor.destination_limits[1] = 1;
            }
            (device_vector::NativeFp32UnaryConfiguration {
                main_sfr: config.main_sfr, dma },
                Some(immediate))
        }
    };
    if let Some(successor) = successor {
        let unary = device_vector::configuration(successor, 0, 32)?;
        let (route, mode_offset) = match successor {
            // Each nibble selects its unit's input source; bits 20..22 select
            // the cluster output source. FMA=1, FPU=2, Exp=3, input=6.
            // Add/Sub rounds in FMA before its FP32 result enters the next unit.
            UnaryOperation::Sqrt => (0x200016, 0x360),
            UnaryOperation::Exp => (0x300106, 0x378),
        };
        configuration.main_sfr.set_u32(0x338, route)?;
        for offset in mode_offset..mode_offset + 8 {
            configuration.main_sfr.set_u8(offset, unary.main_sfr.bytes()[offset])?;
        }
    }
    let entry = a.label();
    a.b(entry)?;
    let descriptors = configuration.dma.iter()
        .map(|dma| a.append_data_aligned(&dma.encode(), 256))
        .collect::<Result<Vec<_>, _>>()?;
    let main = a.append_data_aligned(configuration.main_sfr.bytes(), 16)?;
    a.bind(entry)?;
    for ((label, descriptor), (pointer, offset)) in descriptors.into_iter()
        .zip([25, 26, 27]).zip([(21, 16), (22, 16), (22, 24)]) {
        a.adr(descriptor, label)?;
        a.store(Width::Dword, pointer, descriptor, offset)?;
        clean_range(a, descriptor, 256)?;
    }
    a.adr(23, main)?;
    if let Some(offset) = immediate_offset {
        a.store(Width::Word, 28, 23, offset)?;
        a.add_imm64(24, 23, offset as u16)?;
        clean_range(a, 24, 4)?;
    }
    a.mov_imm64(24, 0xff_1000_a500_0000)?;
    a.orr_reg64(23, 23, 24)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    let imm = TucOperand::Immediate;
    let reg = TucOperand::Register;
    let empty = [imm(0); 4];
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait = TucCommand::wait(false, 1, 0);
    let dma_args = |register| [reg(register), imm(0xffff_ffff),
        imm(0xffff_ffff), imm(0xffff_ffff)];
    let commands = [
        (dma, dma_args(26)), (wait, empty),
        (dma, dma_args(25)), (wait, empty),
        (TucCommand::registers(4, [0; 4], false)?,
            [reg(23), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(false, 0, 0x2b), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(27)), (wait, empty),
    ];
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15],
        Some(returned))
}

fn clean_range(a: &mut RngdAssembler, address: u8, bytes: u64) -> Result<(), String> {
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
    a.dc_cvac(8)?;
    a.add_reg64(8, 8, 10)?;
    a.b(next)?;
    a.bind(done)?;
    a.dsb_sy();
    Ok(())
}
