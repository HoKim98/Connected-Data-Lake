extern crate alloc;

use alloc::{vec, vec::Vec};

#[path = "ebpf_elf.rs"]
mod elf;

use crate::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer, FunctionCfg},
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, BinaryOperator, CompareOperator, Function, Immediate,
        Instruction, MemoryAddress, MemoryWidth, Operand, Terminator,
        UnaryOperator, ValueType,
    },
};

const BPF_ALU: u8 = 0x04;
const BPF_ALU64: u8 = 0x07;
const BPF_ATOMIC: u8 = 0xc0;
const BPF_B: u8 = 0x10;
const BPF_CALL: u8 = 0x80;
const BPF_DW: u8 = 0x18;
const BPF_H: u8 = 0x08;
const BPF_IMM: u8 = 0x00;
const BPF_JMP: u8 = 0x05;
const BPF_JMP32: u8 = 0x06;
const BPF_K: u8 = 0x00;
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_MEM: u8 = 0x60;
const BPF_STX: u8 = 0x03;
const BPF_W: u8 = 0x00;
const BPF_X: u8 = 0x08;

const BPF_ADD: u8 = 0x00;
const BPF_AND: u8 = 0x50;
const BPF_ARSH: u8 = 0xc0;
const BPF_DIV: u8 = 0x30;
const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JGE: u8 = 0x30;
const BPF_JGT: u8 = 0x20;
const BPF_JLE: u8 = 0xb0;
const BPF_JLT: u8 = 0xa0;
const BPF_JNE: u8 = 0x50;
const BPF_JSGE: u8 = 0x70;
const BPF_JSGT: u8 = 0x60;
const BPF_JSLE: u8 = 0xd0;
const BPF_JSLT: u8 = 0xc0;
const BPF_LSH: u8 = 0x60;
const BPF_MOV: u8 = 0xb0;
const BPF_MOD: u8 = 0x90;
const BPF_MUL: u8 = 0x20;
const BPF_NEG: u8 = 0x80;
const BPF_OR: u8 = 0x40;
const BPF_RSH: u8 = 0x70;
const BPF_SUB: u8 = 0x10;
const BPF_XOR: u8 = 0xa0;

const BPF_CMPXCHG: i32 = 0xf1;
const BPF_FETCH: i32 = 0x01;
const BPF_XCHG: i32 = 0xe1;
const MAX_EBPF_INSTRUCTIONS: usize = 4_096;
const STACK_BYTES: usize = 512;
const TEMP_REGISTER: u8 = 9;

/// User-space helper number for one fixed guest-memory load.
pub const USER_EBPF_LOAD_HELPER: i32 = -1;
/// User-space helper number for one fixed guest-memory store.
pub const USER_EBPF_STORE_HELPER: i32 = -2;

/// The Linux program type represented by the raw instruction stream.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EbpfProgramKind {
    Ebpf,
    Xdp,
}

/// A kernel `struct bpf_insn` in portable decoded form.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EbpfInstruction {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub offset: i16,
    pub immediate: i32,
}

impl EbpfInstruction {
    /// Encodes one instruction as the Linux eight-byte raw representation.
    pub fn encode(self, output: &mut Vec<u8>) {
        output.push(self.code);
        output.push((self.src << 4) | (self.dst & 0x0f));
        output.extend_from_slice(&self.offset.to_le_bytes());
        output.extend_from_slice(&self.immediate.to_le_bytes());
    }
}

/// Emits a verifier-oriented raw eBPF/XDP instruction stream.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EbpfEmitter {
    kind: EbpfProgramKind,
}

impl EbpfEmitter {
    /// Creates an eBPF emitter.
    #[inline]
    pub const fn new(kind: EbpfProgramKind) -> Self {
        Self { kind }
    }

    /// Returns the Linux program type.
    #[inline]
    pub const fn kind(&self) -> EbpfProgramKind {
        self.kind
    }

    /// Emits a raw little-endian `struct bpf_insn` stream.
    pub fn emit(&self, function: &Function) -> Result<Vec<u8>> {
        let report =
            FunctionAnalyzer.analyze(function, AnalysisHints::default())?;
        let capability = match self.kind {
            EbpfProgramKind::Ebpf => Capability::Ebpf,
            EbpfProgramKind::Xdp => Capability::Xdp,
        };
        if !report.proves(capability) {
            return Err(Error::new(ErrorKind::TargetIneligible));
        }
        let instructions = lower_program(function)?;
        let mut output = Vec::with_capacity(instructions.len() * 8);
        for instruction in instructions {
            instruction.encode(&mut output);
        }
        Ok(output)
    }

    /// Emits a loader-compatible ELF64 object with license and BTF metadata.
    pub fn emit_object(&self, function: &Function) -> Result<Vec<u8>> {
        self.emit(function)
            .map(|code| elf::object(self.kind, &code))
    }
}

impl Default for EbpfEmitter {
    fn default() -> Self {
        Self::new(EbpfProgramKind::Ebpf)
    }
}

/// Emits a verified eBPF stream with PolyASM's user-space helper ABI.
///
/// Unlike [`EbpfEmitter`], this artifact is never loader-compatible kernel
/// eBPF. It extends `BPF_CALL` with fixed guest-memory and canonical
/// eDMA/ePipe helpers for [`polyasm_runtime`](https://docs.rs/polyasm-runtime)
/// or another trusted user-space executor.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct UserEbpfEmitter;

impl UserEbpfEmitter {
    /// Emits a raw little-endian `struct bpf_insn` stream.
    pub fn emit(&self, function: &Function) -> Result<Vec<u8>> {
        let report =
            FunctionAnalyzer.analyze(function, AnalysisHints::default())?;
        if !report.proves(Capability::Ebpf) {
            return Err(Error::new(ErrorKind::TargetIneligible));
        }
        let instructions = lower_user_program(function)?;
        let mut output = Vec::with_capacity(instructions.len() * 8);
        for instruction in instructions {
            instruction.encode(&mut output);
        }
        Ok(output)
    }
}

fn lower_program(function: &Function) -> Result<Vec<EbpfInstruction>> {
    lower_with(function, emit_instruction)
}

fn lower_user_program(function: &Function) -> Result<Vec<EbpfInstruction>> {
    lower_with(function, emit_user_instruction)
}

fn lower_with<F>(
    function: &Function,
    mut emit: F,
) -> Result<Vec<EbpfInstruction>>
where
    F: FnMut(&Function, &Instruction, &mut Vec<EbpfInstruction>) -> Result<()>,
{
    let mut instructions = Vec::new();
    let mut block_offsets = vec![0_usize; function.blocks.len()];
    let mut fixups = Vec::new();
    for (block_index, block) in function.blocks.iter().enumerate() {
        block_offsets[block_index] = instructions.len();
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            emit(function, instruction, &mut instructions).map_err(
                |error| {
                    error
                        .at_block(block_index as u32)
                        .at_instruction(instruction_index as u32)
                },
            )?;
        }
        emit_terminator(&block.terminator, &mut instructions, &mut fixups)
            .map_err(|error| error.at_block(block_index as u32))?;
    }
    for (instruction, target) in fixups {
        let target = *block_offsets
            .get(target as usize)
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        let relative = i64::try_from(target)
            .ok()
            .and_then(|target| {
                i64::try_from(instruction)
                    .ok()
                    .map(|instruction| target - instruction - 1)
            })
            .and_then(|relative| i16::try_from(relative).ok())
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        instructions[instruction].offset = relative;
    }
    if instructions.len() > MAX_EBPF_INSTRUCTIONS {
        return Err(Error::new(ErrorKind::TargetIneligible));
    }
    Ok(instructions)
}

fn emit_user_instruction(
    function: &Function,
    instruction: &Instruction,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    match instruction {
        Instruction::Load {
            width,
            dst,
            address: MemoryAddress::Fixed(address),
            ..
        } => {
            emit_load_immediate(
                0,
                Immediate::U64(u64::from(*address)),
                output,
            )?;
            output.push(insn(
                BPF_JMP | BPF_CALL,
                register(*dst)?,
                0,
                i16::from(width.bytes()),
                USER_EBPF_LOAD_HELPER,
            ));
            Ok(())
        }
        Instruction::Store {
            width,
            address: MemoryAddress::Fixed(address),
            src,
        } => {
            emit_load_immediate(
                0,
                Immediate::U64(u64::from(*address)),
                output,
            )?;
            output.push(insn(
                BPF_JMP | BPF_CALL,
                0,
                register(*src)?,
                i16::from(width.bytes()),
                USER_EBPF_STORE_HELPER,
            ));
            Ok(())
        }
        Instruction::Syscall {
            number,
            args,
            results,
        } => {
            let (_, result) = crate::capability::validate_syscall_types(
                function, *number, args, results,
            )?;
            if args.windows(2).any(|pair| pair[1] != pair[0] + 1) {
                return Err(Error::new(ErrorKind::InvalidRegister));
            }
            let first = args
                .first()
                .copied()
                .ok_or(Error::new(ErrorKind::InvalidSignature))?;
            output.push(insn(
                BPF_JMP | BPF_CALL,
                register(result)?,
                register(first)?,
                i16::try_from(args.len())
                    .map_err(|_| Error::new(ErrorKind::InvalidSignature))?,
                i32::from(*number),
            ));
            Ok(())
        }
        _ => emit_instruction(function, instruction, output),
    }
}

fn emit_instruction(
    function: &Function,
    instruction: &Instruction,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    match instruction {
        Instruction::Nop => {}
        Instruction::Const { dst, value } => {
            emit_load_immediate(register(*dst)?, *value, output)?;
        }
        Instruction::Move { dst, src } => {
            let ty = *function
                .registers
                .get(*dst as usize)
                .ok_or(Error::new(ErrorKind::InvalidRegister))?;
            emit_mov_register(register(*dst)?, register(*src)?, ty, output)?;
        }
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            let dst = register(*dst)?;
            emit_mov_register(dst, register(*src)?, *ty, output)?;
            let (operation, immediate) = match operator {
                UnaryOperator::Neg => (BPF_NEG, 0),
                UnaryOperator::Not => (BPF_XOR, -1),
            };
            output.push(insn(
                alu_class(*ty)? | operation | BPF_K,
                dst,
                0,
                0,
                immediate,
            ));
        }
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => emit_binary(*operator, *ty, *dst, *lhs, *rhs, output)?,
        Instruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => emit_compare(*operator, *ty, *dst, *lhs, *rhs, output)?,
        Instruction::Load {
            width,
            dst,
            address,
            ..
        } => {
            let (base, offset) = memory_address(*address)?;
            output.push(insn(
                BPF_LDX | BPF_MEM | size(*width),
                register(*dst)?,
                base,
                offset,
                0,
            ));
        }
        Instruction::Store {
            width,
            address: memory,
            src,
        } => {
            let (base, offset) = memory_address(*memory)?;
            output.push(insn(
                BPF_STX | BPF_MEM | size(*width),
                base,
                register(*src)?,
                offset,
                0,
            ));
        }
        Instruction::Atomic {
            operator,
            width,
            dst,
            address: memory,
            src,
            expected,
        } => emit_atomic(
            *operator, *width, *dst, *memory, *src, *expected, output,
        )?,
        Instruction::Select { .. }
        | Instruction::Call { .. }
        | Instruction::Syscall { .. }
        | Instruction::MemoryGrow { .. }
        | Instruction::MemorySize { .. }
        | Instruction::HeapAlloc { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    let _ = function;
    Ok(())
}

fn emit_binary(
    operator: BinaryOperator,
    ty: ValueType,
    dst: u16,
    lhs: Operand,
    rhs: Operand,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    let dst = register(dst)?;
    if matches!(
        operator,
        BinaryOperator::DivSigned | BinaryOperator::RemSigned
    ) {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    }
    let operation = match operator {
        BinaryOperator::Add => BPF_ADD,
        BinaryOperator::Sub => BPF_SUB,
        BinaryOperator::Mul => BPF_MUL,
        BinaryOperator::DivUnsigned => BPF_DIV,
        BinaryOperator::RemUnsigned => BPF_MOD,
        BinaryOperator::DivSigned | BinaryOperator::RemSigned => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        BinaryOperator::And => BPF_AND,
        BinaryOperator::Or => BPF_OR,
        BinaryOperator::Xor => BPF_XOR,
        BinaryOperator::ShiftLeft => BPF_LSH,
        BinaryOperator::ShiftRightSigned => BPF_ARSH,
        BinaryOperator::ShiftRightUnsigned => BPF_RSH,
    };
    match rhs {
        Operand::Register(rhs) => {
            if matches!(
                operator,
                BinaryOperator::DivUnsigned | BinaryOperator::RemUnsigned
            ) {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let mut rhs = register(rhs)?;
            if rhs == dst {
                emit_mov_register(TEMP_REGISTER, rhs, ty, output)?;
                rhs = TEMP_REGISTER;
            }
            emit_operand_into(dst, lhs, ty, output)?;
            let rhs = if matches!(
                operator,
                BinaryOperator::ShiftLeft
                    | BinaryOperator::ShiftRightSigned
                    | BinaryOperator::ShiftRightUnsigned
            ) {
                emit_mov_register(TEMP_REGISTER, rhs, ty, output)?;
                output.push(insn(
                    alu_class(ty)? | BPF_AND | BPF_K,
                    TEMP_REGISTER,
                    0,
                    0,
                    i32::from(ty.width() - 1),
                ));
                TEMP_REGISTER
            } else {
                rhs
            };
            output.push(insn(
                alu_class(ty)? | operation | BPF_X,
                dst,
                rhs,
                0,
                0,
            ));
        }
        Operand::Immediate(value) => {
            emit_operand_into(dst, lhs, ty, output)?;
            let mut immediate = immediate_i32(value)?;
            if matches!(
                operator,
                BinaryOperator::DivUnsigned | BinaryOperator::RemUnsigned
            ) && immediate == 0
            {
                return Err(Error::new(ErrorKind::InvalidImmediate));
            }
            if matches!(
                operator,
                BinaryOperator::ShiftLeft
                    | BinaryOperator::ShiftRightSigned
                    | BinaryOperator::ShiftRightUnsigned
            ) {
                immediate &= i32::from(ty.width() - 1);
            }
            output.push(insn(
                alu_class(ty)? | operation | BPF_K,
                dst,
                0,
                0,
                immediate,
            ));
        }
    }
    Ok(())
}

fn emit_compare(
    operator: CompareOperator,
    ty: ValueType,
    dst: u16,
    lhs: Operand,
    rhs: Operand,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    let dst = register(dst)?;
    emit_operand_into(TEMP_REGISTER, lhs, ty, output)?;
    let jump = match operator {
        CompareOperator::Equal => BPF_JNE,
        CompareOperator::NotEqual => BPF_JEQ,
        CompareOperator::LessSigned => BPF_JSGE,
        CompareOperator::LessUnsigned => BPF_JGE,
        CompareOperator::LessOrEqualSigned => BPF_JSGT,
        CompareOperator::LessOrEqualUnsigned => BPF_JGT,
        CompareOperator::GreaterSigned => BPF_JSLE,
        CompareOperator::GreaterUnsigned => BPF_JLE,
        CompareOperator::GreaterOrEqualSigned => BPF_JSLT,
        CompareOperator::GreaterOrEqualUnsigned => BPF_JLT,
    };
    match rhs {
        Operand::Register(rhs) => output.push(insn(
            jump_class(ty)? | jump | BPF_X,
            TEMP_REGISTER,
            register(rhs)?,
            2,
            0,
        )),
        Operand::Immediate(value) => output.push(insn(
            jump_class(ty)? | jump | BPF_K,
            TEMP_REGISTER,
            0,
            2,
            immediate_i32(value)?,
        )),
    }
    emit_mov_immediate(dst, 1, ValueType::U32, output)?;
    output.push(insn(BPF_JMP | BPF_JA, 0, 0, 1, 0));
    emit_mov_immediate(dst, 0, ValueType::U32, output)?;
    Ok(())
}

fn emit_atomic(
    operator: AtomicOperator,
    width: MemoryWidth,
    dst: u16,
    memory: MemoryAddress,
    src: u16,
    expected: Option<u16>,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    if !matches!(width, MemoryWidth::U32 | MemoryWidth::U64) {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    }
    let (base, offset) = memory_address(memory)?;
    let dst = register(dst)?;
    let src = register(src)?;
    match operator {
        AtomicOperator::CompareExchange => {
            let expected =
                expected.ok_or(Error::new(ErrorKind::InvalidSignature))?;
            emit_mov_register(0, register(expected)?, ValueType::I64, output)?;
            output.push(insn(
                BPF_STX | BPF_ATOMIC | size(width),
                base,
                src,
                offset,
                BPF_CMPXCHG,
            ));
            emit_mov_register(dst, 0, ValueType::I64, output)?;
        }
        _ => {
            if expected.is_some() {
                return Err(Error::new(ErrorKind::InvalidSignature));
            }
            emit_mov_register(dst, src, ValueType::I64, output)?;
            let operation = match operator {
                AtomicOperator::Add => i32::from(BPF_ADD) | BPF_FETCH,
                AtomicOperator::And => i32::from(BPF_AND) | BPF_FETCH,
                AtomicOperator::Or => i32::from(BPF_OR) | BPF_FETCH,
                AtomicOperator::Xor => i32::from(BPF_XOR) | BPF_FETCH,
                AtomicOperator::Exchange => BPF_XCHG,
                AtomicOperator::CompareExchange => {
                    return Err(Error::new(ErrorKind::InvalidSignature));
                }
            };
            output.push(insn(
                BPF_STX | BPF_ATOMIC | size(width),
                base,
                dst,
                offset,
                operation,
            ));
        }
    }
    Ok(())
}

fn emit_terminator(
    terminator: &Terminator,
    output: &mut Vec<EbpfInstruction>,
    fixups: &mut Vec<(usize, u32)>,
) -> Result<()> {
    match terminator {
        Terminator::Return(registers) => {
            match registers.as_slice() {
                [] => emit_mov_immediate(0, 0, ValueType::I64, output)?,
                [register] => emit_mov_register(
                    0,
                    self::register(*register)?,
                    ValueType::I64,
                    output,
                )?,
                _ => return Err(Error::new(ErrorKind::InvalidSignature)),
            }
            output.push(insn(BPF_JMP | 0x90, 0, 0, 0, 0));
        }
        Terminator::Jump(target) => {
            fixups.push((output.len(), *target));
            output.push(insn(BPF_JMP | BPF_JA, 0, 0, 0, 0));
        }
        Terminator::Branch {
            condition,
            when_true,
            when_false,
        } => {
            fixups.push((output.len(), *when_false));
            output.push(insn(
                BPF_JMP | BPF_JEQ | BPF_K,
                register(*condition)?,
                0,
                0,
                0,
            ));
            fixups.push((output.len(), *when_true));
            output.push(insn(BPF_JMP | BPF_JA, 0, 0, 0, 0));
        }
        Terminator::Unreachable => {
            emit_mov_immediate(0, 0, ValueType::I64, output)?;
            output.push(insn(BPF_JMP | 0x90, 0, 0, 0, 0));
        }
    }
    Ok(())
}

fn emit_operand_into(
    dst: u8,
    operand: Operand,
    ty: ValueType,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    match operand {
        Operand::Register(src) => {
            emit_mov_register(dst, register(src)?, ty, output)
        }
        Operand::Immediate(value) => emit_load_immediate(dst, value, output),
    }
}

fn emit_load_immediate(
    dst: u8,
    value: Immediate,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    match value {
        Immediate::I32(value) => {
            emit_mov_immediate(dst, value, ValueType::I32, output)?;
        }
        Immediate::I64(value) if i32::try_from(value).is_ok() => {
            emit_mov_immediate(dst, value as i32, ValueType::I64, output)?;
        }
        Immediate::I64(value) => {
            output.push(insn(
                BPF_LD | BPF_DW | BPF_IMM,
                dst,
                0,
                0,
                value as u64 as u32 as i32,
            ));
            output.push(insn(0, 0, 0, 0, ((value as u64) >> 32) as u32 as i32));
        }
        Immediate::U32(value) => {
            emit_mov_immediate(dst, value as i32, ValueType::U32, output)?;
        }
        Immediate::U64(value) if i32::try_from(value).is_ok() => {
            emit_mov_immediate(dst, value as i32, ValueType::U64, output)?;
        }
        Immediate::U64(value) => {
            output.push(insn(
                BPF_LD | BPF_DW | BPF_IMM,
                dst,
                0,
                0,
                value as u32 as i32,
            ));
            output.push(insn(0, 0, 0, 0, (value >> 32) as u32 as i32));
        }
        Immediate::F32(_) | Immediate::F64(_) => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    Ok(())
}

fn emit_mov_immediate(
    dst: u8,
    immediate: i32,
    ty: ValueType,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    output.push(insn(alu_class(ty)? | BPF_MOV | BPF_K, dst, 0, 0, immediate));
    Ok(())
}

fn emit_mov_register(
    dst: u8,
    src: u8,
    ty: ValueType,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    if dst != src {
        output.push(insn(alu_class(ty)? | BPF_MOV | BPF_X, dst, src, 0, 0));
    }
    Ok(())
}

fn memory_address(address: MemoryAddress) -> Result<(u8, i16)> {
    match address {
        MemoryAddress::Stack(offset) => Ok((10, offset)),
        MemoryAddress::Register { .. } | MemoryAddress::Fixed(_) => {
            Err(Error::new(ErrorKind::InvalidMemory))
        }
    }
}

fn immediate_i32(value: Immediate) -> Result<i32> {
    match value {
        Immediate::I32(value) => Ok(value),
        Immediate::I64(value) => i32::try_from(value)
            .map_err(|_| Error::new(ErrorKind::InvalidImmediate)),
        Immediate::U32(value) => Ok(value as i32),
        Immediate::U64(value) => {
            let immediate = value as u32 as i32;
            if immediate as i64 as u64 == value {
                Ok(immediate)
            } else {
                Err(Error::new(ErrorKind::InvalidImmediate))
            }
        }
        Immediate::F32(_) | Immediate::F64(_) => {
            Err(Error::new(ErrorKind::InvalidImmediate))
        }
    }
}

fn alu_class(ty: ValueType) -> Result<u8> {
    match ty {
        ValueType::I32 | ValueType::U32 => Ok(BPF_ALU),
        ValueType::I64 | ValueType::U64 => Ok(BPF_ALU64),
        ValueType::F32 | ValueType::F64 => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

fn jump_class(ty: ValueType) -> Result<u8> {
    match ty {
        ValueType::I32 | ValueType::U32 => Ok(BPF_JMP32),
        ValueType::I64 | ValueType::U64 => Ok(BPF_JMP),
        ValueType::F32 | ValueType::F64 => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

pub(crate) fn validate_program(
    function: &Function,
    kind: EbpfProgramKind,
    cfg: &FunctionCfg,
) -> Result<()> {
    validate_signature(function, kind)?;
    validate_shape(function, cfg)?;
    validate_definitions(function, cfg, MemoryFlavor::KernelStack)?;
    lower_program(function).map(|_| ())
}

pub(crate) fn validate_user_program(
    function: &Function,
    cfg: &FunctionCfg,
) -> Result<()> {
    validate_signature(function, EbpfProgramKind::Ebpf)?;
    validate_shape(function, cfg)?;
    validate_definitions(function, cfg, MemoryFlavor::UserSpace)?;
    lower_user_program(function).map(|_| ())
}

fn validate_signature(
    function: &Function,
    kind: EbpfProgramKind,
) -> Result<()> {
    if !function.signature.params.is_empty() {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    let valid_return = matches!(
        (kind, function.signature.returns.as_slice()),
        (EbpfProgramKind::Xdp, [ValueType::I32 | ValueType::U32])
            | (EbpfProgramKind::Ebpf, [])
            | (
                EbpfProgramKind::Ebpf,
                [ValueType::I32
                    | ValueType::I64
                    | ValueType::U32
                    | ValueType::U64,],
            )
    );
    if !valid_return {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    Ok(())
}

fn validate_shape(function: &Function, cfg: &FunctionCfg) -> Result<()> {
    if function.registers.len() > 8
        || !cfg.back_edges().is_empty()
        || (0..function.blocks.len())
            .any(|block| !cfg.is_reachable(block as u32))
    {
        return Err(Error::new(ErrorKind::TargetIneligible));
    }
    Ok(())
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum MemoryFlavor {
    KernelStack,
    UserSpace,
}

fn validate_definitions(
    function: &Function,
    cfg: &FunctionCfg,
    flavor: MemoryFlavor,
) -> Result<()> {
    let blocks = function.blocks.len();
    let registers = function.registers.len();
    let mut completed = vec![false; blocks];
    let mut register_out = vec![vec![false; registers]; blocks];
    let mut stack_out = vec![vec![false; STACK_BYTES]; blocks];

    for _ in 0..blocks {
        let block_index = (0..blocks)
            .find(|&block| {
                !completed[block]
                    && cfg
                        .predecessors(block as u32)
                        .iter()
                        .all(|&predecessor| completed[predecessor as usize])
            })
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        let predecessors = cfg.predecessors(block_index as u32);
        let mut defined = if block_index as u32 == function.entry {
            vec![false; registers]
        } else {
            intersect(predecessors, &register_out, registers)?
        };
        let mut stack = if block_index as u32 == function.entry {
            vec![false; STACK_BYTES]
        } else {
            intersect(predecessors, &stack_out, STACK_BYTES)?
        };
        let block = &function.blocks[block_index];
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            let mut invalid = false;
            instruction.visit_inputs(|register| {
                invalid |= !defined[register as usize];
            });
            if invalid {
                return Err(Error::new(ErrorKind::InvalidRegister)
                    .at_block(block_index as u32)
                    .at_instruction(instruction_index as u32));
            }
            validate_instruction_memory(instruction, &mut stack, flavor)
                .map_err(|error| {
                    error
                        .at_block(block_index as u32)
                        .at_instruction(instruction_index as u32)
                })?;
            instruction.visit_outputs(|register| {
                defined[register as usize] = true;
            });
        }
        let mut invalid = false;
        block.terminator.visit_inputs(|register| {
            invalid |= !defined[register as usize];
        });
        if invalid || matches!(block.terminator, Terminator::Unreachable) {
            return Err(Error::new(if invalid {
                ErrorKind::InvalidRegister
            } else {
                ErrorKind::UnsupportedOpcode
            })
            .at_block(block_index as u32));
        }
        register_out[block_index] = defined;
        stack_out[block_index] = stack;
        completed[block_index] = true;
    }
    Ok(())
}

fn intersect(
    predecessors: &[u32],
    states: &[Vec<bool>],
    width: usize,
) -> Result<Vec<bool>> {
    let (&first, rest) = predecessors
        .split_first()
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    let mut output = states[first as usize].clone();
    for &predecessor in rest {
        for (value, &incoming) in
            output.iter_mut().zip(&states[predecessor as usize])
        {
            *value &= incoming;
        }
    }
    debug_assert_eq!(output.len(), width);
    Ok(output)
}

fn validate_instruction_memory(
    instruction: &Instruction,
    stack: &mut [bool],
    flavor: MemoryFlavor,
) -> Result<()> {
    let (address, width, reads, writes) = match instruction {
        Instruction::Load { address, width, .. } => {
            (*address, *width, true, false)
        }
        Instruction::Store { address, width, .. } => {
            (*address, *width, false, true)
        }
        Instruction::Atomic { address, width, .. } => {
            (*address, *width, true, true)
        }
        Instruction::Binary {
            operator: BinaryOperator::DivSigned | BinaryOperator::RemSigned,
            ..
        } => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
        Instruction::Binary {
            operator: BinaryOperator::DivUnsigned | BinaryOperator::RemUnsigned,
            rhs: Operand::Register(_),
            ..
        } => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
        Instruction::Binary {
            operator: BinaryOperator::DivUnsigned | BinaryOperator::RemUnsigned,
            rhs: Operand::Immediate(value),
            ..
        } if immediate_i32(*value)? == 0 => {
            return Err(Error::new(ErrorKind::InvalidImmediate));
        }
        _ => return Ok(()),
    };
    let offset = match (flavor, address) {
        (MemoryFlavor::UserSpace, MemoryAddress::Fixed(_)) => return Ok(()),
        (_, MemoryAddress::Stack(offset)) => offset,
        _ => return Err(Error::new(ErrorKind::InvalidMemory)),
    };
    let width = usize::from(width.bytes());
    let offset = isize::from(offset);
    if offset >= 0 || offset % width as isize != 0 {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let start = STACK_BYTES
        .checked_add_signed(offset)
        .filter(|start| {
            start
                .checked_add(width)
                .is_some_and(|end| end <= STACK_BYTES)
        })
        .ok_or(Error::new(ErrorKind::InvalidMemory))?;
    let range = start..start + width;
    if reads && stack[range.clone()].iter().any(|&byte| !byte) {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    if writes {
        stack[range].fill(true);
    }
    Ok(())
}

fn register(register: u16) -> Result<u8> {
    let register = u8::try_from(register)
        .ok()
        .and_then(|register| register.checked_add(1))
        .filter(|&register| register <= 9)
        .ok_or(Error::new(ErrorKind::InvalidRegister))?;
    Ok(register)
}

fn size(width: MemoryWidth) -> u8 {
    match width {
        MemoryWidth::U8 => BPF_B,
        MemoryWidth::U16 => BPF_H,
        MemoryWidth::U32 => BPF_W,
        MemoryWidth::U64 => BPF_DW,
    }
}

const fn insn(
    code: u8,
    dst: u8,
    src: u8,
    offset: i16,
    immediate: i32,
) -> EbpfInstruction {
    EbpfInstruction {
        code,
        dst,
        src,
        offset,
        immediate,
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::{EbpfEmitter, EbpfProgramKind, UserEbpfEmitter};
    use crate::capability::{AnalysisHints, Capability, FunctionAnalyzer};
    use crate::graph::{
        BasicBlock, BinaryOperator, Function, Immediate, Instruction,
        MemoryAddress, MemoryWidth, Operand, Signature, Terminator, ValueType,
    };

    #[test]
    fn emits_raw_exit_stream() {
        let mut function = Function::new(
            "xdp",
            Signature {
                params: vec![],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.push(ValueType::U32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Const {
                dst: 0,
                value: Immediate::U32(2),
            }],
            Terminator::Return(vec![0]),
        ));
        let bytes = EbpfEmitter::new(EbpfProgramKind::Xdp)
            .emit(&function)
            .unwrap();
        assert_eq!(bytes.len() % 8, 0);
        assert_eq!(bytes[bytes.len() - 8], 0x95);
    }

    #[test]
    fn emits_loader_object_with_bpf_machine_id() {
        let mut function = Function::new(
            "xdp",
            Signature {
                params: vec![],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.push(ValueType::U32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Const {
                dst: 0,
                value: Immediate::U32(2),
            }],
            Terminator::Return(vec![0]),
        ));
        let bytes = EbpfEmitter::new(EbpfProgramKind::Xdp)
            .emit_object(&function)
            .unwrap();
        assert_eq!(&bytes[..4], b"\x7fELF");
        assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 247);
    }

    #[test]
    fn preserves_a_register_rhs_that_aliases_the_destination() {
        let mut function = Function::new(
            "alias",
            Signature {
                params: vec![],
                returns: vec![ValueType::U64],
            },
        );
        function.registers.extend([ValueType::U64; 2]);
        function.blocks.push(BasicBlock::new(
            vec![
                Instruction::Const {
                    dst: 0,
                    value: Immediate::U64(6),
                },
                Instruction::Const {
                    dst: 1,
                    value: Immediate::U64(7),
                },
                Instruction::Binary {
                    operator: BinaryOperator::Add,
                    ty: ValueType::U64,
                    dst: 1,
                    lhs: Operand::Register(0),
                    rhs: Operand::Register(1),
                },
            ],
            Terminator::Return(vec![1]),
        ));
        let bytes = EbpfEmitter::default().emit(&function).unwrap();
        let (instructions, remainder) = bytes.as_chunks::<8>();
        assert!(remainder.is_empty());
        assert_eq!(instructions.len(), 7);
        assert_eq!((instructions[2][0], instructions[2][1]), (0xbf, 0x29));
        assert_eq!((instructions[3][0], instructions[3][1]), (0xbf, 0x12));
        assert_eq!((instructions[4][0], instructions[4][1]), (0x0f, 0x92));
    }

    #[test]
    fn emits_32_bit_moves_and_full_width_immediate_bits() {
        let mut moved = Function::new(
            "move32",
            Signature {
                params: vec![],
                returns: vec![ValueType::U32],
            },
        );
        moved.registers.extend([ValueType::U32; 2]);
        moved.blocks.push(BasicBlock::new(
            vec![
                Instruction::Const {
                    dst: 0,
                    value: Immediate::U32(u32::MAX),
                },
                Instruction::Move { dst: 1, src: 0 },
            ],
            Terminator::Return(vec![1]),
        ));
        let moved = EbpfEmitter::default().emit(&moved).unwrap();
        assert_eq!(moved[8], 0xbc);

        for (ty, lhs, rhs, operation) in [
            (
                ValueType::U32,
                Immediate::U32(1),
                Immediate::U32(u32::MAX),
                0x04,
            ),
            (
                ValueType::U64,
                Immediate::U64(1),
                Immediate::U64(u64::MAX),
                0x07,
            ),
        ] {
            let mut function = Function::new(
                "immediate",
                Signature {
                    params: vec![],
                    returns: vec![ty],
                },
            );
            function.registers.push(ty);
            function.blocks.push(BasicBlock::new(
                vec![Instruction::Binary {
                    operator: BinaryOperator::Add,
                    ty,
                    dst: 0,
                    lhs: Operand::Immediate(lhs),
                    rhs: Operand::Immediate(rhs),
                }],
                Terminator::Return(vec![0]),
            ));
            let bytes = EbpfEmitter::default().emit(&function).unwrap();
            assert_eq!(bytes[8], operation);
            assert_eq!(
                i32::from_le_bytes(bytes[12..16].try_into().unwrap()),
                -1
            );
        }
    }

    #[test]
    fn rejects_signed_division_instead_of_emitting_unsigned_division() {
        let mut function = Function::new(
            "division",
            Signature {
                params: vec![],
                returns: vec![ValueType::I64],
            },
        );
        function.registers.push(ValueType::I64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::DivSigned,
                ty: ValueType::I64,
                dst: 0,
                lhs: Operand::Immediate(Immediate::I64(4)),
                rhs: Operand::Immediate(Immediate::I64(2)),
            }],
            Terminator::Return(vec![0]),
        ));
        assert!(EbpfEmitter::default().emit(&function).is_err());
    }

    #[test]
    fn proof_rejects_every_instruction_the_emitter_cannot_encode() {
        let mut function = Function::new(
            "wide_immediate",
            Signature {
                params: vec![],
                returns: vec![ValueType::U64],
            },
        );
        function.registers.push(ValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::Add,
                ty: ValueType::U64,
                dst: 0,
                lhs: Operand::Immediate(Immediate::U64(1)),
                rhs: Operand::Immediate(Immediate::U64(i32::MAX as u64 + 1)),
            }],
            Terminator::Return(vec![0]),
        ));
        let report = FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap();
        assert!(!report.proves(Capability::Ebpf));
        assert!(EbpfEmitter::default().emit(&function).is_err());
    }

    #[test]
    fn accepts_only_initialized_aligned_stack_memory() {
        let mut function = Function::new(
            "stack",
            Signature {
                params: vec![],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.extend([ValueType::U32, ValueType::U32]);
        function.blocks.push(BasicBlock::new(
            vec![
                Instruction::Const {
                    dst: 0,
                    value: Immediate::U32(7),
                },
                Instruction::Store {
                    width: MemoryWidth::U32,
                    address: MemoryAddress::Stack(-4),
                    src: 0,
                },
                Instruction::Load {
                    ty: ValueType::U32,
                    width: MemoryWidth::U32,
                    dst: 1,
                    address: MemoryAddress::Stack(-4),
                },
            ],
            Terminator::Return(vec![1]),
        ));
        assert!(EbpfEmitter::default().emit(&function).is_ok());

        if let Instruction::Store { address, .. } =
            &mut function.blocks[0].instructions[1]
        {
            *address = MemoryAddress::Stack(-3);
        }
        assert!(EbpfEmitter::default().emit(&function).is_err());
    }

    #[test]
    fn rejects_metadata_only_bounded_loops() {
        let mut function = Function::new("loop", Signature::default());
        function.blocks.push(
            BasicBlock::new(vec![], Terminator::Jump(0)).with_loop_bound(4),
        );
        assert!(EbpfEmitter::default().emit(&function).is_err());
    }

    #[test]
    fn user_helpers_never_enter_kernel_artifacts() {
        let function = user_helper_function();
        let report = FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap();
        assert!(report.proves(Capability::Ebpf));
        assert!(!report.proves(Capability::LinuxSafe));

        let code = UserEbpfEmitter.emit(&function).unwrap();
        let (instructions, remainder) = code.as_chunks::<8>();
        assert!(remainder.is_empty());
        let calls = instructions
            .iter()
            .filter(|instruction| instruction[0] == 0x85)
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 2);
        let syscall = calls
            .iter()
            .copied()
            .find(|instruction| {
                i32::from_le_bytes(instruction[4..8].try_into().unwrap())
                    == i32::from(polyasm::Syscall::EpipeSend as u16)
            })
            .unwrap();
        assert_eq!(syscall[1] & 0x0f, 4);

        assert!(EbpfEmitter::default().emit(&function).is_err());
        assert!(EbpfEmitter::default().emit_object(&function).is_err());
    }

    #[test]
    fn user_helpers_reject_invalid_syscall_result_types() {
        let mut function = user_helper_function();
        function.registers[3] = ValueType::U32;
        assert!(UserEbpfEmitter.emit(&function).is_err());
    }

    fn user_helper_function() -> Function {
        let mut function = Function::new("user", Signature::default());
        function.registers.extend([ValueType::U64; 4]);
        function.blocks.push(BasicBlock::new(
            vec![
                Instruction::Const {
                    dst: 0,
                    value: Immediate::U64(1),
                },
                Instruction::Const {
                    dst: 1,
                    value: Immediate::U64(0),
                },
                Instruction::Const {
                    dst: 2,
                    value: Immediate::U64(8),
                },
                Instruction::Store {
                    width: MemoryWidth::U64,
                    address: MemoryAddress::Fixed(0),
                    src: 1,
                },
                Instruction::Syscall {
                    number: polyasm::Syscall::EpipeSend as u16,
                    args: vec![0, 1, 2],
                    results: vec![3],
                },
            ],
            Terminator::Return(vec![]),
        ));
        function
    }
}
