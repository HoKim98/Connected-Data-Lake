extern crate alloc;

use alloc::vec::Vec;

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, BinaryOperator, ByteOrder, CompareOperator, Immediate,
        Instruction, MemoryAddress, MemoryWidth, Operand, Terminator,
        ValueType, integer_division_operators,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};
use ::wasm_direct_core::primitive::{Primitive, UnsignedPrimitive};

macro_rules! ebpf_shift_operators {
    () => {
        BinaryOperator::ShiftLeft
            | BinaryOperator::ShiftRightSigned
            | BinaryOperator::ShiftRightUnsigned
    };
}

const BPF_ALU: u8 = 0x04;
const BPF_ALU64: u8 = 0x07;
const BPF_ATOMIC: u8 = 0xc0;
const BPF_B: u8 = 0x10;
pub(super) const BPF_CALL: u8 = 0x80;
const BPF_DW: u8 = 0x18;
const BPF_H: u8 = 0x08;
const BPF_IMM: u8 = 0x00;
pub(super) const BPF_JMP: u8 = 0x05;
const BPF_JMP32: u8 = 0x06;
pub(super) const BPF_K: u8 = 0x00;
const BPF_LD: u8 = 0x00;
pub(super) const BPF_LDX: u8 = 0x01;
pub(super) const BPF_MEM: u8 = 0x60;
pub(super) const BPF_STX: u8 = 0x03;
const BPF_W: u8 = 0x00;
const BPF_X: u8 = 0x08;

const BPF_ADD: u8 = 0x00;
const BPF_AND: u8 = 0x50;
const BPF_ARSH: u8 = 0xc0;
const BPF_END: u8 = 0xd0;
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
const BPF_MUL: u8 = 0x20;
pub(super) const BPF_NEG: u8 = 0x80;
const BPF_OR: u8 = 0x40;
const BPF_RSH: u8 = 0x70;
const BPF_SUB: u8 = 0x10;
pub(super) const BPF_XOR: u8 = 0xa0;

const BPF_CMPXCHG: i32 = 0xf1;
const BPF_FETCH: i32 = 0x01;
const BPF_XCHG: i32 = 0xe1;
pub(super) const KERNEL_RESULT_REGISTER: u8 = 0;
pub(super) const MAX_EBPF_INSTRUCTIONS: usize = 4_096;
pub(super) const STACK_BYTES: usize = 512;
pub(super) const TEMP_REGISTER: u8 = 9;

/// User-space helper number for one fixed guest-memory load.
pub const USER_EBPF_LOAD_HELPER: i32 = -1;
/// User-space helper number for one fixed guest-memory store.
pub const USER_EBPF_STORE_HELPER: i32 = -2;
/// User-space helper number for one big-endian fixed guest-memory load.
pub const USER_EBPF_LOAD_BIG_HELPER: i32 = -3;
/// User-space helper number for one big-endian fixed guest-memory store.
pub const USER_EBPF_STORE_BIG_HELPER: i32 = -4;

/// The Linux program type represented by the raw instruction stream.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EbpfProgramKind {
    Ebpf,
    Xdp,
}

/// A kernel `struct bpf_insn` in portable decoded form.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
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

pub(super) fn emit_binary(
    operator: BinaryOperator,
    ty: ValueType,
    dst: u16,
    lhs: Operand,
    rhs: Operand,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    let dst = register(dst)?;
    let operation = match operator {
        BinaryOperator::Add => BPF_ADD,
        BinaryOperator::Sub => BPF_SUB,
        BinaryOperator::Mul => BPF_MUL,
        integer_division_operators!() => {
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
            let mut rhs = register(rhs)?;
            if rhs == dst {
                emit_mov_register(TEMP_REGISTER, rhs, ty, output)?;
                rhs = TEMP_REGISTER;
            }
            emit_operand_into(dst, lhs, ty, output)?;
            let rhs = if matches!(operator, ebpf_shift_operators!()) {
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
            if matches!(operator, ebpf_shift_operators!()) {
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

pub(super) fn emit_compare(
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

pub(super) fn emit_atomic(
    instruction: &Instruction,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    let Instruction::Atomic {
        order,
        operator,
        width,
        dst,
        address: memory,
        src,
        expected,
    } = instruction
    else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let (order, operator, width, dst, memory, src, expected) =
        (*order, *operator, *width, *dst, *memory, *src, *expected);
    if !matches!(width, MemoryWidth::U32 | MemoryWidth::U64) {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    }
    let (base, offset) = memory_address(memory)?;
    let ty = integer_type(width);
    match operator {
        AtomicOperator::Add => {
            let (dst, src) = (register(dst)?, register(src)?);
            if expected.is_some() {
                return Err(Error::new(ErrorKind::InvalidSignature));
            }
            emit_mov_register(TEMP_REGISTER, src, ty, output)?;
            emit_mov_immediate(0, 0, ty, output)?;
            let retry = output.len();
            emit_mov_register(dst, 0, ty, output)?;
            emit_byte_order(dst, width, order, output);
            output.push(insn(
                alu_class(ty)? | BPF_ADD | BPF_X,
                dst,
                TEMP_REGISTER,
                0,
                0,
            ));
            emit_byte_order(dst, width, order, output);
            output.push(insn(
                BPF_STX | BPF_ATOMIC | size(width),
                base,
                dst,
                offset,
                BPF_CMPXCHG,
            ));
            emit_byte_order(dst, width, order, output);
            output.push(insn(
                alu_class(ty)? | BPF_SUB | BPF_X,
                dst,
                TEMP_REGISTER,
                0,
                0,
            ));
            emit_byte_order(dst, width, order, output);
            let branch = output.len();
            let retry = i16::try_from(retry.to_isize() - branch.to_isize() - 1)
                .map_err(|_| Error::new(ErrorKind::InvalidControlFlow))?;
            output.push(insn(
                jump_class(ty)? | BPF_JNE | BPF_X,
                0,
                dst,
                retry,
                0,
            ));
            emit_byte_order(dst, width, order, output);
        }
        AtomicOperator::CompareExchange => {
            let (dst, src) = (register(dst)?, register(src)?);
            let expected =
                expected.ok_or(Error::new(ErrorKind::InvalidSignature))?;
            emit_mov_register(TEMP_REGISTER, src, ty, output)?;
            emit_byte_order(TEMP_REGISTER, width, order, output);
            emit_mov_register(0, register(expected)?, ty, output)?;
            emit_byte_order(0, width, order, output);
            output.push(insn(
                BPF_STX | BPF_ATOMIC | size(width),
                base,
                TEMP_REGISTER,
                offset,
                BPF_CMPXCHG,
            ));
            emit_mov_register(dst, 0, ty, output)?;
            emit_byte_order(dst, width, order, output);
        }
        // eBPF owns no atomic load or store encoding, and it owns no fence
        // either. A naturally aligned word access is the whole primitive the
        // kernel verifier admits, and the atomic alignment rule already holds.
        AtomicOperator::Load => {
            let dst = register(dst)?;
            if expected.is_some() {
                return Err(Error::new(ErrorKind::InvalidSignature));
            }
            output.push(insn(
                BPF_LDX | BPF_MEM | size(width),
                dst,
                base,
                offset,
                0,
            ));
            emit_byte_order(dst, width, order, output);
        }
        AtomicOperator::Store => {
            let src = register(src)?;
            if expected.is_some() {
                return Err(Error::new(ErrorKind::InvalidSignature));
            }
            emit_mov_register(TEMP_REGISTER, src, ty, output)?;
            emit_byte_order(TEMP_REGISTER, width, order, output);
            output.push(insn(
                BPF_STX | BPF_MEM | size(width),
                base,
                TEMP_REGISTER,
                offset,
                0,
            ));
        }
        _ => {
            let (dst, src) = (register(dst)?, register(src)?);
            if expected.is_some() {
                return Err(Error::new(ErrorKind::InvalidSignature));
            }
            emit_mov_register(dst, src, ty, output)?;
            emit_byte_order(dst, width, order, output);
            let operation = match operator {
                AtomicOperator::And => i32::from(BPF_AND) | BPF_FETCH,
                AtomicOperator::Or => i32::from(BPF_OR) | BPF_FETCH,
                AtomicOperator::Xor => i32::from(BPF_XOR) | BPF_FETCH,
                AtomicOperator::Exchange => BPF_XCHG,
                AtomicOperator::Add
                | AtomicOperator::CompareExchange
                | AtomicOperator::Load
                | AtomicOperator::Store => {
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
            emit_byte_order(dst, width, order, output);
        }
    }
    Ok(())
}

pub(super) fn emit_byte_order(
    register: u8,
    width: MemoryWidth,
    order: ByteOrder,
    output: &mut Vec<EbpfInstruction>,
) {
    if width == MemoryWidth::U8 {
        return;
    }
    output.push(insn(
        BPF_ALU
            | BPF_END
            | match order {
                ByteOrder::Little => BPF_K,
                ByteOrder::Big => BPF_X,
            },
        register,
        0,
        0,
        i32::from(width.bytes()) * 8,
    ));
}

pub(super) const fn integer_type(width: MemoryWidth) -> ValueType {
    match width {
        MemoryWidth::U8 | MemoryWidth::U16 | MemoryWidth::U32 => ValueType::U32,
        MemoryWidth::U64 => ValueType::U64,
    }
}

pub(super) fn emit_terminator(
    terminator: &Terminator,
    result_register: u8,
    output: &mut Vec<EbpfInstruction>,
    fixups: &mut Vec<(usize, u32)>,
) -> Result<()> {
    match terminator {
        Terminator::Return(registers) => {
            match registers.as_slice() {
                [] => emit_mov_immediate(
                    result_register,
                    0,
                    ValueType::I64,
                    output,
                )?,
                [register] => emit_mov_register(
                    result_register,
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
        Terminator::PortableFallback { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        Terminator::Unreachable => {
            emit_mov_immediate(result_register, 0, ValueType::I64, output)?;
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

pub(super) fn emit_load_immediate(
    dst: u8,
    value: Immediate,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    match value {
        Immediate::I32(value) => {
            emit_mov_immediate(dst, value, ValueType::I32, output)?;
        }
        Immediate::I64(value) => match i32::try_from_isize(value.to_isize()) {
            Some(narrow) => {
                emit_mov_immediate(dst, narrow, ValueType::I64, output)?;
            }
            None => {
                let (low, high) = immediate_halves(value.to_u64());
                output.push(insn(BPF_LD | BPF_DW | BPF_IMM, dst, 0, 0, low));
                output.push(insn(0, 0, 0, 0, high));
            }
        },
        Immediate::U32(value) => {
            emit_mov_immediate(dst, value.to_signed(), ValueType::U32, output)?;
        }
        Immediate::U64(value) => match i32::try_from_usize(value.to_usize()) {
            Some(narrow) => {
                emit_mov_immediate(dst, narrow, ValueType::U64, output)?;
            }
            None => {
                let (low, high) = immediate_halves(value);
                output.push(insn(BPF_LD | BPF_DW | BPF_IMM, dst, 0, 0, low));
                output.push(insn(0, 0, 0, 0, high));
            }
        },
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

pub(super) fn emit_mov_register(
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

pub(super) fn memory_address(address: MemoryAddress) -> Result<(u8, i16)> {
    match address {
        MemoryAddress::Stack(offset) => Ok((10, offset)),
        MemoryAddress::Register { .. } | MemoryAddress::Fixed(_) => {
            Err(Error::new(ErrorKind::InvalidMemory))
        }
    }
}

/// The two thirty-two-bit halves eBPF spells a sixty-four-bit immediate in.
///
/// The wide load is two slots and each slot carries a signed thirty-two-bit
/// field, so the value is split rather than narrowed: the halves together are
/// the whole immediate, which is why neither half is a loss.
#[inline]
fn immediate_halves(value: u64) -> (i32, i32) {
    // SAFETY: masking a `u64` to the low `u32::BITS` bits, and shifting one
    // right by `u32::BITS`, each leave a value below `2^32`, so each half is
    // a `u32` exactly.
    unsafe {
        (
            u32::from_usize_unchecked((value & u64::from(u32::MAX)).to_usize())
                .to_signed(),
            u32::from_usize_unchecked((value >> u32::BITS).to_usize())
                .to_signed(),
        )
    }
}

fn immediate_i32(value: Immediate) -> Result<i32> {
    match value {
        Immediate::I32(value) => Ok(value),
        Immediate::I64(value) => i32::try_from(value)
            .map_err(|_| Error::new(ErrorKind::InvalidImmediate)),
        Immediate::U32(value) => Ok(value.to_signed()),
        Immediate::U64(value) => {
            let (immediate, _) = immediate_halves(value);
            if immediate.to_i64().to_u64() == value {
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

macro_rules! ebpf_integer_classes {
    ($($visibility:vis fn $name:ident($word:expr, $wide:expr);)+) => {
        $(
            $visibility fn $name(ty: ValueType) -> Result<u8> {
                match ty {
                    ValueType::I32 | ValueType::U32 => Ok($word),
                    ValueType::I64 | ValueType::U64 => Ok($wide),
                    ValueType::F32 | ValueType::F64 => {
                        Err(Error::new(ErrorKind::UnsupportedOpcode))
                    }
                }
            }
        )+
    };
}

ebpf_integer_classes! {
    pub(super) fn alu_class(BPF_ALU, BPF_ALU64);
    fn jump_class(BPF_JMP32, BPF_JMP);
}

pub(super) fn register(register: u16) -> Result<u8> {
    let register = u8::try_from(register)
        .ok()
        .and_then(|register| register.checked_add(1))
        .filter(|&register| register <= 9)
        .ok_or(Error::new(ErrorKind::InvalidRegister))?;
    Ok(register)
}

pub(super) fn size(width: MemoryWidth) -> u8 {
    match width {
        MemoryWidth::U8 => BPF_B,
        MemoryWidth::U16 => BPF_H,
        MemoryWidth::U32 => BPF_W,
        MemoryWidth::U64 => BPF_DW,
    }
}

pub(super) const fn insn(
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
