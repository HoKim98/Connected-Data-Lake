use cranelift_codegen::{
    entity::EntityRef,
    ir::{
        Block, Function as ClifFunction, Inst, InstructionData, Opcode,
        StackSlot, Value, ValueDef,
        condcodes::{FloatCC, IntCC},
        types,
    },
};

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{Immediate, Operand, ValueType},
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};
use ::wasm_direct_core::primitive::{UnsignedPrimitive};
use ::wasm_direct_core::primitive::{SignedPrimitive};

macro_rules! canonical_operand_sources {
    ($opcode:expr, stack_load => $stack_load:expr, immediate => $immediate:expr) => {
        match $opcode {
            Opcode::StackLoad => $stack_load,
            Opcode::Iconst | Opcode::F32const | Opcode::F64const => $immediate,
            _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
        }
    };
}

pub(super) fn verify_binary_inputs(
    clif: &ClifFunction,
    args: [Value; 2],
    lhs: Inst,
    rhs: Inst,
) -> Result<()> {
    if clif.dfg.value_def(args[0]) == ValueDef::Result(lhs, 0)
        && clif.dfg.value_def(args[1]) == ValueDef::Result(rhs, 0)
    {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::InvalidRegister))
    }
}

pub(super) const fn int_comparison(
    condition: IntCC,
) -> (crate::graph::CompareOperator, bool) {
    use crate::graph::CompareOperator as C;
    match condition {
        IntCC::Equal => (C::Equal, false),
        IntCC::NotEqual => (C::NotEqual, false),
        IntCC::SignedLessThan => (C::LessSigned, true),
        IntCC::UnsignedLessThan => (C::LessUnsigned, false),
        IntCC::SignedLessThanOrEqual => (C::LessOrEqualSigned, true),
        IntCC::UnsignedLessThanOrEqual => (C::LessOrEqualUnsigned, false),
        IntCC::SignedGreaterThan => (C::GreaterSigned, true),
        IntCC::UnsignedGreaterThan => (C::GreaterUnsigned, false),
        IntCC::SignedGreaterThanOrEqual => (C::GreaterOrEqualSigned, true),
        IntCC::UnsignedGreaterThanOrEqual => (C::GreaterOrEqualUnsigned, false),
    }
}

pub(super) const fn float_comparison(
    condition: FloatCC,
) -> Result<crate::graph::CompareOperator> {
    use crate::graph::CompareOperator as C;
    match condition {
        FloatCC::Equal => Ok(C::Equal),
        FloatCC::NotEqual => Ok(C::NotEqual),
        FloatCC::LessThan => Ok(C::LessSigned),
        FloatCC::LessThanOrEqual => Ok(C::LessOrEqualSigned),
        FloatCC::GreaterThan => Ok(C::GreaterSigned),
        FloatCC::GreaterThanOrEqual => Ok(C::GreaterOrEqualSigned),
        _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
    }
}

pub(super) fn operand_type(
    clif: &ClifFunction,
    inst: Inst,
    registers: &[ValueType],
    signed: bool,
) -> Result<ValueType> {
    canonical_operand_sources!(
        clif.dfg.insts[inst].opcode(),
        stack_load => register_ty(registers, decode_load(clif, inst)?),
        immediate => {
            value_type_with_sign(
                clif.dfg
                    .inst_results(inst)
                    .first()
                    .copied()
                    .map(|value| clif.dfg.value_type(value))
                    .ok_or(Error::new(ErrorKind::InvalidImmediate))?,
                signed,
            )
        }
    )
}

pub(super) fn decode_operand_as(
    clif: &ClifFunction,
    inst: Inst,
    ty: ValueType,
    registers: &[ValueType],
) -> Result<Operand> {
    canonical_operand_sources!(
        clif.dfg.insts[inst].opcode(),
        stack_load => {
            let register = decode_load(clif, inst)?;
            if register_ty(registers, register)? != ty {
                return Err(Error::new(ErrorKind::InvalidSignature));
            }
            Ok(Operand::Register(register))
        },
        immediate => {
            immediate_as(clif, inst, ty).map(Operand::Immediate)
        }
    )
}

pub(super) fn immediate_as(
    clif: &ClifFunction,
    inst: Inst,
    ty: ValueType,
) -> Result<Immediate> {
    let value = immediate(clif, inst)?;
    match (value, ty) {
        (Immediate::I32(value), ValueType::I32) => Ok(Immediate::I32(value)),
        (Immediate::I32(value), ValueType::U32) => {
            Ok(Immediate::U32(value.to_unsigned()))
        }
        (Immediate::I64(value), ValueType::I64) => Ok(Immediate::I64(value)),
        (Immediate::I64(value), ValueType::U64) => {
            Ok(Immediate::U64(value.to_u64()))
        }
        (Immediate::F32(value), ValueType::F32) => Ok(Immediate::F32(value)),
        (Immediate::F64(value), ValueType::F64) => Ok(Immediate::F64(value)),
        _ => Err(Error::new(ErrorKind::InvalidImmediate)),
    }
}

pub(super) const fn immediate_from_u32(
    value: u32,
    ty: ValueType,
) -> Result<Immediate> {
    match ty {
        ValueType::I32 => Ok(Immediate::I32(value.to_signed())),
        ValueType::I64 => Ok(Immediate::I64(value.to_i64())),
        ValueType::U32 => Ok(Immediate::U32(value)),
        ValueType::U64 => Ok(Immediate::U64(value.to_u64())),
        ValueType::F32 | ValueType::F64 => {
            Err(Error::new(ErrorKind::InvalidSignature))
        }
    }
}

pub(super) fn decode_load(clif: &ClifFunction, inst: Inst) -> Result<u16> {
    let InstructionData::StackLoad {
        opcode: Opcode::StackLoad,
        stack_slot,
        offset,
    } = clif.dfg.insts[inst]
    else {
        return Err(Error::new(ErrorKind::InvalidRegister));
    };
    if i32::from(offset) != 0 {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    register(stack_slot)
}

pub(super) fn decode_store(
    clif: &ClifFunction,
    inst: Inst,
) -> Result<(u16, Value)> {
    let InstructionData::StackStore {
        opcode: Opcode::StackStore,
        arg,
        stack_slot,
        offset,
    } = clif.dfg.insts[inst]
    else {
        return Err(Error::new(ErrorKind::InvalidRegister));
    };
    if i32::from(offset) != 0 {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    Ok((register(stack_slot)?, arg))
}

fn immediate(clif: &ClifFunction, inst: Inst) -> Result<Immediate> {
    match clif.dfg.insts[inst] {
        InstructionData::UnaryImm {
            opcode: Opcode::Iconst,
            imm,
        } => match clif
            .dfg
            .inst_results(inst)
            .first()
            .map(|&value| clif.dfg.value_type(value))
        {
            Some(types::I32) => Ok(Immediate::I32(imm.bits() as i32)),
            Some(types::I64) => Ok(Immediate::I64(imm.bits())),
            _ => Err(Error::new(ErrorKind::InvalidImmediate)),
        },
        InstructionData::UnaryIeee32 {
            opcode: Opcode::F32const,
            imm,
        } => Ok(Immediate::F32(imm.bits())),
        InstructionData::UnaryIeee64 {
            opcode: Opcode::F64const,
            imm,
        } => Ok(Immediate::F64(imm.bits())),
        _ => Err(Error::new(ErrorKind::InvalidImmediate)),
    }
}

pub(super) fn block_id(blocks: &[(Block, u32)], block: Block) -> Result<u32> {
    blocks
        .iter()
        .find(|(candidate, _)| *candidate == block)
        .map(|(_, id)| *id)
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))
}

fn register(slot: StackSlot) -> Result<u16> {
    u16::try_from(slot.index())
        .map_err(|_| Error::new(ErrorKind::InvalidRegister))
}

pub(super) fn register_ty(
    registers: &[ValueType],
    register: u16,
) -> Result<ValueType> {
    registers
        .get(register.to_usize())
        .copied()
        .ok_or(Error::new(ErrorKind::InvalidRegister))
}

#[inline]
pub(super) fn value_type(
    ty: ::cranelift_codegen::ir::Type,
) -> Result<ValueType> {
    value_type_with_sign(ty, true)
}

pub(super) fn register_type(
    clif: &ClifFunction,
    slot: StackSlot,
    value: Value,
) -> Result<ValueType> {
    let ty = clif.dfg.value_type(value);
    let alignment = clif.sized_stack_slots[slot].align_shift;
    match (ty, alignment) {
        (types::I32, 2) => Ok(ValueType::I32),
        (types::I32, 3) => Ok(ValueType::U32),
        (types::I64, 3) => Ok(ValueType::I64),
        (types::I64, 4) => Ok(ValueType::U64),
        (types::F32, 2) => Ok(ValueType::F32),
        (types::F64, 3) => Ok(ValueType::F64),
        _ => Err(Error::new(ErrorKind::InvalidSignature)),
    }
}

fn value_type_with_sign(
    ty: ::cranelift_codegen::ir::Type,
    signed: bool,
) -> Result<ValueType> {
    match (ty, signed) {
        (types::I32, true) => Ok(ValueType::I32),
        (types::I32, false) => Ok(ValueType::U32),
        (types::I64, true) => Ok(ValueType::I64),
        (types::I64, false) => Ok(ValueType::U64),
        (types::F32, _) => Ok(ValueType::F32),
        (types::F64, _) => Ok(ValueType::F64),
        _ => Err(Error::new(ErrorKind::InvalidSignature)),
    }
}

pub(super) const fn value_type_matches_clif(
    ty: ValueType,
    clif: ::cranelift_codegen::ir::Type,
) -> bool {
    matches!(
        (ty, clif),
        (ValueType::I32 | ValueType::U32, types::I32)
            | (ValueType::I64 | ValueType::U64, types::I64)
            | (ValueType::F32, types::F32)
            | (ValueType::F64, types::F64)
    )
}
