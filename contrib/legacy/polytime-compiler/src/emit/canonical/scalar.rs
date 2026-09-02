use cranelift_codegen::ir::{
    Function as ClifFunction, Inst, InstructionData, Opcode, ValueDef,
};

use crate::{
    emit::canonical::{
        effect::byte_order,
        value::{
            decode_load, decode_operand_as, decode_store, float_comparison,
            immediate_as, immediate_from_u32, int_comparison, operand_type,
            register_ty, value_type, verify_binary_inputs,
        },
    },
    error::{Error, ErrorKind, Result},
    graph::{BinaryOperator, Instruction, UnaryOperator, ValueType},
};

pub(super) fn decode_nop(
    clif: &ClifFunction,
    group: &[Inst],
) -> Result<Instruction> {
    match group {
        [inst]
            if matches!(
                clif.dfg.insts[*inst],
                InstructionData::NullAry {
                    opcode: Opcode::Nop
                }
            ) =>
        {
            Ok(Instruction::Nop)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
    }
}

pub(super) fn decode_const(
    clif: &ClifFunction,
    group: &[Inst],
    registers: &[ValueType],
) -> Result<Instruction> {
    let [constant, store] = group else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let (dst, value) = decode_store(clif, *store)?;
    if clif.dfg.value_def(value) != ValueDef::Result(*constant, 0) {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    let ty = register_ty(registers, dst)?;
    Ok(Instruction::Const {
        dst,
        value: immediate_as(clif, *constant, ty)?,
    })
}

pub(super) fn decode_move(
    clif: &ClifFunction,
    group: &[Inst],
) -> Result<Instruction> {
    let [load, store] = group else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let src = decode_load(clif, *load)?;
    let (dst, value) = decode_store(clif, *store)?;
    if clif.dfg.value_def(value) != ValueDef::Result(*load, 0) {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    Ok(Instruction::Move { dst, src })
}

pub(super) fn decode_unary(
    clif: &ClifFunction,
    group: &[Inst],
    registers: &[ValueType],
) -> Result<Instruction> {
    let [load, operation, store] = group else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let src = decode_load(clif, *load)?;
    let (dst, result) = decode_store(clif, *store)?;
    let (operator, arg) = match clif.dfg.insts[*operation] {
        InstructionData::Unary { opcode, arg } => {
            let operator = match opcode {
                Opcode::Bnot => UnaryOperator::Not,
                Opcode::Ineg | Opcode::Fneg => UnaryOperator::Neg,
                _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
            };
            (operator, arg)
        }
        InstructionData::LoadNoOffset {
            opcode: Opcode::Bitcast,
            arg,
            flags,
        } => (UnaryOperator::Reinterpret(byte_order(flags)?), arg),
        _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
    };
    if clif.dfg.value_def(arg) != ValueDef::Result(*load, 0)
        || clif.dfg.value_def(result) != ValueDef::Result(*operation, 0)
    {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    let ty = register_ty(registers, dst)?;
    if matches!(operator, UnaryOperator::Reinterpret(_))
        && !ty.reinterprets(register_ty(registers, src)?)
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    Ok(Instruction::Unary {
        operator,
        ty,
        dst,
        src,
    })
}

pub(super) fn decode_binary(
    clif: &ClifFunction,
    group: &[Inst],
    registers: &[ValueType],
) -> Result<Instruction> {
    let [lhs, rhs, operation, store] = group else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let (dst, result) = decode_store(clif, *store)?;
    if clif.dfg.value_def(result) != ValueDef::Result(*operation, 0) {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    let InstructionData::Binary { opcode, args } = clif.dfg.insts[*operation]
    else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    if clif.dfg.value_def(args[0]) != ValueDef::Result(*lhs, 0)
        || clif.dfg.value_def(args[1]) != ValueDef::Result(*rhs, 0)
    {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    let operator = match opcode {
        Opcode::Iadd | Opcode::Fadd => BinaryOperator::Add,
        Opcode::Isub | Opcode::Fsub => BinaryOperator::Sub,
        Opcode::Imul | Opcode::Fmul => BinaryOperator::Mul,
        Opcode::Sdiv | Opcode::Fdiv => BinaryOperator::DivSigned,
        Opcode::Udiv => BinaryOperator::DivUnsigned,
        Opcode::Srem => BinaryOperator::RemSigned,
        Opcode::Urem => BinaryOperator::RemUnsigned,
        Opcode::Band => BinaryOperator::And,
        Opcode::Bor => BinaryOperator::Or,
        Opcode::Bxor => BinaryOperator::Xor,
        Opcode::Ishl => BinaryOperator::ShiftLeft,
        Opcode::Sshr => BinaryOperator::ShiftRightSigned,
        Opcode::Ushr => BinaryOperator::ShiftRightUnsigned,
        _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
    };
    let ty = register_ty(registers, dst)?;
    Ok(Instruction::Binary {
        operator,
        ty,
        dst,
        lhs: decode_operand_as(clif, *lhs, ty, registers)?,
        rhs: decode_operand_as(clif, *rhs, ty, registers)?,
    })
}

pub(super) fn decode_compare(
    clif: &ClifFunction,
    group: &[Inst],
    registers: &[ValueType],
) -> Result<Instruction> {
    let [lhs, rhs, compare, extend, store] = group else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let (dst, result) = decode_store(clif, *store)?;
    let InstructionData::Unary {
        opcode: Opcode::Uextend,
        arg: predicate,
    } = clif.dfg.insts[*extend]
    else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    if clif.dfg.value_def(result) != ValueDef::Result(*extend, 0)
        || clif.dfg.value_def(predicate) != ValueDef::Result(*compare, 0)
    {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    let (operator, ty) = match clif.dfg.insts[*compare] {
        InstructionData::IntCompare { args, cond, .. } => {
            verify_binary_inputs(clif, args, *lhs, *rhs)?;
            let (operator, signed) = int_comparison(cond);
            let ty = operand_type(clif, *lhs, registers, signed)
                .or_else(|_| operand_type(clif, *rhs, registers, signed))?;
            (operator, ty)
        }
        InstructionData::FloatCompare { args, cond, .. } => {
            verify_binary_inputs(clif, args, *lhs, *rhs)?;
            let ty = value_type(clif.dfg.value_type(args[0]))?;
            (float_comparison(cond)?, ty)
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
    };
    Ok(Instruction::Compare {
        operator,
        ty,
        dst,
        lhs: decode_operand_as(clif, *lhs, ty, registers)?,
        rhs: decode_operand_as(clif, *rhs, ty, registers)?,
    })
}

pub(super) fn decode_select(
    clif: &ClifFunction,
    group: &[Inst],
    registers: &[ValueType],
) -> Result<Instruction> {
    let [condition, compare, when_true, when_false, select, store] = group
    else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let condition_register = decode_load(clif, *condition)?;
    decode_truthy_compare!(clif, *compare, *condition, InvalidRegister);
    let true_register = decode_load(clif, *when_true)?;
    let false_register = decode_load(clif, *when_false)?;
    let InstructionData::Ternary {
        opcode: Opcode::Select,
        args,
    } = clif.dfg.insts[*select]
    else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    if clif.dfg.value_def(args[0]) != ValueDef::Result(*compare, 0)
        || clif.dfg.value_def(args[1]) != ValueDef::Result(*when_true, 0)
        || clif.dfg.value_def(args[2]) != ValueDef::Result(*when_false, 0)
    {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    let (dst, result) = decode_store(clif, *store)?;
    if clif.dfg.value_def(result) != ValueDef::Result(*select, 0) {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    Ok(Instruction::Select {
        ty: register_ty(registers, dst)?,
        dst,
        condition: condition_register,
        when_true: true_register,
        when_false: false_register,
    })
}

pub(super) fn decode_memory_size(
    clif: &ClifFunction,
    group: &[Inst],
    registers: &[ValueType],
    memory_pages: u32,
) -> Result<Instruction> {
    let [constant, store] = group else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let (dst, result) = decode_store(clif, *store)?;
    if clif.dfg.value_def(result) != ValueDef::Result(*constant, 0)
        || immediate_as(clif, *constant, register_ty(registers, dst)?)?
            != immediate_from_u32(memory_pages, register_ty(registers, dst)?)?
    {
        return Err(Error::new(ErrorKind::InvalidImmediate));
    }
    Ok(Instruction::MemorySize { dst })
}
