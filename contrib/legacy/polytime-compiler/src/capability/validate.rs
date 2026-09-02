use crate::{
    error::{Error, ErrorKind, Result},
    graph::{
        BasicBlock, Function, Instruction, Module, Operand, Register,
        Signature, Terminator, ValueType,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

macro_rules! signature_integer_types {
    (32) => {
        $crate::graph::ValueType::I32 | $crate::graph::ValueType::U32
    };
    (64) => {
        $crate::graph::ValueType::I64 | $crate::graph::ValueType::U64
    };
}

pub(super) fn function(function: &Function) -> Result<()> {
    if !function.memory_proofs_valid() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    if !function.call_contracts_valid() {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    if function.blocks.is_empty() {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    if function.entry.to_usize() >= function.blocks.len() {
        return Err(Error::new(ErrorKind::InvalidEntry));
    }
    if function.signature.params.len() > function.registers.len()
        || function.registers[..function.signature.params.len()]
            != function.signature.params
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    for (block_index, block) in function.blocks.iter().enumerate() {
        validate_block(function, block)
            .map_err(|error| error.at_block_index(block_index))?;
        let mut invalid_successor = false;
        block.terminator.visit_successors(|successor| {
            invalid_successor |= successor.to_usize() >= function.blocks.len();
        });
        if invalid_successor {
            return Err(Error::new(ErrorKind::InvalidControlFlow)
                .at_block_index(block_index));
        }
    }
    Ok(())
}

fn validate_block(function: &Function, block: &BasicBlock) -> Result<()> {
    for (instruction_index, instruction) in
        block.instructions.iter().enumerate()
    {
        let mut invalid = false;
        instruction.visit_inputs(|register| {
            invalid |= register.to_usize() >= function.registers.len();
        });
        instruction.visit_outputs(|register| {
            invalid |= register.to_usize() >= function.registers.len();
        });
        if invalid {
            return Err(Error::new(ErrorKind::InvalidRegister)
                .at_instruction_index(instruction_index));
        }
        instruction_types(function, instruction)
            .map_err(|error| error.at_instruction_index(instruction_index))?;
    }
    let mut invalid = false;
    block.terminator.visit_inputs(|register| {
        invalid |= register.to_usize() >= function.registers.len();
    });
    if invalid {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    if let Terminator::Return(registers) = &block.terminator
        && (registers.len() != function.signature.returns.len()
            || registers.iter().zip(&function.signature.returns).any(
                |(&register, &expected)| {
                    function.registers[register.to_usize()] != expected
                },
            ))
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    if let Terminator::Branch { condition, .. } = &block.terminator
        && function.registers[condition.to_usize()].is_float()
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    Ok(())
}

pub(crate) fn store_types(
    function: &Function,
    width: crate::graph::MemoryWidth,
    src: Register,
) -> Result<ValueType> {
    let ty = function
        .registers
        .get(src.to_usize())
        .copied()
        .ok_or(Error::new(ErrorKind::InvalidRegister))?;
    if width.bytes() > ty.width() / 8
        || (ty.is_float() && width.bytes() != ty.width() / 8)
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    Ok(ty)
}

pub(crate) fn call_types(
    function: &Function,
    callee: u32,
    args: &[Register],
    results: &[Register],
) -> Result<()> {
    let signature = function
        .verified_call_signature(callee)
        .ok_or(Error::new(ErrorKind::InvalidSignature))?;
    validate_call_signature(function, signature, args, results)
}

pub(crate) fn module_call_types(
    module: &Module,
    function: &Function,
    callee: u32,
    args: &[Register],
    results: &[Register],
) -> Result<()> {
    let signature = &module
        .functions
        .get(callee.to_usize())
        .ok_or(Error::new(ErrorKind::InvalidSignature))?
        .signature;
    validate_call_signature(function, signature, args, results)
}

fn validate_call_signature(
    function: &Function,
    signature: &Signature,
    args: &[Register],
    results: &[Register],
) -> Result<()> {
    let valid = args.len() == signature.params.len()
        && results.len() == signature.returns.len()
        && args
            .iter()
            .zip(&signature.params)
            .all(|(&register, &expected)| {
                function.registers.get(register.to_usize()).copied()
                    == Some(expected)
            })
        && results.iter().zip(&signature.returns).all(
            |(&register, &expected)| {
                function.registers.get(register.to_usize()).copied()
                    == Some(expected)
            },
        );
    if !valid {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    Ok(())
}

pub(crate) fn syscall_types(
    function: &Function,
    number: u16,
    args: &[Register],
    results: &[Register],
) -> Result<(::polyasm::Syscall, Register)> {
    let syscall = ::polyasm::Syscall::from_number(number)
        .ok_or(Error::new(ErrorKind::InvalidImmediate))?;
    let valid_args = args.len() == syscall.parameters().len()
        && args.iter().zip(syscall.parameters()).all(
            |(&register, &expected)| {
                function.registers.get(register.to_usize()).copied()
                    == ValueType::try_from(expected).ok()
            },
        );
    let &[result] = results else {
        return Err(Error::new(ErrorKind::InvalidSignature));
    };
    if !valid_args
        || function.registers.get(result.to_usize()).copied()
            != ValueType::try_from(syscall.result()).ok()
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    Ok((syscall, result))
}

pub(crate) fn instruction_types(
    function: &Function,
    instruction: &Instruction,
) -> Result<()> {
    let register_type =
        |register: Register| function.registers[register.to_usize()];
    let operand_type = |operand: Operand| match operand {
        Operand::Register(register) => register_type(register),
        Operand::Immediate(value) => value.value_type(),
    };
    let valid = match instruction {
        Instruction::Nop => true,
        Instruction::Const { dst, value } => {
            register_type(*dst) == value.value_type()
        }
        Instruction::Move { dst, src } => {
            register_type(*dst) == register_type(*src)
        }
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            register_type(*dst) == *ty
                && match operator {
                    crate::graph::UnaryOperator::Reinterpret(_) => {
                        ty.reinterprets(register_type(*src))
                    }
                    crate::graph::UnaryOperator::Not
                    | crate::graph::UnaryOperator::Neg => {
                        register_type(*src) == *ty
                    }
                }
        }
        Instruction::Binary {
            ty, dst, lhs, rhs, ..
        } => {
            register_type(*dst) == *ty
                && operand_type(*lhs) == *ty
                && operand_type(*rhs) == *ty
        }
        Instruction::Compare {
            ty, dst, lhs, rhs, ..
        } => {
            matches!(register_type(*dst), signature_integer_types!(32))
                && operand_type(*lhs) == *ty
                && operand_type(*rhs) == *ty
        }
        Instruction::Select {
            ty,
            dst,
            condition,
            when_true,
            when_false,
        } => {
            !register_type(*condition).is_float()
                && register_type(*dst) == *ty
                && register_type(*when_true) == *ty
                && register_type(*when_false) == *ty
        }
        Instruction::Load { ty, width, dst, .. } => {
            register_type(*dst) == *ty
                && width.bytes() <= ty.width() / 8
                && (!ty.is_float() || width.bytes() == ty.width() / 8)
        }
        Instruction::Store { width, src, .. } => {
            store_types(function, *width, *src).is_ok()
        }
        Instruction::Atomic {
            operator,
            width,
            dst,
            src,
            expected,
            ..
        } => {
            // A load names no source and a store names no destination, so the
            // width is measured against whichever register the operator uses.
            let ty = register_type(if operator.defines_destination() {
                *dst
            } else {
                *src
            });
            !ty.is_float()
                && (!operator.reads_source() || register_type(*src) == ty)
                && width.bytes() == ty.width() / 8
                && expected.is_none_or(|register| register_type(register) == ty)
        }
        Instruction::Call { .. } => true,
        Instruction::Syscall {
            number,
            args,
            results,
        } => syscall_types(function, *number, args, results).is_ok(),
        Instruction::MemoryGrow { dst, pages } => {
            matches!(register_type(*dst), signature_integer_types!(32))
                && matches!(register_type(*pages), signature_integer_types!(32))
        }
        Instruction::MemorySize { dst } => !register_type(*dst).is_float(),
        Instruction::HeapAlloc { dst, bytes } => {
            matches!(register_type(*dst), signature_integer_types!(64))
                && matches!(register_type(*bytes), signature_integer_types!(64))
        }
    };
    if valid {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::InvalidSignature))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use crate::{
        capability::validate::{function as validate_function, store_types},
        error::ErrorKind,
        graph::{
            BasicBlock, Function, MemoryWidth, Signature, Terminator, ValueType,
        },
    };

    #[test]
    fn rejects_missing_blocks_before_cfg_construction() {
        let function = Function::new("empty", Signature::default());
        assert_eq!(
            validate_function(&function).unwrap_err().kind(),
            ErrorKind::InvalidControlFlow
        );
    }

    #[test]
    fn validates_store_width_independently() {
        let mut function = Function::new(
            "store",
            Signature {
                params: vec![ValueType::U32],
                returns: vec![],
            },
        );
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        assert_eq!(
            store_types(&function, MemoryWidth::U32, 0).unwrap(),
            ValueType::U32
        );
        assert_eq!(
            store_types(&function, MemoryWidth::U64, 0)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature
        );
    }
}
