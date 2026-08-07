use crate::{
    Function, HintKind, INSTRUCTION_SIZE, Instruction, Module, Opcode, Syscall,
    UNUSED_REGISTER, ValueType,
    error::{Error, ErrorKind},
    format::{
        FUNCTION_HEADER_SIZE, HINT_SIZE, LOCATION_SIZE, SOURCE_HEADER_SIZE,
    },
    limits::{
        MAX_CODE, MAX_FUNCTIONS, MAX_HINTS, MAX_LOCATIONS, MAX_MEMORY_PAGES,
        MAX_NAME_BYTES, MAX_PARAMETERS, MAX_PATH_BYTES, MAX_PAYLOAD_BYTES,
        MAX_REGISTERS, MAX_SOURCE_BYTES, MAX_SOURCES,
    },
    result::Result,
};

/// Verifies all structural, type, control-flow, and debug invariants.
pub fn verify(module: &Module) -> Result<()> {
    if module.memory_pages() == 0 || module.memory_pages() > MAX_MEMORY_PAGES {
        return Err(Error::module(ErrorKind::InvalidMemory));
    }
    if module.functions().len() > MAX_FUNCTIONS
        || module.sources().len() > MAX_SOURCES
    {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }
    if module.functions().is_empty()
        || module.entry() as usize >= module.functions().len()
    {
        return Err(Error::module(ErrorKind::InvalidEntry));
    }
    if module.sources().iter().any(|source| {
        source.path().len() > MAX_PATH_BYTES
            || source.contents().len() > MAX_SOURCE_BYTES
    }) || encoded_payload_len(module)
        .is_none_or(|length| length > MAX_PAYLOAD_BYTES)
    {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }

    for (index, function) in module.functions().iter().enumerate() {
        if function.name().is_empty() {
            return Err(Error::instruction(
                ErrorKind::InvalidInstruction,
                index as u32,
                0,
            ));
        }
        if module.functions()[..index]
            .iter()
            .any(|other| other.name() == function.name())
        {
            return Err(Error::instruction(
                ErrorKind::DuplicateFunction,
                index as u32,
                0,
            ));
        }
        verify_function(module, index as u32, function)?;
    }
    Ok(())
}

fn verify_function(
    module: &Module,
    function_index: u32,
    function: &Function,
) -> Result<()> {
    if function.name().len() > MAX_NAME_BYTES
        || function.params().len() > MAX_PARAMETERS
        || function.registers().len() > MAX_REGISTERS
        || function.code().len() > MAX_CODE
        || function.hints().len() > MAX_HINTS
        || function.locations().len() > MAX_LOCATIONS
    {
        return Err(Error::instruction(
            ErrorKind::LimitExceeded,
            function_index,
            0,
        ));
    }
    if function.params().len() > function.registers().len()
        || function.registers()[..function.params().len()] != *function.params()
        || function.code().is_empty()
    {
        return Err(Error::instruction(
            ErrorKind::InvalidType,
            function_index,
            0,
        ));
    }
    if let Some(source) = function.source()
        && source as usize >= module.sources().len()
    {
        return Err(Error::instruction(
            ErrorKind::InvalidSource,
            function_index,
            0,
        ));
    }

    for (pc, instruction) in function.code().iter().enumerate() {
        verify_instruction(
            module,
            function_index,
            function,
            pc as u32,
            instruction,
        )?;
    }
    if !matches!(
        function.code().last().unwrap().opcode,
        Opcode::Branch | Opcode::Return | Opcode::Trap
    ) {
        return Err(Error::instruction(
            ErrorKind::InvalidBranch,
            function_index,
            function.code().len() as u32 - 1,
        ));
    }

    let code_len = function.code().len() as u32;
    for hint in function.hints() {
        if hint.start >= hint.end
            || hint.end > code_len
            || hint.kind == HintKind::Machine && hint.value == 0
        {
            return Err(Error::instruction(
                ErrorKind::InvalidHint,
                function_index,
                hint.start,
            ));
        }
    }

    let mut previous_pc = None;
    for location in function.locations() {
        if location.pc >= code_len
            || location.source as usize >= module.sources().len()
            || location.line == 0
            || location.column == 0
            || previous_pc.is_some_and(|pc| location.pc < pc)
        {
            return Err(Error::instruction(
                ErrorKind::InvalidDebugInfo,
                function_index,
                location.pc,
            ));
        }
        previous_pc = Some(location.pc);
    }
    Ok(())
}

fn verify_instruction(
    module: &Module,
    function_index: u32,
    function: &Function,
    pc: u32,
    instruction: &crate::Instruction,
) -> Result<()> {
    let error = |kind| Error::instruction(kind, function_index, pc);
    let ty = instruction.ty;
    canonical(instruction, error)?;

    match instruction.opcode {
        Opcode::Nop | Opcode::Trap => {}
        Opcode::Const => register(function, instruction.dst, ty, error)?,
        Opcode::Move | Opcode::Neg => {
            register(function, instruction.dst, ty, error)?;
            register(function, instruction.src0, ty, error)?;
        }
        Opcode::Not => {
            require_integer(ty, error)?;
            register(function, instruction.dst, ty, error)?;
            register(function, instruction.src0, ty, error)?;
        }
        Opcode::Add | Opcode::Div | Opcode::Mul | Opcode::Sub => {
            binary(function, instruction, error)?;
        }
        Opcode::And
        | Opcode::Or
        | Opcode::ShiftLeft
        | Opcode::ShiftRight
        | Opcode::Xor => {
            require_integer(ty, error)?;
            binary(function, instruction, error)?;
        }
        Opcode::Rem => {
            require_integer(ty, error)?;
            binary(function, instruction, error)?;
        }
        Opcode::CompareEq
        | Opcode::CompareGe
        | Opcode::CompareGt
        | Opcode::CompareLe
        | Opcode::CompareLt
        | Opcode::CompareNe => {
            register(function, instruction.src0, ty, error)?;
            register(function, instruction.src1, ty, error)?;
            let result = register_type(function, instruction.dst, error)?;
            require_integer(result, error)?;
            if result.bytes() != 4 {
                return Err(error(ErrorKind::InvalidType));
            }
        }
        Opcode::Select => {
            let condition = register_type(function, instruction.src0, error)?;
            require_integer(condition, error)?;
            register(function, instruction.dst, ty, error)?;
            register(function, instruction.src1, ty, error)?;
            let when_false = u16::try_from(instruction.immediate)
                .map_err(|_| error(ErrorKind::InvalidRegister))?;
            register(function, when_false, ty, error)?;
        }
        Opcode::Load => {
            register(function, instruction.dst, ty, error)?;
            let address = register_type(function, instruction.src0, error)?;
            require_integer(address, error)?;
        }
        Opcode::MemoryGrow => {
            return Err(error(ErrorKind::UnsupportedInstruction));
        }
        Opcode::MemorySize => {
            register(function, instruction.dst, ty, error)?;
            require_integer(ty, error)?;
        }
        Opcode::Store => {
            let address = register_type(function, instruction.src0, error)?;
            require_integer(address, error)?;
            register(function, instruction.src1, ty, error)?;
        }
        Opcode::AtomicAdd
        | Opcode::AtomicAnd
        | Opcode::AtomicExchange
        | Opcode::AtomicOr
        | Opcode::AtomicXor => {
            require_integer(ty, error)?;
            register(function, instruction.dst, ty, error)?;
            let address = register_type(function, instruction.src0, error)?;
            require_integer(address, error)?;
            register(function, instruction.src1, ty, error)?;
        }
        Opcode::Branch => branch(function, instruction.immediate, error)?,
        Opcode::BranchIf => {
            let condition = register_type(function, instruction.src0, error)?;
            require_integer(condition, error)?;
            branch(function, instruction.immediate, error)?;
        }
        Opcode::Call => {
            let callee_index = u32::try_from(instruction.immediate)
                .map_err(|_| error(ErrorKind::InvalidCall))?;
            let callee = module
                .functions()
                .get(callee_index as usize)
                .ok_or_else(|| error(ErrorKind::InvalidCall))?;
            let count = instruction.src1 as usize;
            if count != callee.params().len() {
                return Err(error(ErrorKind::InvalidCall));
            }
            arguments(function, instruction.src0, callee.params(), error)?;
            match callee.result() {
                Some(result) => {
                    if ty != result {
                        return Err(error(ErrorKind::InvalidType));
                    }
                    register(function, instruction.dst, result, error)?;
                }
                None if instruction.dst != UNUSED_REGISTER => {
                    return Err(error(ErrorKind::InvalidRegister));
                }
                None if ty != ValueType::I32 => {
                    return Err(error(ErrorKind::InvalidType));
                }
                None => {}
            }
        }
        Opcode::Return => match function.result() {
            Some(result) if result == ty => {
                register(function, instruction.src0, result, error)?;
            }
            None if instruction.src0 == UNUSED_REGISTER
                && ty == ValueType::I32 => {}
            _ => return Err(error(ErrorKind::InvalidType)),
        },
        Opcode::Syscall => {
            let number = u16::try_from(instruction.immediate)
                .map_err(|_| error(ErrorKind::InvalidInstruction))?;
            let syscall = Syscall::from_number(number)
                .ok_or_else(|| error(ErrorKind::InvalidInstruction))?;
            let count = instruction.src1 as usize;
            if count != syscall.parameters().len() || ty != syscall.result() {
                return Err(error(ErrorKind::InvalidType));
            }
            arguments(function, instruction.src0, syscall.parameters(), error)?;
            register(function, instruction.dst, syscall.result(), error)?;
        }
    }
    Ok(())
}

fn canonical(
    instruction: &Instruction,
    error: impl Fn(ErrorKind) -> Error,
) -> Result<()> {
    let unused = UNUSED_REGISTER;
    let valid = match instruction.opcode {
        Opcode::Nop | Opcode::Trap => {
            instruction.ty == ValueType::I32
                && instruction.dst == unused
                && instruction.src0 == unused
                && instruction.src1 == unused
                && instruction.immediate == 0
        }
        Opcode::Const => {
            instruction.src0 == unused
                && instruction.src1 == unused
                && canonical_constant(instruction.ty, instruction.immediate)
        }
        Opcode::Move | Opcode::Neg | Opcode::Not => {
            instruction.src1 == unused && instruction.immediate == 0
        }
        Opcode::Add
        | Opcode::And
        | Opcode::Div
        | Opcode::Mul
        | Opcode::Or
        | Opcode::Rem
        | Opcode::ShiftLeft
        | Opcode::ShiftRight
        | Opcode::Sub
        | Opcode::Xor
        | Opcode::CompareEq
        | Opcode::CompareGe
        | Opcode::CompareGt
        | Opcode::CompareLe
        | Opcode::CompareLt
        | Opcode::CompareNe => instruction.immediate == 0,
        Opcode::Load => instruction.src1 == unused,
        Opcode::MemorySize => {
            instruction.src0 == unused
                && instruction.src1 == unused
                && instruction.immediate == 0
        }
        Opcode::Store => instruction.dst == unused,
        Opcode::Branch => {
            instruction.ty == ValueType::I32
                && instruction.dst == unused
                && instruction.src0 == unused
                && instruction.src1 == unused
        }
        Opcode::BranchIf => {
            instruction.ty == ValueType::I32
                && instruction.dst == unused
                && instruction.src1 == unused
        }
        Opcode::Call => instruction.src1 != 0 || instruction.src0 == unused,
        Opcode::Return => {
            instruction.dst == unused
                && instruction.src1 == unused
                && instruction.immediate == 0
        }
        Opcode::Select
        | Opcode::MemoryGrow
        | Opcode::AtomicAdd
        | Opcode::AtomicAnd
        | Opcode::AtomicExchange
        | Opcode::AtomicOr
        | Opcode::AtomicXor
        | Opcode::Syscall => true,
    };
    if valid {
        Ok(())
    } else {
        Err(error(ErrorKind::InvalidInstruction))
    }
}

#[inline]
const fn canonical_constant(ty: ValueType, immediate: i64) -> bool {
    match ty {
        ValueType::F32 | ValueType::U32 => immediate == immediate as u32 as i64,
        ValueType::I32 => immediate == immediate as i32 as i64,
        ValueType::F64 | ValueType::I64 | ValueType::U64 => true,
    }
}

fn encoded_payload_len(module: &Module) -> Option<usize> {
    let mut length = 0_usize;
    macro_rules! add {
        ($value:expr) => {
            length = length.checked_add($value)?
        };
    }

    for source in module.sources() {
        add!(SOURCE_HEADER_SIZE);
        add!(source.path().len());
        add!(source.contents().len());
    }
    for function in module.functions() {
        add!(FUNCTION_HEADER_SIZE);
        add!(function.name().len());
        add!(function.params().len());
        add!(function.registers().len());
        add!(function.code().len().checked_mul(INSTRUCTION_SIZE)?);
        add!(function.hints().len().checked_mul(HINT_SIZE)?);
        add!(function.locations().len().checked_mul(LOCATION_SIZE)?);
    }
    Some(length)
}

fn arguments(
    function: &Function,
    first: u16,
    expected: &[ValueType],
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    if expected.is_empty() {
        return if first == UNUSED_REGISTER {
            Ok(())
        } else {
            Err(error(ErrorKind::InvalidRegister))
        };
    }
    let start = first as usize;
    let end = start
        .checked_add(expected.len())
        .ok_or_else(|| error(ErrorKind::InvalidRegister))?;
    let actual = function
        .registers()
        .get(start..end)
        .ok_or_else(|| error(ErrorKind::InvalidRegister))?;
    if actual != expected {
        return Err(error(ErrorKind::InvalidType));
    }
    Ok(())
}

fn binary(
    function: &Function,
    instruction: &crate::Instruction,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    register(function, instruction.dst, instruction.ty, error)?;
    register(function, instruction.src0, instruction.ty, error)?;
    register(function, instruction.src1, instruction.ty, error)
}

fn branch(
    function: &Function,
    target: i64,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    let target =
        u32::try_from(target).map_err(|_| error(ErrorKind::InvalidBranch))?;
    if target as usize >= function.code().len() {
        return Err(error(ErrorKind::InvalidBranch));
    }
    Ok(())
}

fn register(
    function: &Function,
    register: u16,
    expected: ValueType,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    if register_type(function, register, error)? != expected {
        return Err(error(ErrorKind::InvalidType));
    }
    Ok(())
}

fn register_type(
    function: &Function,
    register: u16,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<ValueType> {
    function
        .registers()
        .get(register as usize)
        .copied()
        .ok_or_else(|| error(ErrorKind::InvalidRegister))
}

fn require_integer(
    ty: ValueType,
    error: impl Fn(ErrorKind) -> Error,
) -> Result<()> {
    if ty.is_integer() {
        Ok(())
    } else {
        Err(error(ErrorKind::InvalidType))
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;

    use crate::{Function, Instruction, Module, ValueType, verify};

    #[test]
    fn accepts_the_canonical_zero_argument_call_sentinel() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "constant",
            vec![],
            Some(ValueType::I32),
            vec![ValueType::I32],
            vec![
                Instruction::constant(ValueType::I32, 0, 7),
                Instruction::return_(ValueType::I32, 0),
            ],
        ));
        module.push_function(Function::new(
            "entry",
            vec![],
            Some(ValueType::I32),
            vec![ValueType::I32],
            vec![
                Instruction::call(ValueType::I32, 0, 0, 0, 0),
                Instruction::return_(ValueType::I32, 0),
            ],
        ));
        module.set_entry(1);
        assert!(verify(&module).is_ok());
    }
}
