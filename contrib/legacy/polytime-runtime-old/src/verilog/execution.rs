extern crate alloc;

use alloc::{vec, vec::Vec};

use polytime_compiler::graph::{
    AtomicOperator, BinaryOperator, CompareOperator, Function, MemoryWidth,
    UnaryOperator, ValueType as GraphValueType,
};

use crate::{
    error::{ErrorKind, Result},
    memory::GuestMemory,
    value::Value,
    verilog::{
        failure,
        model::{EmittedDesign, EmittedInstruction, EmittedOperand},
    },
};

pub(super) fn execute<M>(
    design: &EmittedDesign,
    function: &Function,
    inputs: &[Value],
    memory: &mut M,
) -> Result<(u64, Vec<Value>)>
where
    M: GuestMemory + ?Sized,
{
    if inputs.len() != design.params.len() {
        return Err(failure(ErrorKind::InvalidArgument, 0));
    }
    let mut registers = vec![0_u64; design.registers.len()];
    let mut initialized = vec![false; design.registers.len()];
    for (index, (&ty, value)) in design.params.iter().zip(inputs).enumerate() {
        if value.ty() != runtime_type(ty) {
            return Err(failure(ErrorKind::InvalidArgument, index));
        }
        registers[index] = normalize(value.bits(), ty);
        initialized[index] = true;
    }
    design.execute(&mut registers, &mut initialized, memory)?;
    let mut outputs = Vec::with_capacity(design.returns.len());
    for (&register, &ty) in
        design.returns.iter().zip(&function.signature.returns)
    {
        let index = register as usize;
        let bits = read(&registers, &initialized, index, 0)?;
        outputs.push(Value::from_bits(runtime_type(ty), bits));
    }
    Ok((design.execution_cycles()?, outputs))
}

impl EmittedDesign {
    pub(super) fn execute<M>(
        &self,
        registers: &mut [u64],
        initialized: &mut [bool],
        memory: &mut M,
    ) -> Result<()>
    where
        M: GuestMemory + ?Sized,
    {
        let assignment_count = self
            .instructions
            .iter()
            .position(|instruction| {
                matches!(instruction, EmittedInstruction::Atomic { .. })
            })
            .unwrap_or(self.instructions.len());
        if self.instructions[assignment_count..]
            .iter()
            .any(|instruction| {
                !matches!(instruction, EmittedInstruction::Atomic { .. })
            })
        {
            return Err(failure(ErrorKind::InvalidModule, 0));
        }
        let mut executed = vec![false; assignment_count];
        for (index, instruction) in
            self.instructions[assignment_count..].iter().enumerate()
        {
            settle_assignments(
                &self.registers,
                &self.instructions[..assignment_count],
                &mut executed,
                registers,
                initialized,
                memory,
            )?;
            if !instruction.inputs_ready(initialized) {
                return Err(failure(ErrorKind::InvalidModule, index));
            }
            execute_emitted_instruction(
                &self.registers,
                instruction,
                registers,
                initialized,
                memory,
                assignment_count + index,
            )?;
        }
        settle_assignments(
            &self.registers,
            &self.instructions[..assignment_count],
            &mut executed,
            registers,
            initialized,
            memory,
        )?;
        if executed.iter().any(|executed| !executed) {
            return Err(failure(ErrorKind::InvalidModule, 0));
        }
        Ok(())
    }

    fn execution_cycles(&self) -> Result<u64> {
        let atomics = self
            .instructions
            .iter()
            .filter(|instruction| {
                matches!(instruction, EmittedInstruction::Atomic { .. })
            })
            .count();
        if atomics == 0 {
            return Ok(self.static_cycles);
        }
        if self.atomic_cycles == 0 {
            return Err(failure(ErrorKind::InvalidModule, 0));
        }
        // Each operation crosses request launch, primitive acceptance,
        // primitive completion, and the outer completion handshake. From the
        // request-accepting edge through externally visible `ready`, this is
        // `POLYASM_ATOMIC_CYCLES + 3` clocks per operation.
        (atomics as u64)
            .checked_mul(
                self.atomic_cycles
                    .checked_add(3)
                    .ok_or_else(|| failure(ErrorKind::InvalidModule, 0))?,
            )
            .ok_or_else(|| failure(ErrorKind::InvalidModule, 0))
    }
}

impl EmittedInstruction {
    fn inputs_ready(&self, initialized: &[bool]) -> bool {
        let register = |register: u16| {
            initialized.get(register as usize).copied().unwrap_or(false)
        };
        let operand = |operand: EmittedOperand| match operand {
            EmittedOperand::Immediate { .. } => true,
            EmittedOperand::Register(register_index) => {
                register(register_index)
            }
        };
        match self {
            Self::Atomic { expected, src, .. } => {
                src.is_none_or(register) && expected.is_none_or(register)
            }
            Self::Binary { lhs, rhs, .. } | Self::Compare { lhs, rhs, .. } => {
                operand(*lhs) && operand(*rhs)
            }
            Self::Const { .. } => true,
            Self::Move { src, .. } | Self::Unary { src, .. } => register(*src),
            Self::Select {
                condition,
                when_false,
                when_true,
                ..
            } => {
                register(*condition)
                    && register(*when_false)
                    && register(*when_true)
            }
        }
    }
}

fn settle_assignments<M>(
    types: &[GraphValueType],
    instructions: &[EmittedInstruction],
    executed: &mut [bool],
    registers: &mut [u64],
    initialized: &mut [bool],
    memory: &mut M,
) -> Result<()>
where
    M: GuestMemory + ?Sized,
{
    loop {
        let mut progress = false;
        for (pc, instruction) in instructions.iter().enumerate() {
            if executed[pc] || !instruction.inputs_ready(initialized) {
                continue;
            }
            execute_emitted_instruction(
                types,
                instruction,
                registers,
                initialized,
                memory,
                pc,
            )?;
            executed[pc] = true;
            progress = true;
        }
        if !progress {
            return Ok(());
        }
    }
}

fn execute_emitted_instruction<M>(
    types: &[GraphValueType],
    instruction: &EmittedInstruction,
    registers: &mut [u64],
    initialized: &mut [bool],
    memory: &mut M,
    pc: usize,
) -> Result<()>
where
    M: GuestMemory + ?Sized,
{
    let value = match instruction {
        EmittedInstruction::Const { dst, value } => Some((*dst, *value)),
        EmittedInstruction::Move { dst, src } => {
            Some((*dst, read(registers, initialized, *src as usize, pc)?))
        }
        EmittedInstruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            let value = read(registers, initialized, *src as usize, pc)?;
            let value = match operator {
                UnaryOperator::Not => !value,
                UnaryOperator::Neg => 0_u64.wrapping_sub(value),
                UnaryOperator::Reinterpret(_) => {
                    return Err(failure(ErrorKind::InvalidModule, pc));
                }
            };
            Some((*dst, normalize(value, *ty)))
        }
        EmittedInstruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => Some((
            *dst,
            binary(
                *operator,
                *ty,
                operand(*lhs, registers, initialized, pc)?,
                operand(*rhs, registers, initialized, pc)?,
                pc,
            )?,
        )),
        EmittedInstruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => Some((
            *dst,
            u64::from(compare(
                *operator,
                *ty,
                operand(*lhs, registers, initialized, pc)?,
                operand(*rhs, registers, initialized, pc)?,
            )),
        )),
        EmittedInstruction::Select {
            ty,
            dst,
            condition,
            when_true,
            when_false,
        } => {
            let condition =
                read(registers, initialized, *condition as usize, pc)?;
            let selected = if condition != 0 {
                *when_true
            } else {
                *when_false
            };
            Some((
                *dst,
                normalize(
                    read(registers, initialized, selected as usize, pc)?,
                    *ty,
                ),
            ))
        }
        instruction @ EmittedInstruction::Atomic {
            dst, src, expected, ..
        } => {
            let src = match src {
                Some(src) => read(registers, initialized, *src as usize, pc)?,
                None => 0,
            };
            let expected = expected
                .map(|register| {
                    read(registers, initialized, register as usize, pc)
                })
                .transpose()?;
            let previous =
                atomic_emitted(instruction, src, expected, memory, pc)?;
            // An atomic store defines no register, so nothing is written back.
            dst.map(|dst| (dst, previous))
        }
    };
    if let Some((dst, value)) = value {
        let index = dst as usize;
        let ty = *types
            .get(index)
            .ok_or_else(|| failure(ErrorKind::InvalidModule, pc))?;
        if initialized
            .get(index)
            .copied()
            .ok_or_else(|| failure(ErrorKind::InvalidModule, pc))?
        {
            return Err(failure(ErrorKind::InvalidModule, pc));
        }
        registers[index] = normalize(value, ty);
        initialized[index] = true;
    }
    Ok(())
}

fn atomic_emitted<M>(
    instruction: &EmittedInstruction,
    src: u64,
    expected: Option<u64>,
    memory: &mut M,
    pc: usize,
) -> Result<u64>
where
    M: GuestMemory + ?Sized,
{
    let EmittedInstruction::Atomic {
        order,
        operator,
        width,
        address,
        ..
    } = instruction
    else {
        return Err(failure(ErrorKind::UnsupportedInstruction, pc));
    };
    let (order, operator, width, address) =
        (*order, *operator, *width, *address);
    let bytes = match width {
        MemoryWidth::U32 => 4,
        MemoryWidth::U64 => 8,
        MemoryWidth::U8 | MemoryWidth::U16 => {
            return Err(failure(ErrorKind::UnsupportedInstruction, pc));
        }
    };
    let start = address as usize;
    if !start.is_multiple_of(bytes) {
        return Err(failure(ErrorKind::MemoryOutOfBounds, pc));
    }
    let end = start
        .checked_add(bytes)
        .filter(|&end| end <= memory.len())
        .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, pc))?;
    let slot = memory
        .as_mut_slice()
        .get_mut(start..end)
        .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, pc))?;
    let previous = if bytes == 4 {
        let word: [u8; 4] = slot
            .as_ref()
            .try_into()
            .map_err(|_| failure(ErrorKind::MemoryOutOfBounds, pc))?;
        match order {
            ::polyasm::ByteOrder::Little => u32::from_le_bytes(word) as u64,
            ::polyasm::ByteOrder::Big => u32::from_be_bytes(word) as u64,
        }
    } else {
        let word: [u8; 8] = slot
            .as_ref()
            .try_into()
            .map_err(|_| failure(ErrorKind::MemoryOutOfBounds, pc))?;
        match order {
            ::polyasm::ByteOrder::Little => u64::from_le_bytes(word),
            ::polyasm::ByteOrder::Big => u64::from_be_bytes(word),
        }
    };
    let mask = if bytes == 4 {
        u32::MAX as u64
    } else {
        u64::MAX
    };
    let src = src & mask;
    let next = match operator {
        AtomicOperator::Add => previous.wrapping_add(src) & mask,
        AtomicOperator::And => previous & src,
        AtomicOperator::Or => previous | src,
        AtomicOperator::Xor => previous ^ src,
        AtomicOperator::Exchange | AtomicOperator::Store => src,
        AtomicOperator::CompareExchange => {
            let expected = expected
                .ok_or_else(|| failure(ErrorKind::InvalidArgument, pc))?
                & mask;
            if previous == expected { src } else { previous }
        }
        // The RTL holds `write_enable` low for a load, so the location keeps
        // its current value.
        AtomicOperator::Load => return Ok(previous),
    };
    if bytes == 4 {
        let next = next as u32;
        slot.copy_from_slice(&match order {
            ::polyasm::ByteOrder::Little => next.to_le_bytes(),
            ::polyasm::ByteOrder::Big => next.to_be_bytes(),
        });
    } else {
        slot.copy_from_slice(&match order {
            ::polyasm::ByteOrder::Little => next.to_le_bytes(),
            ::polyasm::ByteOrder::Big => next.to_be_bytes(),
        });
    }
    Ok(previous)
}

fn binary(
    operator: BinaryOperator,
    ty: GraphValueType,
    lhs: u64,
    rhs: u64,
    pc: usize,
) -> Result<u64> {
    let width = ty.width();
    let shift = rhs as u32 & u32::from(width - 1);
    let value = match operator {
        BinaryOperator::Add => lhs.wrapping_add(rhs),
        BinaryOperator::Sub => lhs.wrapping_sub(rhs),
        BinaryOperator::Mul => lhs.wrapping_mul(rhs),
        BinaryOperator::DivUnsigned => {
            if rhs == 0 {
                return Err(failure(ErrorKind::DivisionByZero, pc));
            }
            lhs / rhs
        }
        BinaryOperator::RemUnsigned => {
            if rhs == 0 {
                return Err(failure(ErrorKind::DivisionByZero, pc));
            }
            lhs % rhs
        }
        BinaryOperator::DivSigned | BinaryOperator::RemSigned => {
            let lhs = signed(lhs, width);
            let rhs = signed(rhs, width);
            if rhs == 0 {
                return Err(failure(ErrorKind::DivisionByZero, pc));
            }
            let value = if operator == BinaryOperator::DivSigned {
                lhs.wrapping_div(rhs)
            } else {
                lhs.wrapping_rem(rhs)
            };
            value as u64
        }
        BinaryOperator::And => lhs & rhs,
        BinaryOperator::Or => lhs | rhs,
        BinaryOperator::Xor => lhs ^ rhs,
        BinaryOperator::ShiftLeft => lhs.wrapping_shl(shift),
        BinaryOperator::ShiftRightUnsigned => lhs.wrapping_shr(shift),
        BinaryOperator::ShiftRightSigned => {
            signed(lhs, width).wrapping_shr(shift) as u64
        }
    };
    Ok(normalize(value, ty))
}

fn compare(
    operator: CompareOperator,
    ty: GraphValueType,
    lhs: u64,
    rhs: u64,
) -> bool {
    match operator {
        CompareOperator::Equal => lhs == rhs,
        CompareOperator::NotEqual => lhs != rhs,
        CompareOperator::LessSigned => {
            signed(lhs, ty.width()) < signed(rhs, ty.width())
        }
        CompareOperator::LessUnsigned => lhs < rhs,
        CompareOperator::LessOrEqualSigned => {
            signed(lhs, ty.width()) <= signed(rhs, ty.width())
        }
        CompareOperator::LessOrEqualUnsigned => lhs <= rhs,
        CompareOperator::GreaterSigned => {
            signed(lhs, ty.width()) > signed(rhs, ty.width())
        }
        CompareOperator::GreaterUnsigned => lhs > rhs,
        CompareOperator::GreaterOrEqualSigned => {
            signed(lhs, ty.width()) >= signed(rhs, ty.width())
        }
        CompareOperator::GreaterOrEqualUnsigned => lhs >= rhs,
    }
}

fn operand(
    operand: EmittedOperand,
    registers: &[u64],
    initialized: &[bool],
    pc: usize,
) -> Result<u64> {
    match operand {
        EmittedOperand::Register(register) => {
            read(registers, initialized, register as usize, pc)
        }
        EmittedOperand::Immediate { bits, .. } => Ok(bits),
    }
}

fn read(
    registers: &[u64],
    initialized: &[bool],
    register: usize,
    pc: usize,
) -> Result<u64> {
    if !initialized.get(register).copied().unwrap_or(false) {
        return Err(failure(ErrorKind::InvalidModule, pc));
    }
    registers
        .get(register)
        .copied()
        .ok_or_else(|| failure(ErrorKind::InvalidModule, pc))
}

#[inline]
fn normalize(value: u64, ty: GraphValueType) -> u64 {
    if ty.width() == 32 {
        value as u32 as u64
    } else {
        value
    }
}

#[inline]
fn signed(value: u64, width: u8) -> i64 {
    if width == 32 {
        value as u32 as i32 as i64
    } else {
        value as i64
    }
}

#[inline]
const fn runtime_type(ty: GraphValueType) -> ::polyasm::ValueType {
    match ty {
        GraphValueType::I32 => ::polyasm::ValueType::I32,
        GraphValueType::I64 => ::polyasm::ValueType::I64,
        GraphValueType::U32 => ::polyasm::ValueType::U32,
        GraphValueType::U64 => ::polyasm::ValueType::U64,
        GraphValueType::F32 => ::polyasm::ValueType::F32,
        GraphValueType::F64 => ::polyasm::ValueType::F64,
    }
}
