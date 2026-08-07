extern crate alloc;

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use cranelift_codegen::{
    cursor::{Cursor, FuncCursor},
    ir::{
        AbiParam, Function as ClifFunction, InstBuilder, MemFlags, Signature,
        StackSlot, StackSlotData, StackSlotKind, TrapCode, Value,
        condcodes::{FloatCC, IntCC},
        immediates::{Ieee32, Ieee64},
        types,
    },
    isa::CallConv,
    settings, verify_function,
};

use crate::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    error::{Error, ErrorKind, Result},
    graph::{
        BinaryOperator, CompareOperator, Function, Immediate, Instruction,
        MemoryAddress, MemoryWidth, Operand, Terminator, UnaryOperator,
        ValueType,
    },
};

/// A Cranelift function whose graph and IR invariants have both been checked.
#[derive(Clone)]
pub struct ValidatedClif {
    function: ClifFunction,
    hidden_guest_memory: bool,
}

impl ValidatedClif {
    /// Returns the verified Cranelift IR.
    #[inline]
    pub const fn function(&self) -> &ClifFunction {
        &self.function
    }

    /// Returns whether parameter zero is the hidden guest-memory base.
    #[inline]
    pub const fn has_hidden_guest_memory(&self) -> bool {
        self.hidden_guest_memory
    }

    /// Returns the canonical CLIF text used for diagnostics and
    /// reproducibility.
    #[inline]
    pub fn text(&self) -> String {
        self.function.to_string()
    }

    pub(crate) fn into_function(self) -> ClifFunction {
        self.function
    }
}

/// Normalized graph to verified Cranelift IR bridge.
#[derive(Copy, Clone, Debug, Default)]
pub struct CraneliftBridge;

impl CraneliftBridge {
    /// Lowers architecture-neutral CLIF for textual target bridges.
    pub fn lower(
        &self,
        function: &Function,
        memory_pages: u32,
    ) -> Result<ValidatedClif> {
        let report = FunctionAnalyzer.analyze_with_memory(
            function,
            AnalysisHints::default(),
            memory_pages,
        )?;
        if !report.proves(Capability::LlvmBridge) {
            return Err(Error::new(ErrorKind::TargetIneligible));
        }
        validate_llvm_eligibility(function)?;
        let flags = settings::Flags::new(settings::builder());
        let function = lower_graph(
            function,
            memory_pages,
            CallConv::SystemV,
            GuestMemory::Hidden,
        )?;
        verify_function(&function, &flags)
            .map_err(|_| Error::new(ErrorKind::NativeCompilation))?;
        Ok(ValidatedClif {
            function,
            hidden_guest_memory: true,
        })
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum GuestMemory {
    Hidden,
    Omitted,
}

pub(crate) fn lower_native(
    function: &Function,
    memory_pages: u32,
    call_conv: CallConv,
) -> Result<ValidatedClif> {
    let hidden_guest_memory = uses_guest_memory(function);
    let memory = if hidden_guest_memory {
        GuestMemory::Hidden
    } else {
        GuestMemory::Omitted
    };
    Ok(ValidatedClif {
        function: lower_graph(function, memory_pages, call_conv, memory)?,
        hidden_guest_memory,
    })
}

fn lower_graph(
    function: &Function,
    memory_pages: u32,
    call_conv: CallConv,
    guest_memory: GuestMemory,
) -> Result<ClifFunction> {
    if memory_pages == 0 {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let mut clif = ClifFunction::new();
    clif.signature = Signature::new(call_conv);
    if guest_memory == GuestMemory::Hidden {
        clif.signature.params.push(AbiParam::new(types::I64));
    }
    for &ty in &function.signature.params {
        clif.signature.params.push(AbiParam::new(clif_type(ty)));
    }
    for &ty in &function.signature.returns {
        clif.signature.returns.push(AbiParam::new(clif_type(ty)));
    }

    let blocks: Vec<_> = (0..function.blocks.len())
        .map(|_| clif.dfg.make_block())
        .collect();
    let entry = blocks[function.entry as usize];
    let param_types = clif
        .signature
        .params
        .iter()
        .map(|param| param.value_type)
        .collect::<Vec<_>>();
    for ty in param_types {
        clif.dfg.append_block_param(entry, ty);
    }
    let slots: Vec<_> = function
        .registers
        .iter()
        .map(|&ty| {
            let bytes = u32::from(ty.width() / 8);
            clif.create_sized_stack_slot(StackSlotData::new(
                StackSlotKind::ExplicitSlot,
                bytes,
                bytes.ilog2() as u8,
            ))
        })
        .collect();
    let mut order = vec![function.entry as usize];
    order.extend(
        (0..function.blocks.len())
            .filter(|&block| block != function.entry as usize),
    );
    {
        let mut cursor = FuncCursor::new(&mut clif);
        for &block in &order {
            cursor.insert_block(blocks[block]);
        }
    }
    mark_cold_blocks(function, &blocks, &mut clif);
    for block_index in order {
        let block = blocks[block_index];
        let params = if block == entry {
            clif.dfg.block_params(entry).to_vec()
        } else {
            Vec::new()
        };
        let memory_base = if guest_memory == GuestMemory::Hidden {
            params.first().copied()
        } else {
            None
        };
        let param_offset = usize::from(memory_base.is_some());
        let mut cursor = FuncCursor::new(&mut clif).at_bottom(block);
        if block == entry {
            for (index, &value) in params
                .iter()
                .skip(param_offset)
                .take(function.signature.params.len())
                .enumerate()
            {
                cursor.ins().stack_store(value, slots[index], 0);
            }
            for (index, &ty) in function
                .registers
                .iter()
                .enumerate()
                .skip(function.signature.params.len())
            {
                let value = zero(ty, &mut cursor);
                cursor.ins().stack_store(value, slots[index], 0);
            }
        }
        for (instruction_index, instruction) in
            function.blocks[block_index].instructions.iter().enumerate()
        {
            lower_instruction(
                function,
                memory_pages,
                memory_base,
                instruction,
                &slots,
                &mut cursor,
            )
            .map_err(|error| {
                error
                    .at_block(block_index as u32)
                    .at_instruction(instruction_index as u32)
            })?;
        }
        lower_terminator(
            function,
            &function.blocks[block_index].terminator,
            &blocks,
            &slots,
            &mut cursor,
        )
        .map_err(|error| error.at_block(block_index as u32))?;
    }
    Ok(clif)
}

fn mark_cold_blocks(
    function: &Function,
    blocks: &[cranelift_codegen::ir::Block],
    clif: &mut ClifFunction,
) {
    let mut cold = vec![false; blocks.len()];
    let mut hot = vec![false; blocks.len()];
    for block in &function.blocks {
        let (
            Some(likelihood),
            Terminator::Branch {
                when_true,
                when_false,
                ..
            },
        ) = (block.branch_likelihood, &block.terminator)
        else {
            continue;
        };
        let (likely, unlikely) = if likelihood.predicts_true() {
            (*when_true, *when_false)
        } else {
            (*when_false, *when_true)
        };
        hot[likely as usize] = true;
        cold[unlikely as usize] = true;
    }
    for (block, (&cold, hot)) in cold.iter().zip(hot).enumerate() {
        if cold && !hot && block != function.entry as usize {
            clif.layout.set_cold(blocks[block]);
        }
    }
}

fn lower_instruction(
    function: &Function,
    memory_pages: u32,
    memory_base: Option<Value>,
    instruction: &Instruction,
    slots: &[StackSlot],
    cursor: &mut FuncCursor<'_>,
) -> Result<()> {
    match instruction {
        Instruction::Nop => {}
        Instruction::Const { dst, value } => {
            let value = immediate(*value, cursor);
            store(*dst, value, slots, cursor);
        }
        Instruction::Move { dst, src } => {
            let value = load(function, *src, slots, cursor);
            store(*dst, value, slots, cursor);
        }
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            let src = load(function, *src, slots, cursor);
            let value = match (operator, ty) {
                (
                    UnaryOperator::Not,
                    ValueType::I32
                    | ValueType::I64
                    | ValueType::U32
                    | ValueType::U64,
                ) => cursor.ins().bnot(src),
                (
                    UnaryOperator::Neg,
                    ValueType::I32
                    | ValueType::I64
                    | ValueType::U32
                    | ValueType::U64,
                ) => cursor.ins().ineg(src),
                (UnaryOperator::Neg, ValueType::F32 | ValueType::F64) => {
                    cursor.ins().fneg(src)
                }
                _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
            };
            store(*dst, value, slots, cursor);
        }
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            let lhs = operand(function, *lhs, slots, cursor);
            let rhs = operand(function, *rhs, slots, cursor);
            let value = binary(*operator, *ty, lhs, rhs, cursor)?;
            store(*dst, value, slots, cursor);
        }
        Instruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            let lhs = operand(function, *lhs, slots, cursor);
            let rhs = operand(function, *rhs, slots, cursor);
            let predicate = if ty.is_float() {
                cursor.ins().fcmp(float_condition(*operator), lhs, rhs)
            } else {
                cursor.ins().icmp(int_condition(*operator), lhs, rhs)
            };
            let value = cursor.ins().uextend(types::I32, predicate);
            store(*dst, value, slots, cursor);
        }
        Instruction::Select {
            dst,
            condition,
            when_true,
            when_false,
            ..
        } => {
            let condition = load(function, *condition, slots, cursor);
            let condition =
                cursor.ins().icmp_imm(IntCC::NotEqual, condition, 0);
            let when_true = load(function, *when_true, slots, cursor);
            let when_false = load(function, *when_false, slots, cursor);
            let value = cursor.ins().select(condition, when_true, when_false);
            store(*dst, value, slots, cursor);
        }
        Instruction::Load {
            ty,
            width,
            dst,
            address,
        } => {
            if width.bytes() != ty.width() / 8 {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let (address, offset) = guest_address(
                function,
                memory_pages,
                memory_base,
                *width,
                *address,
                slots,
                cursor,
            )?;
            let value = cursor.ins().load(
                clif_type(*ty),
                MemFlags::new(),
                address,
                offset,
            );
            store(*dst, value, slots, cursor);
        }
        Instruction::Store {
            width,
            address,
            src,
        } => {
            let ty = function.registers[*src as usize];
            if width.bytes() != ty.width() / 8 {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let (address, offset) = guest_address(
                function,
                memory_pages,
                memory_base,
                *width,
                *address,
                slots,
                cursor,
            )?;
            let value = load(function, *src, slots, cursor);
            cursor.ins().store(MemFlags::new(), value, address, offset);
        }
        Instruction::MemorySize { dst } => {
            let ty = function.registers[*dst as usize];
            let value =
                cursor.ins().iconst(clif_type(ty), i64::from(memory_pages));
            store(*dst, value, slots, cursor);
        }
        Instruction::Atomic { .. }
        | Instruction::Call { .. }
        | Instruction::Syscall { .. }
        | Instruction::MemoryGrow { .. }
        | Instruction::HeapAlloc { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    Ok(())
}

fn lower_terminator(
    function: &Function,
    terminator: &Terminator,
    blocks: &[cranelift_codegen::ir::Block],
    slots: &[StackSlot],
    cursor: &mut FuncCursor<'_>,
) -> Result<()> {
    match terminator {
        Terminator::Return(registers) => {
            let values: Vec<_> = registers
                .iter()
                .map(|&register| load(function, register, slots, cursor))
                .collect();
            cursor.ins().return_(&values);
        }
        Terminator::Jump(target) => {
            cursor.ins().jump(blocks[*target as usize], &[]);
        }
        Terminator::Branch {
            condition,
            when_true,
            when_false,
        } => {
            let condition = load(function, *condition, slots, cursor);
            let condition =
                cursor.ins().icmp_imm(IntCC::NotEqual, condition, 0);
            cursor.ins().brif(
                condition,
                blocks[*when_true as usize],
                &[],
                blocks[*when_false as usize],
                &[],
            );
        }
        Terminator::Unreachable => {
            cursor.ins().trap(TrapCode::unwrap_user(1));
        }
    }
    Ok(())
}

fn guest_address(
    function: &Function,
    memory_pages: u32,
    memory_base: Option<Value>,
    width: MemoryWidth,
    address: MemoryAddress,
    slots: &[StackSlot],
    cursor: &mut FuncCursor<'_>,
) -> Result<(Value, i32)> {
    let base = memory_base.ok_or(Error::new(ErrorKind::InvalidMemory))?;
    let memory_len = u64::from(memory_pages)
        .checked_mul(polyasm::PAGE_SIZE as u64)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    match address {
        MemoryAddress::Fixed(address) => {
            u64::from(address)
                .checked_add(u64::from(width.bytes()))
                .filter(|&end| end <= memory_len)
                .ok_or(Error::new(ErrorKind::InvalidMemory))?;
            Ok((cursor.ins().iadd_imm(base, i64::from(address)), 0))
        }
        MemoryAddress::Register {
            base: register,
            offset,
            upper_bound,
        } => {
            if offset < 0 {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            let upper_bound =
                upper_bound.ok_or(Error::new(ErrorKind::InvalidMemory))?;
            u64::from(upper_bound.get())
                .checked_add(u64::from(width.bytes()))
                .filter(|&end| end <= memory_len)
                .ok_or(Error::new(ErrorKind::InvalidMemory))?;
            let value = load(function, register, slots, cursor);
            let value = match function.registers[register as usize] {
                ValueType::I32 | ValueType::U32 => {
                    cursor.ins().uextend(types::I64, value)
                }
                ValueType::I64 | ValueType::U64 => value,
                ValueType::F32 | ValueType::F64 => {
                    return Err(Error::new(ErrorKind::InvalidMemory));
                }
            };
            Ok((cursor.ins().iadd(base, value), offset))
        }
        MemoryAddress::Stack(_) => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}

fn uses_guest_memory(function: &Function) -> bool {
    function.blocks.iter().any(|block| {
        block.instructions.iter().any(|instruction| {
            matches!(
                instruction,
                Instruction::Load { .. } | Instruction::Store { .. }
            )
        })
    })
}

pub(crate) fn validate_llvm_eligibility(function: &Function) -> Result<()> {
    for (block_index, block) in function.blocks.iter().enumerate() {
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            let Instruction::Binary {
                operator, ty, rhs, ..
            } = instruction
            else {
                continue;
            };
            if ty.is_float()
                || !matches!(
                    operator,
                    BinaryOperator::DivSigned
                        | BinaryOperator::DivUnsigned
                        | BinaryOperator::RemSigned
                        | BinaryOperator::RemUnsigned
                )
            {
                continue;
            }
            let valid = match rhs {
                Operand::Immediate(Immediate::I32(value)) => {
                    *value != 0
                        && (!matches!(
                            operator,
                            BinaryOperator::DivSigned
                                | BinaryOperator::RemSigned
                        ) || *value != -1)
                }
                Operand::Immediate(Immediate::I64(value)) => {
                    *value != 0
                        && (!matches!(
                            operator,
                            BinaryOperator::DivSigned
                                | BinaryOperator::RemSigned
                        ) || *value != -1)
                }
                Operand::Immediate(Immediate::U32(value)) => *value != 0,
                Operand::Immediate(Immediate::U64(value)) => *value != 0,
                Operand::Immediate(Immediate::F32(_) | Immediate::F64(_))
                | Operand::Register(_) => false,
            };
            if !valid {
                return Err(Error::new(ErrorKind::InvalidImmediate)
                    .at_block(block_index as u32)
                    .at_instruction(instruction_index as u32));
            }
        }
    }
    Ok(())
}

fn load(
    function: &Function,
    register: u16,
    slots: &[StackSlot],
    cursor: &mut FuncCursor<'_>,
) -> Value {
    cursor.ins().stack_load(
        clif_type(function.registers[register as usize]),
        slots[register as usize],
        0,
    )
}

fn store(
    register: u16,
    value: Value,
    slots: &[StackSlot],
    cursor: &mut FuncCursor<'_>,
) {
    cursor.ins().stack_store(value, slots[register as usize], 0);
}

fn operand(
    function: &Function,
    operand: Operand,
    slots: &[StackSlot],
    cursor: &mut FuncCursor<'_>,
) -> Value {
    match operand {
        Operand::Register(register) => load(function, register, slots, cursor),
        Operand::Immediate(value) => immediate(value, cursor),
    }
}

fn immediate(value: Immediate, cursor: &mut FuncCursor<'_>) -> Value {
    match value {
        Immediate::I32(value) => {
            cursor.ins().iconst(types::I32, i64::from(value))
        }
        Immediate::I64(value) => cursor.ins().iconst(types::I64, value),
        Immediate::U32(value) => {
            cursor.ins().iconst(types::I32, i64::from(value))
        }
        Immediate::U64(value) => cursor.ins().iconst(types::I64, value as i64),
        Immediate::F32(value) => {
            cursor.ins().f32const(Ieee32::with_bits(value))
        }
        Immediate::F64(value) => {
            cursor.ins().f64const(Ieee64::with_bits(value))
        }
    }
}

fn zero(ty: ValueType, cursor: &mut FuncCursor<'_>) -> Value {
    match ty {
        ValueType::I32 | ValueType::U32 => cursor.ins().iconst(types::I32, 0),
        ValueType::I64 | ValueType::U64 => cursor.ins().iconst(types::I64, 0),
        ValueType::F32 => cursor.ins().f32const(Ieee32::with_bits(0)),
        ValueType::F64 => cursor.ins().f64const(Ieee64::with_bits(0)),
    }
}

fn binary(
    operator: BinaryOperator,
    ty: ValueType,
    lhs: Value,
    rhs: Value,
    cursor: &mut FuncCursor<'_>,
) -> Result<Value> {
    use BinaryOperator as B;
    if ty.is_float() {
        return Ok(match operator {
            B::Add => cursor.ins().fadd(lhs, rhs),
            B::Sub => cursor.ins().fsub(lhs, rhs),
            B::Mul => cursor.ins().fmul(lhs, rhs),
            B::DivSigned => cursor.ins().fdiv(lhs, rhs),
            _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
        });
    }
    Ok(match operator {
        B::Add => cursor.ins().iadd(lhs, rhs),
        B::Sub => cursor.ins().isub(lhs, rhs),
        B::Mul => cursor.ins().imul(lhs, rhs),
        B::DivSigned => cursor.ins().sdiv(lhs, rhs),
        B::DivUnsigned => cursor.ins().udiv(lhs, rhs),
        B::RemSigned => cursor.ins().srem(lhs, rhs),
        B::RemUnsigned => cursor.ins().urem(lhs, rhs),
        B::And => cursor.ins().band(lhs, rhs),
        B::Or => cursor.ins().bor(lhs, rhs),
        B::Xor => cursor.ins().bxor(lhs, rhs),
        B::ShiftLeft => cursor.ins().ishl(lhs, rhs),
        B::ShiftRightSigned => cursor.ins().sshr(lhs, rhs),
        B::ShiftRightUnsigned => cursor.ins().ushr(lhs, rhs),
    })
}

macro_rules! comparison_conditions {
    ($($operator:ident => $integer:ident, $float:ident),+ $(,)?) => {
        fn int_condition(operator: CompareOperator) -> IntCC {
            match operator {
                $(CompareOperator::$operator => IntCC::$integer),+
            }
        }

        fn float_condition(operator: CompareOperator) -> FloatCC {
            match operator {
                $(CompareOperator::$operator => FloatCC::$float),+
            }
        }
    };
}

comparison_conditions! {
    Equal => Equal, Equal,
    NotEqual => NotEqual, NotEqual,
    LessSigned => SignedLessThan, LessThan,
    LessUnsigned => UnsignedLessThan, LessThan,
    LessOrEqualSigned => SignedLessThanOrEqual, LessThanOrEqual,
    LessOrEqualUnsigned => UnsignedLessThanOrEqual, LessThanOrEqual,
    GreaterSigned => SignedGreaterThan, GreaterThan,
    GreaterUnsigned => UnsignedGreaterThan, GreaterThan,
    GreaterOrEqualSigned => SignedGreaterThanOrEqual, GreaterThanOrEqual,
    GreaterOrEqualUnsigned => UnsignedGreaterThanOrEqual, GreaterThanOrEqual,
}

fn clif_type(ty: ValueType) -> cranelift_codegen::ir::Type {
    match ty {
        ValueType::I32 | ValueType::U32 => types::I32,
        ValueType::I64 | ValueType::U64 => types::I64,
        ValueType::F32 => types::F32,
        ValueType::F64 => types::F64,
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::CraneliftBridge;
    use crate::{
        capability::{AnalysisHints, Capability, FunctionAnalyzer},
        graph::{
            BasicBlock, BinaryOperator, Function, Instruction, Operand,
            Signature, Terminator, ValueType,
        },
        target::Target,
    };

    #[test]
    fn portable_clif_has_hidden_memory_and_is_deterministic() {
        let mut function = Function::new(
            "add",
            Signature {
                params: vec![ValueType::I64],
                returns: vec![ValueType::I64],
            },
        );
        function.registers.push(ValueType::I64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::Add,
                ty: ValueType::I64,
                dst: 1,
                lhs: Operand::Register(0),
                rhs: Operand::Immediate(crate::graph::Immediate::I64(1)),
            }],
            Terminator::Return(vec![1]),
        ));
        let report = FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap();
        assert!(report.proves(Capability::LlvmBridge));
        assert!(report.supports_target(&Target::LlvmBridge));
        let first = CraneliftBridge.lower(&function, 1).unwrap();
        let second = CraneliftBridge.lower(&function, 1).unwrap();
        assert!(first.has_hidden_guest_memory());
        assert_eq!(first.text(), second.text());
        assert!(first.text().contains("(i64, i64) -> i64"));
    }

    #[test]
    fn rejects_llvm_poison_divisors() {
        let mut function = Function::new(
            "divide",
            Signature {
                params: vec![ValueType::I64, ValueType::I64],
                returns: vec![ValueType::I64],
            },
        );
        function.registers.push(ValueType::I64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::DivSigned,
                ty: ValueType::I64,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            }],
            Terminator::Return(vec![2]),
        ));
        let report = FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap();
        assert!(report.proves(Capability::Native));
        assert!(!report.proves(Capability::LlvmBridge));
        assert!(!report.supports_target(&Target::LlvmBridge));
        assert!(CraneliftBridge.lower(&function, 1).is_err());
    }
}
