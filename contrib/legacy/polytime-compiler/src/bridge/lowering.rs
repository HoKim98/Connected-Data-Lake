extern crate alloc;

use alloc::{vec, vec::Vec};

use cranelift_codegen::{
    cursor::{Cursor, FuncCursor},
    ir::{
        AbiParam, AtomicRmwOp, Endianness as ClifEndianness, ExtFuncData,
        ExternalName, FuncRef, Function as ClifFunction, InstBuilder, MemFlags,
        Signature, StackSlot, StackSlotData, StackSlotKind, TrapCode,
        UserExternalName, Value, condcodes::IntCC, types,
    },
    isa::CallConv,
};

use crate::{
    bridge::{
        source::{AotSourceKind, aot_instruction_kind, aot_source_loc},
        value::{
            binary, clif_type, float_condition, immediate, int_condition, load,
            operand, register_stack_alignment, store, zero,
        },
    },
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, ByteOrder, Function, Instruction, MemoryAddress,
        MemoryWidth, Terminator, UnaryOperator, ValueType,
        for_each_atomic_rmw_operator,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum GuestMemory {
    Hidden,
    #[cfg(feature = "cranelift")]
    Omitted,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum MemoryEncoding {
    /// Preserve the source-visible order in canonical CLIF.
    Explicit,
    /// The supported native targets are little endian. Opposite-order
    /// accesses use a little-endian access plus `bswap`, because not every
    /// Cranelift ISA accepts big-endian load/store flags.
    #[cfg(feature = "cranelift")]
    NativeLittle,
}

impl MemoryEncoding {
    #[inline]
    const fn is_native_little(self) -> bool {
        match self {
            Self::Explicit => false,
            #[cfg(feature = "cranelift")]
            Self::NativeLittle => true,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ImportKey {
    Function(u32),
    Syscall(u16),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct ImportedFunction {
    key: ImportKey,
    reference: FuncRef,
}

pub(super) fn lower_graph(
    function: &Function,
    memory_pages: u32,
    call_conv: CallConv,
    guest_memory: GuestMemory,
    memory_encoding: MemoryEncoding,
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
    let imports =
        declare_imports(function, call_conv, guest_memory, &mut clif)?;

    let abi_entry = clif.dfg.make_block();
    let blocks: Vec<_> = (0..function.blocks.len())
        .map(|_| clif.dfg.make_block())
        .collect();
    let entry = blocks[function.entry.to_usize()];
    let param_types = clif
        .signature
        .params
        .iter()
        .map(|param| param.value_type)
        .collect::<Vec<_>>();
    for ty in param_types {
        clif.dfg.append_block_param(abi_entry, ty);
    }
    let slots: Vec<_> = function
        .registers
        .iter()
        .map(|&ty| {
            let bytes = u32::from(ty.width() / 8);
            clif.create_sized_stack_slot(StackSlotData::new(
                StackSlotKind::ExplicitSlot,
                bytes,
                register_stack_alignment(ty),
            ))
        })
        .collect();
    let ebpf_stack = uses_ebpf_stack(function).then(|| {
        clif.create_sized_stack_slot(StackSlotData::new(
            StackSlotKind::ExplicitSlot,
            512,
            3,
        ))
    });
    let mut order = vec![function.entry.to_usize()];
    order.extend(
        (0..function.blocks.len())
            .filter(|&block| block != function.entry.to_usize()),
    );
    {
        let mut cursor = FuncCursor::new(&mut clif);
        cursor.insert_block(abi_entry);
        for &block in &order {
            cursor.insert_block(blocks[block]);
        }
    }
    mark_cold_blocks(function, &blocks, &mut clif);
    {
        let params = clif.dfg.block_params(abi_entry).to_vec();
        let mut cursor = FuncCursor::new(&mut clif).at_bottom(abi_entry);
        let param_offset = usize::from(guest_memory == GuestMemory::Hidden);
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
        cursor.ins().jump(entry, &[]);
    }
    let shared_memory_base = if guest_memory == GuestMemory::Hidden {
        clif.dfg.block_params(abi_entry).first().copied()
    } else {
        None
    };
    let lowering = Lowering {
        ebpf_stack,
        function,
        imports: &imports,
        memory_base: shared_memory_base,
        memory_encoding,
        memory_pages,
        slots: &slots,
    };
    for block_index in order {
        let block = blocks[block_index];
        let mut cursor = FuncCursor::new(&mut clif).at_bottom(block);
        // The ABI prelude owns initialization and is never a graph branch
        // target. Guest entry back-edges therefore keep locals intact, while
        // its parameter is one fixed memory base that dominates the guest CFG.
        for (instruction_index, instruction) in
            function.blocks[block_index].instructions.iter().enumerate()
        {
            cursor.set_srcloc(aot_source_loc(
                aot_instruction_kind(instruction),
                block_index,
                instruction_index,
            )?);
            lower_instruction(&lowering, instruction, &mut cursor).map_err(
                |error| {
                    error
                        .at_block_index(block_index)
                        .at_instruction_index(instruction_index)
                },
            )?;
        }
        cursor.set_srcloc(aot_source_loc(
            AotSourceKind::Terminator,
            block_index,
            function.blocks[block_index].instructions.len(),
        )?);
        lower_terminator(
            function,
            &function.blocks[block_index].terminator,
            &blocks,
            &slots,
            &mut cursor,
        )
        .map_err(|error| error.at_block_index(block_index))?;
    }
    Ok(clif)
}

fn declare_imports(
    function: &Function,
    call_conv: CallConv,
    guest_memory: GuestMemory,
    clif: &mut ClifFunction,
) -> Result<Vec<ImportedFunction>> {
    let mut imports = Vec::new();
    for block in &function.blocks {
        for instruction in &block.instructions {
            let (key, params, returns, namespace, index) = match instruction {
                Instruction::Call {
                    function: callee, ..
                } => {
                    let signature =
                        function
                            .verified_call_signature(*callee)
                            .ok_or(Error::new(ErrorKind::InvalidSignature))?;
                    (
                        ImportKey::Function(*callee),
                        signature.params.clone(),
                        signature.returns.clone(),
                        0,
                        *callee,
                    )
                }
                Instruction::Syscall {
                    number,
                    args,
                    results,
                } => (
                    ImportKey::Syscall(*number),
                    register_types(function, args)?,
                    register_types(function, results)?,
                    1,
                    u32::from(*number),
                ),
                _ => continue,
            };
            if imports
                .iter()
                .any(|import: &ImportedFunction| import.key == key)
            {
                continue;
            }
            let mut signature = Signature::new(call_conv);
            if guest_memory == GuestMemory::Hidden {
                signature.params.push(AbiParam::new(types::I64));
            }
            signature
                .params
                .extend(params.iter().map(|&ty| AbiParam::new(clif_type(ty))));
            signature
                .returns
                .extend(returns.iter().map(|&ty| AbiParam::new(clif_type(ty))));
            let signature = clif.import_signature(signature);
            let name = clif.declare_imported_user_function(UserExternalName {
                namespace,
                index,
            });
            let reference = clif.import_function(ExtFuncData {
                name: ExternalName::user(name),
                signature,
                colocated: false,
                patchable: false,
            });
            imports.push(ImportedFunction { key, reference });
        }
    }
    Ok(imports)
}

fn register_types(
    function: &Function,
    registers: &[u16],
) -> Result<Vec<ValueType>> {
    registers
        .iter()
        .map(|&register| {
            function
                .registers
                .get(register.to_usize())
                .copied()
                .ok_or(Error::new(ErrorKind::InvalidRegister))
        })
        .collect()
}

fn mark_cold_blocks(
    function: &Function,
    blocks: &[::cranelift_codegen::ir::Block],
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
        hot[likely.to_usize()] = true;
        cold[unlikely.to_usize()] = true;
    }
    for (block, (&cold, hot)) in cold.iter().zip(hot).enumerate() {
        if cold && !hot && block != function.entry.to_usize() {
            clif.layout.set_cold(blocks[block]);
        }
    }
}

struct Lowering<'a> {
    ebpf_stack: Option<StackSlot>,
    function: &'a Function,
    imports: &'a [ImportedFunction],
    memory_base: Option<Value>,
    memory_encoding: MemoryEncoding,
    memory_pages: u32,
    slots: &'a [StackSlot],
}

impl Lowering<'_> {
    #[inline]
    const fn memory_flags(&self, order: ByteOrder) -> MemFlags {
        match self.memory_encoding {
            MemoryEncoding::Explicit => memory_flags(order),
            #[cfg(feature = "cranelift")]
            MemoryEncoding::NativeLittle => memory_flags(ByteOrder::Little),
        }
    }

    fn memory_value(
        &self,
        order: ByteOrder,
        ty: ValueType,
        value: Value,
        cursor: &mut FuncCursor<'_>,
    ) -> Value {
        if !self.memory_encoding.is_native_little()
            || order == ByteOrder::Little
        {
            return value;
        }
        let Some(integer_type) = (match ty.width() {
            32 => Some(types::I32),
            64 => Some(types::I64),
            _ => None,
        }) else {
            return value;
        };
        let bits = if ty.is_float() {
            cursor.ins().bitcast(integer_type, MemFlags::new(), value)
        } else {
            value
        };
        let swapped = cursor.ins().bswap(bits);
        if ty.is_float() {
            cursor
                .ins()
                .bitcast(clif_type(ty), MemFlags::new(), swapped)
        } else {
            swapped
        }
    }
}

fn lower_instruction(
    lowering: &Lowering<'_>,
    instruction: &Instruction,
    cursor: &mut FuncCursor<'_>,
) -> Result<()> {
    let function = lowering.function;
    let slots = lowering.slots;
    match instruction {
        Instruction::Nop => {
            cursor.ins().nop();
        }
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
            let value =
                match (operator, ty) {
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
                    (UnaryOperator::Reinterpret(order), _) => cursor
                        .ins()
                        .bitcast(clif_type(*ty), memory_flags(*order), src),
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
            order,
            ty,
            width,
            dst,
            address,
        } => {
            if width.bytes() != ty.width() / 8 {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let (address, offset) =
                guest_address(lowering, *width, *address, cursor)?;
            let value = cursor.ins().load(
                clif_type(*ty),
                lowering.memory_flags(*order),
                address,
                offset,
            );
            let value = lowering.memory_value(*order, *ty, value, cursor);
            store(*dst, value, slots, cursor);
        }
        Instruction::Store {
            order,
            width,
            address,
            src,
        } => {
            let ty = function.registers[src.to_usize()];
            if width.bytes() != ty.width() / 8 {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let (address, offset) =
                guest_address(lowering, *width, *address, cursor)?;
            let value = load(function, *src, slots, cursor);
            let value = lowering.memory_value(*order, ty, value, cursor);
            cursor.ins().store(
                lowering.memory_flags(*order),
                value,
                address,
                offset,
            );
        }
        Instruction::MemorySize { dst } => {
            let ty = function.registers[dst.to_usize()];
            let value = cursor
                .ins()
                .iconst(clif_type(ty), i64::from(lowering.memory_pages));
            store(*dst, value, slots, cursor);
        }
        Instruction::Atomic {
            order,
            operator,
            width,
            dst,
            address,
            src,
            expected,
        } => {
            let (address, offset) =
                guest_address(lowering, *width, *address, cursor)?;
            let address = if offset == 0 {
                address
            } else {
                cursor.ins().iadd_imm(address, i64::from(offset))
            };
            let value_type = integer_type_for_width(*width);
            let flags = memory_flags(*order);
            // A load names no source register, and a store leaves the previous
            // value behind instead of naming a destination register.
            let old = if *operator == AtomicOperator::Load {
                Some(cursor.ins().atomic_load(value_type, flags, address))
            } else {
                let source = narrow_integer(
                    load(function, *src, slots, cursor),
                    function.registers[src.to_usize()],
                    value_type,
                    cursor,
                )?;
                match operator {
                    AtomicOperator::CompareExchange => {
                        let expected = expected
                            .ok_or(Error::new(ErrorKind::InvalidSignature))?;
                        let expected = narrow_integer(
                            load(function, expected, slots, cursor),
                            function.registers[expected.to_usize()],
                            value_type,
                            cursor,
                        )?;
                        Some(
                            cursor
                                .ins()
                                .atomic_cas(flags, address, expected, source),
                        )
                    }
                    AtomicOperator::Store => {
                        cursor.ins().atomic_store(flags, source, address);
                        None
                    }
                    _ => Some(cursor.ins().atomic_rmw(
                        value_type,
                        flags,
                        atomic_operator(*operator)?,
                        address,
                        source,
                    )),
                }
            };
            if let Some(old) = old {
                let old = widen_integer(
                    old,
                    value_type,
                    function.registers[dst.to_usize()],
                    cursor,
                )?;
                store(*dst, old, slots, cursor);
            }
        }
        Instruction::Call {
            function: callee,
            args,
            results,
        } => {
            emit_import_call(
                lowering,
                ImportKey::Function(*callee),
                args,
                results,
                cursor,
            )?;
        }
        Instruction::Syscall {
            number,
            args,
            results,
        } => {
            emit_import_call(
                lowering,
                ImportKey::Syscall(*number),
                args,
                results,
                cursor,
            )?;
        }
        Instruction::MemoryGrow { .. } | Instruction::HeapAlloc { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    Ok(())
}

/// Returns Cranelift flags with a source-visible byte order.
#[inline]
pub(crate) const fn memory_flags(order: ByteOrder) -> MemFlags {
    let order = match order {
        ByteOrder::Little => ClifEndianness::Little,
        ByteOrder::Big => ClifEndianness::Big,
    };
    MemFlags::new().with_endianness(order)
}

fn emit_import_call(
    lowering: &Lowering<'_>,
    key: ImportKey,
    args: &[u16],
    results: &[u16],
    cursor: &mut FuncCursor<'_>,
) -> Result<()> {
    let reference = lowering
        .imports
        .iter()
        .find(|import| import.key == key)
        .map(|import| import.reference)
        .ok_or(Error::new(ErrorKind::InvalidSignature))?;
    let mut values = Vec::with_capacity(args.len() + 1);
    if let Some(memory_base) = lowering.memory_base {
        values.push(memory_base);
    }
    values.extend(args.iter().map(|&register| {
        load(lowering.function, register, lowering.slots, cursor)
    }));
    let call = cursor.ins().call(reference, &values);
    let returned = cursor.func.dfg.inst_results(call).to_vec();
    if returned.len() != results.len() {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    for (&register, value) in results.iter().zip(returned) {
        store(register, value, lowering.slots, cursor);
    }
    Ok(())
}

const fn integer_type_for_width(
    width: MemoryWidth,
) -> ::cranelift_codegen::ir::Type {
    match width {
        MemoryWidth::U8 => types::I8,
        MemoryWidth::U16 => types::I16,
        MemoryWidth::U32 => types::I32,
        MemoryWidth::U64 => types::I64,
    }
}

fn narrow_integer(
    value: Value,
    source: ValueType,
    target: ::cranelift_codegen::ir::Type,
    cursor: &mut FuncCursor<'_>,
) -> Result<Value> {
    if source.is_float() || source.width() < target.bits() as u8 {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    if source.width() == target.bits() as u8 {
        Ok(value)
    } else {
        Ok(cursor.ins().ireduce(target, value))
    }
}

fn widen_integer(
    value: Value,
    source: ::cranelift_codegen::ir::Type,
    target: ValueType,
    cursor: &mut FuncCursor<'_>,
) -> Result<Value> {
    if target.is_float() || target.width() < source.bits() as u8 {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    if target.width() == source.bits() as u8 {
        Ok(value)
    } else {
        Ok(cursor.ins().uextend(clif_type(target), value))
    }
}

macro_rules! lower_atomic_rmw_operator {
    ($($operator:ident => $rmw:ident),+ $(,)?) => {
        const fn atomic_operator(
            operator: AtomicOperator,
        ) -> Result<AtomicRmwOp> {
            match operator {
                $(AtomicOperator::$operator => Ok(AtomicRmwOp::$rmw),)+
                // Cranelift keeps compare-exchange, load and store outside the
                // read-modify-write opcode, so each is lowered separately.
                AtomicOperator::CompareExchange
                | AtomicOperator::Load
                | AtomicOperator::Store => {
                    Err(Error::new(ErrorKind::InvalidSignature))
                }
            }
        }
    };
}

for_each_atomic_rmw_operator!(lower_atomic_rmw_operator);

fn lower_terminator(
    function: &Function,
    terminator: &Terminator,
    blocks: &[::cranelift_codegen::ir::Block],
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
            cursor.ins().jump(blocks[target.to_usize()], &[]);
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
                blocks[when_true.to_usize()],
                &[],
                blocks[when_false.to_usize()],
                &[],
            );
        }
        Terminator::PortableFallback { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        Terminator::Unreachable => {
            cursor.ins().trap(TrapCode::unwrap_user(1));
        }
    }
    Ok(())
}

fn guest_address(
    lowering: &Lowering<'_>,
    width: MemoryWidth,
    address: MemoryAddress,
    cursor: &mut FuncCursor<'_>,
) -> Result<(Value, i32)> {
    let memory_len = u64::from(lowering.memory_pages)
        .checked_mul(::polyasm::PAGE_SIZE.to_u64())
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    match address {
        MemoryAddress::Fixed(address) => {
            let base = lowering
                .memory_base
                .ok_or(Error::new(ErrorKind::InvalidMemory))?;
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
            let memory_base = lowering
                .memory_base
                .ok_or(Error::new(ErrorKind::InvalidMemory))?;
            let value =
                load(lowering.function, register, lowering.slots, cursor);
            let value = match lowering.function.registers[register.to_usize()] {
                ValueType::I32 | ValueType::U32 => {
                    cursor.ins().uextend(types::I64, value)
                }
                ValueType::I64 | ValueType::U64 => value,
                ValueType::F32 | ValueType::F64 => {
                    return Err(Error::new(ErrorKind::InvalidMemory));
                }
            };
            if let Some(upper_bound) = upper_bound {
                if offset < 0 {
                    return Err(Error::new(ErrorKind::InvalidMemory));
                }
                u64::from(upper_bound.get())
                    .checked_add(u64::from(width.bytes()))
                    .filter(|&end| end <= memory_len)
                    .ok_or(Error::new(ErrorKind::InvalidMemory))?;
                return Ok((cursor.ins().iadd(memory_base, value), offset));
            }

            let trap = TrapCode::unwrap_user(2);
            let effective = if offset >= 0 {
                let offset = cursor.ins().iconst(types::I64, i64::from(offset));
                cursor.ins().uadd_overflow_trap(value, offset, trap)
            } else {
                let magnitude = i64::from(offset).unsigned_abs();
                let in_range = cursor.ins().icmp_imm(
                    IntCC::UnsignedGreaterThanOrEqual,
                    value,
                    magnitude.to_i64(),
                );
                cursor.ins().trapz(in_range, trap);
                cursor.ins().iadd_imm(value, i64::from(offset))
            };
            let bytes =
                cursor.ins().iconst(types::I64, i64::from(width.bytes()));
            let end = cursor.ins().uadd_overflow_trap(effective, bytes, trap);
            let in_bounds = cursor.ins().icmp_imm(
                IntCC::UnsignedLessThanOrEqual,
                end,
                memory_len.to_i64(),
            );
            cursor.ins().trapz(in_bounds, trap);
            Ok((cursor.ins().iadd(memory_base, effective), 0))
        }
        MemoryAddress::Stack(offset) => {
            let offset = i32::from(offset)
                .checked_add(512)
                .filter(|&offset| offset >= 0)
                .filter(|&offset| {
                    offset
                        .checked_add(i32::from(width.bytes()))
                        .is_some_and(|end| end <= 512)
                })
                .ok_or(Error::new(ErrorKind::InvalidMemory))?;
            let slot = lowering
                .ebpf_stack
                .ok_or(Error::new(ErrorKind::InvalidMemory))?;
            Ok((cursor.ins().stack_addr(types::I64, slot, offset), 0))
        }
    }
}

#[cfg(feature = "cranelift")]
pub(super) fn uses_guest_memory(function: &Function) -> bool {
    function.blocks.iter().any(|block| {
        block.instructions.iter().any(|instruction| {
            matches!(
                instruction,
                Instruction::Load { .. }
                    | Instruction::Store { .. }
                    | Instruction::Atomic { .. }
            )
        })
    })
}

fn uses_ebpf_stack(function: &Function) -> bool {
    function.blocks.iter().any(|block| {
        block.instructions.iter().any(|instruction| {
            matches!(
                instruction,
                Instruction::Load {
                    address: MemoryAddress::Stack(_),
                    ..
                } | Instruction::Store {
                    address: MemoryAddress::Stack(_),
                    ..
                } | Instruction::Atomic {
                    address: MemoryAddress::Stack(_),
                    ..
                }
            )
        })
    })
}
