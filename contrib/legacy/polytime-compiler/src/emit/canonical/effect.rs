extern crate alloc;

use alloc::{vec, vec::Vec};

use cranelift_codegen::{
    entity::EntityRef,
    ir::{
        AtomicRmwOp, Function as ClifFunction, Inst, InstructionData, MemFlags,
        Opcode, Value, ValueDef, types,
    },
};

use crate::{
    bridge::{AotSourceKind, memory_flags},
    emit::canonical::value::{decode_load, decode_store, register_ty},
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, ByteOrder, Function, Instruction, MemoryAddress,
        MemoryUpperBound, MemoryWidth, ValueType, for_each_atomic_rmw_operator,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

macro_rules! claim_group_value {
    ($clif:expr, $value:expr, $group:expr, $used:expr, $error:ident) => {{
        let ValueDef::Result(inst, 0) = $clif.dfg.value_def($value) else {
            return Err(Error::new(ErrorKind::$error));
        };
        ensure_group_inst($group, inst)?;
        mark($used, inst);
        inst
    }};
}

pub(super) fn decode_effect(
    annotations: &Function,
    clif: &ClifFunction,
    kind: AotSourceKind,
    block: u32,
    index: u32,
    group: &[Inst],
    registers: &[ValueType],
) -> Result<Instruction> {
    match kind {
        AotSourceKind::Call | AotSourceKind::Syscall => {
            decode_call(clif, kind, group)
        }
        AotSourceKind::Load | AotSourceKind::Store => decode_memory(
            annotations,
            clif,
            kind,
            block,
            index,
            group,
            registers,
        ),
        AotSourceKind::Atomic => {
            decode_atomic(annotations, clif, block, index, group, registers)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
    }
}

fn decode_call(
    clif: &ClifFunction,
    kind: AotSourceKind,
    group: &[Inst],
) -> Result<Instruction> {
    let call_index = group
        .iter()
        .position(|&inst| clif.dfg.insts[inst].opcode() == Opcode::Call)
        .ok_or(Error::new(ErrorKind::UnsupportedOpcode))?;
    if group[call_index + 1..]
        .iter()
        .any(|&inst| clif.dfg.insts[inst].opcode() != Opcode::StackStore)
    {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    }
    let call = group[call_index];
    let InstructionData::Call {
        opcode: Opcode::Call,
        args,
        func_ref,
    } = &clif.dfg.insts[call]
    else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let values = args.as_slice(&clif.dfg.value_lists);
    let inputs = &group[..call_index];
    let hidden = values
        .len()
        .checked_sub(inputs.len())
        .filter(|&hidden| hidden == 1)
        .ok_or(Error::new(ErrorKind::InvalidSignature))?;
    let mut registers = Vec::with_capacity(inputs.len());
    for (&inst, &value) in inputs.iter().zip(&values[hidden..]) {
        if clif.dfg.value_def(value) != ValueDef::Result(inst, 0) {
            return Err(Error::new(ErrorKind::InvalidRegister));
        }
        registers.push(decode_load(clif, inst)?);
    }
    let returned = clif.dfg.inst_results(call);
    let stores = &group[call_index + 1..];
    if returned.len() != stores.len() {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    let mut results = Vec::with_capacity(stores.len());
    for (result, &store) in returned.iter().zip(stores) {
        let (register, value) = decode_store(clif, store)?;
        if value != *result {
            return Err(Error::new(ErrorKind::InvalidRegister));
        }
        results.push(register);
    }
    let external = &clif.dfg.ext_funcs[*func_ref];
    let ::cranelift_codegen::ir::ExternalName::User(name) = external.name
    else {
        return Err(Error::new(ErrorKind::InvalidSignature));
    };
    let name = &clif.params.user_named_funcs()[name];
    match (kind, name.namespace) {
        (AotSourceKind::Call, 0) => Ok(Instruction::Call {
            function: name.index,
            args: registers,
            results,
        }),
        (AotSourceKind::Syscall, 1) => Ok(Instruction::Syscall {
            number: u16::try_from(name.index)
                .map_err(|_| Error::new(ErrorKind::InvalidImmediate))?,
            args: registers,
            results,
        }),
        _ => Err(Error::new(ErrorKind::InvalidSignature)),
    }
}

fn decode_memory(
    annotations: &Function,
    clif: &ClifFunction,
    kind: AotSourceKind,
    block: u32,
    index: u32,
    group: &[Inst],
    registers: &[ValueType],
) -> Result<Instruction> {
    let memory = group
        .iter()
        .copied()
        .find(|&inst| {
            clif.dfg.insts[inst].opcode()
                == if kind == AotSourceKind::Load {
                    Opcode::Load
                } else {
                    Opcode::Store
                }
        })
        .ok_or(Error::new(ErrorKind::UnsupportedOpcode))?;
    let proof = memory_proof(annotations, block, index);
    let mut used = Vec::new();
    mark(&mut used, memory);
    let instruction = match clif.dfg.insts[memory] {
        InstructionData::Load {
            opcode: Opcode::Load,
            arg,
            flags,
            offset,
        } if kind == AotSourceKind::Load => {
            let order = byte_order(flags)?;
            let store = group
                .last()
                .copied()
                .ok_or(Error::new(ErrorKind::UnsupportedOpcode))?;
            let (dst, value) = decode_store(clif, store)?;
            if clif.dfg.value_def(value) != ValueDef::Result(memory, 0) {
                return Err(Error::new(ErrorKind::InvalidRegister));
            }
            mark(&mut used, store);
            let ty = register_ty(registers, dst)?;
            let width = memory_width(clif.dfg.value_type(value))?;
            if width.bytes() != ty.width() / 8 {
                return Err(Error::new(ErrorKind::InvalidSignature));
            }
            Instruction::Load {
                order,
                ty,
                width,
                dst,
                address: decode_memory_address(
                    clif,
                    arg,
                    i32::from(offset),
                    proof,
                    registers.len(),
                    group,
                    &mut used,
                )?,
            }
        }
        InstructionData::Store {
            opcode: Opcode::Store,
            args,
            flags,
            offset,
        } if kind == AotSourceKind::Store => {
            let order = byte_order(flags)?;
            let src = decode_register_value(clif, args[0], group, &mut used)?;
            let width = memory_width(clif.dfg.value_type(args[0]))?;
            if width.bytes() != register_ty(registers, src)?.width() / 8 {
                return Err(Error::new(ErrorKind::InvalidSignature));
            }
            Instruction::Store {
                order,
                width,
                address: decode_memory_address(
                    clif,
                    args[1],
                    i32::from(offset),
                    proof,
                    registers.len(),
                    group,
                    &mut used,
                )?,
                src,
            }
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
    };
    mark_memory_guards(clif, group, &mut used)?;
    require_all_used(group, &used)?;
    Ok(instruction)
}

fn decode_atomic(
    annotations: &Function,
    clif: &ClifFunction,
    block: u32,
    index: u32,
    group: &[Inst],
    registers: &[ValueType],
) -> Result<Instruction> {
    let atomic = group
        .iter()
        .copied()
        .find(|&inst| {
            matches!(
                clif.dfg.insts[inst].opcode(),
                Opcode::AtomicCas
                    | Opcode::AtomicLoad
                    | Opcode::AtomicRmw
                    | Opcode::AtomicStore
            )
        })
        .ok_or(Error::new(ErrorKind::UnsupportedOpcode))?;
    let mut used = vec![atomic];
    let proof = memory_proof(annotations, block, index);
    let (order, operator, address, source, expected) =
        match clif.dfg.insts[atomic] {
            InstructionData::AtomicRmw {
                opcode: Opcode::AtomicRmw,
                args,
                flags,
                op,
            } => (
                byte_order(flags)?,
                atomic_operator(op)?,
                args[0],
                Some(args[1]),
                None,
            ),
            InstructionData::AtomicCas {
                opcode: Opcode::AtomicCas,
                args,
                flags,
            } => (
                byte_order(flags)?,
                AtomicOperator::CompareExchange,
                args[0],
                Some(args[2]),
                Some(args[1]),
            ),
            InstructionData::LoadNoOffset {
                opcode: Opcode::AtomicLoad,
                arg,
                flags,
            } => (byte_order(flags)?, AtomicOperator::Load, arg, None, None),
            InstructionData::StoreNoOffset {
                opcode: Opcode::AtomicStore,
                args,
                flags,
            } => (
                byte_order(flags)?,
                AtomicOperator::Store,
                args[1],
                Some(args[0]),
                None,
            ),
            _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
        };
    let src = match source {
        Some(value) => decode_register_value(clif, value, group, &mut used)?,
        None => ::polyasm::UNUSED_REGISTER,
    };
    let expected = expected
        .map(|value| decode_register_value(clif, value, group, &mut used))
        .transpose()?;
    // A store leaves no result to spill, so only the reading operators close
    // the group with the stack store naming the destination register.
    let (dst, width) = if operator.defines_destination() {
        let store = group
            .last()
            .copied()
            .ok_or(Error::new(ErrorKind::UnsupportedOpcode))?;
        let (dst, stored) = decode_store(clif, store)?;
        let result = clif
            .dfg
            .inst_results(atomic)
            .first()
            .copied()
            .ok_or(Error::new(ErrorKind::InvalidSignature))?;
        if stored != result {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        mark(&mut used, store);
        (dst, memory_width(clif.dfg.value_type(result))?)
    } else {
        let stored = source.ok_or(Error::new(ErrorKind::InvalidSignature))?;
        (
            ::polyasm::UNUSED_REGISTER,
            memory_width(clif.dfg.value_type(stored))?,
        )
    };
    let ty = register_ty(
        registers,
        if operator.defines_destination() {
            dst
        } else {
            src
        },
    )?;
    if width.bytes() != ty.width() / 8
        || (operator.reads_source() && register_ty(registers, src)? != ty)
        || expected.is_some_and(|register| {
            register_ty(registers, register).ok() != Some(ty)
        })
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    let address = decode_memory_address(
        clif,
        address,
        0,
        proof,
        registers.len(),
        group,
        &mut used,
    )?;
    mark_memory_guards(clif, group, &mut used)?;
    require_all_used(group, &used)?;
    Ok(Instruction::Atomic {
        order,
        operator,
        width,
        dst,
        address,
        src,
        expected,
    })
}

pub(super) fn byte_order(flags: MemFlags) -> Result<ByteOrder> {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        if flags == memory_flags(order) {
            return Ok(order);
        }
    }
    Err(Error::new(ErrorKind::UnsupportedOpcode))
}

fn decode_memory_address(
    clif: &ClifFunction,
    value: Value,
    offset: i32,
    proof: Option<MemoryUpperBound>,
    register_count: usize,
    group: &[Inst],
    used: &mut Vec<Inst>,
) -> Result<MemoryAddress> {
    let inst = claim_group_value!(clif, value, group, used, InvalidMemory);
    match clif.dfg.insts[inst] {
        InstructionData::StackLoad {
            opcode: Opcode::StackAddr,
            stack_slot,
            offset: stack_offset,
        } if stack_slot.index() >= register_count && proof.is_none() => {
            let offset = i32::from(stack_offset)
                .checked_add(offset)
                .and_then(|offset| offset.checked_sub(512))
                .and_then(|offset| i16::try_from(offset).ok())
                .ok_or(Error::new(ErrorKind::InvalidMemory))?;
            Ok(MemoryAddress::Stack(offset))
        }
        InstructionData::BinaryImm64 {
            opcode: Opcode::IaddImm,
            arg,
            imm,
        } => {
            let immediate = i32::try_from(imm.bits())
                .map_err(|_| Error::new(ErrorKind::InvalidMemory))?;
            if hidden_memory_base(clif, arg) {
                if proof.is_some() {
                    return Err(Error::new(ErrorKind::InvalidMemory));
                }
                return u32::try_from(immediate)
                    .ok()
                    .and_then(|base| base.checked_add_signed(offset))
                    .map(MemoryAddress::Fixed)
                    .ok_or(Error::new(ErrorKind::InvalidMemory));
            }
            let address = decode_memory_address(
                clif,
                arg,
                0,
                proof,
                register_count,
                group,
                used,
            )?;
            add_address_offset(address, immediate, offset)
        }
        InstructionData::Binary {
            opcode: Opcode::Iadd,
            args,
        } => {
            let index = if hidden_memory_base(clif, args[0]) {
                args[1]
            } else if hidden_memory_base(clif, args[1]) {
                args[0]
            } else {
                return Err(Error::new(ErrorKind::InvalidMemory));
            };
            let (base, dynamic_offset, guarded) =
                decode_dynamic_index(clif, index, group, used)?;
            if guarded == proof.is_some() {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            Ok(MemoryAddress::Register {
                base,
                offset: dynamic_offset
                    .checked_add(offset)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
                upper_bound: proof,
            })
        }
        _ => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}

fn decode_dynamic_index(
    clif: &ClifFunction,
    value: Value,
    group: &[Inst],
    used: &mut Vec<Inst>,
) -> Result<(u16, i32, bool)> {
    let inst = claim_group_value!(clif, value, group, used, InvalidMemory);
    match clif.dfg.insts[inst] {
        InstructionData::StackLoad {
            opcode: Opcode::StackLoad,
            ..
        } => Ok((decode_load(clif, inst)?, 0, false)),
        InstructionData::Unary {
            opcode: Opcode::Uextend,
            arg,
        } => decode_dynamic_index(clif, arg, group, used),
        InstructionData::BinaryImm64 {
            opcode: Opcode::IaddImm,
            arg,
            imm,
        } => {
            let (base, offset, _) =
                decode_dynamic_index(clif, arg, group, used)?;
            Ok((
                base,
                offset
                    .checked_add(
                        i32::try_from(imm.bits()).map_err(|_| {
                            Error::new(ErrorKind::InvalidMemory)
                        })?,
                    )
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
                true,
            ))
        }
        InstructionData::IntAddTrap {
            opcode: Opcode::UaddOverflowTrap,
            args,
            ..
        } => {
            let (base, offset, _) =
                decode_dynamic_index(clif, args[0], group, used)?;
            let immediate = decode_iconst_value(clif, args[1], group, used)?;
            Ok((
                base,
                offset
                    .checked_add(
                        i32::try_from(immediate).map_err(|_| {
                            Error::new(ErrorKind::InvalidMemory)
                        })?,
                    )
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
                true,
            ))
        }
        _ => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}

fn decode_register_value(
    clif: &ClifFunction,
    value: Value,
    group: &[Inst],
    used: &mut Vec<Inst>,
) -> Result<u16> {
    let inst = claim_group_value!(clif, value, group, used, InvalidRegister);
    decode_load(clif, inst)
}

fn decode_iconst_value(
    clif: &ClifFunction,
    value: Value,
    group: &[Inst],
    used: &mut Vec<Inst>,
) -> Result<i64> {
    let inst = claim_group_value!(clif, value, group, used, InvalidImmediate);
    let InstructionData::UnaryImm {
        opcode: Opcode::Iconst,
        imm,
    } = clif.dfg.insts[inst]
    else {
        return Err(Error::new(ErrorKind::InvalidImmediate));
    };
    Ok(imm.bits())
}

fn mark_memory_guards(
    clif: &ClifFunction,
    group: &[Inst],
    used: &mut Vec<Inst>,
) -> Result<()> {
    for &inst in group {
        if clif.dfg.insts[inst].opcode() == Opcode::Trapz {
            mark_dependency_tree(clif, inst, group, used)?;
        }
    }
    Ok(())
}

fn mark_dependency_tree(
    clif: &ClifFunction,
    inst: Inst,
    group: &[Inst],
    used: &mut Vec<Inst>,
) -> Result<()> {
    ensure_group_inst(group, inst)?;
    if used.contains(&inst) {
        return Ok(());
    }
    mark(used, inst);
    for &value in clif.dfg.insts[inst].arguments(&clif.dfg.value_lists) {
        if let ValueDef::Result(definition, 0) = clif.dfg.value_def(value)
            && group.contains(&definition)
        {
            mark_dependency_tree(clif, definition, group, used)?;
        }
    }
    Ok(())
}

fn hidden_memory_base(clif: &ClifFunction, value: Value) -> bool {
    matches!(clif.dfg.value_def(value), ValueDef::Param(_, 0))
        && clif.dfg.value_type(value) == types::I64
}

fn memory_proof(
    source: &Function,
    block: u32,
    instruction: u32,
) -> Option<MemoryUpperBound> {
    let instruction = source
        .blocks
        .get(block.to_usize())?
        .instructions
        .get(instruction.to_usize())?;
    match instruction {
        Instruction::Load {
            address: MemoryAddress::Register { upper_bound, .. },
            ..
        }
        | Instruction::Store {
            address: MemoryAddress::Register { upper_bound, .. },
            ..
        }
        | Instruction::Atomic {
            address: MemoryAddress::Register { upper_bound, .. },
            ..
        } => *upper_bound,
        _ => None,
    }
}

fn add_address_offset(
    address: MemoryAddress,
    first: i32,
    second: i32,
) -> Result<MemoryAddress> {
    let offset = first
        .checked_add(second)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    match address {
        MemoryAddress::Fixed(base) => base
            .checked_add_signed(offset)
            .map(MemoryAddress::Fixed)
            .ok_or(Error::new(ErrorKind::InvalidMemory)),
        MemoryAddress::Register {
            base,
            offset: existing,
            upper_bound,
        } => Ok(MemoryAddress::Register {
            base,
            offset: existing
                .checked_add(offset)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
            upper_bound,
        }),
        MemoryAddress::Stack(existing) => i32::from(existing)
            .checked_add(offset)
            .and_then(|offset| i16::try_from(offset).ok())
            .map(MemoryAddress::Stack)
            .ok_or(Error::new(ErrorKind::InvalidMemory)),
    }
}

fn ensure_group_inst(group: &[Inst], inst: Inst) -> Result<()> {
    if group.contains(&inst) {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::InvalidControlFlow))
    }
}

fn mark(used: &mut Vec<Inst>, inst: Inst) {
    if !used.contains(&inst) {
        used.push(inst);
    }
}

fn require_all_used(group: &[Inst], used: &[Inst]) -> Result<()> {
    if group.len() == used.len() && group.iter().all(|inst| used.contains(inst))
    {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::UnsupportedOpcode))
    }
}

macro_rules! decode_atomic_rmw_operator {
    ($($operator:ident => $rmw:ident),+ $(,)?) => {
        const fn atomic_operator(
            operator: AtomicRmwOp,
        ) -> Result<AtomicOperator> {
            match operator {
                $(AtomicRmwOp::$rmw => Ok(AtomicOperator::$operator),)+
                AtomicRmwOp::Nand
                | AtomicRmwOp::Sub
                | AtomicRmwOp::Smax
                | AtomicRmwOp::Smin
                | AtomicRmwOp::Umax
                | AtomicRmwOp::Umin => {
                    Err(Error::new(ErrorKind::UnsupportedOpcode))
                }
            }
        }
    };
}

for_each_atomic_rmw_operator!(decode_atomic_rmw_operator);

const fn memory_width(
    ty: ::cranelift_codegen::ir::Type,
) -> Result<MemoryWidth> {
    match ty {
        types::I8 => Ok(MemoryWidth::U8),
        types::I16 => Ok(MemoryWidth::U16),
        types::I32 | types::F32 => Ok(MemoryWidth::U32),
        types::I64 | types::F64 => Ok(MemoryWidth::U64),
        _ => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}
