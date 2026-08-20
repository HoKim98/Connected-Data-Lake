extern crate alloc;

use alloc::{vec, vec::Vec};

use cranelift_codegen::{
    entity::EntityRef,
    ir::{
        Block, Function as ClifFunction, Inst, InstructionData, Opcode,
        ValueDef, condcodes::IntCC,
    },
};

use crate::{
    bridge::{AotSourceKind, decode_aot_source_loc},
    error::{Error, ErrorKind, Result},
    graph::{
        BasicBlock, Function, Instruction, Signature, Terminator, ValueType,
    },
};

use super::{
    effect::decode_effect,
    scalar::{
        decode_binary, decode_compare, decode_const, decode_memory_size,
        decode_move, decode_nop, decode_select, decode_unary,
    },
    value::{block_id, decode_load, register_type, value_type_matches_clif},
};

pub(super) fn reconstruct(
    source: &Function,
    clif: &ClifFunction,
    memory_pages: u32,
) -> Result<Function> {
    let callable_kind = source.callable_kind();
    let mut layout = clif.layout.blocks();
    let abi = layout
        .next()
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    let registers = decode_abi(source, clif, abi)?;
    let guest_blocks = layout.collect::<Vec<_>>();
    if guest_blocks.is_empty() {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    let block_ids = decode_block_ids(clif, &guest_blocks)?;
    let entry = decode_entry(clif, abi, &block_ids)?;
    let block_count = block_ids
        .iter()
        .map(|(_, block)| *block as usize)
        .max()
        .and_then(|block| block.checked_add(1))
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    if block_count != guest_blocks.len() {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    let mut blocks = vec![None; block_count];
    for &block in &guest_blocks {
        let block_id = block_id(&block_ids, block)?;
        let decoded = decode_block(
            source,
            clif,
            block,
            &block_ids,
            &registers,
            memory_pages,
        )?;
        if blocks[block_id as usize].replace(decoded).is_some() {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
    }
    let mut blocks = blocks
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    if source.blocks.len() == blocks.len() {
        for (block, annotation) in blocks.iter_mut().zip(&source.blocks) {
            block.branch_likelihood = annotation.branch_likelihood;
            block.loop_bound = annotation.loop_bound;
        }
    }
    let mut function = Function::from_verified_parts(
        source.name.clone(),
        Signature {
            params: source.signature.params.clone(),
            returns: source.signature.returns.clone(),
        },
        registers,
        blocks,
        entry,
        source.runtime_hints.clone(),
        source.call_contracts(),
    );
    function.set_callable_kind(callable_kind);
    function.restrict_capabilities(source.capability_ceiling());
    Ok(function)
}

fn decode_abi(
    source: &Function,
    clif: &ClifFunction,
    abi: Block,
) -> Result<Vec<ValueType>> {
    let mut registers = Vec::<Option<ValueType>>::new();
    let mut jump = false;
    for inst in clif.layout.block_insts(abi) {
        if !clif.srcloc(inst).is_default() {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
        match &clif.dfg.insts[inst] {
            InstructionData::StackStore {
                opcode: Opcode::StackStore,
                arg,
                stack_slot,
                offset,
            } if i32::from(*offset) == 0 => {
                let register = stack_slot.index();
                if registers.len() <= register {
                    registers.resize(register + 1, None);
                }
                let inferred = register_type(clif, *stack_slot, *arg)?;
                let ty = source
                    .signature
                    .params
                    .get(register)
                    .copied()
                    .unwrap_or(inferred);
                if value_type_matches_clif(ty, clif.dfg.value_type(*arg)) {
                    registers[register] = Some(ty);
                } else {
                    return Err(Error::new(ErrorKind::InvalidSignature));
                }
            }
            InstructionData::UnaryImm {
                opcode: Opcode::Iconst,
                ..
            }
            | InstructionData::UnaryIeee32 {
                opcode: Opcode::F32const,
                ..
            }
            | InstructionData::UnaryIeee64 {
                opcode: Opcode::F64const,
                ..
            } => {}
            InstructionData::Jump {
                opcode: Opcode::Jump,
                ..
            } if !jump => jump = true,
            _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
        }
    }
    if !jump {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    registers
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(Error::new(ErrorKind::InvalidRegister))
}

fn decode_block_ids(
    clif: &ClifFunction,
    blocks: &[Block],
) -> Result<Vec<(Block, u32)>> {
    let mut output = Vec::with_capacity(blocks.len());
    for &block in blocks {
        let mut decoded = None;
        for inst in clif.layout.block_insts(block) {
            let (_, block_id, _) = decode_aot_source_loc(clif.srcloc(inst))
                .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
            if decoded.replace(block_id).is_some_and(|old| old != block_id) {
                return Err(Error::new(ErrorKind::InvalidControlFlow));
            }
        }
        let block_id =
            decoded.ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        if output.iter().any(|(_, existing)| *existing == block_id) {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
        output.push((block, block_id));
    }
    Ok(output)
}

fn decode_entry(
    clif: &ClifFunction,
    abi: Block,
    blocks: &[(Block, u32)],
) -> Result<u32> {
    let jump = clif
        .layout
        .block_insts(abi)
        .next_back()
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    let InstructionData::Jump {
        opcode: Opcode::Jump,
        destination,
    } = &clif.dfg.insts[jump]
    else {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    };
    block_id(blocks, destination.block(&clif.dfg.value_lists))
}

fn decode_block(
    source: &Function,
    clif: &ClifFunction,
    block: Block,
    blocks: &[(Block, u32)],
    registers: &[ValueType],
    memory_pages: u32,
) -> Result<BasicBlock> {
    let context = DecodeContext {
        annotations: source,
        blocks,
        clif,
        memory_pages,
        registers,
    };
    let mut instructions = Vec::new();
    let mut group = Vec::new();
    let mut current = None;
    let mut terminator = None;
    for inst in clif.layout.block_insts(block) {
        let location = decode_aot_source_loc(clif.srcloc(inst))
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        if current.is_some_and(|old| old != location) {
            decode_group(
                &context,
                current.expect("checked above"),
                &group,
                &mut instructions,
                &mut terminator,
            )?;
            group.clear();
        }
        current = Some(location);
        group.push(inst);
    }
    decode_group(
        &context,
        current.ok_or(Error::new(ErrorKind::InvalidControlFlow))?,
        &group,
        &mut instructions,
        &mut terminator,
    )?;
    let terminator =
        terminator.ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    Ok(BasicBlock::new(instructions, terminator))
}

struct DecodeContext<'a> {
    annotations: &'a Function,
    blocks: &'a [(Block, u32)],
    clif: &'a ClifFunction,
    memory_pages: u32,
    registers: &'a [ValueType],
}

fn decode_group(
    context: &DecodeContext<'_>,
    source: (AotSourceKind, u32, u32),
    group: &[Inst],
    instructions: &mut Vec<Instruction>,
    terminator: &mut Option<Terminator>,
) -> Result<()> {
    let clif = context.clif;
    let (kind, block, index) = source;
    if kind == AotSourceKind::Terminator {
        if terminator
            .replace(decode_terminator(clif, group, context.blocks)?)
            .is_some()
        {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
        return Ok(());
    }
    if index as usize != instructions.len() || terminator.is_some() {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    let instruction = match kind {
        AotSourceKind::Nop => decode_nop(clif, group)?,
        AotSourceKind::Const => decode_const(clif, group, context.registers)?,
        AotSourceKind::Move => decode_move(clif, group)?,
        AotSourceKind::Unary => decode_unary(clif, group, context.registers)?,
        AotSourceKind::Binary => decode_binary(clif, group, context.registers)?,
        AotSourceKind::Compare => {
            decode_compare(clif, group, context.registers)?
        }
        AotSourceKind::Select => decode_select(clif, group, context.registers)?,
        AotSourceKind::MemorySize => decode_memory_size(
            clif,
            group,
            context.registers,
            context.memory_pages,
        )?,
        AotSourceKind::Load
        | AotSourceKind::Store
        | AotSourceKind::Atomic
        | AotSourceKind::Call
        | AotSourceKind::Syscall => decode_effect(
            context.annotations,
            clif,
            kind,
            block,
            index,
            group,
            context.registers,
        )?,
        AotSourceKind::MemoryGrow | AotSourceKind::HeapAlloc => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        AotSourceKind::Terminator => {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
    };
    instructions.push(instruction);
    Ok(())
}

fn decode_terminator(
    clif: &ClifFunction,
    group: &[Inst],
    blocks: &[(Block, u32)],
) -> Result<Terminator> {
    let (&last, prefix) = group
        .split_last()
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    match &clif.dfg.insts[last] {
        InstructionData::MultiAry {
            opcode: Opcode::Return,
            args,
        } => {
            let values = args.as_slice(&clif.dfg.value_lists);
            if values.len() != prefix.len() {
                return Err(Error::new(ErrorKind::InvalidControlFlow));
            }
            let mut registers = Vec::with_capacity(values.len());
            for (&inst, &value) in prefix.iter().zip(values) {
                if clif.dfg.value_def(value) != ValueDef::Result(inst, 0) {
                    return Err(Error::new(ErrorKind::InvalidRegister));
                }
                registers.push(decode_load(clif, inst)?);
            }
            Ok(Terminator::Return(registers))
        }
        InstructionData::Jump {
            opcode: Opcode::Jump,
            destination,
        } if prefix.is_empty() => Ok(Terminator::Jump(block_id(
            blocks,
            destination.block(&clif.dfg.value_lists),
        )?)),
        InstructionData::Brif {
            opcode: Opcode::Brif,
            arg,
            blocks: destinations,
        } => {
            let [load, compare] = prefix else {
                return Err(Error::new(ErrorKind::InvalidControlFlow));
            };
            if clif.dfg.value_def(*arg) != ValueDef::Result(*compare, 0) {
                return Err(Error::new(ErrorKind::InvalidRegister));
            }
            let InstructionData::IntCompareImm {
                opcode: Opcode::IcmpImm,
                arg,
                cond: IntCC::NotEqual,
                imm,
            } = clif.dfg.insts[*compare]
            else {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            };
            if imm.bits() != 0
                || clif.dfg.value_def(arg) != ValueDef::Result(*load, 0)
            {
                return Err(Error::new(ErrorKind::InvalidControlFlow));
            }
            Ok(Terminator::Branch {
                condition: decode_load(clif, *load)?,
                when_true: block_id(
                    blocks,
                    destinations[0].block(&clif.dfg.value_lists),
                )?,
                when_false: block_id(
                    blocks,
                    destinations[1].block(&clif.dfg.value_lists),
                )?,
            })
        }
        InstructionData::Trap {
            opcode: Opcode::Trap,
            ..
        } if prefix.is_empty() => Ok(Terminator::Unreachable),
        _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
    }
}
