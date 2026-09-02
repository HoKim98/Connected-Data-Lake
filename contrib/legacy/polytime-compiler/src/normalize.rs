extern crate alloc;

use alloc::{vec, vec::Vec};

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{
        BasicBlock, BlockId, Immediate, Instruction, Register, Signature,
        Terminator, UnaryOperator, ValueType, integer_division_operators,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

pub(crate) struct NormalizedGraph {
    pub(crate) block_map: Vec<Option<BlockId>>,
    pub(crate) blocks: Vec<BasicBlock>,
    pub(crate) register_map: Vec<Option<Register>>,
    pub(crate) registers: Vec<ValueType>,
}

/// Removes only unreachable CFG nodes and side-effect-free dead definitions,
/// then densely renumbers the registers still present in the executable graph.
pub(crate) fn normalize(
    signature: &Signature,
    registers: Vec<ValueType>,
    mut blocks: Vec<BasicBlock>,
    entry: BlockId,
) -> Result<NormalizedGraph> {
    let reachable = reachable_blocks(&blocks, entry)?;
    eliminate_dead_definitions(&mut blocks, &reachable, registers.len())?;
    let (mut blocks, block_map) = remove_unreachable(blocks, &reachable)?;
    let (registers, register_map) =
        compact_registers(signature, registers, &mut blocks)?;
    Ok(NormalizedGraph {
        block_map,
        blocks,
        register_map,
        registers,
    })
}

fn reachable_blocks(
    blocks: &[BasicBlock],
    entry: BlockId,
) -> Result<Vec<bool>> {
    if entry.to_usize() >= blocks.len() {
        return Err(Error::new(ErrorKind::InvalidEntry));
    }
    let mut reachable = vec![false; blocks.len()];
    let mut pending = vec![entry];
    while let Some(block) = pending.pop() {
        let block = block.to_usize();
        let (Some(seen), Some(body)) =
            (reachable.get_mut(block), blocks.get(block))
        else {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        };
        if ::core::mem::replace(seen, true) {
            continue;
        }
        let mut invalid = false;
        body.terminator.visit_successors(|successor| {
            invalid |= successor.to_usize() >= blocks.len();
            if !invalid {
                pending.push(successor);
            }
        });
        if invalid {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
    }
    Ok(reachable)
}

fn eliminate_dead_definitions(
    blocks: &mut [BasicBlock],
    reachable: &[bool],
    registers: usize,
) -> Result<()> {
    let mut live_in = vec![vec![false; registers]; blocks.len()];
    loop {
        let mut changed = false;
        for block in (0..blocks.len()).rev() {
            if !reachable.get(block).copied().unwrap_or_default() {
                continue;
            }
            let output =
                successor_liveness(blocks, reachable, &live_in, block)?;
            let body = blocks
                .get(block)
                .ok_or_else(|| Error::new(ErrorKind::InvalidControlFlow))?;
            let (input, _) = block_liveness(body, output)?;
            let slot = live_in
                .get_mut(block)
                .ok_or_else(|| Error::new(ErrorKind::InvalidRegister))?;
            changed |= input != *slot;
            *slot = input;
        }
        if !changed {
            break;
        }
    }
    for block in 0..blocks.len() {
        if !reachable.get(block).copied().unwrap_or_default() {
            continue;
        }
        let output = successor_liveness(blocks, reachable, &live_in, block)?;
        let body = blocks
            .get(block)
            .ok_or_else(|| Error::new(ErrorKind::InvalidControlFlow))?;
        let (_, retained) = block_liveness(body, output)?;
        let body = blocks
            .get_mut(block)
            .ok_or_else(|| Error::new(ErrorKind::InvalidControlFlow))?;
        for (instruction, retained) in
            body.instructions.iter_mut().zip(retained)
        {
            if !retained {
                *instruction = Instruction::Nop;
            }
        }
    }
    Ok(())
}

fn successor_liveness(
    blocks: &[BasicBlock],
    reachable: &[bool],
    live_in: &[Vec<bool>],
    block: usize,
) -> Result<Vec<bool>> {
    let (Some(entry), Some(body)) = (live_in.get(block), blocks.get(block))
    else {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    };
    let mut output = vec![false; entry.len()];
    let mut invalid = false;
    body.terminator.visit_successors(|successor| {
        let successor = successor.to_usize();
        let (Some(true), Some(live)) =
            (reachable.get(successor).copied(), live_in.get(successor))
        else {
            invalid = true;
            return;
        };
        union(&mut output, live);
    });
    if invalid {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    Ok(output)
}

/// Answers one block's live-in set and which of its instructions survive.
///
/// A `Result` because a register the block names outside the declared file is
/// a malformed function rather than a register that happens to be dead: the
/// visitors hand each name to a set sized by the declaration, and a name the
/// set has no slot for is refused instead of being dropped silently.
fn block_liveness(
    block: &BasicBlock,
    mut live: Vec<bool>,
) -> Result<(Vec<bool>, Vec<bool>)> {
    let mut invalid = false;
    block.terminator.visit_inputs(|register| {
        invalid |= !set_live(&mut live, register, true);
    });
    let mut retained = vec![false; block.instructions.len()];
    for (index, instruction) in block.instructions.iter().enumerate().rev() {
        let mut output_live = false;
        instruction.visit_outputs(|register| {
            match live.get(register.to_usize()) {
                Some(slot) => output_live |= *slot,
                None => invalid = true,
            }
        });
        if !is_removable(instruction) || output_live {
            match retained.get_mut(index) {
                Some(slot) => *slot = true,
                None => invalid = true,
            }
            instruction.visit_outputs(|register| {
                invalid |= !set_live(&mut live, register, false);
            });
            instruction.visit_inputs(|register| {
                invalid |= !set_live(&mut live, register, true);
            });
        }
    }
    if invalid {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    Ok((live, retained))
}

/// Writes one register's liveness, answering whether the file had that slot.
///
/// A free function rather than a closure because the visitors that call it
/// each borrow the surrounding failure flag, and a closure holding the same
/// flag would keep a borrow alive across all of them.
#[inline]
fn set_live(live: &mut [bool], register: Register, value: bool) -> bool {
    match live.get_mut(register.to_usize()) {
        Some(slot) => {
            *slot = value;
            true
        }
        None => false,
    }
}

fn is_removable(instruction: &Instruction) -> bool {
    match instruction {
        Instruction::Nop | Instruction::Move { .. } => true,
        Instruction::Const { value, .. } => {
            !matches!(value, Immediate::F32(_) | Immediate::F64(_))
        }
        Instruction::Unary {
            operator: UnaryOperator::Reinterpret(_),
            ..
        } => true,
        Instruction::Unary { ty, .. }
        | Instruction::Compare { ty, .. }
        | Instruction::Select { ty, .. } => !ty.is_float(),
        Instruction::Binary { operator, ty, .. } => {
            !ty.is_float() && !matches!(operator, integer_division_operators!())
        }
        Instruction::MemorySize { .. } => true,
        Instruction::Load { .. }
        | Instruction::Store { .. }
        | Instruction::Atomic { .. }
        | Instruction::Call { .. }
        | Instruction::Syscall { .. }
        | Instruction::MemoryGrow { .. }
        | Instruction::HeapAlloc { .. } => false,
    }
}

fn remove_unreachable(
    blocks: Vec<BasicBlock>,
    reachable: &[bool],
) -> Result<(Vec<BasicBlock>, Vec<Option<BlockId>>)> {
    let mut block_map = vec![None; blocks.len()];
    let mut count = 0_usize;
    for (block, &reachable) in reachable.iter().enumerate() {
        if reachable {
            block_map[block] = Some(
                BlockId::try_from(count)
                    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
            );
            count += 1;
        }
    }
    let mut output = Vec::with_capacity(count);
    for (block, &reachable) in blocks.into_iter().zip(reachable) {
        if !reachable {
            continue;
        }
        let mut block = block;
        block.terminator = remap_blocks(block.terminator, &block_map)?;
        if !matches!(block.terminator, Terminator::Branch { .. }) {
            block.branch_likelihood = None;
        }
        output.push(block);
    }
    Ok((output, block_map))
}

fn remap_blocks(
    terminator: Terminator,
    block_map: &[Option<BlockId>],
) -> Result<Terminator> {
    let block = |block: BlockId| {
        block_map
            .get(block.to_usize())
            .copied()
            .flatten()
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))
    };
    match terminator {
        Terminator::Jump(target) => Ok(Terminator::Jump(block(target)?)),
        Terminator::Branch {
            condition,
            when_true,
            when_false,
        } => Ok(Terminator::Branch {
            condition,
            when_true: block(when_true)?,
            when_false: block(when_false)?,
        }),
        value => Ok(value),
    }
}

fn compact_registers(
    signature: &Signature,
    registers: Vec<ValueType>,
    blocks: &mut [BasicBlock],
) -> Result<(Vec<ValueType>, Vec<Option<Register>>)> {
    if signature.params.len() > registers.len()
        || registers[..signature.params.len()] != signature.params
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    let mut used = vec![false; registers.len()];
    used[..signature.params.len()].fill(true);
    for block in blocks.iter() {
        for instruction in &block.instructions {
            instruction.visit_inputs(|register| {
                used[register.to_usize()] = true;
            });
            instruction.visit_outputs(|register| {
                used[register.to_usize()] = true;
            });
        }
        block.terminator.visit_inputs(|register| {
            used[register.to_usize()] = true;
        });
    }
    let mut map = vec![0; registers.len()];
    let mut compact = Vec::new();
    for (register, (&ty, &used)) in registers.iter().zip(&used).enumerate() {
        if used {
            let mapped = Register::try_from(compact.len())
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            map[register] = mapped;
            compact.push(ty);
        }
    }
    for block in blocks {
        for instruction in &mut block.instructions {
            *instruction = instruction.try_map_registers(|register| {
                map.get(register.to_usize())
                    .copied()
                    .ok_or(Error::new(ErrorKind::InvalidRegister))
            })?;
        }
        remap_terminator_registers(&mut block.terminator, &map);
    }
    let register_map = map
        .into_iter()
        .zip(used)
        .map(|(register, used)| used.then_some(register))
        .collect();
    Ok((compact, register_map))
}

fn remap_terminator_registers(terminator: &mut Terminator, map: &[Register]) {
    match terminator {
        Terminator::Return(registers) => {
            for register in registers {
                *register = map[register.to_usize()];
            }
        }
        Terminator::Branch { condition, .. } => {
            *condition = map[condition.to_usize()];
        }
        Terminator::Jump(_)
        | Terminator::PortableFallback { .. }
        | Terminator::Unreachable => {}
    }
}

fn union(output: &mut [bool], input: &[bool]) {
    for (output, &input) in output.iter_mut().zip(input) {
        *output |= input;
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use crate::{
        graph::{
            BasicBlock, BinaryOperator, Immediate, Instruction, Operand,
            Signature, Terminator, ValueType,
        },
        normalize::normalize,
    };

    #[test]
    fn removes_unreachable_traps_and_compacts_live_registers() {
        let signature = Signature {
            params: vec![],
            returns: vec![ValueType::U32],
        };
        let registers = vec![ValueType::U32; 11];
        let blocks = vec![
            BasicBlock::new(
                vec![
                    Instruction::Const {
                        dst: 1,
                        value: Immediate::U32(11),
                    },
                    Instruction::Const {
                        dst: 8,
                        value: Immediate::U32(3),
                    },
                ],
                Terminator::Jump(2),
            ),
            BasicBlock::new(vec![], Terminator::Unreachable),
            BasicBlock::new(vec![], Terminator::Jump(4)),
            BasicBlock::new(vec![], Terminator::Unreachable),
            BasicBlock::new(
                vec![Instruction::Move { dst: 0, src: 1 }],
                Terminator::Return(vec![0]),
            ),
        ];

        let graph = normalize(&signature, registers, blocks, 0).unwrap();

        assert_eq!(graph.block_map, [Some(0), None, Some(1), None, Some(2)]);
        assert_eq!(graph.blocks.len(), 3);
        assert_eq!(graph.registers, [ValueType::U32, ValueType::U32]);
        assert_eq!(graph.blocks[0].instructions[1], Instruction::Nop);
        assert_eq!(graph.blocks[0].terminator, Terminator::Jump(1));
        assert_eq!(graph.blocks[1].terminator, Terminator::Jump(2));
    }

    #[test]
    fn retains_dead_division_because_it_can_trap() {
        let signature = Signature::default();
        let blocks = vec![BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::DivUnsigned,
                ty: ValueType::U32,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            }],
            Terminator::Return(vec![]),
        )];

        let graph =
            normalize(&signature, vec![ValueType::U32; 3], blocks, 0).unwrap();

        assert!(matches!(
            graph.blocks[0].instructions[0],
            Instruction::Binary {
                operator: BinaryOperator::DivUnsigned,
                ..
            }
        ));
        assert_eq!(graph.registers.len(), 3);
    }
}
