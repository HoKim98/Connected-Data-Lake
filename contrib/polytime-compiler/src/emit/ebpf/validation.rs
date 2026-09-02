extern crate alloc;

use alloc::{vec, vec::Vec};

use crate::{
    capability::FunctionCfg,
    emit::ebpf::{
        UserEbpfAbi,
        encoding::{EbpfProgramKind, STACK_BYTES},
        lowering::{lower_program, lower_user_program},
    },
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, Function, Instruction, MemoryAddress, Terminator,
        ValueType, integer_division_operators,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

pub(crate) fn validate_program(
    function: &Function,
    kind: EbpfProgramKind,
    cfg: &FunctionCfg,
) -> Result<()> {
    validate_kernel_signature(function, kind)?;
    validate_shape(function, cfg)?;
    validate_definitions(function, cfg, MemoryFlavor::KernelStack)?;
    lower_program(function).map(|_| ())
}

pub(crate) fn validate_user_program(
    function: &Function,
    cfg: &FunctionCfg,
) -> Result<()> {
    UserEbpfAbi::for_function(function)?;
    validate_shape(function, cfg)?;
    validate_definitions(function, cfg, MemoryFlavor::UserSpace)?;
    lower_user_program(function).map(|_| ())
}

fn validate_kernel_signature(
    function: &Function,
    kind: EbpfProgramKind,
) -> Result<()> {
    if !function.signature.params.is_empty() {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    let valid_return = matches!(
        (kind, function.signature.returns.as_slice()),
        (EbpfProgramKind::Xdp, [ValueType::I32 | ValueType::U32])
            | (EbpfProgramKind::Ebpf, [])
            | (
                EbpfProgramKind::Ebpf,
                [ValueType::I32
                    | ValueType::I64
                    | ValueType::U32
                    | ValueType::U64,],
            )
    );
    if !valid_return {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    Ok(())
}

fn validate_shape(function: &Function, cfg: &FunctionCfg) -> Result<()> {
    if function.registers.len() > 8
        || !cfg.back_edges().is_empty()
        || (0..function.blocks.len())
            .any(|block| !cfg.is_reachable(block as u32))
    {
        return Err(Error::new(ErrorKind::TargetIneligible));
    }
    Ok(())
}

macro_rules! memory_flavors {
    ($($variant:ident => $error:ident),+ $(,)?) => {
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        enum MemoryFlavor {
            $($variant),+
        }

        impl MemoryFlavor {
            #[inline]
            const fn definition_error(self) -> ErrorKind {
                match self {
                    $(Self::$variant => ErrorKind::$error),+
                }
            }
        }
    };
}

memory_flavors! {
    KernelStack => InvalidRegister,
    UserSpace => OpenEbpfRegion,
}

fn validate_definitions(
    function: &Function,
    cfg: &FunctionCfg,
    flavor: MemoryFlavor,
) -> Result<()> {
    let blocks = function.blocks.len();
    let registers = function.registers.len();
    let mut completed = vec![false; blocks];
    let mut register_out = vec![vec![false; registers]; blocks];
    let mut stack_out = vec![vec![false; STACK_BYTES]; blocks];

    for _ in 0..blocks {
        let block_index = (0..blocks)
            .find(|&block| {
                !completed[block]
                    && cfg
                        .predecessors(block as u32)
                        .iter()
                        .all(|&predecessor| completed[predecessor.to_usize()])
            })
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        let predecessors = cfg.predecessors(block_index as u32);
        let mut defined = if block_index as u32 == function.entry {
            let mut defined = vec![false; registers];
            defined[..function.signature.params.len()].fill(true);
            defined
        } else {
            intersect(predecessors, &register_out, registers)?
        };
        let mut stack = if block_index as u32 == function.entry {
            vec![false; STACK_BYTES]
        } else {
            intersect(predecessors, &stack_out, STACK_BYTES)?
        };
        let block = &function.blocks[block_index];
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            let mut invalid = false;
            instruction.visit_inputs(|register| {
                invalid |= !defined[register.to_usize()];
            });
            if invalid {
                let kind = flavor.definition_error();
                return Err(Error::new(kind)
                    .at_block_index(block_index)
                    .at_instruction_index(instruction_index));
            }
            validate_instruction_memory(instruction, &mut stack, flavor)
                .map_err(|error| {
                    error
                        .at_block_index(block_index)
                        .at_instruction_index(instruction_index)
                })?;
            instruction.visit_outputs(|register| {
                defined[register.to_usize()] = true;
            });
        }
        let mut invalid = false;
        block.terminator.visit_inputs(|register| {
            invalid |= !defined[register.to_usize()];
        });
        if invalid || matches!(block.terminator, Terminator::Unreachable) {
            return Err(Error::new(if invalid {
                flavor.definition_error()
            } else {
                ErrorKind::UnsupportedOpcode
            })
            .at_block_index(block_index));
        }
        register_out[block_index] = defined;
        stack_out[block_index] = stack;
        completed[block_index] = true;
    }
    Ok(())
}

fn intersect(
    predecessors: &[u32],
    states: &[Vec<bool>],
    width: usize,
) -> Result<Vec<bool>> {
    let (&first, rest) = predecessors
        .split_first()
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    let mut output = states[first.to_usize()].clone();
    for &predecessor in rest {
        for (value, &incoming) in
            output.iter_mut().zip(&states[predecessor.to_usize()])
        {
            *value &= incoming;
        }
    }
    debug_assert_eq!(output.len(), width);
    Ok(output)
}

fn validate_instruction_memory(
    instruction: &Instruction,
    stack: &mut [bool],
    flavor: MemoryFlavor,
) -> Result<()> {
    let (address, width, reads, writes) = match instruction {
        Instruction::Load { address, width, .. } => {
            (*address, *width, true, false)
        }
        Instruction::Store { address, width, .. } => {
            (*address, *width, false, true)
        }
        Instruction::Atomic {
            operator,
            address,
            width,
            ..
        } => (
            *address,
            *width,
            *operator != AtomicOperator::Store,
            *operator != AtomicOperator::Load,
        ),
        Instruction::Binary {
            operator: integer_division_operators!(),
            ..
        } => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
        _ => return Ok(()),
    };
    let offset = match (flavor, address) {
        (MemoryFlavor::UserSpace, MemoryAddress::Fixed(_)) => return Ok(()),
        (_, MemoryAddress::Stack(offset)) => offset,
        _ => return Err(Error::new(ErrorKind::InvalidMemory)),
    };
    let width = usize::from(width.bytes());
    let offset = isize::from(offset);
    if offset >= 0 || offset % width.to_isize() != 0 {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let start = STACK_BYTES
        .checked_add_signed(offset)
        .filter(|start| {
            start
                .checked_add(width)
                .is_some_and(|end| end <= STACK_BYTES)
        })
        .ok_or(Error::new(ErrorKind::InvalidMemory))?;
    let range = start..start + width;
    if reads && stack[range.clone()].iter().any(|&byte| !byte) {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    if writes {
        stack[range].fill(true);
    }
    Ok(())
}
