extern crate alloc;

use alloc::{string::ToString, vec, vec::Vec};

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, BasicBlock, BinaryOperator, BranchLikelihood,
        CompareOperator, DebugSource, Function, Immediate, Instruction,
        MemoryAddress, MemoryUpperBound, MemoryWidth, Module, Operand,
        Signature, SourceMapping, Terminator, UnaryOperator, ValueType,
    },
};

/// Lowers the executable `polyasm` bytecode model into compiler CFGs.
pub fn lower_module(module: &polyasm::Module) -> Result<Module> {
    polyasm::verify(module).map_err(|error| {
        let mut output = Error::new(ErrorKind::InvalidControlFlow);
        if let Some(function) = error.function() {
            output = output.at_function(function);
        }
        if let Some(instruction) = error.instruction_index() {
            output = output.at_instruction(instruction);
        }
        output
    })?;
    let call_contracts = module
        .functions()
        .iter()
        .map(lower_signature)
        .collect::<Vec<_>>();
    let mut functions = Vec::with_capacity(module.functions().len());
    for (index, function) in module.functions().iter().enumerate() {
        functions.push(
            lower_function_with_memory(
                function,
                Some(module.memory_pages()),
                Some(&call_contracts),
            )
            .map_err(|error| error.at_function(index as u32))?,
        );
    }
    let debug = rust_debug_source(module, &functions)?;
    Ok(Module {
        functions,
        entry: Some(module.entry()),
        memory_pages: module.memory_pages(),
        debug,
    })
}

/// Lowers one verified linear bytecode function into basic blocks.
pub fn lower_function(function: &polyasm::Function) -> Result<Function> {
    lower_function_with_memory(function, None, None)
}

fn lower_function_with_memory(
    function: &polyasm::Function,
    memory_pages: Option<u32>,
    call_contracts: Option<&[Signature]>,
) -> Result<Function> {
    if function.code().is_empty() {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    let starts = block_starts(function)?;
    let range_entries = analyze_ranges(function, &starts, memory_pages)?;
    let memory_bytes = memory_pages.and_then(|pages| {
        u64::from(pages).checked_mul(polyasm::PAGE_SIZE as u64)
    });
    let block_for_pc = |pc: u32| {
        starts
            .binary_search(&pc)
            .ok()
            .and_then(|block| u32::try_from(block).ok())
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))
    };
    let mut blocks = Vec::with_capacity(starts.len());
    for (block_index, &start) in starts.iter().enumerate() {
        let end = starts
            .get(block_index + 1)
            .copied()
            .unwrap_or(function.code().len() as u32);
        let code = &function.code()[start as usize..end as usize];
        let last = code
            .last()
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        let (body, terminator) = match last.opcode {
            polyasm::Opcode::Branch => (
                &code[..code.len() - 1],
                Terminator::Jump(block_for_pc(
                    u32::try_from(last.immediate).map_err(|_| {
                        Error::new(ErrorKind::InvalidControlFlow)
                    })?,
                )?),
            ),
            polyasm::Opcode::BranchIf => {
                let fallthrough = end;
                (
                    &code[..code.len() - 1],
                    Terminator::Branch {
                        condition: last.src0,
                        when_true: block_for_pc(
                            u32::try_from(last.immediate).map_err(|_| {
                                Error::new(ErrorKind::InvalidControlFlow)
                            })?,
                        )?,
                        when_false: block_for_pc(fallthrough)?,
                    },
                )
            }
            polyasm::Opcode::Return => (
                &code[..code.len() - 1],
                if function.result().is_some() {
                    Terminator::Return(vec![last.src0])
                } else {
                    Terminator::Return(Vec::new())
                },
            ),
            polyasm::Opcode::Trap => {
                (&code[..code.len() - 1], Terminator::Unreachable)
            }
            _ if block_index + 1 < starts.len() => {
                (code, Terminator::Jump((block_index + 1) as u32))
            }
            _ => return Err(Error::new(ErrorKind::InvalidControlFlow)),
        };
        let mut instructions = Vec::with_capacity(body.len());
        let mut ranges = range_entries
            .as_ref()
            .and_then(|entries| entries[block_index].clone());
        for (offset, instruction) in body.iter().enumerate() {
            instructions.push(
                lower_instruction(instruction, ranges.as_deref(), memory_bytes)
                    .map_err(|error| {
                        error.at_instruction(start + offset as u32)
                    })?,
            );
            if let Some(ranges) = &mut ranges {
                transfer_ranges(function, instruction, ranges, memory_pages)?;
            }
        }
        blocks.push(BasicBlock::new(instructions, terminator));
    }
    let mut runtime_hints = Vec::new();
    lower_hints(function, &starts, &mut blocks, &mut runtime_hints);
    Ok(Function::from_verified_parts(
        function.name().to_string(),
        lower_signature(function),
        function
            .registers()
            .iter()
            .copied()
            .map(ValueType::from)
            .collect(),
        blocks,
        0,
        runtime_hints,
        call_contracts,
    ))
}

fn lower_signature(function: &polyasm::Function) -> Signature {
    Signature {
        params: function
            .params()
            .iter()
            .copied()
            .map(ValueType::from)
            .collect(),
        returns: function.result().map(ValueType::from).into_iter().collect(),
    }
}

fn block_starts(function: &polyasm::Function) -> Result<Vec<u32>> {
    let mut starts = vec![0_u32];
    for (pc, instruction) in function.code().iter().enumerate() {
        let next = pc + 1;
        if matches!(
            instruction.opcode,
            polyasm::Opcode::Branch | polyasm::Opcode::BranchIf
        ) {
            starts.push(
                u32::try_from(instruction.immediate)
                    .map_err(|_| Error::new(ErrorKind::InvalidControlFlow))?,
            );
        }
        if next < function.code().len()
            && matches!(
                instruction.opcode,
                polyasm::Opcode::Branch
                    | polyasm::Opcode::BranchIf
                    | polyasm::Opcode::Return
                    | polyasm::Opcode::Trap
            )
        {
            starts.push(next as u32);
        }
    }
    starts.sort_unstable();
    starts.dedup();
    if starts
        .last()
        .is_some_and(|&start| start as usize >= function.code().len())
    {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    Ok(starts)
}

fn rust_debug_source(
    module: &polyasm::Module,
    functions: &[Function],
) -> Result<Option<DebugSource>> {
    let source = module
        .functions()
        .get(module.entry() as usize)
        .and_then(polyasm::Function::source)
        .filter(|&source| {
            module.sources()[source as usize].language()
                == polyasm::SourceLanguage::Rust
        })
        .or_else(|| {
            module
                .sources()
                .iter()
                .position(|source| {
                    source.language() == polyasm::SourceLanguage::Rust
                })
                .and_then(|source| u32::try_from(source).ok())
        });
    let Some(source) = source else {
        return Ok(None);
    };
    let rust = module.sources()[source as usize].contents().to_vec();
    let mut mappings = Vec::new();
    for (function_index, (bytecode, graph)) in
        module.functions().iter().zip(functions).enumerate()
    {
        let starts = block_starts(bytecode)?;
        for location in bytecode
            .locations()
            .iter()
            .filter(|location| location.source == source)
        {
            let block = starts
                .partition_point(|&start| start <= location.pc)
                .checked_sub(1)
                .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
            let instruction = location.pc - starts[block];
            if instruction as usize > graph.blocks[block].instructions.len() {
                return Err(Error::new(ErrorKind::InvalidControlFlow));
            }
            let source_start =
                source_offset(&rust, location.line, location.column)?;
            mappings.push(SourceMapping {
                function: function_index as u32,
                block: block as u32,
                instruction,
                source_start,
                source_end: source_start
                    .saturating_add(1)
                    .min(rust.len() as u32),
            });
        }
    }
    Ok(Some(DebugSource { rust, mappings }))
}

fn source_offset(source: &[u8], line: u32, column: u32) -> Result<u32> {
    let mut current_line = 1_u32;
    let mut start = 0_usize;
    while current_line < line {
        let relative = source[start..]
            .iter()
            .position(|&byte| byte == b'\n')
            .ok_or(Error::new(ErrorKind::InvalidEntry))?;
        start = start
            .checked_add(relative + 1)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        current_line += 1;
    }
    let offset = start
        .checked_add(column.saturating_sub(1) as usize)
        .filter(|&offset| offset < source.len())
        .ok_or(Error::new(ErrorKind::InvalidEntry))?;
    u32::try_from(offset).map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))
}

fn lower_hints(
    function: &polyasm::Function,
    starts: &[u32],
    blocks: &mut [BasicBlock],
    runtime_hints: &mut Vec<u64>,
) {
    let code_len = function.code().len() as u32;
    for hint in function.hints() {
        if hint.kind == polyasm::HintKind::Runtime {
            runtime_hints.push(hint.value);
            continue;
        }
        for (block_index, block) in blocks.iter_mut().enumerate() {
            let start = starts[block_index];
            let end = starts.get(block_index + 1).copied().unwrap_or(code_len);
            if hint.start >= end || hint.end <= start {
                continue;
            }
            match hint.kind {
                polyasm::HintKind::Machine => {
                    block.loop_bound = Some(
                        block
                            .loop_bound
                            .map_or(hint.value, |bound| bound.min(hint.value)),
                    );
                }
                polyasm::HintKind::Compiler
                    if function.code()[end as usize - 1].opcode
                        == polyasm::Opcode::BranchIf
                        && end - 1 < hint.end =>
                {
                    block.branch_likelihood =
                        Some(BranchLikelihood::from_hint(hint.value));
                }
                polyasm::HintKind::Compiler | polyasm::HintKind::Runtime => {}
            }
        }
    }
}

const MAX_RANGE_CELLS: usize = 4_194_304;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct ValueRange {
    bits: u8,
    min: u64,
    max: u64,
}

impl ValueRange {
    #[inline]
    fn exact(ty: polyasm::ValueType, value: u64) -> Self {
        let bits = ty.bytes() as u8 * 8;
        let value = value & value_mask(bits);
        Self {
            bits,
            min: value,
            max: value,
        }
    }

    #[inline]
    fn top(ty: polyasm::ValueType) -> Self {
        let bits = ty.bytes() as u8 * 8;
        Self {
            bits,
            min: 0,
            max: value_mask(bits),
        }
    }

    #[inline]
    const fn is_exact(self) -> bool {
        self.min == self.max
    }

    fn join(self, incoming: Self, widen: bool) -> Self {
        debug_assert_eq!(self.bits, incoming.bits);
        let mut min = self.min.min(incoming.min);
        let mut max = self.max.max(incoming.max);
        if widen {
            if min < self.min {
                min = 0;
            }
            if max > self.max {
                max = value_mask(self.bits);
            }
        }
        Self {
            bits: self.bits,
            min,
            max,
        }
    }
}

fn analyze_ranges(
    function: &polyasm::Function,
    starts: &[u32],
    memory_pages: Option<u32>,
) -> Result<Option<Vec<Option<Vec<ValueRange>>>>> {
    let cells = starts.len().saturating_mul(function.registers().len());
    if cells > MAX_RANGE_CELLS {
        return Ok(None);
    }

    let mut initial = function
        .registers()
        .iter()
        .copied()
        .map(|ty| ValueRange::exact(ty, 0))
        .collect::<Vec<_>>();
    for (&ty, range) in function.params().iter().zip(&mut initial) {
        *range = ValueRange::top(ty);
    }
    let mut entries = vec![None; starts.len()];
    entries[0] = Some(initial);
    let mut queued = vec![false; starts.len()];
    queued[0] = true;
    let mut work = vec![0_usize];

    while let Some(block) = work.pop() {
        queued[block] = false;
        let mut output = entries[block]
            .as_ref()
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?
            .clone();
        let start = starts[block] as usize;
        let end = starts
            .get(block + 1)
            .copied()
            .map_or(function.code().len(), |end| end as usize);
        for instruction in &function.code()[start..end] {
            transfer_ranges(function, instruction, &mut output, memory_pages)?;
        }
        for successor in range_successors(function, starts, block)?
            .into_iter()
            .flatten()
        {
            let changed = merge_range_entry(
                &mut entries[successor],
                &output,
                successor <= block,
            );
            if changed && !queued[successor] {
                queued[successor] = true;
                work.push(successor);
            }
        }
    }
    Ok(Some(entries))
}

fn range_successors(
    function: &polyasm::Function,
    starts: &[u32],
    block: usize,
) -> Result<[Option<usize>; 2]> {
    let end = starts
        .get(block + 1)
        .copied()
        .unwrap_or(function.code().len() as u32);
    let instruction = &function.code()[end as usize - 1];
    let target = |pc: i64| {
        u32::try_from(pc)
            .ok()
            .and_then(|pc| starts.binary_search(&pc).ok())
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))
    };
    let fallthrough = || {
        starts
            .get(block + 1)
            .map(|_| block + 1)
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))
    };
    match instruction.opcode {
        polyasm::Opcode::Branch => {
            Ok([Some(target(instruction.immediate)?), None])
        }
        polyasm::Opcode::BranchIf => {
            Ok([Some(target(instruction.immediate)?), Some(fallthrough()?)])
        }
        polyasm::Opcode::Return | polyasm::Opcode::Trap => Ok([None, None]),
        _ if block + 1 < starts.len() => Ok([Some(block + 1), None]),
        _ => Err(Error::new(ErrorKind::InvalidControlFlow)),
    }
}

fn merge_range_entry(
    entry: &mut Option<Vec<ValueRange>>,
    incoming: &[ValueRange],
    widen: bool,
) -> bool {
    let Some(current) = entry else {
        *entry = Some(incoming.to_vec());
        return true;
    };
    let mut changed = false;
    for (current, &incoming) in current.iter_mut().zip(incoming) {
        let joined = current.join(incoming, widen);
        changed |= joined != *current;
        *current = joined;
    }
    changed
}

fn transfer_ranges(
    function: &polyasm::Function,
    instruction: &polyasm::Instruction,
    ranges: &mut [ValueRange],
    memory_pages: Option<u32>,
) -> Result<()> {
    use polyasm::Opcode as P;

    let read = |register: u16| {
        ranges
            .get(register as usize)
            .copied()
            .ok_or(Error::new(ErrorKind::InvalidRegister))
    };
    let result = match instruction.opcode {
        P::Const => Some(ValueRange::exact(
            instruction.ty,
            instruction.immediate as u64,
        )),
        P::Move => Some(read(instruction.src0)?),
        P::Neg | P::Not => {
            Some(unary_range(instruction.opcode, read(instruction.src0)?))
        }
        P::Add
        | P::And
        | P::Div
        | P::Mul
        | P::Or
        | P::Rem
        | P::ShiftLeft
        | P::ShiftRight
        | P::Sub
        | P::Xor => Some(binary_range(
            instruction.opcode,
            instruction.ty,
            read(instruction.src0)?,
            read(instruction.src1)?,
        )),
        P::CompareEq
        | P::CompareGe
        | P::CompareGt
        | P::CompareLe
        | P::CompareLt
        | P::CompareNe => Some(ValueRange {
            bits: function.registers()[instruction.dst as usize].bytes() as u8
                * 8,
            min: 0,
            max: 1,
        }),
        P::Select => {
            let condition = read(instruction.src0)?;
            let when_true = read(instruction.src1)?;
            let when_false = read(
                u16::try_from(instruction.immediate)
                    .map_err(|_| Error::new(ErrorKind::InvalidRegister))?,
            )?;
            Some(if condition.is_exact() {
                if condition.min == 0 {
                    when_false
                } else {
                    when_true
                }
            } else {
                when_true.join(when_false, false)
            })
        }
        P::Load
        | P::AtomicAdd
        | P::AtomicAnd
        | P::AtomicExchange
        | P::AtomicOr
        | P::AtomicXor
        | P::Call
        | P::Syscall => {
            (instruction.dst != polyasm::UNUSED_REGISTER).then(|| {
                ValueRange::top(function.registers()[instruction.dst as usize])
            })
        }
        P::MemorySize => Some(memory_pages.map_or_else(
            || ValueRange::top(instruction.ty),
            |pages| ValueRange::exact(instruction.ty, u64::from(pages)),
        )),
        P::MemoryGrow => Some(ValueRange::top(instruction.ty)),
        P::Nop | P::Store | P::Branch | P::BranchIf | P::Return | P::Trap => {
            None
        }
    };
    if let Some(result) = result {
        let output = ranges
            .get_mut(instruction.dst as usize)
            .ok_or(Error::new(ErrorKind::InvalidRegister))?;
        *output = result;
    }
    Ok(())
}

fn unary_range(opcode: polyasm::Opcode, input: ValueRange) -> ValueRange {
    let mask = value_mask(input.bits);
    if input.is_exact() {
        let value = match opcode {
            polyasm::Opcode::Neg => 0_u64.wrapping_sub(input.min) & mask,
            polyasm::Opcode::Not => !input.min & mask,
            _ => return input,
        };
        return ValueRange {
            min: value,
            max: value,
            ..input
        };
    }
    match opcode {
        polyasm::Opcode::Not => ValueRange {
            min: mask ^ input.max,
            max: mask ^ input.min,
            ..input
        },
        polyasm::Opcode::Neg if input.min != 0 => {
            let modulus = 1_u128 << input.bits;
            ValueRange {
                min: (modulus - u128::from(input.max)) as u64,
                max: (modulus - u128::from(input.min)) as u64,
                ..input
            }
        }
        polyasm::Opcode::Neg => ValueRange {
            min: 0,
            max: mask,
            ..input
        },
        _ => input,
    }
}

fn binary_range(
    opcode: polyasm::Opcode,
    ty: polyasm::ValueType,
    lhs: ValueRange,
    rhs: ValueRange,
) -> ValueRange {
    let top = ValueRange::top(ty);
    if ty.is_float() {
        return top;
    }
    if lhs.is_exact() && rhs.is_exact() {
        return exact_binary(opcode, ty, lhs.min, rhs.min)
            .map_or(top, |value| ValueRange::exact(ty, value));
    }
    let mask = u128::from(value_mask(lhs.bits));
    let bounded = |min: u128, max: u128| {
        (max <= mask).then_some(ValueRange {
            bits: lhs.bits,
            min: min as u64,
            max: max as u64,
        })
    };
    match opcode {
        polyasm::Opcode::Add => bounded(
            u128::from(lhs.min) + u128::from(rhs.min),
            u128::from(lhs.max) + u128::from(rhs.max),
        ),
        polyasm::Opcode::Sub if lhs.min >= rhs.max => bounded(
            u128::from(lhs.min - rhs.max),
            u128::from(lhs.max - rhs.min),
        ),
        polyasm::Opcode::Mul => bounded(
            u128::from(lhs.min) * u128::from(rhs.min),
            u128::from(lhs.max) * u128::from(rhs.max),
        ),
        polyasm::Opcode::And => Some(ValueRange {
            bits: lhs.bits,
            min: 0,
            max: lhs.max.min(rhs.max),
        }),
        polyasm::Opcode::Or | polyasm::Opcode::Xor => Some(ValueRange {
            bits: lhs.bits,
            min: 0,
            max: covering_mask(lhs.max) | covering_mask(rhs.max),
        }),
        polyasm::Opcode::Div if !ty.is_signed() && rhs.min != 0 => bounded(
            u128::from(lhs.min / rhs.max),
            u128::from(lhs.max / rhs.min),
        ),
        polyasm::Opcode::Rem if !ty.is_signed() && rhs.min != 0 => {
            bounded(0, u128::from(lhs.max.min(rhs.max - 1)))
        }
        polyasm::Opcode::ShiftLeft if rhs.is_exact() => {
            let shift = (rhs.min as u32) & u32::from(lhs.bits - 1);
            bounded(u128::from(lhs.min) << shift, u128::from(lhs.max) << shift)
        }
        polyasm::Opcode::ShiftRight if rhs.is_exact() && !ty.is_signed() => {
            let shift = (rhs.min as u32) & u32::from(lhs.bits - 1);
            bounded(u128::from(lhs.min >> shift), u128::from(lhs.max >> shift))
        }
        _ => None,
    }
    .unwrap_or(top)
}

fn exact_binary(
    opcode: polyasm::Opcode,
    ty: polyasm::ValueType,
    lhs: u64,
    rhs: u64,
) -> Option<u64> {
    let bits = ty.bytes() as u8 * 8;
    let mask = value_mask(bits);
    let shift = (rhs as u32) & u32::from(bits - 1);
    let value = match opcode {
        polyasm::Opcode::Add => lhs.wrapping_add(rhs),
        polyasm::Opcode::And => lhs & rhs,
        polyasm::Opcode::Mul => lhs.wrapping_mul(rhs),
        polyasm::Opcode::Or => lhs | rhs,
        polyasm::Opcode::ShiftLeft => lhs.wrapping_shl(shift),
        polyasm::Opcode::Sub => lhs.wrapping_sub(rhs),
        polyasm::Opcode::Xor => lhs ^ rhs,
        polyasm::Opcode::ShiftRight if ty.is_signed() => {
            signed_value(lhs, bits).wrapping_shr(shift) as u64
        }
        polyasm::Opcode::ShiftRight => lhs.wrapping_shr(shift),
        polyasm::Opcode::Div | polyasm::Opcode::Rem if rhs == 0 => return None,
        polyasm::Opcode::Div if ty.is_signed() => {
            let lhs = signed_value(lhs, bits);
            let rhs = signed_value(rhs, bits);
            let minimum = -(1_i128 << (bits - 1));
            if lhs == minimum && rhs == -1 {
                return None;
            }
            (lhs / rhs) as u64
        }
        polyasm::Opcode::Rem if ty.is_signed() => {
            let lhs = signed_value(lhs, bits);
            let rhs = signed_value(rhs, bits);
            let minimum = -(1_i128 << (bits - 1));
            if lhs == minimum && rhs == -1 {
                0
            } else {
                (lhs % rhs) as u64
            }
        }
        polyasm::Opcode::Div => lhs / rhs,
        polyasm::Opcode::Rem => lhs % rhs,
        _ => return None,
    };
    Some(value & mask)
}

#[inline]
fn signed_value(value: u64, bits: u8) -> i128 {
    if bits == 32 {
        value as u32 as i32 as i128
    } else {
        value as i64 as i128
    }
}

#[inline]
const fn value_mask(bits: u8) -> u64 {
    if bits == 64 {
        u64::MAX
    } else {
        (1_u64 << bits) - 1
    }
}

#[inline]
const fn covering_mask(value: u64) -> u64 {
    if value == 0 {
        0
    } else {
        u64::MAX >> value.leading_zeros()
    }
}

fn memory_address(
    instruction: &polyasm::Instruction,
    ranges: Option<&[ValueRange]>,
    memory_bytes: Option<u64>,
) -> Result<MemoryAddress> {
    let fallback = || {
        Ok(MemoryAddress::Register {
            base: instruction.src0,
            offset: i32::try_from(instruction.immediate)
                .map_err(|_| Error::new(ErrorKind::InvalidMemory))?,
            upper_bound: None,
        })
    };
    let (Some(ranges), Some(memory_bytes)) = (ranges, memory_bytes) else {
        return fallback();
    };
    let Some(base) = ranges.get(instruction.src0 as usize).copied() else {
        return Err(Error::new(ErrorKind::InvalidRegister));
    };
    let Some((min, max)) = effective_range(base, instruction.immediate) else {
        return fallback();
    };
    let width = instruction.ty.bytes() as u64;
    let atomic = matches!(
        instruction.opcode,
        polyasm::Opcode::AtomicAdd
            | polyasm::Opcode::AtomicAnd
            | polyasm::Opcode::AtomicExchange
            | polyasm::Opcode::AtomicOr
            | polyasm::Opcode::AtomicXor
    );
    let bounded = max
        .checked_add(width)
        .is_some_and(|end| end <= memory_bytes);
    let aligned = !atomic || min == max && min.is_multiple_of(width);
    if !bounded || !aligned {
        return fallback();
    }
    if min == max {
        return u32::try_from(min)
            .map(MemoryAddress::Fixed)
            .map_err(|_| Error::new(ErrorKind::InvalidMemory));
    }
    let offset = i32::try_from(instruction.immediate)
        .ok()
        .filter(|&offset| offset >= 0);
    let upper_bound = u32::try_from(max).ok();
    match (offset, upper_bound) {
        (Some(offset), Some(upper_bound)) => Ok(MemoryAddress::Register {
            base: instruction.src0,
            offset,
            upper_bound: Some(MemoryUpperBound::new(upper_bound)),
        }),
        _ => fallback(),
    }
}

fn effective_range(range: ValueRange, offset: i64) -> Option<(u64, u64)> {
    if offset >= 0 {
        let offset = offset as u64;
        Some((
            range.min.checked_add(offset)?,
            range.max.checked_add(offset)?,
        ))
    } else {
        let offset = offset.unsigned_abs();
        Some((
            range.min.checked_sub(offset)?,
            range.max.checked_sub(offset)?,
        ))
    }
}

fn lower_instruction(
    instruction: &polyasm::Instruction,
    ranges: Option<&[ValueRange]>,
    memory_bytes: Option<u64>,
) -> Result<Instruction> {
    use polyasm::Opcode as P;
    let ty = ValueType::from(instruction.ty);
    let register_operand = |register| Operand::Register(register);
    let binary = |operator| Instruction::Binary {
        operator,
        ty,
        dst: instruction.dst,
        lhs: register_operand(instruction.src0),
        rhs: register_operand(instruction.src1),
    };
    let compare = |operator| Instruction::Compare {
        operator,
        ty,
        dst: instruction.dst,
        lhs: register_operand(instruction.src0),
        rhs: register_operand(instruction.src1),
    };
    let memory = || memory_address(instruction, ranges, memory_bytes);
    let output = match instruction.opcode {
        P::Nop => Instruction::Nop,
        P::Const => Instruction::Const {
            dst: instruction.dst,
            value: immediate(instruction.ty, instruction.immediate),
        },
        P::Move => Instruction::Move {
            dst: instruction.dst,
            src: instruction.src0,
        },
        P::Neg => Instruction::Unary {
            operator: UnaryOperator::Neg,
            ty,
            dst: instruction.dst,
            src: instruction.src0,
        },
        P::Not => Instruction::Unary {
            operator: UnaryOperator::Not,
            ty,
            dst: instruction.dst,
            src: instruction.src0,
        },
        P::Add => binary(BinaryOperator::Add),
        P::And => binary(BinaryOperator::And),
        P::Div if instruction.ty.is_signed() => {
            binary(BinaryOperator::DivSigned)
        }
        P::Div => binary(BinaryOperator::DivUnsigned),
        P::Mul => binary(BinaryOperator::Mul),
        P::Or => binary(BinaryOperator::Or),
        P::Rem if instruction.ty.is_signed() => {
            binary(BinaryOperator::RemSigned)
        }
        P::Rem => binary(BinaryOperator::RemUnsigned),
        P::ShiftLeft => binary(BinaryOperator::ShiftLeft),
        P::ShiftRight if instruction.ty.is_signed() => {
            binary(BinaryOperator::ShiftRightSigned)
        }
        P::ShiftRight => binary(BinaryOperator::ShiftRightUnsigned),
        P::Sub => binary(BinaryOperator::Sub),
        P::Xor => binary(BinaryOperator::Xor),
        P::CompareEq => compare(CompareOperator::Equal),
        P::CompareGe if instruction.ty.is_signed() => {
            compare(CompareOperator::GreaterOrEqualSigned)
        }
        P::CompareGe => compare(CompareOperator::GreaterOrEqualUnsigned),
        P::CompareGt if instruction.ty.is_signed() => {
            compare(CompareOperator::GreaterSigned)
        }
        P::CompareGt => compare(CompareOperator::GreaterUnsigned),
        P::CompareLe if instruction.ty.is_signed() => {
            compare(CompareOperator::LessOrEqualSigned)
        }
        P::CompareLe => compare(CompareOperator::LessOrEqualUnsigned),
        P::CompareLt if instruction.ty.is_signed() => {
            compare(CompareOperator::LessSigned)
        }
        P::CompareLt => compare(CompareOperator::LessUnsigned),
        P::CompareNe => compare(CompareOperator::NotEqual),
        P::Select => Instruction::Select {
            ty,
            dst: instruction.dst,
            condition: instruction.src0,
            when_true: instruction.src1,
            when_false: u16::try_from(instruction.immediate)
                .map_err(|_| Error::new(ErrorKind::InvalidRegister))?,
        },
        P::Load => Instruction::Load {
            ty,
            width: memory_width(instruction.ty),
            dst: instruction.dst,
            address: memory()?,
        },
        P::MemoryGrow => Instruction::MemoryGrow {
            dst: instruction.dst,
            pages: instruction.src0,
        },
        P::MemorySize => Instruction::MemorySize {
            dst: instruction.dst,
        },
        P::Store => Instruction::Store {
            width: memory_width(instruction.ty),
            address: memory()?,
            src: instruction.src1,
        },
        P::AtomicAdd
        | P::AtomicAnd
        | P::AtomicExchange
        | P::AtomicOr
        | P::AtomicXor => Instruction::Atomic {
            operator: match instruction.opcode {
                P::AtomicAdd => AtomicOperator::Add,
                P::AtomicAnd => AtomicOperator::And,
                P::AtomicExchange => AtomicOperator::Exchange,
                P::AtomicOr => AtomicOperator::Or,
                P::AtomicXor => AtomicOperator::Xor,
                _ => unreachable!(),
            },
            width: memory_width(instruction.ty),
            dst: instruction.dst,
            address: memory()?,
            src: instruction.src1,
            expected: None,
        },
        P::Call => {
            let count = instruction.src1 as usize;
            let end = (instruction.src0 as usize)
                .checked_add(count)
                .ok_or(Error::new(ErrorKind::InvalidRegister))?;
            let args = (instruction.src0 as usize..end)
                .map(|register| register as u16)
                .collect();
            let results = if instruction.dst == polyasm::UNUSED_REGISTER {
                Vec::new()
            } else {
                vec![instruction.dst]
            };
            Instruction::Call {
                function: u32::try_from(instruction.immediate)
                    .map_err(|_| Error::new(ErrorKind::InvalidSignature))?,
                args,
                results,
            }
        }
        P::Syscall => {
            let count = instruction.src1 as usize;
            let end = (instruction.src0 as usize)
                .checked_add(count)
                .ok_or(Error::new(ErrorKind::InvalidRegister))?;
            Instruction::Syscall {
                number: u16::try_from(instruction.immediate)
                    .map_err(|_| Error::new(ErrorKind::InvalidImmediate))?,
                args: (instruction.src0 as usize..end)
                    .map(|register| register as u16)
                    .collect(),
                results: if instruction.dst == polyasm::UNUSED_REGISTER {
                    Vec::new()
                } else {
                    vec![instruction.dst]
                },
            }
        }
        P::Branch | P::BranchIf | P::Return | P::Trap => {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
    };
    Ok(output)
}

fn immediate(ty: polyasm::ValueType, bits: i64) -> Immediate {
    match ty {
        polyasm::ValueType::F32 => Immediate::F32(bits as u32),
        polyasm::ValueType::F64 => Immediate::F64(bits as u64),
        polyasm::ValueType::I32 => Immediate::I32(bits as i32),
        polyasm::ValueType::I64 => Immediate::I64(bits),
        polyasm::ValueType::U32 => Immediate::U32(bits as u32),
        polyasm::ValueType::U64 => Immediate::U64(bits as u64),
    }
}

fn memory_width(ty: polyasm::ValueType) -> MemoryWidth {
    match ty.bytes() {
        4 => MemoryWidth::U32,
        8 => MemoryWidth::U64,
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{lower_function, lower_module};
    use crate::{
        capability::{AnalysisHints, Capability, FunctionAnalyzer},
        error::ErrorKind,
        graph::{
            BasicBlock, BranchLikelihood, Function as GraphFunction, Immediate,
            Instruction as GraphInstruction, MemoryAddress, MemoryUpperBound,
            MemoryWidth, Signature, Terminator, ValueType,
        },
    };

    fn lower(
        function: polyasm::Function,
        memory_pages: u32,
    ) -> crate::graph::Function {
        let mut module = polyasm::Module::new(memory_pages);
        module.push_function(function);
        lower_module(&module).unwrap().functions.remove(0)
    }

    fn load_address(function: &crate::graph::Function) -> MemoryAddress {
        function
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find_map(|instruction| match instruction {
                GraphInstruction::Load { address, .. } => Some(*address),
                _ => None,
            })
            .unwrap()
    }

    fn ranged_load() -> polyasm::Function {
        polyasm::Function::new(
            "ranged",
            vec![polyasm::ValueType::U64],
            Some(polyasm::ValueType::U32),
            vec![
                polyasm::ValueType::U64,
                polyasm::ValueType::U64,
                polyasm::ValueType::U64,
                polyasm::ValueType::U32,
            ],
            vec![
                polyasm::Instruction::constant(
                    polyasm::ValueType::U64,
                    1,
                    65_532,
                ),
                polyasm::Instruction::binary(
                    polyasm::Opcode::And,
                    polyasm::ValueType::U64,
                    2,
                    0,
                    1,
                ),
                polyasm::Instruction::load(polyasm::ValueType::U32, 3, 2, 0),
                polyasm::Instruction::return_(polyasm::ValueType::U32, 3),
            ],
        )
    }

    #[test]
    fn splits_linear_bytecode_at_branches() {
        let mut module = polyasm::Module::new(1);
        let function = polyasm::Function::new(
            "entry",
            vec![],
            None,
            vec![],
            vec![polyasm::Instruction::branch(0)],
        );
        module.push_function(function);
        let lowered = lower_module(&module).unwrap();
        assert_eq!(lowered.functions.len(), 1);
        assert!(matches!(
            lowered.functions[0].blocks[0].terminator,
            Terminator::Jump(0)
        ));
    }

    #[test]
    fn lowers_all_hint_kinds() {
        let mut module = polyasm::Module::new(1);
        let mut function = polyasm::Function::new(
            "hinted",
            vec![],
            None,
            vec![polyasm::ValueType::I32],
            vec![
                polyasm::Instruction::constant(polyasm::ValueType::I32, 0, 1),
                polyasm::Instruction::branch_if(0, 1),
                polyasm::Instruction::return_void(),
            ],
        );
        function.push_hint(polyasm::Hint::new(
            polyasm::HintKind::Machine,
            1,
            2,
            4,
        ));
        function.push_hint(polyasm::Hint::new(
            polyasm::HintKind::Compiler,
            1,
            2,
            1,
        ));
        function.push_hint(polyasm::Hint::new(
            polyasm::HintKind::Runtime,
            0,
            2,
            77,
        ));
        module.push_function(function);

        let lowered = lower_module(&module).unwrap();
        let function = &lowered.functions[0];
        assert_eq!(function.blocks[1].loop_bound, Some(4));
        assert_eq!(
            function.blocks[1].branch_likelihood,
            Some(BranchLikelihood::True)
        );
        assert_eq!(function.runtime_hints, [77]);
    }

    #[test]
    fn maps_bytecode_pcs_to_exact_rust_source_offsets() {
        let source = b"fn answer() -> i32 { 42 }".to_vec();
        let mut module = polyasm::Module::new(1);
        let source_index = module.push_source(polyasm::Source::new(
            polyasm::SourceLanguage::Rust,
            "answer.rs",
            source.clone(),
        ));
        let mut function = polyasm::Function::new(
            "answer",
            vec![],
            Some(polyasm::ValueType::I32),
            vec![polyasm::ValueType::I32],
            vec![
                polyasm::Instruction::constant(polyasm::ValueType::I32, 0, 42),
                polyasm::Instruction::return_(polyasm::ValueType::I32, 0),
            ],
        );
        function.set_source(Some(source_index));
        function.push_location(polyasm::DebugLocation::new(
            0,
            source_index,
            1,
            22,
        ));
        function.push_location(polyasm::DebugLocation::new(
            1,
            source_index,
            1,
            25,
        ));
        let entry = module.push_function(function);
        module.set_entry(entry);

        let lowered = lower_module(&module).unwrap();
        let debug = lowered.debug.unwrap();
        assert_eq!(debug.rust, source);
        assert_eq!(debug.mappings.len(), 2);
        assert_eq!(debug.mappings[0].instruction, 0);
        assert_eq!(debug.mappings[0].source_start, 21);
        assert_eq!(debug.mappings[1].instruction, 1);
        assert_eq!(debug.mappings[1].source_start, 24);
    }

    #[test]
    fn folds_only_in_bounds_constant_addresses() {
        let function = |address, offset| {
            polyasm::Function::new(
                "load",
                vec![],
                Some(polyasm::ValueType::U32),
                vec![polyasm::ValueType::U64, polyasm::ValueType::U32],
                vec![
                    polyasm::Instruction::constant(
                        polyasm::ValueType::U64,
                        0,
                        address,
                    ),
                    polyasm::Instruction::load(
                        polyasm::ValueType::U32,
                        1,
                        0,
                        offset,
                    ),
                    polyasm::Instruction::return_(polyasm::ValueType::U32, 1),
                ],
            )
        };
        let in_bounds = lower(function(64, 0), 1);
        assert_eq!(load_address(&in_bounds), MemoryAddress::Fixed(64));
        let report = FunctionAnalyzer
            .analyze_with_memory(&in_bounds, AnalysisHints::default(), 1)
            .unwrap();
        assert!(report.proves(Capability::StaticMemory));
        assert!(report.proves(Capability::Native));

        assert_eq!(
            load_address(&lower(function(68, -4), 1)),
            MemoryAddress::Fixed(64)
        );

        let one_page = lower(function(65_534, 0), 1);
        assert!(matches!(
            load_address(&one_page),
            MemoryAddress::Register {
                upper_bound: None,
                ..
            }
        ));
        let two_pages = lower(function(65_534, 0), 2);
        assert_eq!(load_address(&two_pages), MemoryAddress::Fixed(65_534));
        assert!(matches!(
            load_address(&lower(function(-1, 1), 1)),
            MemoryAddress::Register {
                upper_bound: None,
                ..
            }
        ));
    }

    #[test]
    fn proves_masked_ranges_and_fails_closed_after_redefinition() {
        let ranged = lower(ranged_load(), 1);
        assert_eq!(
            load_address(&ranged),
            MemoryAddress::Register {
                base: 2,
                offset: 0,
                upper_bound: Some(MemoryUpperBound::new(65_532)),
            }
        );
        let report = FunctionAnalyzer
            .analyze_with_memory(&ranged, AnalysisHints::default(), 1)
            .unwrap();
        assert!(!report.proves(Capability::StaticMemory));
        assert!(report.proves(Capability::StaticMemoryUpper));
        assert!(report.proves(Capability::Native));

        let redefined = polyasm::Function::new(
            "redefined",
            vec![],
            Some(polyasm::ValueType::U32),
            vec![polyasm::ValueType::U64, polyasm::ValueType::U32],
            vec![
                polyasm::Instruction::constant(polyasm::ValueType::U64, 0, 4),
                polyasm::Instruction::constant(
                    polyasm::ValueType::U64,
                    0,
                    65_534,
                ),
                polyasm::Instruction::load(polyasm::ValueType::U32, 1, 0, 0),
                polyasm::Instruction::return_(polyasm::ValueType::U32, 1),
            ],
        );
        assert!(matches!(
            load_address(&lower(redefined, 1)),
            MemoryAddress::Register {
                upper_bound: None,
                ..
            }
        ));
    }

    #[test]
    fn joins_cfg_ranges_and_widens_loops() {
        let joined = polyasm::Function::new(
            "joined",
            vec![polyasm::ValueType::I32],
            Some(polyasm::ValueType::U32),
            vec![
                polyasm::ValueType::I32,
                polyasm::ValueType::U64,
                polyasm::ValueType::U32,
            ],
            vec![
                polyasm::Instruction::constant(polyasm::ValueType::U64, 1, 4),
                polyasm::Instruction::branch_if(0, 4),
                polyasm::Instruction::constant(polyasm::ValueType::U64, 1, 8),
                polyasm::Instruction::branch(5),
                polyasm::Instruction::constant(polyasm::ValueType::U64, 1, 12),
                polyasm::Instruction::load(polyasm::ValueType::U32, 2, 1, 0),
                polyasm::Instruction::return_(polyasm::ValueType::U32, 2),
            ],
        );
        assert_eq!(
            load_address(&lower(joined, 1)),
            MemoryAddress::Register {
                base: 1,
                offset: 0,
                upper_bound: Some(MemoryUpperBound::new(12)),
            }
        );

        let looped = polyasm::Function::new(
            "looped",
            vec![polyasm::ValueType::I32],
            Some(polyasm::ValueType::U32),
            vec![
                polyasm::ValueType::I32,
                polyasm::ValueType::U64,
                polyasm::ValueType::U64,
                polyasm::ValueType::U32,
            ],
            vec![
                polyasm::Instruction::constant(polyasm::ValueType::U64, 1, 0),
                polyasm::Instruction::constant(polyasm::ValueType::U64, 2, 1),
                polyasm::Instruction::binary(
                    polyasm::Opcode::Add,
                    polyasm::ValueType::U64,
                    1,
                    1,
                    2,
                ),
                polyasm::Instruction::load(polyasm::ValueType::U32, 3, 1, 0),
                polyasm::Instruction::branch_if(0, 2),
                polyasm::Instruction::return_(polyasm::ValueType::U32, 3),
            ],
        );
        assert!(matches!(
            load_address(&lower(looped, 1)),
            MemoryAddress::Register {
                upper_bound: None,
                ..
            }
        ));
    }

    #[test]
    fn binds_memory_proofs_to_the_verified_graph() {
        let function = lower(ranged_load(), 1);
        let address = load_address(&function);
        let mut changed = function.clone();
        let GraphInstruction::Const { value, .. } =
            &mut changed.blocks[0].instructions[0]
        else {
            panic!("expected constant");
        };
        *value = Immediate::U64(0);
        let error = FunctionAnalyzer
            .analyze_with_memory(&changed, AnalysisHints::default(), 1)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidMemory);

        let mut replayed = GraphFunction::new(
            "replayed",
            Signature {
                params: vec![ValueType::U64; 3],
                returns: vec![ValueType::U32],
            },
        );
        replayed.registers.push(ValueType::U32);
        replayed.blocks.push(BasicBlock::new(
            vec![GraphInstruction::Load {
                ty: ValueType::U32,
                width: MemoryWidth::U32,
                dst: 3,
                address,
            }],
            Terminator::Return(vec![3]),
        ));
        let error = FunctionAnalyzer
            .analyze_with_memory(&replayed, AnalysisHints::default(), 1)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidMemory);
    }

    #[test]
    fn seals_verified_call_contracts_for_portable_backends() {
        let caller = || {
            polyasm::Function::new(
                "caller",
                vec![],
                Some(polyasm::ValueType::I32),
                vec![polyasm::ValueType::I32],
                vec![
                    polyasm::Instruction::call(
                        polyasm::ValueType::I32,
                        0,
                        0,
                        0,
                        0,
                    ),
                    polyasm::Instruction::return_(polyasm::ValueType::I32, 0),
                ],
            )
        };
        let standalone_source = caller();
        let standalone = lower_function(&standalone_source).unwrap();
        let report = FunctionAnalyzer
            .analyze(&standalone, AnalysisHints::default())
            .unwrap();
        assert!(!report.proves(Capability::Rust));
        assert!(!report.proves(Capability::Wasm));

        let mut module = polyasm::Module::new(1);
        module.push_function(polyasm::Function::new(
            "callee",
            vec![],
            Some(polyasm::ValueType::I32),
            vec![polyasm::ValueType::I32],
            vec![
                polyasm::Instruction::constant(polyasm::ValueType::I32, 0, 7),
                polyasm::Instruction::return_(polyasm::ValueType::I32, 0),
            ],
        ));
        let entry = module.push_function(caller());
        module.set_entry(entry);
        let lowered = lower_module(&module).unwrap();
        let report = FunctionAnalyzer
            .analyze(&lowered.functions[1], AnalysisHints::default())
            .unwrap();
        assert!(report.proves(Capability::Rust));
        assert!(report.proves(Capability::Wasm));

        let mut changed = lowered.functions[1].clone();
        let GraphInstruction::Call { function, .. } =
            &mut changed.blocks[0].instructions[0]
        else {
            panic!("expected call");
        };
        *function = 1;
        let error = FunctionAnalyzer
            .analyze(&changed, AnalysisHints::default())
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidSignature);
    }
}
