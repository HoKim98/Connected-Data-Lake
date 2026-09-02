extern crate alloc;

mod ranges;
#[cfg(test)]
mod tests;

use alloc::{string::ToString, vec, vec::Vec};

use self::ranges::{
    ValueRange, analyze_ranges, exact_register, memory_address, transfer_ranges,
};
use crate::{
    capability::Capability,
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, BasicBlock, BinaryOperator, BlockId, BranchLikelihood,
        CallableKind, CompareOperator, DebugProjection, DebugRange, DebugScope,
        DebugSource, DebugVariable, Function, Immediate, Instruction,
        MemoryWidth, Module, Operand, Signature, SourceMapping, Terminator,
        UnaryOperator, ValueType,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

/// Lowers the executable `polyasm` bytecode model into compiler CFGs.
#[inline]
pub fn lower_module(module: &::polyasm::Module) -> Result<Module> {
    lower_module_with_block_starts(module).map(|(module, _)| module)
}

/// Lowers the module and reports the bytecode program counter beginning each
/// retained block, so a caller can restate a graph proof in the bytecode
/// statement coordinates [`polyasm::always_block_starts`] partitions.
pub fn lower_module_with_block_starts(
    module: &::polyasm::Module,
) -> Result<(Module, Vec<Vec<u32>>)> {
    // Verification is a guard, and no guard may be linked into a measured
    // build, so the check is compiled only where it is asked for. Lowering
    // without it is the intended behaviour rather than a compromise: the
    // module is still verified by whoever admits it, just not here.
    #[cfg(feature = "guard-verify")]
    {
        ::polyasm::verify(module).map_err(|error| {
            let mut output = Error::new(ErrorKind::InvalidControlFlow);
            if let Some(function) = error.function() {
                output = output.at_function(function);
            }
            if let Some(instruction) = error.instruction_index() {
                output = output.at_instruction(instruction);
            }
            output
        })?;
    }
    let call_contracts = module
        .functions()
        .iter()
        .map(lower_signature)
        .collect::<Result<Vec<_>>>()?;
    let mut lowered = Vec::with_capacity(module.functions().len());
    for (index, function) in module.functions().iter().enumerate() {
        lowered.push(
            lower_function_with_memory(
                function,
                Some(module.memory_pages()),
                Some(&call_contracts),
            )
            .map_err(|error| error.at_function_index(index))?,
        );
    }
    let debug = rust_debug_source(module, &lowered)?;
    let block_starts = lowered.iter().map(retained_block_starts).collect();
    Ok((
        Module {
            functions: lowered.into_iter().map(|item| item.function).collect(),
            entry: module.entry(),
            memory_pages: module.memory_pages(),
            debug,
        },
        block_starts,
    ))
}

fn retained_block_starts(lowered: &LoweredFunction) -> Vec<u32> {
    let mut starts = vec![0_u32; lowered.function.blocks.len()];
    for (block, &start) in lowered.starts.iter().enumerate() {
        if let Some(retained) = lowered.block_map.get(block).copied().flatten()
        {
            starts[retained.to_usize()] = start;
        }
    }
    starts
}

/// Lowers one verified linear bytecode function into basic blocks.
#[inline]
pub fn lower_function(function: &::polyasm::Function) -> Result<Function> {
    lower_function_with_memory(function, None, None).map(|item| item.function)
}

#[cfg(test)]
pub(crate) fn explicit_function(
    name: impl Into<::alloc::string::String>,
    params: Vec<::polyasm::ValueType>,
    result: Option<::polyasm::ValueType>,
    registers: Vec<::polyasm::ValueType>,
    code: Vec<::polyasm::Instruction>,
) -> ::polyasm::Function {
    let mut function =
        ::polyasm::Function::new(name, params, result, registers, code);
    // Test bytecode is a serialized-domain fixture: its statement proofs must
    // obey the same complete, normalized scope contract as production output.
    for scope in ::polyasm::always_scopes(
        &function,
        ::polyasm::AlwaysScopeKind::Function,
        ::polyasm::ALWAYS_CAPABILITY_MASK,
    )
    .expect("test fixture must have a representable scope partition")
    {
        function.push_always_scope(scope);
    }
    function
}

struct LoweredFunction {
    block_map: Vec<Option<u32>>,
    function: Function,
    starts: Vec<u32>,
}

fn lower_function_with_memory(
    function: &::polyasm::Function,
    memory_pages: Option<u32>,
    call_contracts: Option<&[Signature]>,
) -> Result<LoweredFunction> {
    if function.code().is_empty() {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    let starts = block_starts(function)?;
    let range_entries = analyze_ranges(function, &starts, memory_pages)?;
    let memory_bytes = memory_pages.and_then(|pages| {
        u64::from(pages).checked_mul(::polyasm::PAGE_SIZE.to_u64())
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
        let code = &function.code()[start.to_usize()..end as usize];
        let last = code
            .last()
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        let (body, mut terminator) = match last.opcode {
            ::polyasm::Opcode::Branch => (
                &code[..code.len() - 1],
                Terminator::Jump(block_for_pc(
                    u32::try_from(last.immediate).map_err(|_| {
                        Error::new(ErrorKind::InvalidControlFlow)
                    })?,
                )?),
            ),
            ::polyasm::Opcode::BranchIf => {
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
            ::polyasm::Opcode::Return => (
                &code[..code.len() - 1],
                if function.result().is_some() {
                    Terminator::Return(vec![last.src0])
                } else {
                    Terminator::Return(Vec::new())
                },
            ),
            ::polyasm::Opcode::PortableFallback => (
                &code[..code.len() - 1],
                Terminator::PortableFallback {
                    record: u32::try_from(last.immediate).map_err(|_| {
                        Error::new(ErrorKind::InvalidControlFlow)
                    })?,
                },
            ),
            ::polyasm::Opcode::Trap => {
                (&code[..code.len() - 1], Terminator::Unreachable)
            }
            _ if block_index + 1 < starts.len() => {
                (code, Terminator::Jump((block_index + 1) as u32))
            }
            _ => return Err(Error::new(ErrorKind::InvalidControlFlow)),
        };
        let reachable = range_entries
            .as_ref()
            .is_none_or(|entries| entries[block_index].is_some());
        if !reachable {
            blocks.push(BasicBlock::new(
                vec![Instruction::Nop; body.len()],
                Terminator::Unreachable,
            ));
            continue;
        }
        let mut instructions = Vec::with_capacity(body.len());
        let mut ranges = range_entries
            .as_ref()
            .and_then(|entries| entries[block_index].clone());
        for (offset, instruction) in body.iter().enumerate() {
            let lowered =
                lower_instruction(instruction, ranges.as_deref(), memory_bytes)
                    .map_err(|error| {
                        error.at_instruction(start + offset as u32)
                    })?;
            if let Some(ranges) = &mut ranges {
                transfer_ranges(function, instruction, ranges, memory_pages)?;
            }
            instructions.push(fold_exact_definition(
                function,
                instruction,
                lowered,
                ranges.as_deref(),
            )?);
        }
        if let Terminator::Branch {
            when_true,
            when_false,
            ..
        } = terminator
            && let Some(condition) =
                exact_register(ranges.as_deref(), last.src0)
        {
            terminator = Terminator::Jump(if condition == 0 {
                when_false
            } else {
                when_true
            });
        }
        blocks.push(BasicBlock::new(instructions, terminator));
    }
    let mut runtime_hints = Vec::new();
    lower_hints(function, &starts, &mut blocks, &mut runtime_hints);
    let signature = lower_signature(function)?;
    let normalized = crate::normalize::normalize(
        &signature,
        function
            .registers()
            .iter()
            .copied()
            .map(ValueType::try_from)
            .collect::<Result<Vec<_>>>()?,
        blocks,
        0,
    )?;
    let capability_ceiling = function.always_scopes().first().map_or(
        ::polyasm::ALWAYS_CAPABILITY_MASK,
        |scope| {
            scope.capabilities()
                | Capability::Wasm.bit()
                | Capability::Rust.bit()
                | Capability::Native.bit()
                | Capability::LlvmBridge.bit()
        },
    );
    let callable_kind = source_callable_kind(function)?;
    let debug_scopes = function
        .debug_scopes()
        .iter()
        .map(|scope| DebugScope {
            parent: scope.parent(),
        })
        .collect();
    let debug_variables = function
        .debug_variables()
        .iter()
        .filter_map(|variable| {
            let ranges = match remap_debug_ranges(
                variable.ranges(),
                &starts,
                &normalized.block_map,
                &normalized.blocks,
                function.code().len() as u32,
            ) {
                Ok(Some(ranges)) => ranges,
                Ok(None) => return None,
                Err(error) => return Some(Err(error)),
            };
            Some(Ok(DebugVariable {
                name: variable.name().to_string(),
                scope: variable.scope(),
                local: variable.local(),
                register: variable
                    .register()
                    .and_then(|register| {
                        normalized.register_map.get(register.to_usize())
                    })
                    .copied()
                    .flatten(),
                projections: variable
                    .projections()
                    .iter()
                    .map(lower_debug_projection)
                    .collect(),
                ranges,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut function = Function::from_verified_parts(
        function.name().to_string(),
        signature,
        normalized.registers,
        normalized.blocks,
        0,
        runtime_hints,
        call_contracts,
    );
    function.set_debug(debug_scopes, debug_variables);
    function.set_callable_kind(callable_kind);
    function.restrict_capabilities(capability_ceiling);
    Ok(LoweredFunction {
        block_map: normalized.block_map,
        function,
        starts,
    })
}

fn lower_debug_projection(
    projection: &::polyasm::DebugProjection,
) -> DebugProjection {
    match projection {
        ::polyasm::DebugProjection::Deref => DebugProjection::Deref,
        ::polyasm::DebugProjection::Field(field) => {
            DebugProjection::Field(*field)
        }
        ::polyasm::DebugProjection::Index(local) => {
            DebugProjection::Index(*local)
        }
        ::polyasm::DebugProjection::ConstantIndex {
            offset,
            min_length,
            from_end,
        } => DebugProjection::ConstantIndex {
            offset: *offset,
            min_length: *min_length,
            from_end: *from_end,
        },
        ::polyasm::DebugProjection::Subslice { from, to, from_end } => {
            DebugProjection::Subslice {
                from: *from,
                to: *to,
                from_end: *from_end,
            }
        }
        ::polyasm::DebugProjection::Downcast(variant) => {
            DebugProjection::Downcast(*variant)
        }
        ::polyasm::DebugProjection::OpaqueCast => DebugProjection::OpaqueCast,
        ::polyasm::DebugProjection::UnwrapUnsafeBinder => {
            DebugProjection::UnwrapUnsafeBinder
        }
    }
}

fn remap_debug_ranges(
    ranges: &[::polyasm::DebugRange],
    starts: &[u32],
    block_map: &[Option<BlockId>],
    blocks: &[BasicBlock],
    code_len: u32,
) -> Result<Option<Vec<DebugRange>>> {
    let mut bases = Vec::with_capacity(blocks.len());
    let mut graph_end = 0_u32;
    for block in blocks {
        bases.push(graph_end);
        graph_end = graph_end
            .checked_add(
                u32::try_from(block.instructions.len())
                    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
            )
            .and_then(|end| end.checked_add(1))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    let mut remapped = Vec::<DebugRange>::new();
    for range in ranges {
        for (original, &block_start) in starts.iter().enumerate() {
            let block_end =
                starts.get(original + 1).copied().unwrap_or(code_len);
            let start = range.start.max(block_start);
            let end = range.end.min(block_end);
            if start >= end {
                continue;
            }
            let Some(block) = block_map.get(original).copied().flatten() else {
                continue;
            };
            let block = block.to_usize();
            let base = *bases
                .get(block)
                .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
            let mapped_start = base
                .checked_add(start - block_start)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            let mut mapped_end = base
                .checked_add(end - block_start)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            if end == block_end && range.end > block_end {
                mapped_end = bases.get(block + 1).copied().unwrap_or(graph_end);
            }
            if let Some(previous) = remapped.last_mut()
                && mapped_start <= previous.end
            {
                previous.end = previous.end.max(mapped_end);
            } else {
                remapped.push(DebugRange {
                    start: mapped_start,
                    end: mapped_end,
                });
            }
        }
    }
    Ok((!remapped.is_empty()).then_some(remapped))
}

/// Reads the callable kind one authored root scope reports.
///
/// A function authoring no root claims no capability, so it lowers as a plain
/// function under the same absent-evidence ceiling `capability_ceiling` uses.
fn source_callable_kind(
    function: &::polyasm::Function,
) -> Result<CallableKind> {
    let mut roots = function.always_scopes().iter().filter(|scope| {
        scope_block(scope).is_none() && scope_instruction(scope).is_none()
    });
    let root = roots.next();
    if roots.next().is_some() {
        return Err(Error::new(ErrorKind::InvalidProperty));
    }
    match root.map(::polyasm::AlwaysScope::kind) {
        Some(::polyasm::AlwaysScopeKind::Closure) => Ok(CallableKind::Closure),
        Some(::polyasm::AlwaysScopeKind::Function) => {
            Ok(CallableKind::Function)
        }
        Some(
            ::polyasm::AlwaysScopeKind::Statement
            | ::polyasm::AlwaysScopeKind::StatementRange,
        ) => Err(Error::new(ErrorKind::InvalidSignature)),
        None => Ok(CallableKind::Function),
    }
}

/// The block one always-scope names, absent where it names the function.
///
/// `polyasm` still spells that absence as a reserved ordinal in the scope
/// record. Reading it through here is what keeps the reserved value from
/// spreading into the comparison at the use site: when the accessor itself
/// answers an `Option`, this function's body is what changes, and nothing
/// that reads it does. Paired with [`scope_instruction`], and with the same
/// pair spelled the other way round in `polyasm`'s own verifier.
#[inline]
fn scope_block(scope: &::polyasm::AlwaysScope) -> Option<u32> {
    (scope.block() != u32::MAX).then(|| scope.block())
}

/// The instruction one always-scope names, absent for the same reason and
/// read the same way. See [`scope_block`].
#[inline]
fn scope_instruction(scope: &::polyasm::AlwaysScope) -> Option<u32> {
    (scope.instruction() != u32::MAX).then(|| scope.instruction())
}

fn lower_signature(function: &::polyasm::Function) -> Result<Signature> {
    Ok(Signature {
        params: function
            .params()
            .iter()
            .copied()
            .map(ValueType::try_from)
            .collect::<Result<Vec<_>>>()?,
        returns: function
            .result()
            .map(ValueType::try_from)
            .transpose()?
            .into_iter()
            .collect(),
    })
}

fn block_starts(function: &::polyasm::Function) -> Result<Vec<u32>> {
    let mut starts = ::polyasm::always_block_starts(function)
        .ok_or_else(|| Error::new(ErrorKind::InvalidControlFlow))?;
    for range in function
        .always_scopes()
        .iter()
        .filter_map(::polyasm::AlwaysScope::range)
    {
        // A serialized statement range is not capability authority. It is a
        // compiler-recorded partition boundary only; each resulting region is
        // independently reanalyzed before target admission.
        starts.push(range.start);
        if range.end < function.code().len() as u32 {
            starts.push(range.end);
        }
    }
    for range in function
        .debug_variables()
        .iter()
        .flat_map(::polyasm::DebugVariable::ranges)
    {
        starts.push(range.start);
        if range.end < function.code().len() as u32 {
            starts.push(range.end);
        }
    }
    for (pc, instruction) in function.code().iter().enumerate() {
        // A call is the offload boundary section 6 partitions regions on, so
        // the lowered partition refines the bytecode one at every call site.
        if instruction.opcode == ::polyasm::Opcode::Call {
            starts.push(pc as u32);
            if pc + 1 < function.code().len() {
                starts.push(pc as u32 + 1);
            }
        }
    }
    starts.sort_unstable();
    starts.dedup();
    if starts
        .last()
        .is_some_and(|&start| start.to_usize() >= function.code().len())
    {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    Ok(starts)
}

fn rust_debug_source(
    module: &::polyasm::Module,
    functions: &[LoweredFunction],
) -> Result<Option<DebugSource>> {
    let source = module
        .entry()
        .and_then(|entry| module.functions().get(entry.to_usize()))
        .and_then(::polyasm::Function::source)
        .filter(|&source| {
            module
                .sources()
                .get(source.to_usize())
                .is_some_and(|source| {
                    source.language() == ::polyasm::SourceLanguage::Rust
                })
        })
        .or_else(|| {
            module
                .sources()
                .iter()
                .position(|source| {
                    source.language() == ::polyasm::SourceLanguage::Rust
                })
                .and_then(|source| u32::try_from(source).ok())
        });
    let Some(source) = source else {
        return Ok(None);
    };
    let Some(rust) = module.sources().get(source.to_usize()) else {
        return Ok(None);
    };
    let rust = rust.contents().to_vec();
    let mut mappings = Vec::new();
    for (function_index, (bytecode, lowered)) in
        module.functions().iter().zip(functions).enumerate()
    {
        let graph = &lowered.function;
        let starts = block_starts(bytecode)?;
        for location in bytecode
            .locations()
            .iter()
            .filter(|location| location.source == source)
        {
            let original_block = starts
                .partition_point(|&start| start <= location.pc)
                .checked_sub(1)
                .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
            let Some(block) =
                lowered.block_map.get(original_block).copied().flatten()
            else {
                continue;
            };
            let instruction = location.pc - starts[original_block];
            if instruction.to_usize()
                > graph.blocks[block.to_usize()].instructions.len()
            {
                return Err(Error::new(ErrorKind::InvalidControlFlow));
            }
            let source_start =
                source_offset(&rust, location.line, location.column)?;
            mappings.push(SourceMapping {
                function: function_index as u32,
                block,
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
    let mut start = if source.starts_with(&[0xef, 0xbb, 0xbf]) {
        3
    } else {
        0
    };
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
        .checked_add(column.saturating_sub(1).to_usize())
        .filter(|&offset| offset < source.len())
        .ok_or(Error::new(ErrorKind::InvalidEntry))?;
    u32::try_from(offset).map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))
}

fn lower_hints(
    function: &::polyasm::Function,
    starts: &[u32],
    blocks: &mut [BasicBlock],
    runtime_hints: &mut Vec<u64>,
) {
    let code_len = function.code().len() as u32;
    for hint in function.hints() {
        if hint.kind == ::polyasm::HintKind::Runtime {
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
                ::polyasm::HintKind::Machine
                    if is_latch(block, block_index as BlockId) =>
                {
                    block.loop_bound = Some(
                        block
                            .loop_bound
                            .map_or(hint.value, |bound| bound.min(hint.value)),
                    );
                }
                ::polyasm::HintKind::Compiler
                    if function.code()[end.to_usize() - 1].opcode
                        == ::polyasm::Opcode::BranchIf
                        && end - 1 < hint.end =>
                {
                    block.branch_likelihood =
                        Some(BranchLikelihood::from_hint(hint.value));
                }
                ::polyasm::HintKind::Machine
                | ::polyasm::HintKind::Compiler
                | ::polyasm::HintKind::Runtime => {}
            }
        }
    }
}

/// Returns whether the block closes a loop, so a machine hint bounds how many
/// times it runs. Every consumer reads a loop bound from the latch of a back
/// edge, and a loop header runs once more than its latch does.
fn is_latch(block: &BasicBlock, block_index: BlockId) -> bool {
    let mut latch = false;
    block
        .terminator
        .visit_successors(|successor| latch |= successor <= block_index);
    latch
}

fn fold_exact_definition(
    function: &::polyasm::Function,
    source: &::polyasm::Instruction,
    lowered: Instruction,
    ranges: Option<&[ValueRange]>,
) -> Result<Instruction> {
    use polyasm::Opcode as P;

    if !matches!(
        source.opcode,
        P::Const
            | P::Move
            | P::Neg
            | P::Not
            | P::Add
            | P::And
            | P::Div
            | P::Mul
            | P::Or
            | P::Rem
            | P::ShiftLeft
            | P::ShiftRight
            | P::Sub
            | P::Xor
            | P::CompareEq
            | P::CompareGe
            | P::CompareGt
            | P::CompareLe
            | P::CompareLt
            | P::CompareNe
            | P::Select
            | P::MemorySize
    ) {
        return Ok(lowered);
    }
    let Some(value) = exact_register(ranges, source.dst) else {
        return Ok(lowered);
    };
    let ty = *function
        .registers()
        .get(source.dst.to_usize())
        .ok_or(Error::new(ErrorKind::InvalidRegister))?;
    Ok(Instruction::Const {
        dst: source.dst,
        value: immediate(ValueType::try_from(ty)?, value.to_i64()),
    })
}

fn lower_instruction(
    instruction: &::polyasm::Instruction,
    ranges: Option<&[ValueRange]>,
    memory_bytes: Option<u64>,
) -> Result<Instruction> {
    use polyasm::Opcode as P;
    let ty = ValueType::try_from(instruction.ty)?;
    let register_operand = |register| Operand::Register(register);
    let binary = |operator| Instruction::Binary {
        operator,
        ty,
        dst: instruction.dst,
        lhs: register_operand(instruction.src0),
        rhs: register_operand(instruction.src1),
    };
    let binary_with_proven_divisor = |operator| Instruction::Binary {
        operator,
        ty,
        dst: instruction.dst,
        lhs: register_operand(instruction.src0),
        rhs: exact_register(ranges, instruction.src1).map_or_else(
            || register_operand(instruction.src1),
            |bits| Operand::Immediate(immediate(ty, bits.to_i64())),
        ),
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
            value: immediate(ty, instruction.immediate),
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
        P::ReinterpretLittle | P::ReinterpretBig => Instruction::Unary {
            operator: UnaryOperator::Reinterpret(
                instruction
                    .opcode
                    .byte_order()
                    .ok_or(Error::new(ErrorKind::UnsupportedOpcode))?,
            ),
            ty,
            dst: instruction.dst,
            src: instruction.src0,
        },
        P::Add => binary(BinaryOperator::Add),
        P::And => binary(BinaryOperator::And),
        P::Div if instruction.ty.is_signed() => {
            binary_with_proven_divisor(BinaryOperator::DivSigned)
        }
        P::Div => binary_with_proven_divisor(BinaryOperator::DivUnsigned),
        P::Mul => binary(BinaryOperator::Mul),
        P::Or => binary(BinaryOperator::Or),
        P::Rem if instruction.ty.is_signed() => {
            binary_with_proven_divisor(BinaryOperator::RemSigned)
        }
        P::Rem => binary_with_proven_divisor(BinaryOperator::RemUnsigned),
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
        P::LoadLittle | P::LoadBig => Instruction::Load {
            order: instruction
                .opcode
                .byte_order()
                .ok_or(Error::new(ErrorKind::UnsupportedOpcode))?,
            ty,
            width: memory_width(instruction.ty)
                .ok_or(Error::new(ErrorKind::UnsupportedValueType))?,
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
        P::StoreLittle | P::StoreBig => Instruction::Store {
            order: instruction
                .opcode
                .byte_order()
                .ok_or(Error::new(ErrorKind::UnsupportedOpcode))?,
            width: memory_width(instruction.ty)
                .ok_or(Error::new(ErrorKind::UnsupportedValueType))?,
            address: memory()?,
            src: instruction.src1,
        },
        P::AtomicAddLittle
        | P::AtomicAddBig
        | P::AtomicAndLittle
        | P::AtomicAndBig
        | P::AtomicExchangeLittle
        | P::AtomicExchangeBig
        | P::AtomicLoadLittle
        | P::AtomicLoadBig
        | P::AtomicOrLittle
        | P::AtomicOrBig
        | P::AtomicStoreLittle
        | P::AtomicStoreBig
        | P::AtomicXorLittle
        | P::AtomicXorBig => Instruction::Atomic {
            order: instruction
                .opcode
                .byte_order()
                .ok_or(Error::new(ErrorKind::UnsupportedOpcode))?,
            operator: match instruction.opcode {
                P::AtomicAddLittle | P::AtomicAddBig => AtomicOperator::Add,
                P::AtomicAndLittle | P::AtomicAndBig => AtomicOperator::And,
                P::AtomicExchangeLittle | P::AtomicExchangeBig => {
                    AtomicOperator::Exchange
                }
                P::AtomicLoadLittle | P::AtomicLoadBig => AtomicOperator::Load,
                P::AtomicOrLittle | P::AtomicOrBig => AtomicOperator::Or,
                P::AtomicStoreLittle | P::AtomicStoreBig => {
                    AtomicOperator::Store
                }
                P::AtomicXorLittle | P::AtomicXorBig => AtomicOperator::Xor,
                _ => {
                    return Err(Error::new(ErrorKind::UnsupportedOpcode));
                }
            },
            width: memory_width(instruction.ty)
                .ok_or(Error::new(ErrorKind::UnsupportedValueType))?,
            dst: instruction.dst,
            address: memory()?,
            src: instruction.src1,
            expected: None,
        },
        P::Call => {
            let count = instruction.src1.to_usize();
            let end = (instruction.src0.to_usize())
                .checked_add(count)
                .ok_or(Error::new(ErrorKind::InvalidRegister))?;
            let args = (instruction.src0.to_usize()..end)
                .map(|register| register as u16)
                .collect();
            let results = if instruction.dst == ::polyasm::UNUSED_REGISTER {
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
            let count = instruction.src1.to_usize();
            let end = (instruction.src0.to_usize())
                .checked_add(count)
                .ok_or(Error::new(ErrorKind::InvalidRegister))?;
            Instruction::Syscall {
                number: u16::try_from(instruction.immediate)
                    .map_err(|_| Error::new(ErrorKind::InvalidImmediate))?,
                args: (instruction.src0.to_usize()..end)
                    .map(|register| register as u16)
                    .collect(),
                results: if instruction.dst == ::polyasm::UNUSED_REGISTER {
                    Vec::new()
                } else {
                    vec![instruction.dst]
                },
            }
        }
        P::PortableFallback => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        P::Branch | P::BranchIf | P::Return | P::Trap => {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
        // The vector opcodes have no graph representation, so they are
        // refused by name here rather than lowered into some scalar shape
        // that would run and answer wrongly.
        _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
    };
    Ok(output)
}

/// Types one immediate as the graph's own scalar type rather than PolyASM's.
///
/// Taking the already-converted type is what keeps this total: the refusal
/// for a vector happens once, where the type is converted, instead of again
/// at every immediate.
fn immediate(ty: ValueType, bits: i64) -> Immediate {
    match ty {
        ValueType::F32 => Immediate::F32(bits as u32),
        ValueType::F64 => Immediate::F64(bits.to_u64()),
        ValueType::I32 => Immediate::I32(bits as i32),
        ValueType::I64 => Immediate::I64(bits),
        ValueType::U32 => Immediate::U32(bits as u32),
        ValueType::U64 => Immediate::U64(bits.to_u64()),
    }
}

/// Names the access width one PolyASM scalar type occupies.
///
/// Answers nothing for a width the graph lane has no memory access for, which
/// is absence rather than a refusal: the caller is already refusing the
/// instruction for a reason it can name, and this function knows only the
/// width.
fn memory_width(ty: ::polyasm::ValueType) -> Option<MemoryWidth> {
    match ty.bytes() {
        4 => Some(MemoryWidth::U32),
        8 => Some(MemoryWidth::U64),
        _ => None,
    }
}
