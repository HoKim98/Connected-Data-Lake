extern crate alloc;

use alloc::{vec, vec::Vec};

use crate::{
    capability::{AnalysisHints, FunctionAnalyzer},
    error::{Error, ErrorKind, Result},
    graph::{BasicBlock, Function, Instruction, Module, Register, Terminator},
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

/// Builds an execution-only module in which every verifiably closed direct
/// call between acyclic CFGs is expanded into its caller CFG.
///
/// The source module remains the authority for callable identity, debug
/// locations, and portable fallback. A function is left unchanged when any
/// call is open, recursive, targets a portable fallback, or lacks an intact
/// compiler-issued signature contract. Consumers must still run their normal
/// analyzer and emitter over the returned clone.
pub fn specialize_closed_calls(module: &Module) -> Result<Module> {
    if module.functions.is_empty() {
        return Err(Error::new(ErrorKind::EmptyModule));
    }
    if module
        .entry
        .is_some_and(|entry| entry.to_usize() >= module.functions.len())
    {
        return Err(Error::new(ErrorKind::InvalidEntry));
    }
    let mut specializer = Specializer {
        module,
        states: vec![State::Pending; module.functions.len()],
    };
    let mut functions = Vec::with_capacity(module.functions.len());
    for function in 0..module.functions.len() {
        let specialized = specializer.specialize(function)?;
        let kept = match specialized {
            Some(specialized) => specialized,
            None => module
                .functions
                .get(function)
                .ok_or_else(|| Error::new(ErrorKind::InvalidEntry))?
                .clone(),
        };
        functions.push(kept);
    }
    let changed = functions != module.functions;
    Ok(Module {
        functions,
        entry: module.entry,
        memory_pages: module.memory_pages,
        debug: if changed { None } else { module.debug.clone() },
    })
}

#[derive(Clone)]
enum State {
    Pending,
    Visiting,
    Ready(Function),
    Unavailable,
}

struct Specializer<'module> {
    module: &'module Module,
    states: Vec<State>,
}

impl Specializer<'_> {
    /// Records one function's specialization state.
    ///
    /// Every write to the state vector goes through here, so the position a
    /// walk produced is checked against the vector once instead of at each of
    /// the dozen places a function is ruled out.
    fn mark(&mut self, function: usize, state: State) -> Result<()> {
        let slot = self
            .states
            .get_mut(function)
            .ok_or_else(|| Error::new(ErrorKind::InvalidEntry))?;
        *slot = state;
        Ok(())
    }

    /// Records that one function cannot be closed, and answers that absence.
    ///
    /// The two statements are paired at every site that gives up, so pairing
    /// them here is what keeps a refusal from leaving the state vector saying
    /// the function is still being visited.
    fn unavailable(&mut self, function: usize) -> Result<Option<Function>> {
        self.mark(function, State::Unavailable)?;
        Ok(None)
    }

    fn specialize(&mut self, function: usize) -> Result<Option<Function>> {
        let state = self
            .states
            .get(function)
            .ok_or_else(|| Error::new(ErrorKind::InvalidEntry))?;
        match state {
            State::Ready(function) => return Ok(Some(function.clone())),
            State::Unavailable | State::Visiting => return Ok(None),
            State::Pending => {}
        }
        self.mark(function, State::Visiting)?;
        let source = self
            .module
            .functions
            .get(function)
            .ok_or_else(|| Error::new(ErrorKind::InvalidEntry))?
            .clone();
        if FunctionAnalyzer
            .analyze(&source, AnalysisHints::default())
            .is_err()
        {
            return self.unavailable(function);
        }
        if has_portable_fallback(&source) {
            return self.unavailable(function);
        }
        if has_cycle(&source) {
            return self.unavailable(function);
        }

        let calls = reachable_calls(&source)?;
        if calls.is_empty() {
            self.mark(function, State::Ready(source.clone()))?;
            return Ok(Some(source));
        }
        let mut callees = Vec::with_capacity(calls.len());
        let mut capability_ceiling = source.capability_ceiling();
        for callee in calls {
            let Some(target) = self.module.functions.get(callee.to_usize())
            else {
                return self.unavailable(function);
            };
            if source.verified_call_signature(callee) != Some(&target.signature)
            {
                return self.unavailable(function);
            }
            let Some(target) = self.specialize(callee.to_usize())? else {
                return self.unavailable(function);
            };
            if has_calls(&target) || has_portable_fallback(&target) {
                return self.unavailable(function);
            }
            capability_ceiling &= target.capability_ceiling();
            callees.push((callee, target));
        }

        let mut expanded = source.clone();
        while let Some((block, instruction, callee)) = next_call(&expanded) {
            let Some((_, target)) =
                callees.iter().find(|(candidate, _)| *candidate == callee)
            else {
                return self.unavailable(function);
            };
            if expand_call(&mut expanded, block, instruction, target).is_err() {
                return self.unavailable(function);
            }
        }
        if has_calls(&expanded) || has_portable_fallback(&expanded) {
            return self.unavailable(function);
        }
        let callable_kind = expanded.callable_kind();
        let Ok(normalized) = crate::normalize::normalize(
            &expanded.signature,
            expanded.registers,
            expanded.blocks,
            expanded.entry,
        ) else {
            return self.unavailable(function);
        };
        let Some(entry) = normalized
            .block_map
            .get(expanded.entry.to_usize())
            .copied()
            .flatten()
        else {
            return self.unavailable(function);
        };
        let mut expanded = Function::from_verified_parts(
            expanded.name,
            expanded.signature,
            normalized.registers,
            normalized.blocks,
            entry,
            expanded.runtime_hints,
            None,
        );
        expanded.set_callable_kind(callable_kind);
        expanded.restrict_capabilities(capability_ceiling);
        if FunctionAnalyzer
            .analyze(&expanded, AnalysisHints::default())
            .is_err()
        {
            return self.unavailable(function);
        }
        self.mark(function, State::Ready(expanded.clone()))?;
        Ok(Some(expanded))
    }
}

fn reachable_calls(function: &Function) -> Result<Vec<u32>> {
    let mut calls = Vec::new();
    let mut visited = vec![false; function.blocks.len()];
    let mut pending = vec![function.entry];
    while let Some(block) = pending.pop() {
        let block = block.to_usize();
        let Some(source) = function.blocks.get(block) else {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        };
        let Some(seen) = visited.get_mut(block) else {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        };
        if ::core::mem::replace(seen, true) {
            continue;
        }
        for instruction in &source.instructions {
            if let Instruction::Call { function, .. } = instruction
                && !calls.contains(function)
            {
                calls.push(*function);
            }
        }
        source
            .terminator
            .visit_successors(|successor| pending.push(successor));
    }
    Ok(calls)
}

fn expand_call(
    function: &mut Function,
    block: usize,
    instruction: usize,
    callee: &Function,
) -> Result<()> {
    let source = function
        .blocks
        .get(block)
        .cloned()
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    let Instruction::Call { args, results, .. } = source
        .instructions
        .get(instruction)
        .cloned()
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?
    else {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    };
    if args.len() != callee.signature.params.len()
        || results.len() != callee.signature.returns.len()
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }

    let mut registers = Vec::with_capacity(callee.registers.len());
    for &ty in &callee.registers {
        let register = Register::try_from(function.registers.len())
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        function.registers.push(ty);
        registers.push(register);
    }
    let block_base = u32::try_from(function.blocks.len())
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    let continuation = block_base
        .checked_add(
            u32::try_from(callee.blocks.len())
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
        )
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    let callee_entry = block_base
        .checked_add(callee.entry)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;

    let mut prefix = source
        .instructions
        .get(..instruction)
        .ok_or_else(|| Error::new(ErrorKind::InvalidControlFlow))?
        .to_vec();
    prefix.extend(
        args.iter()
            .zip(&registers)
            .map(|(&src, &dst)| Instruction::Move { dst, src }),
    );
    let slot = function
        .blocks
        .get_mut(block)
        .ok_or_else(|| Error::new(ErrorKind::InvalidControlFlow))?;
    *slot = BasicBlock {
        branch_likelihood: None,
        instructions: prefix,
        terminator: Terminator::Jump(callee_entry),
        loop_bound: source.loop_bound,
    };

    for source in &callee.blocks {
        let mut instructions = source
            .instructions
            .iter()
            .map(|instruction| {
                instruction.try_map_registers(|register| {
                    registers
                        .get(register.to_usize())
                        .copied()
                        .ok_or(Error::new(ErrorKind::InvalidRegister))
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let terminator = match &source.terminator {
            Terminator::Return(returns) => {
                if returns.len() != results.len() {
                    return Err(Error::new(ErrorKind::InvalidSignature));
                }
                for (&src, &dst) in returns.iter().zip(&results) {
                    let src = registers
                        .get(src.to_usize())
                        .copied()
                        .ok_or(Error::new(ErrorKind::InvalidRegister))?;
                    instructions.push(Instruction::Move { dst, src });
                }
                Terminator::Jump(continuation)
            }
            Terminator::Jump(target) => Terminator::Jump(remap_block(
                block_base,
                *target,
                callee.blocks.len(),
            )?),
            Terminator::Branch {
                condition,
                when_true,
                when_false,
            } => Terminator::Branch {
                condition: registers
                    .get(condition.to_usize())
                    .copied()
                    .ok_or(Error::new(ErrorKind::InvalidRegister))?,
                when_true: remap_block(
                    block_base,
                    *when_true,
                    callee.blocks.len(),
                )?,
                when_false: remap_block(
                    block_base,
                    *when_false,
                    callee.blocks.len(),
                )?,
            },
            Terminator::Unreachable => Terminator::Unreachable,
            Terminator::PortableFallback { .. } => {
                return Err(Error::new(ErrorKind::InvalidControlFlow));
            }
        };
        function.blocks.push(BasicBlock {
            branch_likelihood: source.branch_likelihood,
            instructions,
            terminator,
            loop_bound: source.loop_bound,
        });
    }
    function.blocks.push(BasicBlock {
        branch_likelihood: source.branch_likelihood,
        instructions: instruction
            .checked_add(1)
            .and_then(|next| source.instructions.get(next..))
            .ok_or_else(|| Error::new(ErrorKind::InvalidControlFlow))?
            .to_vec(),
        terminator: source.terminator,
        loop_bound: None,
    });
    Ok(())
}

fn remap_block(base: u32, block: u32, blocks: usize) -> Result<u32> {
    if block.to_usize() >= blocks {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    base.checked_add(block)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
}

fn next_call(function: &Function) -> Option<(usize, usize, u32)> {
    let mut visited = vec![false; function.blocks.len()];
    let mut pending = vec![function.entry];
    while let Some(block) = pending.pop() {
        let block = block.to_usize();
        let body = function.blocks.get(block)?;
        if ::core::mem::replace(visited.get_mut(block)?, true) {
            continue;
        }
        for (instruction, opcode) in body.instructions.iter().enumerate() {
            if let Instruction::Call { function, .. } = opcode {
                return Some((block, instruction, *function));
            }
        }
        body.terminator
            .visit_successors(|successor| pending.push(successor));
    }
    None
}

#[inline]
fn has_calls(function: &Function) -> bool {
    next_call(function).is_some()
}

fn has_portable_fallback(function: &Function) -> bool {
    let mut visited = vec![false; function.blocks.len()];
    let mut pending = vec![function.entry];
    while let Some(block) = pending.pop() {
        let block = block.to_usize();
        let Some(source) = function.blocks.get(block) else {
            return true;
        };
        if visited[block] {
            continue;
        }
        visited[block] = true;
        if matches!(source.terminator, Terminator::PortableFallback { .. }) {
            return true;
        }
        source
            .terminator
            .visit_successors(|successor| pending.push(successor));
    }
    false
}

fn has_cycle(function: &Function) -> bool {
    fn visit(function: &Function, block: usize, colors: &mut [u8]) -> bool {
        colors[block] = 1;
        let mut cycle = false;
        function.blocks[block]
            .terminator
            .visit_successors(|successor| {
                let successor = successor.to_usize();
                cycle |= successor >= colors.len()
                    || colors[successor] == 1
                    || colors[successor] == 0
                        && visit(function, successor, colors);
            });
        colors[block] = 2;
        cycle
    }

    let mut colors = vec![0_u8; function.blocks.len()];
    function.entry.to_usize() >= function.blocks.len()
        || visit(function, function.entry.to_usize(), &mut colors)
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use super::*;
    use crate::{
        capability::{Capability, FunctionAnalyzer},
        emit::{EbpfEmitter, EbpfProgramKind},
        graph::{
            BinaryOperator, BranchLikelihood, DebugSource, Immediate, Operand,
            Signature, ValueType,
        },
    };

    fn module(functions: Vec<Function>, entry: u32) -> Module {
        Module {
            functions,
            entry: Some(entry),
            memory_pages: 1,
            debug: None,
        }
    }

    fn verified_function(
        name: &str,
        signature: Signature,
        registers: Vec<ValueType>,
        blocks: Vec<BasicBlock>,
        contracts: Option<&[Signature]>,
    ) -> Function {
        Function::from_verified_parts(
            String::from(name),
            signature,
            registers,
            blocks,
            0,
            vec![],
            contracts,
        )
    }

    fn has_call(function: &Function) -> bool {
        function.blocks.iter().any(|block| {
            block.instructions.iter().any(|instruction| {
                matches!(instruction, Instruction::Call { .. })
            })
        })
    }

    #[test]
    fn expands_a_verified_mid_block_call_and_callee_cfg_for_ebpf() {
        let signature = Signature {
            params: vec![],
            returns: vec![ValueType::U64],
        };
        let contracts = vec![signature.clone(), signature.clone()];
        let callee = verified_function(
            "callee",
            signature.clone(),
            vec![ValueType::U32, ValueType::U64],
            vec![
                BasicBlock::new(
                    vec![Instruction::Const {
                        dst: 0,
                        value: Immediate::U32(1),
                    }],
                    Terminator::Branch {
                        condition: 0,
                        when_true: 1,
                        when_false: 2,
                    },
                ),
                BasicBlock::new(
                    vec![Instruction::Const {
                        dst: 1,
                        value: Immediate::U64(41),
                    }],
                    Terminator::Return(vec![1]),
                ),
                BasicBlock::new(
                    vec![Instruction::Const {
                        dst: 1,
                        value: Immediate::U64(42),
                    }],
                    Terminator::Return(vec![1]),
                ),
            ],
            None,
        );
        let caller = verified_function(
            "caller",
            signature,
            vec![ValueType::U64],
            vec![BasicBlock::new(
                vec![
                    Instruction::Nop,
                    Instruction::Call {
                        function: 0,
                        args: vec![],
                        results: vec![0],
                    },
                    Instruction::Binary {
                        operator: BinaryOperator::Add,
                        ty: ValueType::U64,
                        dst: 0,
                        lhs: Operand::Register(0),
                        rhs: Operand::Immediate(Immediate::U64(1)),
                    },
                ],
                Terminator::Return(vec![0]),
            )],
            Some(&contracts),
        );
        let source = module(vec![callee, caller], 1);
        let retained = source.clone();

        let specialized = specialize_closed_calls(&source).unwrap();

        assert_eq!(source, retained);
        let caller = &specialized.functions[1];
        assert_eq!(caller.signature.params, vec![]);
        assert_eq!(caller.signature.returns, vec![ValueType::U64]);
        assert_eq!(caller.entry, 0);
        assert!(!has_call(caller));
        assert_eq!(caller.blocks.len(), 5);
        assert_eq!(
            caller.blocks[1].terminator,
            Terminator::Branch {
                condition: 1,
                when_true: 2,
                when_false: 3,
            }
        );
        assert_eq!(caller.blocks[2].terminator, Terminator::Jump(4));
        assert_eq!(caller.blocks[3].terminator, Terminator::Jump(4));
        let report = FunctionAnalyzer
            .analyze(caller, AnalysisHints::default())
            .unwrap();
        assert!(report.proves(Capability::Ebpf));
        assert!(report.proves(Capability::LinuxSafe));
        assert!(EbpfEmitter::new(EbpfProgramKind::Ebpf).emit(caller).is_ok());
    }

    #[test]
    fn maps_callee_parameters_to_fresh_registers() {
        let signature = Signature {
            params: vec![ValueType::U32],
            returns: vec![ValueType::U32],
        };
        let contracts = vec![signature.clone(), signature.clone()];
        let callee = verified_function(
            "callee",
            signature.clone(),
            vec![ValueType::U32],
            vec![BasicBlock::new(vec![], Terminator::Return(vec![0]))],
            None,
        );
        let caller = verified_function(
            "caller",
            signature,
            vec![ValueType::U32, ValueType::U32],
            vec![BasicBlock::new(
                vec![Instruction::Call {
                    function: 0,
                    args: vec![0],
                    results: vec![1],
                }],
                Terminator::Return(vec![1]),
            )],
            Some(&contracts),
        );

        let specialized =
            specialize_closed_calls(&module(vec![callee, caller], 1)).unwrap();
        let caller = &specialized.functions[1];
        assert_eq!(caller.signature.params, vec![ValueType::U32]);
        assert_eq!(caller.registers[0], ValueType::U32);
        assert_eq!(
            caller.blocks[0].instructions,
            vec![Instruction::Move { dst: 2, src: 0 }]
        );
        assert_eq!(caller.registers.len(), 3);
    }

    #[test]
    fn preserves_the_caller_scalar_region_abi() {
        let signature = Signature {
            params: vec![ValueType::U32],
            returns: vec![ValueType::U32],
        };
        let contracts = vec![signature.clone(), signature.clone()];
        let callee = verified_function(
            "callee",
            signature.clone(),
            vec![ValueType::U32],
            vec![BasicBlock::new(vec![], Terminator::Return(vec![0]))],
            None,
        );
        let caller = verified_function(
            "caller",
            signature,
            vec![ValueType::U32, ValueType::U32],
            vec![BasicBlock::new(
                vec![Instruction::Call {
                    function: 0,
                    args: vec![0],
                    results: vec![1],
                }],
                Terminator::Return(vec![1]),
            )],
            Some(&contracts),
        );

        let specialized =
            specialize_closed_calls(&module(vec![callee, caller], 1)).unwrap();
        let caller = &specialized.functions[1];
        assert_eq!(
            crate::emit::ebpf::UserEbpfAbi::for_function(caller)
                .unwrap()
                .parameter_count(),
            1
        );
        assert!(crate::emit::ebpf::UserEbpfEmitter.emit(caller).is_ok());
    }

    #[test]
    fn moves_call_block_metadata_to_the_semantic_cfg_edges() {
        let callee_signature = Signature::default();
        let caller_signature = Signature {
            params: vec![ValueType::U32],
            returns: vec![],
        };
        let contracts =
            vec![callee_signature.clone(), caller_signature.clone()];
        let callee = verified_function(
            "callee",
            callee_signature,
            vec![],
            vec![BasicBlock::new(vec![], Terminator::Return(vec![]))],
            None,
        );
        let caller = verified_function(
            "caller",
            caller_signature,
            vec![ValueType::U32],
            vec![
                BasicBlock::new(
                    vec![Instruction::Call {
                        function: 0,
                        args: vec![],
                        results: vec![],
                    }],
                    Terminator::Branch {
                        condition: 0,
                        when_true: 1,
                        when_false: 2,
                    },
                )
                .with_branch_likelihood(BranchLikelihood::True)
                .with_loop_bound(7),
                BasicBlock::new(vec![], Terminator::Return(vec![])),
                BasicBlock::new(vec![], Terminator::Return(vec![])),
            ],
            Some(&contracts),
        );

        let specialized =
            specialize_closed_calls(&module(vec![callee, caller], 1)).unwrap();
        let caller = &specialized.functions[1];
        assert_eq!(caller.blocks[0].loop_bound, Some(7));
        assert_eq!(caller.blocks[0].branch_likelihood, None);
        assert_eq!(caller.blocks[4].loop_bound, None);
        assert_eq!(
            caller.blocks[4].branch_likelihood,
            Some(BranchLikelihood::True)
        );
    }

    #[test]
    fn specializes_nested_calls_bottom_up() {
        let signature = Signature {
            params: vec![],
            returns: vec![ValueType::U32],
        };
        let contracts = vec![signature.clone(); 3];
        let leaf = verified_function(
            "leaf",
            signature.clone(),
            vec![ValueType::U32],
            vec![BasicBlock::new(
                vec![Instruction::Const {
                    dst: 0,
                    value: Immediate::U32(7),
                }],
                Terminator::Return(vec![0]),
            )],
            None,
        );
        let middle = verified_function(
            "middle",
            signature.clone(),
            vec![ValueType::U32],
            vec![BasicBlock::new(
                vec![Instruction::Call {
                    function: 0,
                    args: vec![],
                    results: vec![0],
                }],
                Terminator::Return(vec![0]),
            )],
            Some(&contracts),
        );
        let root = verified_function(
            "root",
            signature,
            vec![ValueType::U32],
            vec![BasicBlock::new(
                vec![Instruction::Call {
                    function: 1,
                    args: vec![],
                    results: vec![0],
                }],
                Terminator::Return(vec![0]),
            )],
            Some(&contracts),
        );

        let specialized =
            specialize_closed_calls(&module(vec![leaf, middle, root], 2))
                .unwrap();
        assert!(
            specialized
                .functions
                .iter()
                .all(|function| !has_call(function))
        );
    }

    #[test]
    fn intersects_every_inlined_negative_capability_ceiling() {
        let signature = Signature {
            params: vec![],
            returns: vec![ValueType::U32],
        };
        let contracts = vec![signature.clone(), signature.clone()];
        let mut callee = verified_function(
            "callee",
            signature.clone(),
            vec![ValueType::U32],
            vec![BasicBlock::new(
                vec![Instruction::Const {
                    dst: 0,
                    value: Immediate::U32(7),
                }],
                Terminator::Return(vec![0]),
            )],
            None,
        );
        callee.restrict_capabilities(
            ::polyasm::ALWAYS_CAPABILITY_MASK & !Capability::Ebpf.bit(),
        );
        let caller = verified_function(
            "caller",
            signature,
            vec![ValueType::U32],
            vec![BasicBlock::new(
                vec![Instruction::Call {
                    function: 0,
                    args: vec![],
                    results: vec![0],
                }],
                Terminator::Return(vec![0]),
            )],
            Some(&contracts),
        );

        let specialized =
            specialize_closed_calls(&module(vec![callee, caller], 1)).unwrap();
        let report = FunctionAnalyzer
            .analyze(&specialized.functions[1], AnalysisHints::default())
            .unwrap();
        assert!(!report.proves(Capability::Ebpf));
    }

    #[test]
    fn recursion_stays_explicit_and_fails_ebpf_admission() {
        let signature = Signature {
            params: vec![],
            returns: vec![],
        };
        let contracts = vec![signature.clone()];
        let recursive = verified_function(
            "recursive",
            signature,
            vec![],
            vec![BasicBlock::new(
                vec![Instruction::Call {
                    function: 0,
                    args: vec![],
                    results: vec![],
                }],
                Terminator::Return(vec![]),
            )],
            Some(&contracts),
        );
        let source = module(vec![recursive], 0);

        let specialized = specialize_closed_calls(&source).unwrap();
        assert_eq!(specialized, source);
        let report = FunctionAnalyzer
            .analyze(&specialized.functions[0], AnalysisHints::default())
            .unwrap();
        assert!(!report.proves(Capability::Ebpf));
        assert!(
            EbpfEmitter::default()
                .emit(&specialized.functions[0])
                .is_err()
        );
    }

    #[test]
    fn a_bounded_cfg_loop_with_a_call_stays_explicit() {
        let signature = Signature::default();
        let contracts = vec![signature.clone(), signature.clone()];
        let callee = verified_function(
            "callee",
            signature.clone(),
            vec![],
            vec![BasicBlock::new(vec![], Terminator::Return(vec![]))],
            None,
        );
        let caller = verified_function(
            "caller",
            signature,
            vec![],
            vec![
                BasicBlock::new(
                    vec![Instruction::Call {
                        function: 0,
                        args: vec![],
                        results: vec![],
                    }],
                    Terminator::Jump(1),
                ),
                BasicBlock::new(vec![], Terminator::Jump(0)).with_loop_bound(4),
            ],
            Some(&contracts),
        );
        let source = module(vec![callee, caller], 1);

        assert_eq!(specialize_closed_calls(&source).unwrap(), source);
        assert!(has_call(&source.functions[1]));
    }

    #[test]
    fn an_open_call_stays_explicit() {
        let mut caller = Function::new("open", Signature::default());
        caller.blocks.push(BasicBlock::new(
            vec![Instruction::Call {
                function: 0,
                args: vec![],
                results: vec![],
            }],
            Terminator::Return(vec![]),
        ));
        let source = module(vec![caller], 0);

        let specialized = specialize_closed_calls(&source).unwrap();
        assert_eq!(specialized, source);
        assert!(has_call(&specialized.functions[0]));
    }

    #[test]
    fn a_portable_fallback_callee_stays_explicit() {
        let signature = Signature::default();
        let contracts = vec![signature.clone(), signature.clone()];
        let callee = verified_function(
            "portable",
            signature.clone(),
            vec![],
            vec![BasicBlock::new(
                vec![],
                Terminator::PortableFallback { record: 0 },
            )],
            None,
        );
        let caller = verified_function(
            "caller",
            signature,
            vec![],
            vec![BasicBlock::new(
                vec![Instruction::Call {
                    function: 0,
                    args: vec![],
                    results: vec![],
                }],
                Terminator::Return(vec![]),
            )],
            Some(&contracts),
        );
        let source = module(vec![callee, caller], 1);

        let specialized = specialize_closed_calls(&source).unwrap();
        assert_eq!(specialized, source);
        assert!(has_call(&specialized.functions[1]));
    }

    #[test]
    fn rejects_a_mutated_compiler_proof_shape() {
        let signature = Signature::default();
        let contracts = vec![signature.clone()];
        let mut caller = verified_function(
            "caller",
            signature,
            vec![],
            vec![BasicBlock::new(
                vec![Instruction::Call {
                    function: 0,
                    args: vec![],
                    results: vec![],
                }],
                Terminator::Return(vec![]),
            )],
            Some(&contracts),
        );
        caller.blocks[0].instructions.insert(0, Instruction::Nop);

        let source = module(vec![caller], 0);
        assert_eq!(specialize_closed_calls(&source).unwrap(), source);
        assert!(has_call(&source.functions[0]));
    }

    #[test]
    fn rejects_a_contract_that_does_not_match_the_actual_callee() {
        let actual = Signature {
            params: vec![],
            returns: vec![ValueType::U32],
        };
        let stale = Signature {
            params: vec![],
            returns: vec![ValueType::U64],
        };
        let contracts = vec![stale.clone(), stale.clone()];
        let callee = verified_function(
            "callee",
            actual,
            vec![ValueType::U32],
            vec![BasicBlock::new(
                vec![Instruction::Const {
                    dst: 0,
                    value: Immediate::U32(1),
                }],
                Terminator::Return(vec![0]),
            )],
            None,
        );
        let caller = verified_function(
            "caller",
            stale,
            vec![ValueType::U64],
            vec![BasicBlock::new(
                vec![Instruction::Call {
                    function: 0,
                    args: vec![],
                    results: vec![0],
                }],
                Terminator::Return(vec![0]),
            )],
            Some(&contracts),
        );
        let source = module(vec![callee, caller], 1);

        assert_eq!(specialize_closed_calls(&source).unwrap(), source);
        assert!(has_call(&source.functions[1]));
    }

    #[test]
    fn clears_debug_only_on_the_execution_clone() {
        let signature = Signature::default();
        let contracts = vec![signature.clone(), signature.clone()];
        let callee = verified_function(
            "callee",
            signature.clone(),
            vec![],
            vec![BasicBlock::new(vec![], Terminator::Return(vec![]))],
            None,
        );
        let caller = verified_function(
            "caller",
            signature,
            vec![],
            vec![BasicBlock::new(
                vec![Instruction::Call {
                    function: 0,
                    args: vec![],
                    results: vec![],
                }],
                Terminator::Return(vec![]),
            )],
            Some(&contracts),
        );
        let mut source = module(vec![callee, caller], 1);
        source.debug = Some(DebugSource {
            rust: b"fn caller() {}".to_vec(),
            mappings: vec![],
        });

        let specialized = specialize_closed_calls(&source).unwrap();
        assert!(source.debug.is_some());
        assert!(specialized.debug.is_none());
    }
}
