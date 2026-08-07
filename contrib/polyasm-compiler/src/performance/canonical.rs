extern crate alloc;

mod fingerprint;

pub use self::fingerprint::canonical_state_word;
use self::fingerprint::canonical_state_word_validated;

use crate::{
    capability::{
        FunctionAnalyzer, PortableBackend, supports_portable_instruction,
        validate,
    },
    error::{Error, ErrorKind, Result},
    graph::{Function, Instruction, Terminator},
};

/// A compiler target checked by the borrowed canonical-graph verifier.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CanonicalTarget {
    Native,
    Rust,
    Wasm,
}

impl CanonicalTarget {
    #[inline]
    const fn backend(self) -> PortableBackend {
        match self {
            Self::Native => PortableBackend::Native,
            Self::Rust => PortableBackend::Rust,
            Self::Wasm => PortableBackend::Wasm,
        }
    }
}

/// Whether state comparison checks the whole graph or stops at the first error.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MismatchPolicy {
    Complete,
    FailFast,
}

/// A borrowed typed graph and its expected and observed canonical states.
///
/// Construction borrows all storage. Verification therefore needs no graph
/// clone, replay buffer, checkpoint, or per-iteration heap allocation.
#[derive(Copy, Clone, Debug)]
pub struct CanonicalGraph<'a> {
    expected: &'a [u64],
    function: &'a Function,
    observed: &'a [u64],
}

impl<'a> CanonicalGraph<'a> {
    /// Creates a canonical comparison without copying any input.
    #[inline]
    pub const fn new(
        function: &'a Function,
        expected: &'a [u64],
        observed: &'a [u64],
    ) -> Self {
        Self {
            expected,
            function,
            observed,
        }
    }
}

/// The result of one canonical graph-verification pass.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CanonicalVerification {
    complete: bool,
    first_mismatch: Option<u64>,
    mismatches: u64,
    visited_instructions: u64,
}

impl CanonicalVerification {
    /// Returns whether every instruction was visited.
    #[inline]
    pub const fn is_complete(self) -> bool {
        self.complete
    }

    /// Returns the first mismatching instruction, when present.
    #[inline]
    pub const fn first_mismatch(self) -> Option<u64> {
        self.first_mismatch
    }

    /// Returns the number of mismatches actually observed.
    #[inline]
    pub const fn mismatches(self) -> u64 {
        self.mismatches
    }

    /// Returns the number of typed instructions actually visited.
    #[inline]
    pub const fn visited_instructions(self) -> u64 {
        self.visited_instructions
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct CanonicalVerifierState {
    first_mismatch: Option<u64>,
    mismatches: u64,
    visited_instructions: u64,
}

impl FunctionAnalyzer {
    /// Verifies one borrowed straight-line canonical graph in a single pass.
    ///
    /// Each visited instruction is type-checked and checked against the same
    /// backend facts used by the general capability analyzer. Its complete
    /// typed encoding and expected and observed state words are compared in
    /// that same visit.
    pub fn verify_canonical(
        &self,
        graph: CanonicalGraph<'_>,
        target: CanonicalTarget,
        mismatch_policy: MismatchPolicy,
    ) -> Result<CanonicalVerification> {
        validate_canonical_header(graph.function)?;
        if graph.expected.len() != graph.observed.len() {
            return Err(Error::new(ErrorKind::InvalidSignature));
        }
        let block = &graph.function.blocks[0];
        let mut expected = graph.expected.iter();
        let mut observed = graph.observed.iter();
        let mut state = CanonicalVerifierState::default();
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            validate_canonical_instruction(graph.function, instruction)
                .map_err(|error| {
                    error.at_block(0).at_instruction(instruction_index as u32)
                })?;
            if !supports_portable_instruction(
                graph.function,
                instruction,
                target.backend(),
            ) {
                return Err(Error::new(ErrorKind::TargetIneligible)
                    .at_block(0)
                    .at_instruction(instruction_index as u32));
            }
            let expected = expected
                .next()
                .ok_or(Error::new(ErrorKind::InvalidSignature))?;
            let observed = observed
                .next()
                .ok_or(Error::new(ErrorKind::InvalidSignature))?;
            let canonical = canonical_state_word_validated(
                graph.function,
                instruction,
                instruction_index as u64,
            );
            state.visited_instructions = state
                .visited_instructions
                .checked_add(1)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            if expected != observed || *expected != canonical {
                state.mismatches = state
                    .mismatches
                    .checked_add(1)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
                state.first_mismatch.get_or_insert(instruction_index as u64);
                if mismatch_policy == MismatchPolicy::FailFast {
                    return Ok(CanonicalVerification {
                        complete: false,
                        first_mismatch: state.first_mismatch,
                        mismatches: state.mismatches,
                        visited_instructions: state.visited_instructions,
                    });
                }
            }
        }
        if expected.next().is_some() || observed.next().is_some() {
            return Err(Error::new(ErrorKind::InvalidSignature));
        }
        Ok(CanonicalVerification {
            complete: true,
            first_mismatch: state.first_mismatch,
            mismatches: state.mismatches,
            visited_instructions: state.visited_instructions,
        })
    }
}

fn validate_canonical_header(function: &Function) -> Result<()> {
    if function.blocks.len() != 1 || function.entry != 0 {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    if function.signature.params.len() > function.registers.len()
        || function.registers[..function.signature.params.len()]
            != function.signature.params
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    let Terminator::Return(registers) = &function.blocks[0].terminator else {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    };
    if registers.len() != function.signature.returns.len()
        || registers.iter().zip(&function.signature.returns).any(
            |(&register, &expected)| {
                function.registers.get(register as usize).copied()
                    != Some(expected)
            },
        )
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    Ok(())
}

fn validate_canonical_instruction(
    function: &Function,
    instruction: &Instruction,
) -> Result<()> {
    if !matches!(
        instruction,
        Instruction::Nop
            | Instruction::Const { .. }
            | Instruction::Move { .. }
            | Instruction::Unary { .. }
            | Instruction::Binary { .. }
            | Instruction::Compare { .. }
            | Instruction::Select { .. }
    ) {
        return Err(Error::new(ErrorKind::TargetIneligible));
    }
    let mut invalid = false;
    instruction.visit_inputs(|register| {
        invalid |= register as usize >= function.registers.len();
    });
    instruction.visit_outputs(|register| {
        invalid |= register as usize >= function.registers.len();
    });
    if invalid {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    validate::instruction_types(function, instruction)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::{
        CanonicalGraph, CanonicalTarget, FunctionAnalyzer, MismatchPolicy,
        canonical_state_word,
    };
    use crate::graph::{
        BasicBlock, Function, Immediate, Instruction, Signature, Terminator,
        ValueType,
    };

    fn canonical_function(instructions: usize) -> Function {
        let mut function = Function::new("canonical", Signature::default());
        function.registers.push(ValueType::U32);
        function.blocks.push(BasicBlock::new(
            (0..instructions)
                .map(|value| Instruction::Const {
                    dst: 0,
                    value: Immediate::U32(value as u32),
                })
                .collect(),
            Terminator::Return(vec![]),
        ));
        function
    }

    fn states(function: &Function) -> Vec<u64> {
        function.blocks[0]
            .instructions
            .iter()
            .enumerate()
            .map(|(index, instruction)| {
                canonical_state_word(function, instruction, index as u64)
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn detects_complete_mismatch_stream() {
        let function = canonical_function(20);
        let expected = states(&function);
        let mut observed = expected.clone();
        for index in [4, 9, 14, 19] {
            observed[index] ^= 1;
        }
        let verification = FunctionAnalyzer
            .verify_canonical(
                CanonicalGraph::new(&function, &expected, &observed),
                CanonicalTarget::Wasm,
                MismatchPolicy::Complete,
            )
            .unwrap();
        assert!(verification.is_complete());
        assert_eq!(verification.visited_instructions(), 20);
        assert_eq!(verification.mismatches(), 4);
        assert_eq!(verification.first_mismatch(), Some(4));
    }

    #[test]
    fn figure_five_stops_at_the_fourth_instruction() {
        let function = canonical_function(5);
        let expected = states(&function);
        let mut observed = expected.clone();
        observed[3] ^= 1;
        let verification = FunctionAnalyzer
            .verify_canonical(
                CanonicalGraph::new(&function, &expected, &observed),
                CanonicalTarget::Wasm,
                MismatchPolicy::FailFast,
            )
            .unwrap();
        assert!(!verification.is_complete());
        assert_eq!(verification.visited_instructions(), 4);
        assert_eq!(verification.mismatches(), 1);
        assert_eq!(verification.first_mismatch(), Some(3));
    }

    #[test]
    fn operand_immediate_and_type_are_part_of_canonical_state() {
        let function = canonical_function(1);
        let expected = states(&function);
        let mut changed_immediate = function.clone();
        changed_immediate.blocks[0].instructions[0] = Instruction::Const {
            dst: 0,
            value: Immediate::U32(99),
        };
        let verification = FunctionAnalyzer
            .verify_canonical(
                CanonicalGraph::new(&changed_immediate, &expected, &expected),
                CanonicalTarget::Wasm,
                MismatchPolicy::Complete,
            )
            .unwrap();
        assert_eq!(verification.mismatches(), 1);

        let mut typed = Function::new("typed", Signature::default());
        typed.registers.push(ValueType::U64);
        typed.blocks.push(BasicBlock::new(
            vec![Instruction::Const {
                dst: 0,
                value: Immediate::U64(0),
            }],
            Terminator::Return(vec![]),
        ));
        assert_ne!(states(&typed), expected);
    }

    #[test]
    fn operation_count_is_linear() {
        for instructions in [17, 34] {
            let function = canonical_function(instructions);
            let expected = states(&function);
            let verification = FunctionAnalyzer
                .verify_canonical(
                    CanonicalGraph::new(&function, &expected, &expected),
                    CanonicalTarget::Wasm,
                    MismatchPolicy::Complete,
                )
                .unwrap();
            assert_eq!(
                verification.visited_instructions(),
                instructions as u64
            );
        }
    }
}
