use crate::test_support::{
    BTreeMap, BinaryOperator, ByteOrder, GraphInstruction, GraphTerminator,
    GraphValueType, Immediate, MemoryAddress, MemoryWidth, Operand,
    UnaryOperator,
};

use crate::mixed_artifact::scope_contract::direct_source_function_index;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum OperationAnchor {
    Binary {
        operator: BinaryOperator,
        ty: GraphValueType,
    },
    BinaryImmediate {
        operator: BinaryOperator,
        rhs: Immediate,
        ty: GraphValueType,
    },
    Const(Immediate),
    LoadLittleU32,
    Reinterpret {
        order: ByteOrder,
        ty: GraphValueType,
    },
}

impl OperationAnchor {
    pub(super) fn matches(self, instruction: &GraphInstruction) -> bool {
        match (self, instruction) {
            (
                Self::Binary { operator, ty },
                GraphInstruction::Binary {
                    operator: actual_operator,
                    ty: actual_ty,
                    ..
                },
            ) => operator == *actual_operator && ty == *actual_ty,
            (
                Self::BinaryImmediate { operator, rhs, ty },
                GraphInstruction::Binary {
                    operator: actual_operator,
                    rhs: Operand::Immediate(actual_rhs),
                    ty: actual_ty,
                    ..
                },
            ) => {
                operator == *actual_operator
                    && rhs == *actual_rhs
                    && ty == *actual_ty
            }
            (
                Self::Const(value),
                GraphInstruction::Const { value: actual, .. },
            ) => value == *actual,
            (
                Self::LoadLittleU32,
                GraphInstruction::Load {
                    order: ByteOrder::Little,
                    ty: GraphValueType::U32,
                    width: MemoryWidth::U32,
                    ..
                },
            ) => true,
            (
                Self::Reinterpret { order, ty },
                GraphInstruction::Unary {
                    operator: UnaryOperator::Reinterpret(actual_order),
                    ty: actual_ty,
                    ..
                },
            ) => order == *actual_order && ty == *actual_ty,
            _ => false,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct SourceBlockIdentity {
    pub(crate) entry_block: u32,
    pub(crate) source_block: u32,
    pub(crate) source_function: u32,
}

struct EmbeddedFunctionMatcher<'graph> {
    candidate: &'graph ::polytime_compiler::graph::Function,
    candidate_to_source_register: BTreeMap<u16, u16>,
    continuation: Option<u32>,
    source: &'graph ::polytime_compiler::graph::Function,
    source_to_candidate_block: BTreeMap<u32, u32>,
    source_to_candidate_register: BTreeMap<u16, u16>,
}

impl<'graph> EmbeddedFunctionMatcher<'graph> {
    fn new(
        source: &'graph ::polytime_compiler::graph::Function,
        candidate: &'graph ::polytime_compiler::graph::Function,
    ) -> Self {
        Self {
            candidate,
            candidate_to_source_register: BTreeMap::new(),
            continuation: None,
            source,
            source_to_candidate_block: BTreeMap::new(),
            source_to_candidate_register: BTreeMap::new(),
        }
    }

    fn matches(mut self, candidate_entry: u32) -> Option<Self> {
        self.match_block(self.source.entry, candidate_entry)
            .then_some(())?;
        if self.source_to_candidate_block.len() != self.source.blocks.len() {
            return None;
        }
        if self.source_to_candidate_register.len()
            != self.source.registers.len()
        {
            return None;
        }
        if self.continuation.is_some_and(|continuation| {
            self.source_to_candidate_block
                .values()
                .any(|&block| block == continuation)
        }) {
            return None;
        }
        Some(self)
    }

    fn match_block(&mut self, source_block: u32, candidate_block: u32) -> bool {
        if let Some(&mapped) = self.source_to_candidate_block.get(&source_block)
        {
            return mapped == candidate_block;
        }
        if self
            .source_to_candidate_block
            .values()
            .any(|&mapped| mapped == candidate_block)
        {
            return false;
        }
        let Some(source) =
            self.source.blocks.get(source_block as usize).cloned()
        else {
            return false;
        };
        let Some(candidate) =
            self.candidate.blocks.get(candidate_block as usize).cloned()
        else {
            return false;
        };
        if source.branch_likelihood != candidate.branch_likelihood
            || source.loop_bound != candidate.loop_bound
        {
            return false;
        }
        self.source_to_candidate_block
            .insert(source_block, candidate_block);

        let boundary_outputs = match &source.terminator {
            GraphTerminator::Return(registers) => registers.len(),
            _ => 0,
        };
        if candidate.instructions.len()
            != source.instructions.len() + boundary_outputs
        {
            return false;
        }
        for (source, candidate) in source
            .instructions
            .iter()
            .zip(&candidate.instructions[..source.instructions.len()])
        {
            if !self.match_instruction(source, candidate) {
                return false;
            }
        }
        match (&source.terminator, &candidate.terminator) {
            (
                GraphTerminator::Return(registers),
                GraphTerminator::Jump(continuation),
            ) => {
                let boundary =
                    &candidate.instructions[source.instructions.len()..];
                let mut boundary_destinations = Vec::new();
                for (&source, candidate) in registers.iter().zip(boundary) {
                    let GraphInstruction::Move { dst, src } = candidate else {
                        return false;
                    };
                    if !self.match_register(source, *src)
                        || self.candidate_to_source_register.contains_key(dst)
                        || boundary_destinations.contains(dst)
                    {
                        return false;
                    }
                    boundary_destinations.push(*dst);
                }
                match self.continuation {
                    Some(expected) if expected != *continuation => false,
                    Some(_) => true,
                    None => {
                        self.continuation = Some(*continuation);
                        true
                    }
                }
            }
            (
                GraphTerminator::Jump(source),
                GraphTerminator::Jump(candidate),
            ) => self.match_block(*source, *candidate),
            (
                GraphTerminator::Branch {
                    condition: source_condition,
                    when_true: source_true,
                    when_false: source_false,
                },
                GraphTerminator::Branch {
                    condition: candidate_condition,
                    when_true: candidate_true,
                    when_false: candidate_false,
                },
            ) => {
                self.match_register(*source_condition, *candidate_condition)
                    && self.match_block(*source_true, *candidate_true)
                    && self.match_block(*source_false, *candidate_false)
            }
            (GraphTerminator::Unreachable, GraphTerminator::Unreachable) => {
                true
            }
            (GraphTerminator::PortableFallback { .. }, _)
            | (GraphTerminator::Return(_), _)
            | (GraphTerminator::Jump(_), _)
            | (GraphTerminator::Branch { .. }, _)
            | (GraphTerminator::Unreachable, _) => false,
        }
    }

    fn match_instruction(
        &mut self,
        source: &GraphInstruction,
        candidate: &GraphInstruction,
    ) -> bool {
        match (source, candidate) {
            (GraphInstruction::Nop, GraphInstruction::Nop) => true,
            (
                GraphInstruction::Const {
                    dst: source_dst,
                    value: source_value,
                },
                GraphInstruction::Const {
                    dst: candidate_dst,
                    value: candidate_value,
                },
            ) => {
                source_value == candidate_value
                    && self.match_register(*source_dst, *candidate_dst)
            }
            (
                GraphInstruction::Move {
                    dst: source_dst,
                    src: source_src,
                },
                GraphInstruction::Move {
                    dst: candidate_dst,
                    src: candidate_src,
                },
            ) => {
                self.match_register(*source_src, *candidate_src)
                    && self.match_register(*source_dst, *candidate_dst)
            }
            (
                GraphInstruction::Unary {
                    operator: source_operator,
                    ty: source_ty,
                    dst: source_dst,
                    src: source_src,
                },
                GraphInstruction::Unary {
                    operator: candidate_operator,
                    ty: candidate_ty,
                    dst: candidate_dst,
                    src: candidate_src,
                },
            ) => {
                source_operator == candidate_operator
                    && source_ty == candidate_ty
                    && self.match_register(*source_src, *candidate_src)
                    && self.match_register(*source_dst, *candidate_dst)
            }
            (
                GraphInstruction::Binary {
                    operator: source_operator,
                    ty: source_ty,
                    dst: source_dst,
                    lhs: source_lhs,
                    rhs: source_rhs,
                },
                GraphInstruction::Binary {
                    operator: candidate_operator,
                    ty: candidate_ty,
                    dst: candidate_dst,
                    lhs: candidate_lhs,
                    rhs: candidate_rhs,
                },
            ) => {
                source_operator == candidate_operator
                    && source_ty == candidate_ty
                    && self.match_operand(*source_lhs, *candidate_lhs)
                    && self.match_operand(*source_rhs, *candidate_rhs)
                    && self.match_register(*source_dst, *candidate_dst)
            }
            (
                GraphInstruction::Compare {
                    operator: source_operator,
                    ty: source_ty,
                    dst: source_dst,
                    lhs: source_lhs,
                    rhs: source_rhs,
                },
                GraphInstruction::Compare {
                    operator: candidate_operator,
                    ty: candidate_ty,
                    dst: candidate_dst,
                    lhs: candidate_lhs,
                    rhs: candidate_rhs,
                },
            ) => {
                source_operator == candidate_operator
                    && source_ty == candidate_ty
                    && self.match_operand(*source_lhs, *candidate_lhs)
                    && self.match_operand(*source_rhs, *candidate_rhs)
                    && self.match_register(*source_dst, *candidate_dst)
            }
            (
                GraphInstruction::Select {
                    ty: source_ty,
                    dst: source_dst,
                    condition: source_condition,
                    when_true: source_true,
                    when_false: source_false,
                },
                GraphInstruction::Select {
                    ty: candidate_ty,
                    dst: candidate_dst,
                    condition: candidate_condition,
                    when_true: candidate_true,
                    when_false: candidate_false,
                },
            ) => {
                source_ty == candidate_ty
                    && self
                        .match_register(*source_condition, *candidate_condition)
                    && self.match_register(*source_true, *candidate_true)
                    && self.match_register(*source_false, *candidate_false)
                    && self.match_register(*source_dst, *candidate_dst)
            }
            (
                GraphInstruction::Load {
                    order: source_order,
                    ty: source_ty,
                    width: source_width,
                    dst: source_dst,
                    address: source_address,
                },
                GraphInstruction::Load {
                    order: candidate_order,
                    ty: candidate_ty,
                    width: candidate_width,
                    dst: candidate_dst,
                    address: candidate_address,
                },
            ) => {
                source_order == candidate_order
                    && source_ty == candidate_ty
                    && source_width == candidate_width
                    && self.match_address(*source_address, *candidate_address)
                    && self.match_register(*source_dst, *candidate_dst)
            }
            (
                GraphInstruction::Store {
                    order: source_order,
                    width: source_width,
                    address: source_address,
                    src: source_src,
                },
                GraphInstruction::Store {
                    order: candidate_order,
                    width: candidate_width,
                    address: candidate_address,
                    src: candidate_src,
                },
            ) => {
                source_order == candidate_order
                    && source_width == candidate_width
                    && self.match_address(*source_address, *candidate_address)
                    && self.match_register(*source_src, *candidate_src)
            }
            (
                GraphInstruction::Atomic {
                    order: source_order,
                    operator: source_operator,
                    width: source_width,
                    dst: source_dst,
                    address: source_address,
                    src: source_src,
                    expected: source_expected,
                },
                GraphInstruction::Atomic {
                    order: candidate_order,
                    operator: candidate_operator,
                    width: candidate_width,
                    dst: candidate_dst,
                    address: candidate_address,
                    src: candidate_src,
                    expected: candidate_expected,
                },
            ) => {
                source_order == candidate_order
                    && source_operator == candidate_operator
                    && source_width == candidate_width
                    && self.match_address(*source_address, *candidate_address)
                    && self.match_register(*source_src, *candidate_src)
                    && self.match_optional_register(
                        *source_expected,
                        *candidate_expected,
                    )
                    && self.match_register(*source_dst, *candidate_dst)
            }
            (
                GraphInstruction::Call {
                    function: source_function,
                    args: source_args,
                    results: source_results,
                },
                GraphInstruction::Call {
                    function: candidate_function,
                    args: candidate_args,
                    results: candidate_results,
                },
            ) => {
                source_function == candidate_function
                    && self.match_registers(source_args, candidate_args)
                    && self.match_registers(source_results, candidate_results)
            }
            (
                GraphInstruction::Syscall {
                    number: source_number,
                    args: source_args,
                    results: source_results,
                },
                GraphInstruction::Syscall {
                    number: candidate_number,
                    args: candidate_args,
                    results: candidate_results,
                },
            ) => {
                source_number == candidate_number
                    && self.match_registers(source_args, candidate_args)
                    && self.match_registers(source_results, candidate_results)
            }
            (
                GraphInstruction::MemoryGrow {
                    dst: source_dst,
                    pages: source_pages,
                },
                GraphInstruction::MemoryGrow {
                    dst: candidate_dst,
                    pages: candidate_pages,
                },
            ) => {
                self.match_register(*source_pages, *candidate_pages)
                    && self.match_register(*source_dst, *candidate_dst)
            }
            (
                GraphInstruction::MemorySize { dst: source_dst },
                GraphInstruction::MemorySize { dst: candidate_dst },
            ) => self.match_register(*source_dst, *candidate_dst),
            (
                GraphInstruction::HeapAlloc {
                    dst: source_dst,
                    bytes: source_bytes,
                },
                GraphInstruction::HeapAlloc {
                    dst: candidate_dst,
                    bytes: candidate_bytes,
                },
            ) => {
                self.match_register(*source_bytes, *candidate_bytes)
                    && self.match_register(*source_dst, *candidate_dst)
            }
            _ => false,
        }
    }

    fn match_address(
        &mut self,
        source: MemoryAddress,
        candidate: MemoryAddress,
    ) -> bool {
        match (source, candidate) {
            (MemoryAddress::Fixed(source), MemoryAddress::Fixed(candidate)) => {
                source == candidate
            }
            (MemoryAddress::Stack(source), MemoryAddress::Stack(candidate)) => {
                source == candidate
            }
            (
                MemoryAddress::Register {
                    base: source_base,
                    offset: source_offset,
                    upper_bound: source_upper_bound,
                },
                MemoryAddress::Register {
                    base: candidate_base,
                    offset: candidate_offset,
                    upper_bound: candidate_upper_bound,
                },
            ) => {
                source_offset == candidate_offset
                    && source_upper_bound == candidate_upper_bound
                    && self.match_register(source_base, candidate_base)
            }
            _ => false,
        }
    }

    fn match_operand(&mut self, source: Operand, candidate: Operand) -> bool {
        match (source, candidate) {
            (Operand::Immediate(source), Operand::Immediate(candidate)) => {
                source == candidate
            }
            (Operand::Register(source), Operand::Register(candidate)) => {
                self.match_register(source, candidate)
            }
            _ => false,
        }
    }

    fn match_optional_register(
        &mut self,
        source: Option<u16>,
        candidate: Option<u16>,
    ) -> bool {
        match (source, candidate) {
            (Some(source), Some(candidate)) => {
                self.match_register(source, candidate)
            }
            (None, None) => true,
            _ => false,
        }
    }

    fn match_register(&mut self, source: u16, candidate: u16) -> bool {
        if self.source.registers.get(source as usize)
            != self.candidate.registers.get(candidate as usize)
        {
            return false;
        }
        match (
            self.source_to_candidate_register.get(&source),
            self.candidate_to_source_register.get(&candidate),
        ) {
            (Some(&expected), Some(&reverse)) => {
                expected == candidate && reverse == source
            }
            (None, None) => {
                self.source_to_candidate_register.insert(source, candidate);
                self.candidate_to_source_register.insert(candidate, source);
                true
            }
            _ => false,
        }
    }

    fn match_registers(&mut self, source: &[u16], candidate: &[u16]) -> bool {
        source.len() == candidate.len()
            && source.iter().zip(candidate).all(|(&source, &candidate)| {
                self.match_register(source, candidate)
            })
    }
}

pub(super) fn specialized_function_block(
    module: &::polyasm::Module,
    lowered: &::polytime_compiler::graph::Module,
    specialized: &::polytime_compiler::graph::Module,
    candidate_name: &str,
    source_name: &str,
    anchor: OperationAnchor,
) -> SourceBlockIdentity {
    let matches = specialized_function_blocks(
        module,
        lowered,
        specialized,
        candidate_name,
        source_name,
        anchor,
    );
    assert_eq!(
        matches.len(),
        1,
        "{source_name} full register/CFG graph does not identify exactly one specialized origin: {matches:?}",
    );
    matches[0]
}

pub(super) fn specialized_function_blocks(
    module: &::polyasm::Module,
    lowered: &::polytime_compiler::graph::Module,
    specialized: &::polytime_compiler::graph::Module,
    candidate_name: &str,
    source_name: &str,
    anchor: OperationAnchor,
) -> Vec<SourceBlockIdentity> {
    let candidate_index =
        direct_source_function_index(module, candidate_name) as u32;
    let source_index = direct_source_function_index(module, source_name);
    let direct = &lowered.functions[source_index];
    assert!(
        direct.blocks.iter().all(|block| {
            !matches!(
                block.terminator,
                GraphTerminator::PortableFallback { .. }
            )
        }),
        "{source_name} is only a PortableFallback before specialization",
    );
    let source = &specialized.functions[source_index];
    assert_source_signature(source_name, source);
    let source_blocks = source
        .blocks
        .iter()
        .enumerate()
        .filter(|(_, block)| {
            block
                .instructions
                .iter()
                .any(|instruction| anchor.matches(instruction))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        source_blocks.len(),
        1,
        "{source_name} has no unique source operation anchor {anchor:?}: {source_blocks:?}",
    );
    let source_block = u32::try_from(source_blocks[0].0).unwrap();
    let candidate = &specialized.functions[candidate_index as usize];
    let matches = candidate
        .blocks
        .iter()
        .enumerate()
        .filter_map(|(candidate_entry, _)| {
            let matched = EmbeddedFunctionMatcher::new(source, candidate)
                .matches(u32::try_from(candidate_entry).unwrap())?;
            let entry_block = *matched
                .source_to_candidate_block
                .get(&source_block)
                .unwrap();
            candidate.blocks[entry_block as usize]
                .instructions
                .iter()
                .any(|instruction| anchor.matches(instruction))
                .then_some(SourceBlockIdentity {
                    entry_block,
                    source_block,
                    source_function: u32::try_from(source_index).unwrap(),
                })
        })
        .collect::<Vec<_>>();
    assert!(
        !matches.is_empty(),
        "{source_name} full register/CFG graph has no specialized origin",
    );
    for identity in &matches {
        assert_eq!(
            identity.source_function,
            u32::try_from(source_index).unwrap(),
            "{source_name} lost its source-function identity",
        );
        assert_eq!(
            identity.source_block, source_block,
            "{source_name} lost its source-block identity",
        );
    }
    matches
}

fn assert_source_signature(
    source_name: &str,
    source: &::polytime_compiler::graph::Function,
) {
    let (parameters, returns) = match source_name {
        "ebpf_only" => (&[][..], &[GraphValueType::I32][..]),
        "verilog_only" => (
            &[GraphValueType::U32, GraphValueType::U32][..],
            &[GraphValueType::U32][..],
        ),
        "tier_difference" => (
            &[
                GraphValueType::U32,
                GraphValueType::U32,
                GraphValueType::U32,
            ][..],
            &[GraphValueType::U32][..],
        ),
        "wasm_only" => (&[][..], &[GraphValueType::F32][..]),
        _ => (&[][..], &[GraphValueType::U32][..]),
    };
    assert_eq!(
        source.signature.params, parameters,
        "{source_name} has the wrong source parameter contract",
    );
    assert_eq!(
        source.signature.returns, returns,
        "{source_name} has the wrong source return contract",
    );
}
