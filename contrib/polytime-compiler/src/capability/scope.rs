extern crate alloc;

use alloc::{vec, vec::Vec};

use crate::{
    capability::{
        Capability, MachineClockHint, Rejection, RejectionReason,
        facts::{BACKEND_NATIVE, BACKEND_RUST, BACKEND_WASM, InstructionFacts},
    },
    graph::{BlockId, CallableKind, Function},
};

/// One compiler scope receiving automatic `Always` derivation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScopeKind {
    /// A Rust closure lowered as its own MIR function.
    Closure,
    /// A complete function.
    Function,
    /// One source statement represented by a normalized instruction.
    Statement { block: BlockId, instruction: u32 },
}

/// Automatically derived `Always` metadata for one compiler scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeReport {
    capabilities: u32,
    kind: ScopeKind,
    rejections: Vec<Rejection>,
}

impl ScopeReport {
    /// Returns the stable set of capabilities proven for this scope.
    #[inline]
    pub const fn capabilities(&self) -> u32 {
        self.capabilities
    }

    /// Returns the compiler scope described by this report.
    #[inline]
    pub const fn kind(&self) -> ScopeKind {
        self.kind
    }

    /// Returns whether this scope automatically proves a capability.
    #[inline]
    pub const fn proves(&self, capability: Capability) -> bool {
        self.capabilities & capability.bit() != 0
    }

    /// Returns source-located failed proof obligations for this scope.
    #[inline]
    pub fn rejections(&self) -> &[Rejection] {
        &self.rejections
    }
}

pub(super) fn derive(
    function: &Function,
    function_capabilities: u32,
    function_rejections: &[Rejection],
    machine_clock: Option<MachineClockHint>,
) -> Vec<ScopeReport> {
    let kind = match function.callable_kind() {
        CallableKind::Closure => ScopeKind::Closure,
        CallableKind::Function => ScopeKind::Function,
    };
    let mut reports = vec![ScopeReport {
        capabilities: function_capabilities,
        kind,
        rejections: function_rejections.to_vec(),
    }];
    for (block, source) in function.blocks.iter().enumerate() {
        for (instruction, operation) in source.instructions.iter().enumerate() {
            let mut report = statement(
                function,
                operation,
                machine_clock,
                block as BlockId,
                instruction as u32,
            );
            for capability in
                [Capability::StaticMemory, Capability::StaticMemoryUpper]
            {
                if let Some(rejection) =
                    function_rejections.iter().find(|item| {
                        item.capability == capability
                            && item.block == Some(block as BlockId)
                            && item.instruction == Some(instruction as u32)
                    })
                {
                    report.capabilities &= !capability.bit();
                    report
                        .rejections
                        .retain(|item| item.capability != capability);
                    report.rejections.push(*rejection);
                }
            }
            reports.push(report);
        }
    }
    reports
}

fn statement(
    function: &Function,
    instruction: &crate::graph::Instruction,
    machine_clock: Option<MachineClockHint>,
    block: BlockId,
    instruction_index: u32,
) -> ScopeReport {
    let facts = InstructionFacts::new(function, instruction);
    let host_statement = !matches!(
        instruction,
        crate::graph::Instruction::Unary {
            operator: crate::graph::UnaryOperator::Reinterpret(_),
            ..
        }
    );
    let mut capabilities = 0_u32;
    let mut rejections = Vec::new();
    let clocked = machine_clock
        .and_then(|clock| clock.cycles(facts.class))
        .is_some();
    let pure = !facts.call
        && !facts.dynamic_memory
        && !facts.heap
        && !facts.memory_effect
        && !facts.syscall;
    let ebpf = facts.ebpf
        && !facts.call
        && !facts.dynamic_memory
        && !facts.float
        && !facts.heap
        && !facts.syscall;
    let reason = if facts.float {
        RejectionReason::Float
    } else if facts.call {
        RejectionReason::Call
    } else if facts.syscall {
        RejectionReason::Syscall
    } else if facts.heap {
        RejectionReason::HeapAllocation
    } else if facts.dynamic_memory {
        RejectionReason::DynamicMemory
    } else {
        RejectionReason::UnsupportedInstruction
    };

    derive_capability(
        &mut capabilities,
        &mut rejections,
        Capability::Wasm,
        facts.supports(BACKEND_WASM),
        RejectionReason::UnsupportedInstruction,
        block,
        instruction_index,
    );
    derive_capability(
        &mut capabilities,
        &mut rejections,
        Capability::Rust,
        host_statement && facts.supports(BACKEND_RUST),
        RejectionReason::UnsupportedInstruction,
        block,
        instruction_index,
    );
    derive_capability(
        &mut capabilities,
        &mut rejections,
        Capability::Native,
        host_statement && facts.supports(BACKEND_NATIVE),
        RejectionReason::UnsupportedInstruction,
        block,
        instruction_index,
    );
    derive_capability(
        &mut capabilities,
        &mut rejections,
        Capability::StaticMemory,
        !facts.nonstatic_memory && !facts.heap,
        if facts.heap {
            RejectionReason::HeapAllocation
        } else {
            RejectionReason::DynamicMemory
        },
        block,
        instruction_index,
    );
    derive_capability(
        &mut capabilities,
        &mut rejections,
        Capability::StaticMemoryUpper,
        !facts.dynamic_memory && !facts.heap,
        RejectionReason::DynamicMemory,
        block,
        instruction_index,
    );
    for capability in [Capability::Ebpf, Capability::Xdp] {
        derive_capability(
            &mut capabilities,
            &mut rejections,
            capability,
            ebpf,
            reason,
            block,
            instruction_index,
        );
    }
    let linux_stack_effect = matches!(
        instruction,
        crate::graph::Instruction::Load {
            address: crate::graph::MemoryAddress::Stack(_),
            ..
        } | crate::graph::Instruction::Store {
            address: crate::graph::MemoryAddress::Stack(_),
            ..
        } | crate::graph::Instruction::Atomic {
            address: crate::graph::MemoryAddress::Stack(_),
            ..
        }
    );
    derive_capability(
        &mut capabilities,
        &mut rejections,
        Capability::LinuxSafe,
        ebpf && (!facts.memory_effect || linux_stack_effect),
        if facts.memory_effect && !linux_stack_effect {
            RejectionReason::NonPure
        } else {
            reason
        },
        block,
        instruction_index,
    );
    derive_capability(
        &mut capabilities,
        &mut rejections,
        Capability::StaticClock,
        clocked,
        RejectionReason::MissingClock,
        block,
        instruction_index,
    );
    derive_capability(
        &mut capabilities,
        &mut rejections,
        Capability::Verilog,
        facts.verilog && pure && !facts.float && clocked,
        if !clocked {
            RejectionReason::MissingClock
        } else if !pure {
            RejectionReason::NonPure
        } else {
            reason
        },
        block,
        instruction_index,
    );
    derive_capability(
        &mut capabilities,
        &mut rejections,
        Capability::Accelerator,
        facts.accelerator && pure,
        if pure {
            reason
        } else {
            RejectionReason::NonPure
        },
        block,
        instruction_index,
    );
    ScopeReport {
        capabilities,
        kind: ScopeKind::Statement {
            block,
            instruction: instruction_index,
        },
        rejections,
    }
}

fn derive_capability(
    capabilities: &mut u32,
    rejections: &mut Vec<Rejection>,
    capability: Capability,
    proven: bool,
    reason: RejectionReason,
    block: BlockId,
    instruction: u32,
) {
    if proven {
        *capabilities |= capability.bit();
    } else {
        rejections.push(Rejection {
            capability,
            reason,
            block: Some(block),
            instruction: Some(instruction),
        });
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::{
        capability::InstructionClass,
        graph::{
            BasicBlock, Immediate, Instruction, MemoryAddress, MemoryWidth,
            Signature, Terminator, ValueType,
        },
    };

    fn function(name: &str, instructions: Vec<Instruction>) -> Function {
        let mut function = Function::new(name, Signature::default());
        function.registers = vec![ValueType::U64, ValueType::U64];
        function
            .blocks
            .push(BasicBlock::new(instructions, Terminator::Return(vec![])));
        function
    }

    #[test]
    fn derives_closure_and_each_statement_automatically() {
        let mut function = function(
            "_RNCNvCs_raw_v0_name_without_pretty_closure_text",
            vec![
                Instruction::Const {
                    dst: 0,
                    value: Immediate::U64(42),
                },
                Instruction::Load {
                    order: ::polyasm::ByteOrder::Little,
                    ty: ValueType::U64,
                    width: MemoryWidth::U64,
                    dst: 1,
                    address: MemoryAddress::Register {
                        base: 0,
                        offset: 0,
                        upper_bound: None,
                    },
                },
            ],
        );
        function.set_callable_kind(CallableKind::Closure);
        let clock = MachineClockHint::new(100_000_000)
            .with_cycles(InstructionClass::Constant, 1)
            .with_cycles(InstructionClass::Memory, 2);
        let scopes = derive(&function, 0, &[], Some(clock));
        assert_eq!(scopes.len(), 3);
        assert_eq!(scopes[0].kind(), ScopeKind::Closure);
        assert_eq!(
            scopes[1].kind(),
            ScopeKind::Statement {
                block: 0,
                instruction: 0,
            }
        );
        assert!(scopes[1].proves(Capability::StaticMemory));
        assert!(scopes[1].proves(Capability::StaticClock));
        assert!(!scopes[2].proves(Capability::StaticMemory));
        assert!(scopes[2].proves(Capability::StaticClock));
        assert!(scopes[2].rejections().iter().any(|rejection| {
            rejection.capability == Capability::StaticMemory
                && rejection.block == Some(0)
                && rejection.instruction == Some(1)
        }));
    }

    #[test]
    fn ordinary_function_scope_is_distinct_from_a_closure() {
        let function = function("entry::{closure#forged}", vec![]);
        assert_eq!(
            derive(&function, Capability::Wasm.bit(), &[], None)[0].kind(),
            ScopeKind::Function
        );
    }
}
