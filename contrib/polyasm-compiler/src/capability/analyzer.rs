extern crate alloc;

use alloc::vec;

use crate::{
    error::Result,
    graph::{Function, Terminator, ValueType},
    target::Target,
};

use super::proof::AnalysisMetadata;
use super::{
    AnalysisHints, ArchitectureEligibility, Capability, CapabilityMarker,
    CapabilityReport, InstructionClass, RejectionCollector, RejectionReason,
    Verified, arch, cfg, clock,
    facts::{
        BACKEND_NATIVE, BACKEND_RUST, BACKEND_WASM, InstructionFacts,
        validate_native_memory, validate_static_memory_upper,
    },
    scope, validate,
};

macro_rules! reject_capabilities {
    (
        $rejections:expr,
        [$($capability:ident),+ $(,)?],
        $reason:expr,
        $block:expr,
        $instruction:expr $(,)?
    ) => {
        $(
            $rejections.reject(
                Capability::$capability,
                $reason,
                $block,
                $instruction,
            );
        )+
    };
}

macro_rules! prove_capabilities {
    (
        $capabilities:expr,
        $rejections:expr;
        $($capability:ident => $supported:expr => $reason:expr),+ $(,)?
    ) => {
        $(
            if $supported {
                $capabilities |= Capability::$capability.bit();
            } else {
                $rejections.reject(
                    Capability::$capability,
                    $reason,
                    None,
                    None,
                );
            }
        )+
    };
}

macro_rules! prove_memory_capability {
    (
        $capabilities:expr,
        $rejections:expr,
        $capability:ident,
        $structural:expr,
        $heap:expr,
        $memory_errors:expr $(,)?
    ) => {
        let memory_errors = $memory_errors;
        if $structural && !$heap && memory_errors.is_empty() {
            $capabilities |= Capability::$capability.bit();
        } else {
            if $heap {
                $rejections.reject(
                    Capability::$capability,
                    RejectionReason::HeapAllocation,
                    None,
                    None,
                );
            } else if !$structural {
                $rejections.reject(
                    Capability::$capability,
                    RejectionReason::DynamicMemory,
                    None,
                    None,
                );
            }
            for error in memory_errors {
                $rejections.reject(
                    Capability::$capability,
                    RejectionReason::MemoryOutOfBounds,
                    error.block(),
                    error.instruction(),
                );
            }
        }
    };
}

/// Graph-based static analyzer.
#[derive(Copy, Clone, Debug, Default)]
pub struct FunctionAnalyzer;

impl FunctionAnalyzer {
    /// Analyzes a normalized function and proves every safe capability.
    pub fn analyze(
        &self,
        function: &Function,
        hints: AnalysisHints,
    ) -> Result<CapabilityReport> {
        self.analyze_with_memory_context(function, hints, None)
    }

    /// Analyzes target eligibility for a concrete fixed guest memory.
    pub fn analyze_with_memory(
        &self,
        function: &Function,
        hints: AnalysisHints,
        memory_pages: u32,
    ) -> Result<CapabilityReport> {
        self.analyze_with_memory_context(function, hints, Some(memory_pages))
    }

    fn analyze_with_memory_context(
        &self,
        function: &Function,
        hints: AnalysisHints,
        memory_pages: Option<u32>,
    ) -> Result<CapabilityReport> {
        validate::function(function)?;
        let cfg = cfg::build(function)?;
        let mut capabilities = 0;
        let mut rejections = RejectionCollector::default();
        let mut has_call = false;
        let mut has_dynamic_memory = false;
        let mut has_float =
            function.registers.iter().copied().any(ValueType::is_float);
        let mut has_heap = false;
        let mut has_memory_effect = false;
        let mut has_nonstatic_memory = false;
        let mut has_syscall = false;
        let mut ebpf_instructions = true;
        let mut accelerator_instructions = true;
        let mut native_instructions = true;
        let mut rust_instructions = true;
        let mut wasm_instructions = true;
        let machine_clock =
            hints.machine_clock.filter(|clock| clock.clock_hz() != 0);
        let mut block_cycles =
            machine_clock.map(|_| vec![0_u64; function.blocks.len()]);

        for (block_index, block) in function.blocks.iter().enumerate() {
            let reachable = cfg.is_reachable(block_index as u32);
            for (instruction_index, instruction) in
                block.instructions.iter().enumerate()
            {
                let facts = InstructionFacts::new(function, instruction);
                native_instructions &= facts.supports(BACKEND_NATIVE);
                rust_instructions &= facts.supports(BACKEND_RUST);
                wasm_instructions &= facts.supports(BACKEND_WASM);
                if !reachable {
                    continue;
                }
                let block_index = block_index as u32;
                let instruction_index = instruction_index as u32;
                has_call |= facts.call;
                has_dynamic_memory |= facts.dynamic_memory;
                has_float |= facts.float;
                has_heap |= facts.heap;
                has_memory_effect |= facts.memory_effect;
                has_nonstatic_memory |= facts.nonstatic_memory;
                has_syscall |= facts.syscall;
                if !facts.ebpf {
                    ebpf_instructions = false;
                    reject_capabilities!(
                        rejections,
                        [Ebpf, Xdp],
                        RejectionReason::UnsupportedInstruction,
                        Some(block_index),
                        Some(instruction_index),
                    );
                }
                accelerator_instructions &= facts.accelerator;
                if let Some(clock) = machine_clock {
                    clock::charge(
                        &mut block_cycles,
                        block_index as usize,
                        clock.cycles(facts.class),
                    )?;
                }
            }
            if matches!(block.terminator, Terminator::PortableFallback { .. }) {
                native_instructions = false;
                rust_instructions = false;
                ebpf_instructions = false;
                accelerator_instructions = false;
                block_cycles = None;
                if reachable {
                    has_call = true;
                    has_dynamic_memory = true;
                    has_float = true;
                    has_memory_effect = true;
                    has_nonstatic_memory = true;
                    reject_capabilities!(
                        rejections,
                        [Ebpf, Xdp],
                        RejectionReason::UnsupportedInstruction,
                        Some(block_index as u32),
                        None,
                    );
                }
            }
            if !reachable {
                continue;
            }
            if let Some(clock) = machine_clock {
                clock::charge(
                    &mut block_cycles,
                    block_index,
                    clock.cycles(InstructionClass::Control),
                )?;
            }
        }

        let unbounded_loop = cfg.back_edges().iter().any(|(from, _)| {
            function.blocks[*from as usize]
                .loop_bound
                .is_none_or(|bound| bound == 0)
        });
        let straight_line = cfg.reachable_blocks() == 1
            && matches!(
                function.blocks[function.entry as usize].terminator,
                Terminator::PortableFallback { .. }
                    | Terminator::Return(_)
                    | Terminator::Unreachable
            );
        let static_cycles = clock::static_bound(function, &cfg, block_cycles)?;
        let pure = !has_call
            && !has_dynamic_memory
            && !has_heap
            && !has_memory_effect
            && !has_syscall;

        let native = native_instructions
            && validate_native_memory(function, memory_pages).is_ok();
        let llvm_bridge = native
            && crate::bridge::validate_llvm_eligibility(function).is_ok();
        let static_memory_errors = memory_pages
            .map(|memory_pages| {
                validate_static_memory_upper(function, memory_pages)
            })
            .unwrap_or_default();
        prove_capabilities!(
            capabilities,
            rejections;
            Wasm => wasm_instructions => RejectionReason::UnsupportedInstruction,
            Rust => rust_instructions => RejectionReason::UnsupportedInstruction,
            Native => native => RejectionReason::UnsupportedInstruction,
            LlvmBridge => llvm_bridge => RejectionReason::UnsupportedInstruction,
        );

        prove_memory_capability!(
            capabilities,
            rejections,
            StaticMemory,
            !has_nonstatic_memory,
            has_heap,
            &static_memory_errors,
        );
        prove_memory_capability!(
            capabilities,
            rejections,
            StaticMemoryUpper,
            !has_dynamic_memory,
            has_heap,
            &static_memory_errors,
        );

        let kernel_ebpf_common = !has_call
            && !has_dynamic_memory
            && !has_float
            && !has_heap
            && !has_syscall
            && !unbounded_loop
            && ebpf_instructions;
        let kernel_ebpf = kernel_ebpf_common
            && crate::emit::ebpf::validate_program(
                function,
                crate::emit::ebpf::EbpfProgramKind::Ebpf,
                &cfg,
            )
            .is_ok();
        let user_ebpf = !has_call
            && !has_dynamic_memory
            && !has_float
            && !has_heap
            && !unbounded_loop
            && crate::emit::ebpf::validate_user_program(function, &cfg).is_ok();
        let ebpf = kernel_ebpf || user_ebpf;
        let xdp = kernel_ebpf_common
            && crate::emit::ebpf::validate_program(
                function,
                crate::emit::ebpf::EbpfProgramKind::Xdp,
                &cfg,
            )
            .is_ok();
        let ebpf_reason = if has_float {
            RejectionReason::Float
        } else if has_call {
            RejectionReason::Call
        } else if has_syscall {
            RejectionReason::Syscall
        } else if has_heap {
            RejectionReason::HeapAllocation
        } else if has_dynamic_memory {
            RejectionReason::DynamicMemory
        } else if unbounded_loop {
            RejectionReason::UnboundedLoop
        } else {
            RejectionReason::UnsupportedInstruction
        };
        prove_capabilities!(
            capabilities,
            rejections;
            Ebpf => ebpf => ebpf_reason,
            Xdp => xdp => ebpf_reason,
        );

        // The strict kernel emitter has already proved that every memory
        // access is confined to the verifier-owned 512-byte eBPF stack.
        // Such local effects are Linux-safe; guest-memory helpers and syscalls
        // can only enter the separate user-space emitter and remain rejected.
        let linux_safe = kernel_ebpf || xdp;
        prove_capabilities!(
            capabilities,
            rejections;
            LinuxSafe => linux_safe => if has_memory_effect {
                RejectionReason::NonPure
            } else {
                RejectionReason::UnsupportedInstruction
            },
        );

        let verilog = straight_line
            && !has_float
            && static_cycles.is_some()
            && crate::emit::verilog::validate_program(function).is_ok();
        let verilog_reason =
            if machine_clock.is_none() || static_cycles.is_none() {
                RejectionReason::MissingClock
            } else if !straight_line {
                RejectionReason::NonStraightLine
            } else if !pure {
                RejectionReason::NonPure
            } else if has_float {
                RejectionReason::Float
            } else {
                RejectionReason::UnsupportedInstruction
            };
        prove_capabilities!(
            capabilities,
            rejections;
            Verilog => verilog => verilog_reason,
            StaticClock => static_cycles.is_some() && !unbounded_loop =>
                if unbounded_loop {
                    RejectionReason::UnboundedLoop
                } else {
                    RejectionReason::MissingClock
                },
        );

        let accelerator = pure && straight_line && accelerator_instructions;
        let accelerator_reason = if !straight_line {
            RejectionReason::NonStraightLine
        } else if !pure {
            RejectionReason::NonPure
        } else {
            RejectionReason::UnsupportedInstruction
        };
        // Each tier-2 and tier-3 dialect sits below the accelerator gate, so
        // an unproven one inherits that gate's reason instead of carrying
        // none: a rejection the gate never recorded would reach the caller as
        // an unlocated property, not as the operation that rejected it.
        let dialect_reason = if accelerator {
            RejectionReason::UnsupportedInstruction
        } else {
            accelerator_reason
        };
        let integer_only_reason = if !accelerator {
            accelerator_reason
        } else if has_float {
            RejectionReason::Float
        } else {
            RejectionReason::UnsupportedInstruction
        };
        prove_capabilities!(
            capabilities,
            rejections;
            Accelerator => accelerator => accelerator_reason,
            Cuda => accelerator
                && crate::emit::accelerator::validate_target(
                    function,
                    &Target::Cuda,
                ).is_ok() => dialect_reason,
            Dpa => accelerator
                && crate::emit::accelerator::validate_target(
                    function,
                    &Target::Dpa,
                ).is_ok() => dialect_reason,
            Ptx => accelerator
                && crate::emit::accelerator::validate_target(
                    function,
                    &Target::Ptx,
                ).is_ok() => integer_only_reason,
            P4 => accelerator
                && crate::emit::accelerator::validate_target(
                    function,
                    &Target::P4,
                ).is_ok() => integer_only_reason,
        );

        let ceiling = function.capability_ceiling();
        for capability in Capability::ALL {
            if capabilities & capability.bit() != 0
                && ceiling & capability.bit() == 0
            {
                rejections.reject(
                    capability,
                    RejectionReason::CompilerEvidence,
                    None,
                    None,
                );
            }
        }
        capabilities &= ceiling;
        let rejections = rejections.into_vec();
        let scopes =
            scope::derive(function, capabilities, &rejections, machine_clock);
        Ok(CapabilityReport::new(
            capabilities,
            cfg,
            machine_clock,
            memory_pages,
            rejections,
            AnalysisMetadata {
                runtime_hints: function.runtime_hints.clone(),
                scopes,
            },
            static_cycles,
        ))
    }

    /// Produces typed compiler evidence or fails closed.
    pub fn verify<'a, C>(
        &self,
        function: &'a Function,
        hints: AnalysisHints,
    ) -> Result<Verified<'a, C>>
    where
        C: CapabilityMarker,
    {
        self.verify_for::<C, arch::Current>(function, hints)
    }

    /// Produces architecture-scoped compiler evidence.
    pub fn verify_for<'a, C, A>(
        &self,
        function: &'a Function,
        hints: AnalysisHints,
    ) -> Result<Verified<'a, C, A>>
    where
        C: CapabilityMarker,
        A: ArchitectureEligibility,
    {
        let report = self.analyze(function, hints)?;
        if !report.proves(C::CAPABILITY)
            || !A::accepts_machine_clock(C::CAPABILITY, report.machine_clock())
        {
            return Err(report.proof_error(C::CAPABILITY));
        }
        Ok(Verified::new(function, report))
    }

    /// Produces memory-contextual typed compiler evidence.
    pub fn verify_with_memory<'a, C>(
        &self,
        function: &'a Function,
        hints: AnalysisHints,
        memory_pages: u32,
    ) -> Result<Verified<'a, C>>
    where
        C: CapabilityMarker,
    {
        self.verify_with_memory_for::<C, arch::Current>(
            function,
            hints,
            memory_pages,
        )
    }

    /// Produces architecture-scoped evidence for a fixed guest memory.
    pub fn verify_with_memory_for<'a, C, A>(
        &self,
        function: &'a Function,
        hints: AnalysisHints,
        memory_pages: u32,
    ) -> Result<Verified<'a, C, A>>
    where
        C: CapabilityMarker,
        A: ArchitectureEligibility,
    {
        let report = self.analyze_with_memory(function, hints, memory_pages)?;
        if !report.proves(C::CAPABILITY)
            || !A::accepts_machine_clock(C::CAPABILITY, report.machine_clock())
        {
            return Err(report.proof_error(C::CAPABILITY));
        }
        Ok(Verified::new(function, report))
    }
}
