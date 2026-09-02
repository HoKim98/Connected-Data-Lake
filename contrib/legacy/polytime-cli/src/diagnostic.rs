extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};

use polyasm::Module;
use polytime_compiler::capability::{
    Capability, CapabilityReport, Rejection, RejectionReason, ScopeKind,
};

use crate::error::{Error, Result};

/// Requires one automatically derived property for an actual compiler scope.
pub(crate) fn require_always(
    module: &Module,
    function_index: u32,
    report: &CapabilityReport,
    capability: Capability,
    architecture: &str,
) -> Result<()> {
    if report.proves(capability) {
        return Ok(());
    }
    Err(always_rejection(
        module,
        function_index,
        report,
        capability,
        architecture,
    ))
}

/// Builds the dedicated trait-style rejection for a compiler requirement.
pub(crate) fn always_rejection(
    module: &Module,
    function_index: u32,
    report: &CapabilityReport,
    capability: Capability,
    architecture: &str,
) -> Error {
    Error::message(always_violation(
        module,
        function_index,
        report,
        capability,
        architecture,
    ))
}

/// Returns a source label for one normalized statement when debug data exists.
pub(crate) fn source_label(
    module: &Module,
    function_index: u32,
    block: Option<u32>,
    instruction: Option<u32>,
) -> Option<String> {
    let function = module.functions().get(function_index as usize)?;
    let pc = match (block, instruction) {
        (Some(block), Some(instruction)) => block_starts(function)
            .get(block as usize)
            .copied()?
            .checked_add(instruction)?,
        _ => 0,
    };
    let location = function
        .locations()
        .iter()
        .find(|location| location.pc == pc)
        .or_else(|| function.locations().first())?;
    let source = module.sources().get(location.source as usize)?;
    Some(format!(
        "{}:{}:{}",
        source.path(),
        location.line,
        location.column,
    ))
}

fn always_violation(
    module: &Module,
    function_index: u32,
    report: &CapabilityReport,
    capability: Capability,
    architecture: &str,
) -> String {
    let function = module.functions().get(function_index as usize);
    let function_name = function.map_or("<unknown>", ::polyasm::Function::name);
    let reason_rejection = report
        .rejections()
        .iter()
        .find(|rejection| {
            rejection.capability == capability
                && rejection.reason == RejectionReason::Float
        })
        .or_else(|| {
            report
                .rejections()
                .iter()
                .find(|rejection| rejection.capability == capability)
        });
    let location_rejection = report
        .rejections()
        .iter()
        .find(|rejection| {
            rejection.capability == capability
                && rejection.block.is_some()
                && rejection.instruction.is_some()
        })
        .or(reason_rejection);
    let (block, instruction) = location_rejection
        .map_or((None, None), |rejection| {
            (rejection.block, rejection.instruction)
        });
    let root_kind = report.scopes().first().map(|scope| scope.kind());
    let scope = match (block, instruction) {
        (Some(block), Some(instruction)) => {
            format!("statement at block {block}, instruction {instruction}")
        }
        _ if root_kind == Some(ScopeKind::Closure) => String::from("closure"),
        _ => String::from("function"),
    };
    let owner = if root_kind == Some(ScopeKind::Closure) {
        "closure"
    } else {
        "function"
    };
    let source = source_label(module, function_index, block, instruction)
        .unwrap_or_else(|| String::from("<bytecode>"));
    let reason = reason_rejection.map_or(
        "the target architecture does not admit this property",
        rejection_reason,
    );
    format!(
        "error[E0277]: PolyASM cannot prove `Always<{}, {}>` for `{function_name}`\n --> {source}\n  = owner: {owner}\n  = scope: {scope}\n  = reason: {reason}\n  = note: the compiler derives `Always` for every function, closure, and normalized statement; isolate or repair the rejected operation instead of adding a manual implementation",
        property_name(capability),
        architecture,
    )
}

fn block_starts(function: &::polyasm::Function) -> Vec<u32> {
    let mut starts = vec![0_u32];
    for (pc, operation) in function.code().iter().enumerate() {
        let next = pc + 1;
        if matches!(
            operation.opcode,
            ::polyasm::Opcode::Branch | ::polyasm::Opcode::BranchIf
        ) && let Ok(target) = u32::try_from(operation.immediate)
        {
            starts.push(target);
        }
        if next < function.code().len()
            && matches!(
                operation.opcode,
                ::polyasm::Opcode::Branch
                    | ::polyasm::Opcode::BranchIf
                    | ::polyasm::Opcode::Return
                    | ::polyasm::Opcode::Trap
            )
        {
            starts.push(next as u32);
        }
    }
    starts.sort_unstable();
    starts.dedup();
    starts
}

const fn property_name(capability: Capability) -> &'static str {
    match capability {
        Capability::Accelerator => "Accelerator",
        Capability::Cuda => "CUDA",
        Capability::Dpa => "DPA",
        Capability::Ebpf => "EBPF",
        Capability::LinuxSafe => "LinuxSafe",
        Capability::LlvmBridge => "LLVMBridge",
        Capability::Native => "Native",
        Capability::P4 => "P4",
        Capability::Ptx => "PTX",
        Capability::Rust => "Rust",
        Capability::StaticClock => "StaticClock",
        Capability::StaticMemory => "StaticMemory",
        Capability::StaticMemoryUpper => "StaticMemoryUpper",
        Capability::Verilog => "Verilog",
        Capability::Wasm => "Wasm",
        Capability::Xdp => "XDP",
    }
}

const fn rejection_reason(rejection: &Rejection) -> &'static str {
    match rejection.reason {
        RejectionReason::Call => "an unresolved call crosses this scope",
        RejectionReason::CompilerEvidence => {
            "compiler-preserved negative `Always` evidence excludes this property"
        }
        RejectionReason::DynamicMemory => {
            "the memory address or upper bound is not static"
        }
        RejectionReason::Float => {
            "a floating-point operation is unsupported by this target"
        }
        RejectionReason::HeapAllocation => {
            "heap allocation breaks the fixed-memory proof"
        }
        RejectionReason::InvalidGraph => {
            "the normalized control-flow graph is invalid"
        }
        RejectionReason::MemoryOutOfBounds => {
            "the statically bounded access exceeds the fixed guest pages"
        }
        RejectionReason::MissingClock => {
            "no verified machine-clock schedule is available"
        }
        RejectionReason::NonPure => {
            "the scope has an externally visible side effect"
        }
        RejectionReason::NonStraightLine => {
            "the target requires straight-line control flow"
        }
        RejectionReason::Syscall => {
            "an eDMA/ePipe syscall requires the user-space ABI"
        }
        RejectionReason::UnboundedLoop => {
            "a control-flow cycle has no verified static bound"
        }
        RejectionReason::UnsupportedInstruction => {
            "an instruction has no lowering for this target"
        }
    }
}

#[cfg(test)]
mod tests {
    use polyasm::{AlwaysScope, AlwaysScopeKind, Instruction};
    use polytime_compiler::{AnalysisHints, FunctionAnalyzer, lower_module};

    use super::*;

    fn root_violation(name: &str, kind: AlwaysScopeKind) -> String {
        let mut function = ::polyasm::Function::new(
            name,
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        );
        function.push_always_scope(AlwaysScope::new(
            kind,
            u32::MAX,
            u32::MAX,
            ::polyasm::ALWAYS_CAPABILITY_MASK,
        ));
        let mut module = Module::new(1);
        module.push_function(function);
        let lowered = lower_module(&module).unwrap();
        let report = FunctionAnalyzer
            .analyze(&lowered.functions[0], AnalysisHints::default())
            .unwrap();
        always_violation(
            &module,
            0,
            &report,
            Capability::StaticClock,
            "arch::Current",
        )
    }

    #[test]
    fn callable_diagnostic_uses_verified_root_kind_not_symbol_text() {
        let closure =
            root_violation("_RNCNvCs_raw_v0_symbol", AlwaysScopeKind::Closure);
        assert!(closure.contains("owner: closure"), "{closure}");
        assert!(closure.contains("scope: closure"), "{closure}");

        let function = root_violation(
            "misleading::{closure#0}",
            AlwaysScopeKind::Function,
        );
        assert!(function.contains("owner: function"), "{function}");
        assert!(function.contains("scope: function"), "{function}");
    }
}
