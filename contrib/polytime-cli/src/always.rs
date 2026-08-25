use alloc::{vec, vec::Vec};

use polytime_compiler::{
    capability::{
        AnalysisHints, CapabilityReport, FunctionAnalyzer, ScopeKind,
    },
    emit::{FPGA_TARGET_NAMES, FpgaBoard},
    lower_module_with_block_starts,
};

use crate::error::{Error, Result};

/// Derives compiler-issued `Always` reports for every lowered function.
#[cfg(test)]
pub(crate) fn derive(
    module: &::polyasm::Module,
) -> Result<Vec<CapabilityReport>> {
    analyze(module).map(|(reports, _)| reports)
}

fn analyze(
    module: &::polyasm::Module,
) -> Result<(Vec<CapabilityReport>, Vec<Vec<u32>>)> {
    let (graph, block_starts) = lower_module_with_block_starts(module)?;
    let reports = graph
        .functions
        .iter()
        .map(|function| {
            FunctionAnalyzer
                .analyze_with_memory(
                    function,
                    preservation_hints(),
                    graph.memory_pages,
                )
                .map_err(Into::into)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((reports, block_starts))
}

fn preservation_hints() -> AnalysisHints {
    let clock = FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
        .expect("stable FPGA target is missing")
        .clock();
    AnalysisHints {
        machine_clock: Some(clock),
    }
}

/// Derives and preserves function, closure, and statement proof scopes.
pub(crate) fn derive_and_preserve(
    module: &mut ::polyasm::Module,
) -> Result<Vec<CapabilityReport>> {
    let (reports, block_starts) = analyze(module)?;
    preserve(module, &reports, &block_starts)?;
    Ok(reports)
}

fn preserve(
    module: &mut ::polyasm::Module,
    reports: &[CapabilityReport],
    block_starts: &[Vec<u32>],
) -> Result<()> {
    if module.functions().len() != reports.len() {
        return Err(Error::message(
            "Always reports do not match emitted functions",
        ));
    }
    for ((function, report), starts) in module
        .functions_mut()
        .iter_mut()
        .zip(reports)
        .zip(block_starts)
    {
        let required = function
            .always_scopes()
            .iter()
            .copied()
            .filter(|scope| {
                scope.kind() == ::polyasm::AlwaysScopeKind::StatementRange
            })
            .collect::<Vec<_>>();
        let (root, statements) = restate(function, report, starts)?;
        function.always_scopes_mut().clear();
        function.push_always_scope(root);
        for (block, instruction, capabilities) in statements {
            function.push_always_scope(::polyasm::AlwaysScope::new(
                ::polyasm::AlwaysScopeKind::Statement,
                block,
                instruction,
                capabilities,
            ));
        }
        for scope in required {
            function.push_always_scope(scope);
        }
    }
    Ok(())
}

/// Restates one lowered proof in the bytecode statement coordinates the
/// serialized format partitions, since lowering refines that partition.
///
/// A statement the lowered graph no longer retains proves nothing, so it is
/// preserved with no capability rather than with a neighbour's.
fn restate(
    function: &::polyasm::Function,
    report: &CapabilityReport,
    starts: &[u32],
) -> Result<(::polyasm::AlwaysScope, Vec<(u32, u32, u32)>)> {
    let callable = report.scopes().first().ok_or_else(|| {
        Error::message("Always report has no callable root scope")
    })?;
    let kind = match callable.kind() {
        ScopeKind::Closure => ::polyasm::AlwaysScopeKind::Closure,
        ScopeKind::Function => ::polyasm::AlwaysScopeKind::Function,
        ScopeKind::Statement { .. } => {
            return Err(Error::message(
                "Always report has no callable root scope",
            ));
        }
    };
    let root = ::polyasm::AlwaysScope::new(
        kind,
        u32::MAX,
        u32::MAX,
        callable.capabilities(),
    );
    let mut proven = vec![0_u32; function.code().len()];
    for scope in report.scopes() {
        let ScopeKind::Statement { block, instruction } = scope.kind() else {
            continue;
        };
        let start = starts.get(block as usize).copied().ok_or_else(|| {
            Error::message("Always report names an absent lowered block")
        })?;
        let pc = start
            .checked_add(instruction)
            .filter(|&pc| (pc as usize) < proven.len())
            .ok_or_else(|| {
                Error::message("Always report names an absent statement")
            })?;
        proven[pc as usize] = scope.capabilities();
    }
    let bytecode =
        ::polyasm::always_block_starts(function).ok_or_else(|| {
            Error::message("Always statements have no bytecode partition")
        })?;
    let mut statements = Vec::new();
    for (block, &start) in bytecode.iter().enumerate() {
        let end = bytecode
            .get(block + 1)
            .copied()
            .unwrap_or(function.code().len() as u32);
        let terminal = function
            .code()
            .get(end as usize - 1)
            .is_some_and(|instruction| terminates(instruction.opcode));
        for pc in start..if terminal { end - 1 } else { end } {
            statements.push((block as u32, pc - start, proven[pc as usize]));
        }
    }
    Ok((root, statements))
}

fn terminates(opcode: ::polyasm::Opcode) -> bool {
    matches!(
        opcode,
        ::polyasm::Opcode::Branch
            | ::polyasm::Opcode::BranchIf
            | ::polyasm::Opcode::PortableFallback
            | ::polyasm::Opcode::Return
            | ::polyasm::Opcode::Trap
    )
}

#[cfg(test)]
mod tests {
    use polytime_compiler::capability::{Capability, ScopeKind};

    use super::*;

    #[test]
    fn preservation_uses_a_complete_clock_witness_without_granting_float_verilog()
     {
        let integer = ::polytime_frontend::compile_c(
            "uint32_t constant(void) { return 2; }",
            ::polytime_frontend::CompileOptions::release(),
        )
        .unwrap();
        let integer = derive(&integer).unwrap();
        assert!(integer[0].proves(Capability::StaticClock));
        assert!(integer[0].proves(Capability::Verilog));
        assert!(
            integer[0]
                .scopes()
                .iter()
                .all(|scope| scope.proves(Capability::StaticClock))
        );

        let float = ::polytime_frontend::compile_rust(
            "pub fn rejected(value: f32) -> f32 { value + 1.0 }",
            ::polytime_frontend::CompileOptions::release(),
        )
        .unwrap();
        let float = derive(&float).unwrap();
        assert!(!float[0].proves(Capability::Verilog));
    }

    #[test]
    fn decoded_always_reports_are_never_proof_authority() {
        let mut module = ::polytime_frontend::compile_rust(
            "pub fn add(left: f32, right: f32) -> f32 { left + right }",
            ::polytime_frontend::CompileOptions::release(),
        )
        .unwrap();
        derive_and_preserve(&mut module).unwrap();
        for function in module.functions_mut() {
            for scope in function.always_scopes_mut() {
                *scope = ::polyasm::AlwaysScope::new(
                    scope.kind(),
                    scope.block(),
                    scope.instruction(),
                    ::polyasm::ALWAYS_CAPABILITY_MASK,
                );
            }
            function.push_always_scope(
                ::polyasm::AlwaysScope::statement_range(
                    0,
                    1,
                    ::polyasm::ALWAYS_CAPABILITY_MASK,
                ),
            );
        }

        let bytes = ::polyasm::encode(&module).unwrap();
        let mut decoded = ::polyasm::decode(&bytes).unwrap();
        assert!(decoded.functions()[0]
            .always_scopes()
            .iter()
            .all(|scope| scope.capabilities() & Capability::Ebpf.bit() != 0));

        let reports = derive_and_preserve(&mut decoded).unwrap();
        let statement = reports[0]
            .scopes()
            .iter()
            .find(|scope| matches!(scope.kind(), ScopeKind::Statement { .. }))
            .unwrap();
        assert!(!statement.proves(Capability::Ebpf));
        assert!(decoded.functions()[0]
            .always_scopes()
            .iter()
            .any(|scope| scope.capabilities() & Capability::Ebpf.bit() == 0));
        let decoded_range = decoded.functions()[0]
            .always_scopes()
            .iter()
            .find(|scope| {
                scope.kind() == ::polyasm::AlwaysScopeKind::StatementRange
            })
            .unwrap();
        assert_eq!(decoded_range.range(), Some(0..1));
        assert_ne!(decoded_range.capabilities() & Capability::Ebpf.bit(), 0);
    }
}
