use alloc::vec::Vec;

use polyasm_compiler::{
    capability::{
        AnalysisHints, CapabilityReport, FunctionAnalyzer, ScopeKind,
    },
    emit::{FPGA_TARGET_NAMES, FpgaBoard},
    lower_module,
};

use crate::error::{Error, Result};

/// Derives compiler-issued `Always` reports for every lowered function.
pub(crate) fn derive(
    module: &polyasm::Module,
) -> Result<Vec<CapabilityReport>> {
    let graph = lower_module(module)?;
    graph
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
        .collect()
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
    module: &mut polyasm::Module,
) -> Result<Vec<CapabilityReport>> {
    let reports = derive(module)?;
    preserve(module, &reports)?;
    Ok(reports)
}

fn preserve(
    module: &mut polyasm::Module,
    reports: &[CapabilityReport],
) -> Result<()> {
    if module.functions().len() != reports.len() {
        return Err(Error::message(
            "Always reports do not match emitted functions",
        ));
    }
    for (function, report) in module.functions_mut().iter_mut().zip(reports) {
        let required = function
            .always_scopes()
            .iter()
            .copied()
            .filter(|scope| {
                scope.kind() == polyasm::AlwaysScopeKind::StatementRange
            })
            .collect::<Vec<_>>();
        function.always_scopes_mut().clear();
        for scope in report.scopes() {
            let (kind, block, instruction) = match scope.kind() {
                ScopeKind::Closure => {
                    (polyasm::AlwaysScopeKind::Closure, u32::MAX, u32::MAX)
                }
                ScopeKind::Function => {
                    (polyasm::AlwaysScopeKind::Function, u32::MAX, u32::MAX)
                }
                ScopeKind::Statement { block, instruction } => {
                    (polyasm::AlwaysScopeKind::Statement, block, instruction)
                }
            };
            function.push_always_scope(polyasm::AlwaysScope::new(
                kind,
                block,
                instruction,
                scope.capabilities(),
            ));
        }
        for scope in required {
            function.push_always_scope(scope);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use polyasm_compiler::capability::{Capability, ScopeKind};

    use super::*;

    #[test]
    fn preservation_uses_a_complete_clock_witness_without_granting_float_verilog()
     {
        let integer = polyasm_frontend::compile_c(
            "uint32_t constant(void) { return 2; }",
            polyasm_frontend::CompileOptions::release(),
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

        let float = polyasm_frontend::compile_rust(
            "pub fn rejected(value: f32) -> f32 { value + 1.0 }",
            polyasm_frontend::CompileOptions::release(),
        )
        .unwrap();
        let float = derive(&float).unwrap();
        assert!(!float[0].proves(Capability::Verilog));
    }

    #[test]
    fn decoded_always_reports_are_never_proof_authority() {
        let mut module = polyasm_frontend::compile_rust(
            "pub fn add(left: f32, right: f32) -> f32 { left + right }",
            polyasm_frontend::CompileOptions::release(),
        )
        .unwrap();
        derive_and_preserve(&mut module).unwrap();
        for function in module.functions_mut() {
            for scope in function.always_scopes_mut() {
                *scope = polyasm::AlwaysScope::new(
                    scope.kind(),
                    scope.block(),
                    scope.instruction(),
                    polyasm::ALWAYS_CAPABILITY_MASK,
                );
            }
            function.push_always_scope(polyasm::AlwaysScope::statement_range(
                0,
                1,
                polyasm::ALWAYS_CAPABILITY_MASK,
            ));
        }

        let bytes = polyasm::encode(&module).unwrap();
        let mut decoded = polyasm::decode(&bytes).unwrap();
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
                scope.kind() == polyasm::AlwaysScopeKind::StatementRange
            })
            .unwrap();
        assert_eq!(decoded_range.range(), Some(0..1));
        assert_ne!(decoded_range.capabilities() & Capability::Ebpf.bit(), 0);
    }
}
