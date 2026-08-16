use alloc::string::String;
use core::fmt::Write;

use polyasm::{Module, ValueType};
use polyasm_compiler::{
    BuiltinCost,
    capability::{Capability, FunctionAnalyzer, ScopeKind},
    lower_module, specialize_closed_calls,
};
use polyasm_runtime::AutoPlacement;

use crate::{
    diagnostic,
    error::{Error, Result},
    placement_text, runner,
};

pub fn inspect(module: &Module) -> String {
    let mut output = String::new();
    let _ = writeln!(output, "format: {}", polyasm::FORMAT_VERSION);
    let _ = writeln!(output, "memory-pages: {}", module.memory_pages());
    let _ = writeln!(output, "entry: {}", module.entry());
    let _ = writeln!(output, "functions: {}", module.functions().len());
    for (index, function) in module.functions().iter().enumerate() {
        let _ = write!(output, "  [{index}] {}(", function.name());
        write_types(&mut output, function.params());
        let _ = write!(output, ")");
        if let Some(result) = function.result() {
            let _ = write!(output, " -> {result:?}");
        }
        let _ = writeln!(
            output,
            " registers={} instructions={} hints={} locations={} source={:?}",
            function.registers().len(),
            function.code().len(),
            function.hints().len(),
            function.locations().len(),
            function.source(),
        );
    }
    let _ = writeln!(output, "sources: {}", module.sources().len());
    for (index, source) in module.sources().iter().enumerate() {
        let _ = writeln!(
            output,
            "  [{index}] {:?} path={:?} bytes={}",
            source.language(),
            source.path(),
            source.contents().len(),
        );
    }
    output
}

fn write_types(output: &mut String, types: &[ValueType]) {
    for (index, ty) in types.iter().enumerate() {
        if index != 0 {
            output.push_str(", ");
        }
        let _ = write!(output, "{ty:?}");
    }
}

#[cfg(test)]
pub fn plan(module: &Module, cost: BuiltinCost) -> Result<String> {
    let placement =
        AutoPlacement::local(polyasm_compiler::Workload::queries(1))?;
    plan_with_placement(module, cost, &placement)
}

/// Reports the exact whole-guest environment used by automatic execution.
pub fn plan_with_placement(
    module: &Module,
    cost: BuiltinCost,
    placement: &AutoPlacement,
) -> Result<String> {
    let source_graph = lower_module(module)?;
    // Function admission follows the specialized execution clone, while
    // statement scopes and source diagnostics stay on the source graph.
    let execution_graph = specialize_closed_calls(&source_graph)?;
    let entry = source_graph
        .entry
        .ok_or_else(|| Error::message("module has no entry function"))?;
    let executor = runner::prepare_with_placement(module, cost, placement)?;
    let evidence = executor.placement_evidence();

    const CAPABILITIES: &[(Capability, &str)] = &[
        (Capability::Wasm, "Wasm"),
        (Capability::Rust, "Rust"),
        (Capability::Ebpf, "EBPF"),
        (Capability::Xdp, "XDP"),
        (Capability::Verilog, "Verilog"),
        (Capability::StaticMemory, "StaticMemory"),
        (Capability::StaticMemoryUpper, "StaticMemoryUpper"),
        (Capability::LinuxSafe, "LinuxSafe"),
        (Capability::StaticClock, "StaticClock"),
        (Capability::Accelerator, "Accelerator"),
        (Capability::Native, "Native"),
        (Capability::Cuda, "CUDA"),
        (Capability::Dpa, "DPA"),
        (Capability::Ptx, "PTX"),
        (Capability::P4, "P4"),
        (Capability::LlvmBridge, "LLVMBridge"),
    ];
    let mut output = String::new();
    let _ = writeln!(output, "cost: {}", cost.name());
    let _ = writeln!(output, "queries: {}", placement.workload().queries);
    let _ = writeln!(
        output,
        "input-bytes-per-query: {}",
        placement.workload().input_bytes_per_query,
    );
    let _ = writeln!(
        output,
        "output-bytes-per-query: {}",
        placement.workload().output_bytes_per_query,
    );
    let _ = writeln!(output, "entry: {entry}");
    let _ = writeln!(
        output,
        "placement: equation={} version={} proof={:?} optimal={} objective-scope=supplied-bound-metric-snapshot demand={:?} roots={:?} initial-states={} available-states={} initial-evaluations={} available-evaluations={} activation-setup-ns={} activation-variable-ns={} activation-ns={} region-ns={} objective-ns={} fingerprint={} queries={} input-bytes-per-query={} output-bytes-per-query={}",
        evidence.equation.name,
        evidence.equation.version,
        evidence.proof,
        evidence.optimal,
        evidence.demand,
        evidence.demand_roots,
        evidence.initial_states_examined,
        evidence.states_examined,
        evidence.initial_candidate_evaluations,
        evidence.candidate_evaluations,
        evidence.activation_setup_ns,
        evidence.activation_variable_ns,
        evidence.activation_cost_ns,
        evidence.region_cost_ns,
        evidence.objective_ns,
        evidence.plan_fingerprint,
        evidence.workload.queries,
        evidence.workload.input_bytes_per_query,
        evidence.workload.output_bytes_per_query,
    );
    if let Some(paper) = placement
        .model()
        .configured_base_paper_reference(placement.workload())?
    {
        let _ = writeln!(
            output,
            "paper-reference: equation={} version={} S={} L={} Eoffload={} sync-total={} offload-total={} queries={} input-bytes-per-query={} output-bytes-per-query={}",
            paper.equation_name,
            paper.equation_version,
            paper.sync_setup_ns,
            paper.sync_latency_ns,
            paper.offload_elapsed_ns,
            paper.sync_total_ns,
            paper.offload_total_ns,
            paper.workload.queries,
            paper.workload.input_bytes_per_query,
            paper.workload.output_bytes_per_query,
        );
    }
    if let Some(paper) = evidence.paper {
        let _ = writeln!(
            output,
            "paper-cost: equation={} version={} S={} L={} Eoffload={} sync-total={} offload-total={} queries={} input-bytes-per-query={} output-bytes-per-query={}",
            paper.equation_name,
            paper.equation_version,
            paper.sync_setup_ns,
            paper.sync_latency_ns,
            paper.offload_elapsed_ns,
            paper.sync_total_ns,
            paper.offload_total_ns,
            paper.workload.queries,
            paper.workload.input_bytes_per_query,
            paper.workload.output_bytes_per_query,
        );
    }
    let _ = writeln!(output, "functions: {}", execution_graph.functions.len());
    let _ = writeln!(
        output,
        "host-identity: {}",
        placement_text::host_identity(placement.environment().host_identity),
    );
    let _ = writeln!(
        output,
        "telemetry-samples: {}",
        placement.environment().telemetry.samples().len()
            + placement.environment().telemetry.activation_samples().len()
            + placement.environment().telemetry.region_samples().len(),
    );
    let _ = writeln!(
        output,
        "dra-resources: {}",
        placement.environment().devices.resources().len(),
    );
    for candidate in executor.candidate_availability() {
        let retained = executor
            .preparations()
            .iter()
            .find(|prepared| {
                prepared.function == candidate.function
                    && prepared.block == candidate.block
            })
            .and_then(|prepared| {
                prepared.candidates.iter().find(|retained| {
                    retained.activation == candidate.activation
                })
            })
            .ok_or_else(|| {
                Error::message("candidate cost evidence is missing")
            })?;
        let additive = retained.additive.ok_or_else(|| {
            Error::message("candidate additive evidence is missing")
        })?;
        let region = placement_text::region_telemetry_fields(
            retained.region_telemetry.as_ref(),
        );
        let _ = writeln!(
            output,
            "candidate: function={} block={} available={} reason={:?} target={:?} lane={:?} device={:?} runtime-fingerprint={} generation={} transport={} configured-total-ns={} activation-setup-ns={} activation-variable-ns-per-query={} region-setup-ns={} variable-ns-per-visit={} regional-accounting={:?} abi-bytes-per-visit={} activation-execution={} guest-path-boundary={} reference-only={} region-artifact={} region-host={} region-function={} region-block={} region-queries={} region-input-bytes-per-query={} region-output-bytes-per-query={} region-telemetry-available={}",
            candidate.function,
            candidate.block,
            candidate.available,
            candidate.reason,
            candidate.activation.target,
            candidate.activation.lane,
            candidate.activation.device,
            placement_text::host_identity(
                candidate.activation.runtime_fingerprint,
            ),
            candidate.activation.runtime_generation,
            candidate.activation.transport,
            retained.cost.total_ns,
            additive.activation_setup_ns,
            additive.activation_variable_ns_per_query,
            additive.region_setup_ns,
            additive.variable_ns_per_visit,
            retained.regional_execution_accounting,
            retained.abi_bytes_per_visit,
            retained.activation_execution,
            retained.guest_path_boundary,
            retained.reference_only,
            region.artifact,
            region.host,
            region.function,
            region.block,
            region.queries,
            region.input_bytes_per_query,
            region.output_bytes_per_query,
            retained.region_telemetry_available,
        );
    }
    for prepared in executor.preparations() {
        let name = module
            .functions()
            .get(prepared.function as usize)
            .map(polyasm::Function::name)
            .unwrap_or("<invalid>");
        let _ = writeln!(
            output,
            "prepared: invocation={} epoch={} sequence={} function={} name={} block={} visits={} ready={} target={:?} activation-target={:?} lane={:?} scope={:?} device={:?} activation-device={:?} runtime-fingerprint={} generation={} transport={}",
            prepared.invocation_id,
            prepared.plan_epoch,
            prepared.region_sequence,
            prepared.function,
            name,
            prepared.block,
            prepared.visits,
            prepared.ready,
            prepared.target,
            prepared.activation.target,
            prepared.activation.lane,
            prepared.scope,
            prepared.device,
            prepared.activation.device,
            placement_text::host_identity(
                prepared.activation.runtime_fingerprint,
            ),
            prepared.activation.runtime_generation,
            prepared.activation.transport,
        );
    }
    for (function_index, function) in source_graph.functions.iter().enumerate()
    {
        let execution = execution_graph
            .functions
            .get(function_index)
            .ok_or_else(|| Error::message("execution function is missing"))?;
        let execution_report = FunctionAnalyzer.analyze_with_memory(
            execution,
            placement.hints(),
            module.memory_pages(),
        )?;
        let source_report = FunctionAnalyzer.analyze_with_memory(
            function,
            placement.hints(),
            module.memory_pages(),
        )?;
        let _ = writeln!(
            output,
            "function: index={function_index} name={}",
            function.name,
        );
        write_proofs(&mut output, "  proofs:", CAPABILITIES, |capability| {
            execution_report.proves(capability)
        });
        if let Some(cycles) = execution_report.static_cycles() {
            let _ = writeln!(output, "  static-cycles: {cycles}");
        }
        output.push_str("  scopes:\n");
        for scope in source_report.scopes() {
            match scope.kind() {
                ScopeKind::Function => output.push_str("    kind=Function"),
                ScopeKind::Closure => output.push_str("    kind=Closure"),
                ScopeKind::Statement { block, instruction } => {
                    let _ = write!(
                        output,
                        "    kind=Statement block={block} instruction={instruction}",
                    );
                }
            }
            write_proofs(&mut output, " proofs:", CAPABILITIES, |capability| {
                scope.proves(capability)
            });
            for rejection in scope.rejections() {
                let source = diagnostic::source_label(
                    module,
                    function_index as u32,
                    rejection.block,
                    rejection.instruction,
                )
                .unwrap_or_else(|| String::from("<bytecode>"));
                let _ = writeln!(
                    output,
                    "      rejection={:?} reason={:?} block={:?} instruction={:?} source={source}",
                    rejection.capability,
                    rejection.reason,
                    rejection.block,
                    rejection.instruction,
                );
            }
        }
        output.push_str("  regions:\n");
        let function_plan = executor
            .placement_plan(function_index as u32)
            .ok_or_else(|| Error::message("function placement is missing"))?;
        for region in function_plan.regions() {
            let prepared = executor
                .preparations()
                .iter()
                .find(|prepared| {
                    prepared.function == function_index as u32
                        && prepared.block == region.block()
                })
                .ok_or_else(|| {
                    Error::message("executable region preparation is missing")
                })?;
            let selected = prepared
                .candidates
                .iter()
                .find(|candidate| candidate.activation == prepared.activation)
                .ok_or_else(|| {
                    Error::message("selected executable candidate is missing")
                })?;
            let additive = selected.additive.ok_or_else(|| {
                Error::message("selected candidate has opaque global cost")
            })?;
            let _ = writeln!(
                output,
                "    function={} block={} lane={:?} target={:?} device={:?} generation={} transport={} ready={} inputs={:?} outputs={:?} visits={} abi-bytes-per-visit={} configured-workload-evaluated-ns={} activation-setup-ns={} activation-variable-ns-per-query={} region-setup-ns={} variable-ns-per-visit={} wasm-fallback={}",
                function_index,
                region.block(),
                prepared.activation.lane,
                prepared.target,
                prepared.device,
                prepared.activation.runtime_generation,
                prepared.activation.transport,
                prepared.ready,
                region.inputs(),
                region.outputs(),
                region.visits(),
                selected.abi_bytes_per_visit,
                selected.cost.total_ns,
                additive.activation_setup_ns,
                additive.activation_variable_ns_per_query,
                additive.region_setup_ns,
                additive.variable_ns_per_visit,
                prepared.target == polyasm_compiler::Target::Wasm,
            );
        }
    }
    Ok(output)
}

fn write_proofs(
    output: &mut String,
    prefix: &str,
    capabilities: &[(Capability, &str)],
    mut proves: impl FnMut(Capability) -> bool,
) {
    output.push_str(prefix);
    for &(capability, name) in capabilities {
        if proves(capability) {
            let _ = write!(output, " {name}");
        }
    }
    output.push('\n');
}

#[cfg(test)]
mod tests {
    use crate::always;

    use super::*;

    fn module() -> Module {
        let source = "pub fn add(lhs: i64, rhs: i64) -> i64 { lhs + rhs }";
        let mut module = polyasm_frontend::compile_rust(
            source,
            polyasm_frontend::CompileOptions::release(),
        )
        .unwrap();
        always::derive_and_preserve(&mut module).unwrap();
        module
    }

    #[test]
    fn inspection_and_plan_are_deterministic() {
        let _memory = crate::runner::lock_memory();
        let module = module();
        let inspected = inspect(&module);
        assert!(inspected.contains("functions: 1"));
        assert!(inspected.contains("add(I64, I64) -> I64"));

        let planned = plan(&module, BuiltinCost::default()).unwrap();
        assert!(planned.contains("cost: paper-indis-2026"));
        assert!(planned.contains("proofs: Wasm Rust"));
        assert!(planned.contains("kind=Function"));
        assert!(planned.contains("function=0 block=0 lane="));
        assert!(planned.contains("target="));
        assert!(planned.contains("configured-workload-evaluated-ns="));
        assert!(planned.contains("variable-ns-per-visit="));
    }

    #[test]
    fn plan_and_run_share_executable_fingerprint_and_preparations() {
        let _memory = crate::runner::lock_memory();
        let module = module();
        let placement =
            AutoPlacement::local(polyasm_compiler::Workload::queries(1))
                .unwrap();
        let planned =
            plan_with_placement(&module, BuiltinCost::default(), &placement)
                .unwrap();
        let executed = crate::runner::run_with_placement_report(
            &module,
            &[String::from("2"), String::from("5")],
            BuiltinCost::default(),
            &placement,
        )
        .unwrap();
        let selected = |text: &str| {
            text.lines()
                .filter(|line| {
                    line.starts_with("placement:")
                        || line.starts_with("candidate:")
                        || line.starts_with("prepared:")
                })
                .map(String::from)
                .collect::<alloc::vec::Vec<_>>()
        };
        assert_eq!(selected(&planned), selected(&executed));
    }

    #[test]
    fn plan_exposes_automatic_closure_and_statement_proofs() {
        let _memory = crate::runner::lock_memory();
        let mut module = Module::new(1);
        module.push_function(polyasm::Function::new(
            "entry::{closure#0}",
            alloc::vec![],
            Some(ValueType::U64),
            alloc::vec![ValueType::U64],
            alloc::vec![
                polyasm::Instruction::constant(ValueType::U64, 0, 42),
                polyasm::Instruction::return_(ValueType::U64, 0),
            ],
        ));

        let planned = plan(&module, BuiltinCost::default()).unwrap();
        assert!(planned.contains("kind=Closure proofs:"));
        assert!(planned.contains("kind=Statement block=0 instruction=0"));
    }
}
