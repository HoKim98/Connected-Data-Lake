use alloc::{format, string::String};
use core::fmt::Write;

use polyasm::{Function, Module};
use polyasm_compiler::{
    CandidateAvailability, DemandEvidence, DemandRoot, DemandRootProvenance,
    GlobalPlacementEvidence, PaperEquationEvidence, RegionTelemetryIdentity,
};
use polyasm_runtime::{
    BackendExecution, FallbackEngine, RegionExecution, RegionPreparation,
    RegionRoute,
};

use crate::error::{Error, Result};

pub fn host_identity(
    identity: Option<polyasm_compiler::ModuleDigest>,
) -> String {
    identity
        .map(|identity| format!("{identity}"))
        .unwrap_or_else(|| String::from("None"))
}

pub struct RegionTelemetryFields {
    pub artifact: String,
    pub block: String,
    pub function: String,
    pub host: String,
    pub input_bytes_per_query: String,
    pub output_bytes_per_query: String,
    pub queries: String,
}

pub fn region_telemetry_fields(
    region: Option<&RegionTelemetryIdentity>,
) -> RegionTelemetryFields {
    match region {
        Some(region) => RegionTelemetryFields {
            artifact: format!("{}", region.artifact),
            block: format!("{}", region.block),
            function: format!("{}", region.function),
            host: format!("{}", region.host),
            input_bytes_per_query: format!(
                "{}",
                region.workload.input_bytes_per_query
            ),
            output_bytes_per_query: format!(
                "{}",
                region.workload.output_bytes_per_query
            ),
            queries: format!("{}", region.workload.queries),
        },
        None => RegionTelemetryFields {
            artifact: String::from("None"),
            block: String::from("None"),
            function: String::from("None"),
            host: String::from("None"),
            input_bytes_per_query: String::from("None"),
            output_bytes_per_query: String::from("None"),
            queries: String::from("None"),
        },
    }
}

/// Writes the one exact global-placement record for a committed plan.
pub fn placement_record(
    text: &mut String,
    evidence: &GlobalPlacementEvidence,
) -> Result<()> {
    let demand = demand_identity(evidence.demand)?;
    let roots = roots_identity(&evidence.demand_roots)?;
    writeln!(
        text,
        "placement: equation={} version={} proof={:?} optimal={} objective-scope=supplied-bound-metric-snapshot demand={} roots={} initial-states={} available-states={} initial-evaluations={} available-evaluations={} activation-setup-ns={} activation-variable-ns={} activation-ns={} region-ns={} objective-ns={} fingerprint={} queries={} input-bytes-per-query={} output-bytes-per-query={}",
        evidence.equation.name,
        evidence.equation.version,
        evidence.proof,
        evidence.optimal,
        demand,
        roots,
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
    )
    .map_err(allocation_failed)
}

fn demand_identity(demand: DemandEvidence) -> Result<String> {
    let mut identity = String::new();
    match demand {
        DemandEvidence::Bootstrap {
            geometry_digest,
            module_digest,
            workload,
        } => write!(
            identity,
            "bootstrap:{geometry_digest}:{module_digest}:{}:{}:{}",
            workload.queries,
            workload.input_bytes_per_query,
            workload.output_bytes_per_query,
        ),
        DemandEvidence::Conservative {
            derivation,
            root_multiset_digest,
            version,
        } => {
            identity.push_str("conservative:");
            write_hex(&mut identity, derivation.as_bytes())?;
            write!(identity, ":{root_multiset_digest}:{version}")
        }
        DemandEvidence::Measured {
            counter_multiset_digest,
            geometry_digest,
            module_digest,
            root_multiset_digest,
            source_plan_epoch,
        } => write!(
            identity,
            "measured:{counter_multiset_digest}:{geometry_digest}:{module_digest}:{root_multiset_digest}:{source_plan_epoch}",
        ),
    }
    .map_err(allocation_failed)?;
    Ok(identity)
}

fn roots_identity(roots: &[DemandRoot]) -> Result<String> {
    if roots.is_empty() {
        return Ok(String::from("none"));
    }
    let mut identity = String::new();
    for (index, root) in roots.iter().enumerate() {
        if index != 0 {
            identity.push(',');
        }
        write!(
            identity,
            "{}:{}:",
            root.function, root.invocations_per_query
        )
        .map_err(allocation_failed)?;
        match root.provenance {
            DemandRootProvenance::EntryOnce => identity.push_str("entry"),
            DemandRootProvenance::MeasuredComplete => {
                identity.push_str("measured")
            }
            DemandRootProvenance::EnforcedUpperBound {
                calls_per_unit,
                equation_name,
                equation_version,
                fixed_calls,
                input_units,
                workload_input_bytes_per_query,
            } => {
                identity.push_str("upper:");
                write_hex(&mut identity, equation_name.as_bytes())?;
                write!(
                    identity,
                    ":{equation_version}:{workload_input_bytes_per_query}:{input_units}:{calls_per_unit}:{fixed_calls}",
                )
                .map_err(allocation_failed)?;
            }
        }
    }
    Ok(identity)
}

fn write_hex(output: &mut String, bytes: &[u8]) -> Result<()> {
    for byte in bytes {
        write!(output, "{byte:02x}").map_err(allocation_failed)?;
    }
    Ok(())
}

/// Writes one configured or selected paper-equation reference record.
pub fn paper_record(
    text: &mut String,
    label: &str,
    paper: &PaperEquationEvidence,
) -> Result<()> {
    writeln!(
        text,
        "{label}: equation={} version={} S={} L={} Eoffload={} sync-total={} offload-total={} queries={} input-bytes-per-query={} output-bytes-per-query={}",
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
    )
    .map_err(allocation_failed)
}

/// Writes every retained candidate joined to its exact retained cost.
pub fn candidate_records(
    text: &mut String,
    candidates: &[CandidateAvailability],
    preparations: &[RegionPreparation],
) -> Result<()> {
    for candidate in candidates {
        let retained = preparations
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
        let region =
            region_telemetry_fields(retained.region_telemetry.as_ref());
        writeln!(
            text,
            "candidate: function={} block={} available={} reason={:?} target={:?} lane={:?} device={:?} runtime-fingerprint={} generation={} transport={} configured-total-ns={} activation-setup-ns={} activation-variable-ns-per-query={} region-setup-ns={} variable-ns-per-visit={} regional-accounting={:?} abi-bytes-per-visit={} activation-execution={} guest-path-boundary={} reference-only={} region-artifact={} region-host={} region-function={} region-block={} region-queries={} region-input-bytes-per-query={} region-output-bytes-per-query={} region-telemetry-available={}",
            candidate.function,
            candidate.block,
            candidate.available,
            candidate.reason,
            candidate.activation.target,
            candidate.activation.lane,
            candidate.activation.device,
            host_identity(candidate.activation.runtime_fingerprint),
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
        )
        .map_err(allocation_failed)?;
    }
    Ok(())
}

/// Writes every committed preparation, including deferred zero-demand ones.
pub fn prepared_records(
    text: &mut String,
    module: &Module,
    preparations: &[RegionPreparation],
) -> Result<()> {
    for prepared in preparations {
        writeln!(
            text,
            "prepared: invocation={} epoch={} sequence={} function={} name={} block={} visits={} ready={} target={:?} activation-target={:?} lane={:?} scope={:?} device={:?} activation-device={:?} runtime-fingerprint={} generation={} transport={}",
            prepared.identity.invocation_id,
            prepared.identity.plan_epoch,
            prepared.identity.region_sequence,
            prepared.function,
            function_name(module, prepared.function)?,
            prepared.block,
            prepared.visits,
            prepared.ready,
            prepared.target,
            prepared.activation.target,
            prepared.activation.lane,
            prepared.scope,
            prepared.device,
            prepared.activation.device,
            host_identity(prepared.activation.runtime_fingerprint),
            prepared.activation.runtime_generation,
            prepared.activation.transport,
        )
        .map_err(allocation_failed)?;
    }
    Ok(())
}

/// Writes every backend invocation actually made by the region executor.
pub fn executed_records(
    text: &mut String,
    module: &Module,
    events: &[BackendExecution],
) -> Result<()> {
    for event in events {
        writeln!(
            text,
            "executed: invocation={} epoch={} sequence={} function={} name={} block={} completed={} fallback-engine={} target={:?} activation-target={:?} lane={:?} scope={:?} device={:?} activation-device={:?} runtime-fingerprint={} generation={} transport={} cycles={:?}",
            event.identity.invocation_id,
            event.identity.plan_epoch,
            event.identity.region_sequence,
            event.function_index,
            function_name(module, event.function_index)?,
            event.block,
            event.completed,
            fallback_engine(event.fallback_engine),
            event.target,
            event.activation.target,
            event.activation.lane,
            event.scope,
            event.device,
            event.activation.device,
            host_identity(event.activation.runtime_fingerprint),
            event.activation.runtime_generation,
            event.activation.transport,
            event.cycles,
        )
        .map_err(allocation_failed)?;
    }
    Ok(())
}

/// Writes the coordinator route actually taken by every reached region.
pub fn routed_records(
    text: &mut String,
    module: &Module,
    executions: &[RegionExecution],
) -> Result<()> {
    for execution in executions {
        writeln!(
            text,
            "routed: invocation={} epoch={} sequence={} function={} name={} block={} prepared={} offload-attempted={} offload-completed={} fallback-completed={} fallback-engine={} route={:?} outcome={} target={:?} activation-target={:?} lane={:?} scope={:?} device={:?} activation-device={:?} runtime-fingerprint={} generation={} transport={}",
            execution.identity.invocation_id,
            execution.identity.plan_epoch,
            execution.identity.region_sequence,
            execution.function,
            function_name(module, execution.function)?,
            execution.block,
            execution.prepared,
            execution.offload_attempted,
            execution.offload_completed,
            execution.fallback_completed,
            fallback_engine(execution.fallback_engine),
            execution.route,
            outcome(execution),
            execution.target,
            execution.activation.target,
            execution.activation.lane,
            execution.scope,
            execution.device,
            execution.activation.device,
            host_identity(execution.activation.runtime_fingerprint),
            execution.activation.runtime_generation,
            execution.activation.transport,
        )
        .map_err(allocation_failed)?;
    }
    Ok(())
}

fn function_name(module: &Module, function: u32) -> Result<&str> {
    module
        .functions()
        .get(function as usize)
        .map(Function::name)
        .ok_or_else(|| {
            Error::message("placement report function index is invalid")
        })
}

fn outcome(execution: &RegionExecution) -> &'static str {
    match execution.route {
        RegionRoute::Control => "control",
        RegionRoute::Call => "call",
        RegionRoute::Backend => {
            if execution.offload_completed {
                "offload"
            } else if execution.fallback_completed {
                match execution.fallback_engine {
                    Some(FallbackEngine::InternalWasm) => {
                        if execution.offload_attempted {
                            "fallback-after-failure"
                        } else if !execution.prepared {
                            "fallback-unavailable"
                        } else {
                            "wasm"
                        }
                    }
                    Some(FallbackEngine::PolyasmMachine) => "polyasm-machine",
                    None => "invalid-fallback-engine",
                }
            } else {
                "failed"
            }
        }
    }
}

fn fallback_engine(engine: Option<FallbackEngine>) -> &'static str {
    match engine {
        Some(FallbackEngine::InternalWasm) => "internal-wasm",
        Some(FallbackEngine::PolyasmMachine) => "polyasm-machine",
        None => "none",
    }
}

#[inline]
fn allocation_failed(_error: core::fmt::Error) -> Error {
    Error::message("placement report allocation failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_identity_and_region_telemetry_print_none() {
        assert_eq!(host_identity(None), "None");
        let region = region_telemetry_fields(None);
        assert_eq!(region.artifact, "None");
        assert_eq!(region.host, "None");
        assert_eq!(region.queries, "None");
    }

    #[test]
    fn demand_and_roots_are_canonical_single_fields() {
        let demand = demand_identity(DemandEvidence::CONSERVATIVE).unwrap();
        assert!(demand.starts_with("conservative:726f6f7465642d6366672d"));
        assert!(!demand.bytes().any(|byte| byte.is_ascii_whitespace()));

        let roots = roots_identity(&[
            DemandRoot::entry(34),
            DemandRoot::enforced_upper_bound(
                7,
                9,
                "input-bound",
                1,
                64,
                4,
                2,
                1,
            ),
        ])
        .unwrap();
        assert_eq!(
            roots,
            "34:1:entry,7:9:upper:696e7075742d626f756e64:1:64:4:2:1"
        );
        assert!(!roots.bytes().any(|byte| byte.is_ascii_whitespace()));
    }

    #[test]
    fn empty_evidence_writes_no_record() {
        let module = Module::new(1);
        let mut text = String::new();
        candidate_records(&mut text, &[], &[]).unwrap();
        prepared_records(&mut text, &module, &[]).unwrap();
        executed_records(&mut text, &module, &[]).unwrap();
        routed_records(&mut text, &module, &[]).unwrap();
        assert!(text.is_empty());
    }

    #[test]
    fn invalid_function_index_cannot_enter_a_report() {
        assert!(function_name(&Module::new(1), 0).is_err());
    }
}
