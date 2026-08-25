use polyasm_host::map_result;
use polyasm_runtime::{
    AUTO_FPGA_TARGET, AUTO_VERILOG_EMULATOR_DEVICE, AutoPlacement,
    ExecutionScope, HybridExecutor, LinearMemory, RegionExecution,
    RegionPreparation, RegionRoute, Tier1RegionExecutor, UnsupportedHost,
    Value,
    polyasm::{Function, Instruction, Module, ValueType},
    polyasm_compiler::{
        ActivationIdentity, BuiltinCost, CandidateAvailabilityReason,
        DemandRoot, ExecutionLane, GlobalPlacementProof, GuestPlacementPlanner,
        ModuleId, PaperIndis2026, RegionAssignment,
        RegionTelemetryIdentity, RegionTelemetrySample,
        environment::{ActivationTelemetrySample, MetricKind, MetricOrigin},
        lower_module, module_artifact_id, specialize_closed_calls,
        target::Target,
    },
};
use wasm_direct_core::error::{Error, ErrorKind};

use super::{
    DEFAULT_CAPABILITY, environment_u64, host_identity, invalid_input,
};

const QUALIFICATION_VALUE: &str = "POLYASM_EPIPE_QUALIFICATION_VALUE";
const QUALIFICATION_ACTIVATION_SETUP_NS: u64 = 1;
const QUALIFICATION_DESELECTED_NS: u64 = 1_000_000;
const QUALIFICATION_REGION_EXECUTION_NS_PER_VISIT: u64 = 1;
const QUALIFICATION_REGION_PREPARATION_NS: u64 = 1;

/// Names the exact invariant a lane failed, so a fail-closed qualification
/// says which receipt is missing instead of one undifferentiated kind.
fn reject(stage: &str) -> Error {
    eprintln!("POLYASM_EPIPE_LANE_QUALIFICATION_REJECT v=1 stage={stage}");
    invalid_input()
}

/// Runs four isolated optimal plans so every retained lane has one actual
/// preparation, execution, and backend-completion receipt.
pub(super) fn run_lane_qualifications() -> Result<(), Error> {
    let challenge =
        u32::try_from(environment_u64(QUALIFICATION_VALUE, DEFAULT_CAPABILITY))
            .map_err(|_| invalid_input())?;
    let host = host_identity()?;
    println!(
        "POLYASM_EPIPE_LANE_QUALIFICATION_EVIDENCE v=1 \
         telemetry=deterministic-supplied-algorithmic-fixture \
         physical_benchmark=false host={host}",
    );
    for lane in qualification_lanes() {
        if let Err(error) = qualify_lane(lane, challenge, host) {
            eprintln!(
                "POLYASM_EPIPE_LANE_QUALIFICATION_ERROR v=1 lane={} error={error}",
                lane_name(lane),
            );
            return Err(error);
        }
    }
    Ok(())
}

fn qualify_lane(
    lane: ExecutionLane,
    challenge: u32,
    host: ModuleId,
) -> Result<(), Error> {
    let module = qualification_module(challenge);
    let mut placement = map_result(AutoPlacement::local(
        ::polyasm_runtime::Workload::queries(1),
    ))?;
    let (expected_activation, expected_region) =
        declare_isolated_environment(&module, &mut placement, lane, host)?;
    let memory = LinearMemory::new(1)
        .ok_or_else(|| Error::from_kind(ErrorKind::OutOfMemory))?;
    let mut executor = map_result(HybridExecutor::with_parts(
        &module,
        memory,
        UnsupportedHost,
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
    ))?;

    let expected_scope = lane_scope(lane);
    let evidence = executor.placement_evidence();
    if !evidence.optimal
        || evidence.proof != GlobalPlacementProof::ExhaustiveFixedCharge
        || evidence.equation.name != PaperIndis2026::NAME
        || evidence.equation.version != PaperIndis2026::VERSION
        || evidence.regions != 1
        || evidence.initial_states_examined == 0
        || evidence.states_examined == 0
        || evidence.initial_candidate_evaluations == 0
        || evidence.candidate_evaluations == 0
        || evidence
            .activation_setup_ns
            .checked_add(evidence.activation_variable_ns)
            != Some(evidence.activation_cost_ns)
        || evidence
            .activation_cost_ns
            .checked_add(evidence.region_cost_ns)
            != Some(evidence.objective_ns)
    {
        return Err(reject("placement-evidence"));
    }
    let [prepared] = executor.preparations() else {
        return Err(reject("preparation-cardinality"));
    };
    let prepared = prepared.clone();
    if prepared.activation != expected_activation {
        return Err(reject("preparation-activation"));
    }
    if prepared.block != expected_region.block {
        return Err(reject("preparation-block"));
    }
    if prepared.function != expected_region.function {
        return Err(reject("preparation-function"));
    }
    if prepared.target != expected_activation.target {
        return Err(reject("preparation-target"));
    }
    if prepared.device != expected_activation.device {
        return Err(reject("preparation-device"));
    }
    if !prepared.ready {
        return Err(reject("preparation-ready"));
    }
    if prepared.visits == 0 {
        return Err(reject("preparation-visits"));
    }
    if prepared.scope != Some(expected_scope) {
        return Err(reject("preparation-scope"));
    }
    let mut selected_candidates = prepared
        .candidates
        .iter()
        .filter(|candidate| candidate.activation == prepared.activation);
    let Some(selected_candidate) = selected_candidates.next() else {
        return Err(reject("selected-candidate-missing"));
    };
    let Some(additive) = selected_candidate.additive else {
        return Err(reject("selected-candidate-additive"));
    };
    if selected_candidates.next().is_some()
        || !selected_candidate.environment_available
        || selected_candidate.region_telemetry.as_ref()
            != Some(&expected_region)
        || additive.activation_setup_ns
            != u128::from(QUALIFICATION_ACTIVATION_SETUP_NS)
        || additive.activation_variable_ns_per_query != 0
        || additive.region_setup_ns
            != u128::from(QUALIFICATION_REGION_PREPARATION_NS)
        || additive.variable_ns_per_visit
            != u128::from(QUALIFICATION_REGION_EXECUTION_NS_PER_VISIT)
        || additive.region_total(prepared.visits).ok()
            != Some(evidence.region_cost_ns)
        || !evidence.matches_assignments(&[RegionAssignment {
            block: prepared.block,
            function: prepared.function,
            lane: prepared.activation.lane,
            placement: selected_candidate.placement(),
            visits: prepared.visits,
        }])
    {
        return Err(reject("selected-candidate-cost"));
    }
    for retained in qualification_lanes() {
        if !executor.candidate_availability().iter().any(|candidate| {
            candidate.function == prepared.function
                && candidate.block == prepared.block
                && candidate.activation.lane == retained
        }) {
            return Err(reject("candidate-retention"));
        }
    }
    let mut selected_availability = executor
        .candidate_availability()
        .iter()
        .filter(|candidate| {
            candidate.function == prepared.function
                && candidate.block == prepared.block
                && candidate.activation == prepared.activation
        });
    let Some(selected) = selected_availability.next() else {
        return Err(reject("availability-missing"));
    };
    let reason = if lane == ExecutionLane::Wasm {
        CandidateAvailabilityReason::InternalWasm
    } else {
        CandidateAvailabilityReason::Ready
    };
    if selected_availability.next().is_some()
        || !selected.available
        || selected.reason != reason
    {
        return Err(reject("availability-fields"));
    }

    let output = map_result(executor.invoke_entry(&[]))?;
    if output != [Value::u32(challenge)] {
        return Err(reject("entry-output"));
    }
    let [execution] = executor.region_executions() else {
        return Err(reject("region-execution-cardinality"));
    };
    let [event] = executor.region_executor().events() else {
        return Err(reject("backend-event-cardinality"));
    };
    if !execution_matches(execution, &prepared)
        || execution.route != RegionRoute::Backend
        || !execution.prepared
        || (lane == ExecutionLane::Wasm
            && (execution.offload_attempted
                || execution.offload_completed
                || !execution.fallback_completed))
        || (lane != ExecutionLane::Wasm
            && (!execution.offload_attempted
                || !execution.offload_completed
                || execution.fallback_completed))
        || event.activation != execution.activation
        || event.block != execution.block
        || !event.completed
        || event.device != execution.device
        || event.function_index != execution.function
        || event.identity != execution.identity
        || Some(event.scope) != execution.scope
        || event.target != execution.target
    {
        return Err(reject("execution-receipt"));
    }

    println!(
        "POLYASM_EPIPE_LANE_QUALIFICATION v=1 lane={} environment=synthetic-isolated-optimal challenge={challenge} output={} plan_optimal=true integrity=verified selected_prepared=1 selected_executed=1 selected_completed=1 scope={} device={} backend={} terminal=success",
        lane_name(lane),
        output[0].bits(),
        scope_name(expected_scope),
        expected_activation.device.as_deref().unwrap_or("none"),
        expected_activation.transport,
    );
    Ok(())
}

fn declare_isolated_environment(
    module: &Module,
    placement: &mut AutoPlacement,
    selected: ExecutionLane,
    host: ModuleId,
) -> Result<(ActivationIdentity, RegionTelemetryIdentity), Error> {
    placement.environment_mut().host_identity = Some(host);
    let mut sequence = 1_u64;
    for lane in qualification_lanes()
        .into_iter()
        .filter(|lane| *lane != ExecutionLane::Wasm && *lane != selected)
    {
        placement.environment_mut().telemetry.push_activation(
            ActivationTelemetrySample {
                activation: reference_activation(lane),
                host: None,
                kind: MetricKind::Available,
                origin: MetricOrigin::External,
                sequence,
                value: 0,
            },
        );
        sequence = sequence.saturating_add(1);
    }

    let artifact =
        module_artifact_id(module).ok_or_else(|| reject("artifact-id"))?;
    let graph = specialize_closed_calls(
        &lower_module(module).map_err(|_| reject("lower-module"))?,
    )
    .map_err(|_| reject("specialize-closed-calls"))?;
    let entry = graph.entry.ok_or_else(|| reject("graph-entry"))?;
    let candidates = GuestPlacementPlanner
        .candidate_graphs_with_cost_and_roots_for_artifact(
            &graph,
            placement.hints(),
            placement.model(),
            placement.workload(),
            placement.environment(),
            &BuiltinCost::default(),
            &[DemandRoot::entry(entry)],
            artifact,
        )
        .map_err(|_| reject("candidate-graphs"))?;
    let (_, graphs, _, _) = candidates.into_parts();
    let mut exact_candidates = Vec::new();
    for candidate in graphs
        .iter()
        .flat_map(|graph| graph.regions())
        .flat_map(|region| region.candidates())
        .filter(|candidate| {
            candidate.activation.runtime_generation == 2
                && !candidate.reference_only
        })
    {
        let Some(region) = candidate.region_telemetry.clone() else {
            return Err(reject("candidate-region-telemetry-missing"));
        };
        if region.activation != candidate.activation
            || region.artifact != artifact
            || region.host != host
            || region.workload != placement.workload()
        {
            return Err(reject("candidate-region-telemetry-fields"));
        }
        exact_candidates.push((candidate.activation.clone(), region));
    }
    let mut selected_candidates = exact_candidates
        .iter()
        .filter(|(activation, _)| activation.lane == selected);
    let Some(candidate) = selected_candidates.next() else {
        return Err(reject("selected-lane-candidate-missing"));
    };
    let activation = candidate.0.clone();
    let region = candidate.1.clone();
    if selected_candidates.next().is_some() {
        return Err(reject("selected-lane-candidate-duplicate"));
    }

    // Exact regional planning is all-or-none. Supply all three metrics for
    // every retained generation-2 identity, then make only the requested lane
    // cheap. These deterministic values test the algorithm and are not a
    // physical performance measurement.
    let mut activations = Vec::new();
    for (candidate, _) in &exact_candidates {
        if !activations.contains(candidate) {
            activations.push(candidate.clone());
        }
    }
    for candidate in activations {
        let value = if candidate == activation {
            QUALIFICATION_ACTIVATION_SETUP_NS
        } else {
            QUALIFICATION_DESELECTED_NS
        };
        placement.environment_mut().telemetry.push_activation(
            ActivationTelemetrySample {
                activation: candidate,
                host: Some(host),
                kind: MetricKind::ExecutionSetupNs,
                origin: MetricOrigin::External,
                sequence,
                value,
            },
        );
        sequence = sequence.saturating_add(1);
    }
    for (_, candidate) in exact_candidates {
        let selected = candidate == region;
        placement.environment_mut().telemetry.push_region(
            RegionTelemetrySample {
                region: candidate.clone(),
                kind: MetricKind::RegionPreparationNs,
                origin: MetricOrigin::External,
                sequence,
                value: if selected {
                    QUALIFICATION_REGION_PREPARATION_NS
                } else {
                    QUALIFICATION_DESELECTED_NS
                },
            },
        );
        sequence = sequence.saturating_add(1);
        placement.environment_mut().telemetry.push_region(
            RegionTelemetrySample {
                region: candidate,
                kind: MetricKind::RegionExecutionNsPerVisit,
                origin: MetricOrigin::External,
                sequence,
                value: if selected {
                    QUALIFICATION_REGION_EXECUTION_NS_PER_VISIT
                } else {
                    QUALIFICATION_DESELECTED_NS
                },
            },
        );
        sequence = sequence.saturating_add(1);
    }
    Ok((activation, region))
}

fn qualification_module(challenge: u32) -> Module {
    let mut module = Module::new(1);
    module.push_function(Function::new(
        "epipe_lane_qualification",
        Vec::new(),
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, i64::from(challenge)),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    module
}

fn execution_matches(
    execution: &RegionExecution,
    prepared: &RegionPreparation,
) -> bool {
    execution.activation == prepared.activation
        && execution.block == prepared.block
        && execution.device == prepared.device
        && execution.function == prepared.function
        && execution.identity == prepared.identity
        && execution.scope == prepared.scope
        && execution.target == prepared.target
}

fn reference_activation(lane: ExecutionLane) -> ActivationIdentity {
    let (device, target, transport) = match lane {
        ExecutionLane::EbpfKernel => {
            (None, Target::Ebpf, "linux-kernel-raw-bpf-v1")
        }
        ExecutionLane::EbpfUser => (None, Target::Ebpf, "internal-user-ebpf"),
        ExecutionLane::VerilogEmulator => (
            Some(String::from(AUTO_VERILOG_EMULATOR_DEVICE)),
            Target::Verilog(String::from(AUTO_FPGA_TARGET)),
            "internal-verilog-emulator",
        ),
        ExecutionLane::Wasm => (None, Target::Wasm, "local-fixed-memory"),
        ExecutionLane::OtherDevice | ExecutionLane::VerilogDevice => {
            unreachable!()
        }
    };
    ActivationIdentity {
        device,
        lane,
        runtime_fingerprint: None,
        runtime_generation: 1,
        target,
        transport: String::from(transport),
    }
}

const fn qualification_lanes() -> [ExecutionLane; 4] {
    [
        ExecutionLane::EbpfKernel,
        ExecutionLane::EbpfUser,
        ExecutionLane::VerilogEmulator,
        ExecutionLane::Wasm,
    ]
}

const fn lane_scope(lane: ExecutionLane) -> ExecutionScope {
    match lane {
        ExecutionLane::EbpfKernel => ExecutionScope::LinuxKernel,
        ExecutionLane::EbpfUser | ExecutionLane::Wasm => {
            ExecutionScope::UserSpace
        }
        ExecutionLane::VerilogEmulator => ExecutionScope::Device,
        ExecutionLane::OtherDevice | ExecutionLane::VerilogDevice => {
            unreachable!()
        }
    }
}

const fn lane_name(lane: ExecutionLane) -> &'static str {
    match lane {
        ExecutionLane::EbpfKernel => "ebpf-kernel",
        ExecutionLane::EbpfUser => "ebpf-user",
        ExecutionLane::VerilogEmulator => "verilog-emulator",
        ExecutionLane::Wasm => "wasm",
        ExecutionLane::OtherDevice | ExecutionLane::VerilogDevice => {
            unreachable!()
        }
    }
}

const fn scope_name(scope: ExecutionScope) -> &'static str {
    match scope {
        ExecutionScope::LinuxKernel => "linux-kernel",
        ExecutionScope::UserSpace => "user-space",
        ExecutionScope::Device => "device",
        ExecutionScope::Native => "native",
    }
}
