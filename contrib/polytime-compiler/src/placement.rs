extern crate alloc;

mod demand;
mod evidence;
mod fixed_charge;
#[cfg(test)]
mod test_support;

use alloc::{string::String, vec::Vec};

pub use self::demand::validate_measured_root_counters;
use self::{
    demand::{
        RootMode, normalize_roots, transitive_function_reachability,
        transitive_invocation_demand,
    },
    evidence::{
        graph_assignments, paper_evidence_from_candidates,
        paper_evidence_from_indexed_candidates, plan_fingerprint,
    },
    fixed_charge::{
        apply_choices, exact_fixed_charge, exact_fixed_charge_indexed,
        validate_availability,
    },
};
use crate::{
    capability::{AnalysisHints, FunctionAnalyzer, RejectionReason},
    cost::{
        ActivationIdentity, AdditiveCost, Cost, CostEquation, CostModel,
        PaperEquationEvidence, PaperIndis2026, Placement, PlacementCandidate,
        Workload,
    },
    environment::PlacementEnvironment,
    error::{Error, ErrorKind, Result},
    feedback::ModuleId,
    graph::Module,
    partition::{
        GraphPartitioner, GraphPlan, apply_function_invocation_demand,
    },
    target::Target,
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

/// Defines the rooted candidate-graph entry points. They differ only in root
/// provenance and in whether the partition binds one exact serialized guest
/// artifact, so the shared body is written once here.
macro_rules! define_candidate_graph_roots {
    ($(
        $(#[$meta:meta])*
        $name:ident($mode:ident $(, $artifact:ident)?);
    )*) => { $(
        $(#[$meta])*
        #[allow(clippy::too_many_arguments)]
        pub fn $name<C>(
            &self,
            module: &Module,
            hints: AnalysisHints,
            model: &CostModel,
            workload: Workload,
            environment: &PlacementEnvironment,
            cost: &C,
            roots: &[DemandRoot],
            $($artifact: ModuleId,)?
        ) -> Result<GuestCandidateGraphs>
        where
            C: Cost + ?Sized,
        {
            self.candidate_graphs_with_constraints_and_roots_mode(
                module,
                hints,
                model,
                workload,
                environment,
                cost,
                GlobalPlacementConstraints::default(),
                roots,
                RootMode::$mode,
                define_candidate_graph_roots!(@artifact $($artifact)?),
            )
        }
    )* };
    (@artifact) => { None };
    (@artifact $artifact:ident) => { Some($artifact) };
}

const MAX_ACTIVATIONS: usize = 16;
const MAX_STATE_CANDIDATES: u64 = 4_194_304;

fn can_defer_unreachable_function(
    function: &crate::graph::Function,
    hints: AnalysisHints,
    memory_pages: u32,
    error: Error,
) -> bool {
    if error.kind() == ErrorKind::TargetIneligible {
        return true;
    }
    if error.kind() != ErrorKind::InvalidControlFlow {
        return false;
    }
    let Some(latch) = error.block() else {
        return false;
    };
    let Some(block) = function.blocks.get(latch.to_usize()) else {
        return false;
    };
    if block.loop_bound.is_some_and(|bound| bound != 0) {
        return false;
    }
    let Ok(report) =
        FunctionAnalyzer.analyze_with_memory(function, hints, memory_pages)
    else {
        return false;
    };
    report
        .cfg()
        .back_edges()
        .iter()
        .any(|&(from, _)| from == latch)
        && report
            .rejections()
            .iter()
            .any(|rejection| rejection.reason == RejectionReason::UnboundedLoop)
}

fn explicit_roots_entry(module: &Module) -> Result<u32> {
    match module.entry {
        Some(entry) if (entry.to_usize()) < module.functions.len() => Ok(entry),
        None => Ok(u32::MAX),
        Some(_) => Err(Error::new(ErrorKind::InvalidEntry)),
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SemanticCandidateKey {
    preference: u8,
    target: Target,
    lane: ExecutionLane,
    device: Option<String>,
    runtime_fingerprint: Option<ModuleId>,
    runtime_generation: u64,
    transport: String,
}

impl From<&PlacementCandidate> for SemanticCandidateKey {
    fn from(candidate: &PlacementCandidate) -> Self {
        Self {
            preference: candidate.target.preference(),
            target: candidate.target.clone(),
            lane: candidate.lane,
            device: candidate.device.clone(),
            runtime_fingerprint: candidate.activation.runtime_fingerprint,
            runtime_generation: candidate.activation.runtime_generation,
            transport: candidate.activation.transport.clone(),
        }
    }
}

fn compare_activations(
    lhs: &ActivationIdentity,
    rhs: &ActivationIdentity,
) -> ::core::cmp::Ordering {
    (
        lhs.target.preference(),
        &lhs.target,
        lhs.lane,
        &lhs.device,
        lhs.runtime_fingerprint,
        lhs.runtime_generation,
        &lhs.transport,
    )
        .cmp(&(
            rhs.target.preference(),
            &rhs.target,
            rhs.lane,
            &rhs.device,
            rhs.runtime_fingerprint,
            rhs.runtime_generation,
            &rhs.transport,
        ))
}

struct CandidateAvailabilityIndex<'a> {
    records: Vec<&'a CandidateAvailability>,
}

impl<'a> CandidateAvailabilityIndex<'a> {
    fn new(availability: &'a [CandidateAvailability]) -> Result<Self> {
        let mut records = availability.iter().collect::<Vec<_>>();
        records.sort_unstable_by(|lhs, rhs| {
            (lhs.function, lhs.block, &lhs.activation).cmp(&(
                rhs.function,
                rhs.block,
                &rhs.activation,
            ))
        });
        if records.windows(2).any(|pair| {
            (pair[0].function, pair[0].block, &pair[0].activation)
                == (pair[1].function, pair[1].block, &pair[1].activation)
        }) {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        }
        Ok(Self { records })
    }

    fn get(
        &self,
        function: u32,
        block: u32,
        activation: &ActivationIdentity,
    ) -> Option<&'a CandidateAvailability> {
        self.records
            .binary_search_by(|record| {
                (record.function, record.block, &record.activation)
                    .cmp(&(function, block, activation))
            })
            .ok()
            .map(|index| self.records[index])
    }

    fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    fn iter(&self) -> impl Iterator<Item = &'a CandidateAvailability> + '_ {
        self.records.iter().copied()
    }
}

fn candidate_available(
    availability: &CandidateAvailabilityIndex<'_>,
    function: u32,
    block: u32,
    candidate: &PlacementCandidate,
) -> bool {
    if availability.is_empty() {
        return !candidate.reference_only
            && candidate.environment_available
            && candidate.region_telemetry_available;
    }
    availability
        .get(function, block, &candidate.activation)
        .is_some_and(|record| record.available)
}

/// The concrete execution boundary selected for one guest region.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ExecutionLane {
    /// A strict Linux verifier/JIT program proven `Always<LinuxSafe>`.
    EbpfKernel,
    /// PolyASM's internally implemented user-space eBPF machine.
    EbpfUser,
    /// A host-side Verilog emulator advertised as a CPU resource.
    VerilogEmulator,
    /// A DRA-advertised FPGA running board-specific Verilog.
    VerilogDevice,
    /// PolyASM's fixed-memory, import-free internal Wasm engine.
    Wasm,
    /// Another eligible device target retained for later tier expansion.
    OtherDevice,
}
/// One source-located region assignment in a complete guest plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionAssignment {
    pub block: u32,
    pub function: u32,
    pub lane: ExecutionLane,
    pub placement: Placement,
    pub visits: u128,
}

/// One execution-authoritative root and its invocations per workload query.
///
/// Ordinary `polytime run` declares the module entry with frequency one.
/// Numeric work lifecycles instead declare every role root and its bounded
/// frequency. Direct calls are derived from reachable CFG call sites and must
/// never be duplicated here.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DemandRoot {
    pub function: u32,
    pub invocations_per_query: u64,
    pub provenance: DemandRootProvenance,
}

impl DemandRoot {
    #[inline]
    pub const fn entry(function: u32) -> Self {
        Self {
            function,
            invocations_per_query: 1,
            provenance: DemandRootProvenance::EntryOnce,
        }
    }

    /// Declares a runtime-enforced upper bound derived from an auditable
    /// affine input equation or a versioned fixed service ceiling.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn enforced_upper_bound(
        function: u32,
        invocations_per_query: u64,
        equation_name: &'static str,
        equation_version: u32,
        workload_input_bytes_per_query: u64,
        input_units: u64,
        calls_per_unit: u64,
        fixed_calls: u64,
    ) -> Self {
        Self {
            function,
            invocations_per_query,
            provenance: DemandRootProvenance::EnforcedUpperBound {
                calls_per_unit,
                equation_name,
                equation_version,
                fixed_calls,
                input_units,
                workload_input_bytes_per_query,
            },
        }
    }

    /// Marks an actual root count carried by a complete measured snapshot.
    #[inline]
    pub const fn measured(function: u32, invocations_per_query: u64) -> Self {
        Self {
            function,
            invocations_per_query,
            provenance: DemandRootProvenance::MeasuredComplete,
        }
    }
}

/// Auditable authority for a top-level guest invocation bound.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DemandRootProvenance {
    /// The ordinary module entry is invoked exactly once per query.
    EntryOnce,
    /// Execution enforces `fixed_calls + input_units * calls_per_unit`.
    EnforcedUpperBound {
        calls_per_unit: u64,
        equation_name: &'static str,
        equation_version: u32,
        fixed_calls: u64,
        input_units: u64,
        workload_input_bytes_per_query: u64,
    },
    /// An executor-authoritative complete multi-root snapshot.
    MeasuredComplete,
}

/// Constraints intentionally rejected by the exact global optimizer.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct GlobalPlacementConstraints {
    /// Nonzero capacity couples otherwise independent region assignments.
    pub capacity_constraints: u32,
    /// Nonzero pairwise costs require an explicit edge-cost model.
    pub pairwise_transfers: u32,
}

/// Evidence proving what exact objective and search domain produced a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalPlacementEvidence {
    pub activation_cost_ns: u128,
    pub activation_setup_ns: u128,
    pub activation_variable_ns: u128,
    /// Actual eligible-candidate considerations performed by the exhaustive
    /// solver, including inactive candidates visited before infeasible masks
    /// terminate early. This is not a Cartesian-product upper bound.
    pub candidate_evaluations: u64,
    pub demand: DemandEvidence,
    pub demand_roots: Vec<DemandRoot>,
    /// Guest entry, or the absent-entry sentinel for explicit lifecycle roots,
    /// committed into the opaque plan fingerprint.
    pub entry: u32,
    pub equation: CostEquation,
    /// Whether the published assignment is a proved optimum over every
    /// executor-ready retained candidate for the supplied identity-bound
    /// metric snapshot. No timestamp or future wall-clock claim is implied.
    pub optimal: bool,
    pub objective_ns: u128,
    pub initial_candidate_evaluations: u64,
    pub initial_states_examined: u64,
    pub paper: Option<PaperEquationEvidence>,
    pub plan_fingerprint: u64,
    pub proof: GlobalPlacementProof,
    pub region_cost_ns: u128,
    pub regions: u32,
    pub states_examined: u64,
    pub workload: Workload,
}

/// Machine-checkable proof method used to establish the global optimum.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GlobalPlacementProof {
    /// Portable-only profiling before any heterogeneous optimum is claimed.
    PortableBootstrap,
    /// A caller explicitly selected one execution engine without comparing
    /// measured alternatives.
    ForcedExecution,
    /// Every permitted activation subset was enumerated; infeasible subsets
    /// stop at their first uncovered region, while feasible subsets compare
    /// every available candidate in every region.
    ExhaustiveFixedCharge,
}

impl GlobalPlacementEvidence {
    /// Verifies selected assignments against the objective decomposition and
    /// the complete opaque plan fingerprint published by the optimizer.
    pub fn matches_assignments(
        &self,
        assignments: &[RegionAssignment],
    ) -> bool {
        if self.regions.to_usize() != assignments.len() {
            return false;
        }
        let mut activations: Vec<(ActivationIdentity, AdditiveCost)> =
            Vec::new();
        let mut region_cost_ns = 0_u128;
        for assignment in assignments {
            match &assignment.placement.region_telemetry {
                Some(region)
                    if region.activation
                        == assignment.placement.activation
                        && region.function == assignment.function
                        && region.block == assignment.block
                        && region.workload == self.workload => {}
                Some(_) => return false,
                None
                    if assignment.placement.regional_execution_accounting
                        == crate::cost::RegionalExecutionAccounting::ExactPerVisitInclusive =>
                {
                    return false;
                }
                None => {}
            }
            let Some(additive) = assignment.placement.additive else {
                return false;
            };
            let Ok(region) = additive.region_total(assignment.visits) else {
                return false;
            };
            let Some(total) = region_cost_ns.checked_add(region) else {
                return false;
            };
            region_cost_ns = total;
            if assignment.visits == 0 {
                continue;
            }
            if let Some((_, existing)) =
                activations.iter().find(|(activation, _)| {
                    activation == &assignment.placement.activation
                })
            {
                if existing.activation_setup_ns != additive.activation_setup_ns
                    || existing.activation_variable_ns_per_query
                        != additive.activation_variable_ns_per_query
                {
                    return false;
                }
            } else {
                activations
                    .push((assignment.placement.activation.clone(), additive));
            }
        }
        if assignments
            .iter()
            .find(|assignment| {
                assignment.visits != 0
                    && assignment.placement.activation_execution
            })
            .is_some_and(|full_path| {
                assignments.iter().any(|assignment| {
                    assignment.visits != 0
                        && assignment.placement.activation
                            != full_path.placement.activation
                })
            })
        {
            return false;
        }
        let mut activation_setup_ns = 0_u128;
        let mut activation_variable_ns = 0_u128;
        for (_, additive) in activations {
            let Some(setup) =
                activation_setup_ns.checked_add(additive.activation_setup_ns)
            else {
                return false;
            };
            activation_setup_ns = setup;
            let Some(variable) = additive
                .activation_variable_ns_per_query
                .checked_mul(u128::from(self.workload.queries))
                .and_then(|value| activation_variable_ns.checked_add(value))
            else {
                return false;
            };
            activation_variable_ns = variable;
        }
        let Some(activation_cost_ns) =
            activation_setup_ns.checked_add(activation_variable_ns)
        else {
            return false;
        };
        let Some(objective_ns) = activation_cost_ns.checked_add(region_cost_ns)
        else {
            return false;
        };
        self.activation_setup_ns == activation_setup_ns
            && self.activation_variable_ns == activation_variable_ns
            && self.activation_cost_ns == activation_cost_ns
            && self.region_cost_ns == region_cost_ns
            && self.objective_ns == objective_ns
            && self.plan_fingerprint
                == plan_fingerprint(
                    self.entry,
                    assignments,
                    self.equation,
                    self.workload,
                    objective_ns,
                    activation_setup_ns,
                    activation_variable_ns,
                    region_cost_ns,
                    self.demand,
                )
    }
}

/// Provenance of the visit demand charged by the global objective.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DemandEvidence {
    /// A portable-only representative query used to acquire complete demand.
    Bootstrap {
        geometry: ModuleId,
        module_id: ModuleId,
        workload: Workload,
    },
    /// Static CFG upper bounds derived without execution profiles.
    ///
    /// The exact roots this bound charges are published beside it by
    /// [`GlobalPlacementEvidence::demand_roots`], so nothing summarizes them.
    Conservative {
        derivation: &'static str,
        version: u32,
    },
    /// One complete execution-bound reachable-region counter snapshot.
    ///
    /// `measured_regions` and `measured_visits` are the exact counted totals
    /// of that snapshot, not a summary of it.
    Measured {
        geometry: ModuleId,
        measured_regions: u32,
        measured_visits: u64,
        module_id: ModuleId,
        source_plan_epoch: u64,
    },
}

impl DemandEvidence {
    pub const CONSERVATIVE: Self = Self::Conservative {
        derivation: "rooted-cfg-natural-loop-path-bound",
        version: 3,
    };
}

/// One candidate availability observation made by the actual executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateAvailability {
    pub activation: ActivationIdentity,
    pub available: bool,
    pub block: u32,
    pub function: u32,
    pub reason: CandidateAvailabilityReason,
}

/// Executor-authoritative reason a retained candidate is or is not usable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CandidateAvailabilityReason {
    BootstrapDeferred,
    EnvironmentUnavailable,
    InternalWasm,
    MissingRuntime,
    MissingTelemetry,
    NonTransactionalRuntime,
    PortableBootstrap,
    PrepareRejected,
    Ready,
}

impl CandidateAvailabilityReason {
    /// Returns whether the executor answered a capability gap of its own.
    ///
    /// A missing, non-transactional, or rejecting executor names an offer it
    /// cannot make for this exact region, so no probe this process performs
    /// will ever price that lane. Such an answer is final, unlike an
    /// environment observation or an unmeasured telemetry deferral, either of
    /// which a later epoch can still resolve.
    #[inline]
    pub const fn is_capability_gap(self) -> bool {
        matches!(
            self,
            Self::MissingRuntime
                | Self::NonTransactionalRuntime
                | Self::PrepareRejected
        )
    }

    /// Returns the first fail-closed static reason shared by planning,
    /// executor probing, and evidence verification.
    ///
    /// Environment identity is checked before telemetry because a measurement
    /// cannot make an absent host or device executable. Environment absence
    /// also dominates reference-only portable-bootstrap policy.
    #[inline]
    pub const fn static_unavailable(
        candidate: &PlacementCandidate,
    ) -> Option<Self> {
        if !candidate.environment_available {
            Some(Self::EnvironmentUnavailable)
        } else if candidate.reference_only {
            None
        } else if !candidate.region_telemetry_available {
            Some(Self::MissingTelemetry)
        } else {
            None
        }
    }
}

/// Exact objective components returned when existing graph plans are
/// reselected against executor-authoritative candidate availability.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GlobalSelection {
    pub activation_cost_ns: u128,
    pub activation_setup_ns: u128,
    pub activation_variable_ns: u128,
    /// Actual eligible-candidate considerations performed during reselection.
    pub candidate_evaluations: u64,
    pub demand: DemandEvidence,
    pub optimal: bool,
    pub objective_ns: u128,
    pub paper: Option<PaperEquationEvidence>,
    pub plan_fingerprint: u64,
    pub proof: GlobalPlacementProof,
    pub region_cost_ns: u128,
    pub states_examined: u64,
}

/// One function's closed-region graph plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionPlacement {
    function: u32,
    graph: GraphPlan,
}

impl FunctionPlacement {
    /// Returns the stable source function index.
    #[inline]
    pub const fn function(&self) -> u32 {
        self.function
    }

    /// Returns the independently executable region graph.
    #[inline]
    pub const fn graph(&self) -> &GraphPlan {
        &self.graph
    }
}

/// A deterministic heterogeneous placement for one `.poly` guest process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestPlacement {
    assignments: Vec<RegionAssignment>,
    entry: u32,
    functions: Vec<FunctionPlacement>,
    evidence: GlobalPlacementEvidence,
}

impl GuestPlacement {
    /// Returns every source-located assignment in execution order.
    #[inline]
    pub fn assignments(&self) -> &[RegionAssignment] {
        &self.assignments
    }

    /// Returns the guest entry or the explicit-lifecycle planning sentinel.
    #[inline]
    pub const fn entry(&self) -> u32 {
        self.entry
    }

    /// Returns every function plan in stable function-index order.
    #[inline]
    pub fn functions(&self) -> &[FunctionPlacement] {
        &self.functions
    }

    /// Returns the exact guest-wide objective and search evidence.
    #[inline]
    pub const fn evidence(&self) -> &GlobalPlacementEvidence {
        &self.evidence
    }

    /// Returns the normalized roots whose transitive calls define demand.
    #[inline]
    pub fn demand_roots(&self) -> &[DemandRoot] {
        &self.evidence.demand_roots
    }

    /// Returns whether at least one region uses an execution lane.
    #[inline]
    pub fn uses(&self, lane: ExecutionLane) -> bool {
        self.assignments
            .iter()
            .any(|assignment| assignment.lane == lane)
    }
}

/// Candidate graphs with rooted demand, before executor availability is
/// allowed to enter the exact search domain.
///
/// Runtime coordinators first probe every retained candidate, then pass the
/// resulting exact availability multiset to
/// [`GuestPlacementPlanner::reselect_graphs_with_demand`]. This boundary
/// prevents an unregistered DRA device from consuming search
/// states or producing provisional optimal evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestCandidateGraphs {
    demand: DemandEvidence,
    demand_roots: Vec<DemandRoot>,
    entry: u32,
    graphs: Vec<GraphPlan>,
}

impl GuestCandidateGraphs {
    /// Returns the demand provenance that must be committed by reselection.
    #[inline]
    pub const fn demand(&self) -> DemandEvidence {
        self.demand
    }

    /// Returns normalized top-level roots in stable function order.
    #[inline]
    pub fn demand_roots(&self) -> &[DemandRoot] {
        &self.demand_roots
    }

    /// Returns the source entry or the explicit-lifecycle planning sentinel.
    #[inline]
    pub const fn entry(&self) -> u32 {
        self.entry
    }

    /// Returns every retained candidate graph in function-index order.
    #[inline]
    pub fn graphs(&self) -> &[GraphPlan] {
        &self.graphs
    }

    /// Consumes the boundary without discarding its rooted demand evidence.
    #[inline]
    pub fn into_parts(
        self,
    ) -> (u32, Vec<GraphPlan>, DemandEvidence, Vec<DemandRoot>) {
        (self.entry, self.graphs, self.demand, self.demand_roots)
    }
}

/// Plans every graph region of one guest from proof, cost, and telemetry.
#[derive(Copy, Clone, Debug, Default)]
pub struct GuestPlacementPlanner;

impl GuestPlacementPlanner {
    define_candidate_graph_roots! {
        /// Partitions rooted static candidate graphs without running the
        /// global subset search before executor availability is known.
        candidate_graphs_with_cost_and_roots(Static);

        /// Partitions candidates bound to one exact serialized guest artifact.
        candidate_graphs_with_cost_and_roots_for_artifact(Static, artifact);

        /// Partitions candidate graphs for an executor-authoritative measured
        /// root multiset without publishing a pre-counter optimum as plan
        /// evidence.
        candidate_graphs_with_cost_and_measured_roots(Measured);

        /// Partitions measured-root candidates for an exact serialized
        /// artifact.
        candidate_graphs_with_cost_and_measured_roots_for_artifact(
            Measured,
            artifact
        );
    }

    /// Uses the paper's default end-to-end cost equation.
    pub fn plan(
        &self,
        module: &Module,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
    ) -> Result<GuestPlacement> {
        self.plan_with_cost(
            module,
            hints,
            model,
            workload,
            environment,
            &PaperIndis2026,
        )
    }

    /// Uses a caller-selected replaceable cost equation.
    pub fn plan_with_cost<C>(
        &self,
        module: &Module,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
    ) -> Result<GuestPlacement>
    where
        C: Cost + ?Sized,
    {
        self.plan_with_constraints(
            module,
            hints,
            model,
            workload,
            environment,
            cost,
            GlobalPlacementConstraints::default(),
        )
    }

    /// Computes the exact fixed-charge optimum for one complete guest.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_with_constraints<C>(
        &self,
        module: &Module,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
        constraints: GlobalPlacementConstraints,
    ) -> Result<GuestPlacement>
    where
        C: Cost + ?Sized,
    {
        let entry = module
            .entry
            .filter(|&entry| (entry.to_usize()) < module.functions.len())
            .ok_or(crate::error::Error::new(ErrorKind::InvalidEntry))?;
        self.plan_with_constraints_and_roots(
            module,
            hints,
            model,
            workload,
            environment,
            cost,
            constraints,
            &[DemandRoot::entry(entry)],
        )
    }

    /// Computes one exact plan from explicitly bounded execution roots.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_with_cost_and_roots<C>(
        &self,
        module: &Module,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
        roots: &[DemandRoot],
    ) -> Result<GuestPlacement>
    where
        C: Cost + ?Sized,
    {
        self.plan_with_constraints_and_roots(
            module,
            hints,
            model,
            workload,
            environment,
            cost,
            GlobalPlacementConstraints::default(),
            roots,
        )
    }

    /// Computes the exact fixed-charge optimum for an explicit root contract.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_with_constraints_and_roots<C>(
        &self,
        module: &Module,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
        constraints: GlobalPlacementConstraints,
        roots: &[DemandRoot],
    ) -> Result<GuestPlacement>
    where
        C: Cost + ?Sized,
    {
        self.plan_with_constraints_and_roots_mode(
            module,
            hints,
            model,
            workload,
            environment,
            cost,
            constraints,
            roots,
            RootMode::Static,
            None,
        )
    }

    /// Computes an exact plan whose regional samples name one guest artifact.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_with_cost_for_artifact<C>(
        &self,
        module: &Module,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
        artifact: ModuleId,
    ) -> Result<GuestPlacement>
    where
        C: Cost + ?Sized,
    {
        let entry = module
            .entry
            .filter(|&entry| (entry.to_usize()) < module.functions.len())
            .ok_or(crate::error::Error::new(ErrorKind::InvalidEntry))?;
        self.plan_with_constraints_and_roots_mode(
            module,
            hints,
            model,
            workload,
            environment,
            cost,
            GlobalPlacementConstraints::default(),
            &[DemandRoot::entry(entry)],
            RootMode::Static,
            Some(artifact),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_with_constraints_and_roots_mode<C>(
        &self,
        module: &Module,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
        constraints: GlobalPlacementConstraints,
        roots: &[DemandRoot],
        root_mode: RootMode,
        artifact: Option<ModuleId>,
    ) -> Result<GuestPlacement>
    where
        C: Cost + ?Sized,
    {
        let candidate = self.candidate_graphs_with_constraints_and_roots_mode(
            module,
            hints,
            model,
            workload,
            environment,
            cost,
            constraints,
            roots,
            root_mode,
            artifact,
        )?;
        let (entry, graphs, demand, roots) = candidate.into_parts();
        let equation = cost.equation().ok_or(crate::error::Error::new(
            ErrorKind::UnmodeledGlobalConstraint,
        ))?;
        let mut functions = graphs
            .into_iter()
            .enumerate()
            .map(|(function, graph)| FunctionPlacement {
                function: function as u32,
                graph,
            })
            .collect::<Vec<_>>();
        let solved = exact_fixed_charge(
            &functions
                .iter()
                .map(|function| &function.graph)
                .collect::<Vec<_>>(),
            &[],
            workload,
        )?;
        apply_choices(
            &mut functions
                .iter_mut()
                .map(|function| &mut function.graph)
                .collect::<Vec<_>>(),
            &solved.choices,
        )?;
        let mut assignments = Vec::new();
        for function in &functions {
            for region in function.graph.regions() {
                assignments.push(RegionAssignment {
                    block: region.block(),
                    function: function.function,
                    lane: region.placement().lane,
                    placement: region.placement().clone(),
                    visits: region.visits(),
                });
            }
        }
        let plan_fingerprint = plan_fingerprint(
            entry,
            &assignments,
            equation,
            workload,
            solved.objective_ns,
            solved.activation_setup_ns,
            solved.activation_variable_ns,
            solved.region_cost_ns,
            demand,
        );
        let paper = paper_evidence_from_candidates(
            &functions
                .iter()
                .map(|function| &function.graph)
                .collect::<Vec<_>>(),
            &[],
            equation,
            workload,
        )?;
        Ok(GuestPlacement {
            assignments,
            entry,
            functions,
            evidence: GlobalPlacementEvidence {
                activation_cost_ns: solved.activation_cost_ns,
                activation_setup_ns: solved.activation_setup_ns,
                activation_variable_ns: solved.activation_variable_ns,
                candidate_evaluations: solved.candidate_evaluations,
                demand,
                demand_roots: roots,
                entry,
                equation,
                optimal: true,
                objective_ns: solved.objective_ns,
                initial_candidate_evaluations: solved.candidate_evaluations,
                initial_states_examined: solved.states_examined,
                paper,
                plan_fingerprint,
                proof: GlobalPlacementProof::ExhaustiveFixedCharge,
                region_cost_ns: solved.region_cost_ns,
                regions: u32::try_from(solved.choices.len()).map_err(|_| {
                    crate::error::Error::new(ErrorKind::GlobalPlacementLimit)
                })?,
                states_examined: solved.states_examined,
                workload,
            },
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn candidate_graphs_with_constraints_and_roots_mode<C>(
        &self,
        module: &Module,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
        constraints: GlobalPlacementConstraints,
        roots: &[DemandRoot],
        root_mode: RootMode,
        artifact: Option<ModuleId>,
    ) -> Result<GuestCandidateGraphs>
    where
        C: Cost + ?Sized,
    {
        if constraints.capacity_constraints != 0
            || constraints.pairwise_transfers != 0
            || cost.equation().is_none()
        {
            return Err(crate::error::Error::new(
                ErrorKind::UnmodeledGlobalConstraint,
            ));
        }
        let entry = explicit_roots_entry(module)?;
        let roots = normalize_roots(module, roots, workload, root_mode)?;
        let reachable = transitive_function_reachability(module, &roots)?;
        let per_invocation_workload = Workload {
            queries: 1,
            input_bytes_per_query: workload.input_bytes_per_query,
            output_bytes_per_query: workload.output_bytes_per_query,
        };
        let mut functions = Vec::new();
        for (function, source) in module.functions.iter().enumerate() {
            let function = function as u32;
            let graph = GraphPartitioner.plan_with_memory_and_cost_for_demand(
                source,
                hints,
                model,
                workload,
                per_invocation_workload,
                environment,
                module.memory_pages,
                artifact,
                function,
                cost,
            );
            let graph = match graph {
                Ok(graph) => graph,
                Err(error)
                    if !reachable[function.to_usize()]
                        && can_defer_unreachable_function(
                            source,
                            hints,
                            module.memory_pages,
                            error,
                        ) =>
                {
                    GraphPlan::deferred_unreachable(source.entry)
                }
                Err(error) => return Err(error.at_function(function)),
            };
            functions.push(FunctionPlacement { function, graph });
        }
        let invocation_demand = transitive_invocation_demand(
            module,
            &functions,
            &roots,
            workload.queries,
        )?;
        apply_function_invocation_demand(
            &mut functions
                .iter_mut()
                .map(|function| &mut function.graph)
                .collect::<Vec<_>>(),
            &invocation_demand,
        )?;
        Ok(GuestCandidateGraphs {
            demand: DemandEvidence::CONSERVATIVE,
            demand_roots: roots,
            entry,
            graphs: functions
                .into_iter()
                .map(|function| function.graph)
                .collect(),
        })
    }

    /// Reselects already-partitioned graphs using actual executor availability.
    ///
    /// The complete compared candidate sets remain embedded in every region;
    /// only the selected placement changes. A missing availability record is
    /// fail-closed, except for the always-present internal Wasm fallback.
    pub fn reselect_graphs(
        &self,
        graphs: &mut [GraphPlan],
        availability: &[CandidateAvailability],
        entry: u32,
        equation: CostEquation,
        workload: Workload,
    ) -> Result<GlobalSelection> {
        self.reselect_graphs_with_demand(
            graphs,
            availability,
            entry,
            equation,
            workload,
            DemandEvidence::CONSERVATIVE,
        )
    }

    /// Reselects complete graphs while committing exact demand provenance.
    pub fn reselect_graphs_with_demand(
        &self,
        graphs: &mut [GraphPlan],
        availability: &[CandidateAvailability],
        entry: u32,
        equation: CostEquation,
        workload: Workload,
        demand: DemandEvidence,
    ) -> Result<GlobalSelection> {
        let availability = validate_availability(graphs, availability)?;
        self.reselect_graphs_inner(
            graphs,
            &availability,
            entry,
            equation,
            workload,
            demand,
        )
    }

    fn reselect_graphs_inner(
        &self,
        graphs: &mut [GraphPlan],
        availability: &CandidateAvailabilityIndex<'_>,
        entry: u32,
        equation: CostEquation,
        workload: Workload,
        demand: DemandEvidence,
    ) -> Result<GlobalSelection> {
        let solved = exact_fixed_charge_indexed(
            &graphs.iter().collect::<Vec<_>>(),
            availability,
            workload,
        )?;
        apply_choices(
            &mut graphs.iter_mut().collect::<Vec<_>>(),
            &solved.choices,
        )?;
        let assignments = graph_assignments(graphs);
        let portable_bootstrap = assignments.iter().any(|assignment| {
            assignment.visits != 0
                && availability
                    .get(
                        assignment.function,
                        assignment.block,
                        &assignment.placement.activation,
                    )
                    .is_some_and(|record| {
                        record.available
                            && record.reason
                                == CandidateAvailabilityReason::PortableBootstrap
                    })
        });
        Ok(GlobalSelection {
            activation_cost_ns: solved.activation_cost_ns,
            activation_setup_ns: solved.activation_setup_ns,
            activation_variable_ns: solved.activation_variable_ns,
            candidate_evaluations: solved.candidate_evaluations,
            demand,
            optimal: !portable_bootstrap,
            objective_ns: solved.objective_ns,
            paper: if portable_bootstrap {
                None
            } else {
                paper_evidence_from_indexed_candidates(
                    &graphs.iter().collect::<Vec<_>>(),
                    availability,
                    equation,
                    workload,
                )?
            },
            plan_fingerprint: plan_fingerprint(
                entry,
                &assignments,
                equation,
                workload,
                solved.objective_ns,
                solved.activation_setup_ns,
                solved.activation_variable_ns,
                solved.region_cost_ns,
                demand,
            ),
            proof: if portable_bootstrap {
                GlobalPlacementProof::PortableBootstrap
            } else {
                GlobalPlacementProof::ExhaustiveFixedCharge
            },
            region_cost_ns: solved.region_cost_ns,
            states_examined: solved.states_examined,
        })
    }
}

#[cfg(test)]
mod tests;
