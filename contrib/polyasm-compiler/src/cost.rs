extern crate alloc;

mod additive;
mod evaluation;
mod paper;
#[cfg(test)]
mod test_support;

use alloc::{string::String, vec::Vec};

use crate::{error::Result, feedback::ModuleDigest, target::Target};

/// Whether bytes remain in the canonical local allocation or cross a link.
///
/// The mode is explicit so an unavailable remote link cannot imitate the
/// zero-copy local path by setting its bandwidth to `None`.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TransferMode {
    Local,
    Remote,
}

/// A repeated-query workload.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Workload {
    pub queries: u64,
    pub input_bytes_per_query: u64,
    pub output_bytes_per_query: u64,
}

impl Workload {
    /// Creates a workload with no transfer payload.
    #[inline]
    pub const fn queries(queries: u64) -> Self {
        Self {
            queries,
            input_bytes_per_query: 0,
            output_bytes_per_query: 0,
        }
    }

    /// Returns bytes transferred by one query.
    #[inline]
    pub const fn bytes_per_query(&self) -> u128 {
        (self.input_bytes_per_query as u128)
            + (self.output_bytes_per_query as u128)
    }
}

/// Transfer registration and bandwidth costs.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TransferCost {
    /// The physical movement contract used by this candidate.
    pub mode: TransferMode,
    /// One-time registration/connection time.
    pub setup_ns: u64,
    /// Sustained transfer rate. `None` requires either [`Self::LOCAL`] or a
    /// zero-byte workload.
    pub bandwidth_bytes_per_second: Option<u64>,
    /// Per-query transport latency independent of payload size.
    pub latency_ns_per_query: u64,
}

/// A global optimizer's exact fixed-charge decomposition.
///
/// `activation_setup_ns` and `activation_variable_ns_per_query` are paid once
/// for every distinct activation that has at least one nonzero-demand region,
/// with the variable term multiplied by workload queries. `region_setup_ns`
/// is paid once per reached and prepared region, and
/// `variable_ns_per_visit` is multiplied by region demand.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AdditiveCost {
    pub activation_setup_ns: u128,
    pub activation_variable_ns_per_query: u128,
    pub region_setup_ns: u128,
    pub variable_ns_per_visit: u128,
}

/// Stable identity for a shareable compile/load/registration activation.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ActivationIdentity {
    pub device: Option<String>,
    pub lane: crate::placement::ExecutionLane,
    /// Exact executable, firmware, or driver generation implementing this
    /// activation. Generation-2 exact regional Linux-kernel eBPF and external
    /// devices carry a nonzero digest; host-only in-process and legacy
    /// reference candidates use `None`.
    pub runtime_fingerprint: Option<ModuleDigest>,
    pub runtime_generation: u64,
    pub target: Target,
    pub transport: String,
}

/// Auditable identity of a built-in cost equation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CostEquation {
    pub name: &'static str,
    pub version: u32,
}

/// Target execution costs.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ExecutionCost {
    /// One-time compile/load/registration time.
    pub setup_ns: u64,
    /// Execution time for one query.
    pub ns_per_query: u64,
}

/// A cost configuration for one target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TargetCost {
    pub target: Target,
    pub transfer: TransferCost,
    pub execute: ExecutionCost,
}

/// Exact, integer-nanosecond cost components.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CostBreakdown {
    pub transfer_ns: u128,
    pub execute_ns: u128,
    pub total_ns: u128,
}

/// Exact evidence for Equation (1) of the Connected Data Lake paper.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PaperEquationEvidence {
    pub equation_name: &'static str,
    pub equation_version: u32,
    /// Synchronous one-time synchronization-and-registration interval, `S`.
    pub sync_setup_ns: u128,
    /// Synchronous local execution interval per query, `L`.
    pub sync_latency_ns: u128,
    /// Offload end-to-end elapsed interval per query, `E_offload`.
    pub offload_elapsed_ns: u128,
    pub sync_total_ns: u128,
    pub offload_total_ns: u128,
    pub workload: Workload,
}

/// A replaceable placement-cost equation.
pub trait Cost {
    /// Evaluates one measured target for the supplied workload.
    fn evaluate(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<CostBreakdown>;

    /// Decomposes a target for exact guest-wide fixed-charge optimization.
    ///
    /// Opaque custom equations deliberately return `None` by default. A
    /// caller asking for a global optimum must then fail closed instead of
    /// silently treating a non-additive equation as independently additive.
    #[inline]
    fn additive(
        &self,
        _target: &TargetCost,
        _workload: Workload,
    ) -> Result<Option<AdditiveCost>> {
        Ok(None)
    }

    /// Returns a stable built-in equation identity for execution evidence.
    #[inline]
    fn equation(&self) -> Option<CostEquation> {
        None
    }
}

/// The default `paper-indis-2026` end-to-end elapsed-time equation.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct PaperIndis2026;

/// A warmed-up equation that excludes one-time setup from placement.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SteadyState;

/// A general additive equation with setup shared by activation identity.
///
/// This deliberately has a different name from the paper equation: it is a
/// systems fixed-charge model, not the paper's sync/offload crossover model.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SharedActivationCost;

/// Cost equations selectable by `polytime` without constraining custom users.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BuiltinCost {
    PaperIndis2026,
    SteadyState,
}

/// The paper's synchronous-versus-offload elapsed-time model.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PaperCrossover {
    /// Synchronous one-time setup time, `S`.
    pub sync_setup_ns: u64,
    /// Synchronous per-query latency, `L`.
    pub sync_latency_ns: u64,
    /// Offload per-query end-to-end elapsed time, `E_offload`.
    pub offload_elapsed_ns: u64,
}

/// An exact, non-rounded crossover threshold.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RationalThreshold {
    numerator: u64,
    denominator: u64,
}

/// The result of a direct paper-cost comparison.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PaperDecision {
    Offload,
    Synchronous,
    Equal,
}

/// Measured costs available to the placement planner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CostModel {
    costs: Vec<TargetCost>,
    lanes: Vec<LaneTargetCost>,
}

/// A lane-specific cost and activation contract.
///
/// This lets kernel eBPF, user-space eBPF, and multiple runtime generations
/// remain independent candidates even when they emit the same target ISA.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaneTargetCost {
    pub activation_execution: bool,
    pub abi_bytes_per_visit: u64,
    pub guest_path_boundary: bool,
    pub lane: crate::placement::ExecutionLane,
    pub reference_only: bool,
    pub regional_execution_accounting: RegionalExecutionAccounting,
    pub region_setup_ns: u64,
    pub requires_region_telemetry: bool,
    pub runtime_generation: u64,
    pub target: TargetCost,
    pub transport: String,
}

/// A selected eligible target and its exact cost.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Placement {
    pub activation_execution: bool,
    pub additive: Option<AdditiveCost>,
    pub abi_bytes_per_visit: u64,
    pub activation: ActivationIdentity,
    pub target: Target,
    pub cost: CostBreakdown,
    pub device: Option<alloc::string::String>,
    pub guest_path_boundary: bool,
    pub lane: crate::placement::ExecutionLane,
    /// Exact measurement identity selected for this closed region, including
    /// code artifact, host/device runtime, and workload provenance.
    pub region_telemetry: Option<crate::environment::RegionTelemetryIdentity>,
    pub regional_execution_accounting: RegionalExecutionAccounting,
    pub used_wasm_fallback: bool,
}

/// One statically eligible target/device cost actually compared by placement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementCandidate {
    pub activation_execution: bool,
    pub abi_bytes_per_visit: u64,
    pub activation: ActivationIdentity,
    pub additive: Option<AdditiveCost>,
    pub cost: CostBreakdown,
    pub device: Option<alloc::string::String>,
    pub environment_available: bool,
    pub region_telemetry: Option<crate::environment::RegionTelemetryIdentity>,
    pub region_telemetry_available: bool,
    pub guest_path_boundary: bool,
    pub lane: crate::placement::ExecutionLane,
    pub reference_only: bool,
    pub regional_execution_accounting: RegionalExecutionAccounting,
    pub target: Target,
}

/// Defines where repeated runtime work is charged for one regional lane.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RegionalExecutionAccounting {
    /// The configured target interval supplies its ordinary cost components.
    Configured,
    /// One exact region sample includes every repeated charge for one visit.
    /// For a host lane this includes dispatch and runtime execution. For a
    /// device-backed lane it additionally includes end-to-end link transport
    /// and device execution for the exact workload identity. No configured
    /// transfer or activation-per-query term is added; one-time activation
    /// and region preparation remain separate exact observations.
    ExactPerVisitInclusive,
}

/// Selects the least-cost statically eligible target.
#[derive(Copy, Clone, Debug, Default)]
pub struct PlacementPlanner;
